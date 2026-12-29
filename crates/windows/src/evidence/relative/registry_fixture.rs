//! Explicit ignored, isolated Windows fixture ONLY. A process-exclusive
//! private application hive, not a loaded HKCU/HKLM/HKU or a real product
//! registration. Synthetic raw values and private opaque payload files only.
//! No production writer, original deletion, overwrite, cleanup, or authority.
use super::{
    Access, FILE_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_TRAVERSE, HANDLE, IoStatusBlock, NativeOpenFailure, NtCreateFile, ObjectAttributes,
    READ_CONTROL, SHARE_READ_WRITE_NO_DELETE, SYNCHRONIZE, Stamp, UnicodeString, chain_exact,
    entry, id, open_native_checked, open_relative, recheck,
};
use crate::{
    evidence::limits::observed_now,
    helper::review_owner,
    security::acl,
    storage_guard::native::{HeldPath, direct_volume_mapping, qualified_prefixes},
};
use rustyclear_domain::{FileIdentity, TimestampMs, UserSid};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    fs::File,
    io::{Read, Write},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use uuid::Uuid;
use windows::{
    Win32::{
        Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_INVALID_DATATYPE, ERROR_INVALID_PARAMETER, ERROR_SUCCESS,
            ERROR_UNSUPPORTED_TYPE, HLOCAL, LocalFree, STATUS_OBJECT_NAME_NOT_FOUND,
        },
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            PSECURITY_DESCRIPTOR,
        },
        Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE},
        System::Registry::{
            HKEY, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_BINARY,
            REG_CREATE_KEY_DISPOSITION, REG_CREATED_NEW_KEY, REG_DWORD, REG_EXPAND_SZ,
            REG_MULTI_SZ, REG_NONE, REG_OPENED_EXISTING_KEY, REG_OPTION_NON_VOLATILE,
            REG_OPTION_OPEN_LINK, REG_PROCESS_APPKEY, REG_QWORD, REG_SAM_FLAGS, REG_SZ,
            REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegFlushKey, RegLoadAppKeyW,
            RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW, RegSetValueExW,
        },
    },
    core::{PCWSTR, w},
};

const AUTHORIZATION_TOKEN: &str = "RUSTYCLEAR_QA_REGISTRY_FIXTURE";
const FILE_CREATE: u32 = 2;
const FILE_CREATED: usize = 2;
const FILE_DIRECTORY_FILE: u32 = 1;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const MAX_VALUE_BYTES: usize = 64 * 1024;
const MAX_VALUES: usize = 16;
const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_RAW_ATTEMPTS: u16 = 256;
const UNKNOWN_TYPE: REG_VALUE_TYPE = REG_VALUE_TYPE(0x7fff_fffe);
const DEADLINE: Duration = Duration::from_secs(30);

struct Clock {
    end: Instant,
    raw_attempts: Cell<u16>,
    raw_bytes: Cell<usize>,
}
impl Clock {
    fn new() -> Self {
        Self {
            end: Instant::now().checked_add(DEADLINE).expect("fixture clock"),
            raw_attempts: Cell::new(0),
            raw_bytes: Cell::new(0),
        }
    }
    fn active(&self) -> bool {
        Instant::now() < self.end
    }
    fn check(&self) {
        assert!(self.active(), "registry fixture deadline exhausted");
    }
    // Reserve BEFORE actual registry/file raw reads/writes (including zero,
    // optional unsupported type and EOF probe); no refund on failed attempt.
    fn reserve_raw(&self, bytes: usize) {
        self.check();
        let attempts = self
            .raw_attempts
            .get()
            .checked_add(1)
            .expect("raw attempt count");
        let total = self
            .raw_bytes
            .get()
            .checked_add(bytes)
            .expect("raw byte count");
        assert!(
            bytes <= MAX_VALUE_BYTES && total <= MAX_PAYLOAD_BYTES && attempts <= MAX_RAW_ATTEMPTS,
            "fixture raw budget exhausted"
        );
        self.raw_attempts.set(attempts);
        self.raw_bytes.set(total);
    }
}
struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: owns a LocalAlloc security descriptor.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}
fn descriptor(owner: &UserSid, directory: bool) -> Descriptor {
    // The protected root passes only these three principals to OS-created
    // files and directories. Each opaque payload also has its own protected
    // descriptor. Never repair/set an existing object's ACL.
    let flags = if directory { "OICI" } else { "" };
    let sddl: Vec<_> = format!(
        "O:{}D:P(A;{flags};FA;;;{})(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)",
        owner.as_str(),
        owner.as_str()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let mut descriptor = Descriptor(PSECURITY_DESCRIPTOR::default());
    // SAFETY: fixed SDDL and canonical actual current owner SID; live output.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            1,
            &mut descriptor.0,
            None,
        )
    }
    .expect("private registry fixture descriptor");
    assert!(!descriptor.0.is_invalid());
    descriptor
}
#[derive(Clone, Copy)]
enum Leaf {
    Root,
    Payload(Uuid),
}
struct Names {
    target: PathBuf,
    root: PathBuf,
    root_name: String,
}
impl Names {
    fn authorized() -> Self {
        // No path override. Refuse before any current-owner or FS probe.
        let token = std::env::var(AUTHORIZATION_TOKEN)
            .expect("explicit fresh registry fixture token required");
        let uuid = Uuid::parse_str(&token).expect("canonical fixture UUID required");
        assert!(
            !uuid.is_nil() && uuid.hyphenated().to_string() == token,
            "invalid fixture token"
        );
        assert!(
            std::env::var_os("CARGO_TARGET_DIR").is_none(),
            "target override not accepted"
        );
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace");
        let target = workspace.join("target");
        let root_name = format!("qa-registry-{uuid}");
        let root = target.join(&root_name);
        Self {
            target,
            root,
            root_name,
        }
    }
    fn basename(&self, leaf: Leaf) -> String {
        match leaf {
            Leaf::Root => self.root_name.clone(),
            Leaf::Payload(uuid) => {
                assert!(!uuid.is_nil());
                format!("payload-{}.bin", uuid.hyphenated())
            }
        }
    }
}
#[derive(Clone, Copy)]
enum HiveLeaf {
    Hive,
    Log,
    Log1,
    Log2,
}
impl HiveLeaf {
    fn name(self) -> &'static str {
        match self {
            Self::Hive => "fixture.hiv",
            Self::Log => "fixture.hiv.LOG",
            Self::Log1 => "fixture.hiv.LOG1",
            Self::Log2 => "fixture.hiv.LOG2",
        }
    }
}
const SIDECARS: [HiveLeaf; 3] = [HiveLeaf::Log, HiveLeaf::Log1, HiveLeaf::Log2];
fn ordinary(item: &HeldPath, directory: bool, clock: &Clock) -> Stamp {
    clock.check();
    let actual = recheck(item, directory).expect("ordinary fixture metadata");
    clock.check();
    assert!(
        actual.links == 1 && actual.attributes & 4 == 0 && actual.identity.file_id != [0; 16],
        "unsafe fixture metadata"
    );
    actual
}
fn protected(item: &HeldPath, owner: &UserSid, clock: &Clock) {
    clock.check();
    assert!(
        acl::check_quarantine_confidential(HANDLE(item.file.as_raw_handle()), owner).is_ok(),
        "fixture protected DACL"
    );
    clock.check();
}
fn qualified_os_file(item: &HeldPath, owner: &UserSid, clock: &Clock) -> Stamp {
    let actual = ordinary(item, false, clock);
    // No claim the OS-created child itself has a protected DACL: observe
    // owner + actual all-rights confidentiality, not just writer restrictions.
    assert!(
        acl::check_registry_fixture_inherited(HANDLE(item.file.as_raw_handle()), owner).is_ok(),
        "private hive/known log DACL"
    );
    clock.check();
    actual
}
fn absent(parent: &HeldPath, name: &[u16], clock: &Clock) {
    clock.check();
    assert!(
        matches!(open_native_checked(HANDLE(parent.file.as_raw_handle()), name, true, Access::Metadata), Err(NativeOpenFailure::Status(code)) if code == STATUS_OBJECT_NAME_NOT_FOUND.0),
        "fixture leaf not proven absent"
    );
    clock.check();
}
/// A fresh exact generated root or opaque payload file, never a caller path.
fn create(
    names: &Names,
    parent: &HeldPath,
    leaf: Leaf,
    owner: &UserSid,
    clock: &Clock,
) -> HeldPath {
    let directory = matches!(leaf, Leaf::Root);
    let expected_parent = if directory {
        &names.target
    } else {
        &names.root
    };
    assert!(
        &parent.path == expected_parent,
        "fixed fixture parent mismatch"
    );
    let _ = ordinary(parent, true, clock);
    if directory {
        assert!(
            acl::selected_candidate_owner(HANDLE(parent.file.as_raw_handle()), Some(owner))
                .as_ref()
                == Ok(owner),
            "unsafe project target owner or ACL"
        );
    } else {
        protected(parent, owner, clock);
    }
    let basename = names.basename(leaf);
    let mut name: Vec<_> = basename.encode_utf16().collect();
    absent(parent, &name, clock);
    let _ = ordinary(parent, true, clock);
    let descriptor = descriptor(owner, directory);
    let bytes = u16::try_from(name.len() * 2).expect("fixed name bound");
    let mut string = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: name.as_mut_ptr(),
    };
    let mut attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: HANDLE(parent.file.as_raw_handle()),
        object_name: &mut string,
        attributes: 0,
        security_descriptor: descriptor.0.0,
        security_quality_of_service: std::ptr::null(),
    };
    let mut io = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut handle = HANDLE::default();
    let right = FILE_READ_ATTRIBUTES
        | READ_CONTROL
        | SYNCHRONIZE
        | if directory {
            FILE_TRAVERSE
        } else {
            FILE_GENERIC_WRITE.0
        };
    let options = FILE_SYNCHRONOUS_IO_NONALERT
        | if directory {
            FILE_DIRECTORY_FILE
        } else {
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT
        };
    let share = if directory {
        SHARE_READ_WRITE_NO_DELETE
    } else {
        0
    };
    clock.check();
    // SAFETY: exact single relative name under held ordinary parent, actual
    // type-neutral nofollow absence and FILE_CREATE (no overwrite). The
    // documented directory create combination is DIRECTORY_FILE+sync; absence
    // preflight -> create is not atomic against same-SID interference. Files
    // add OPEN_REPARSE_POINT, mapped write rights only for fresh payload/flush.
    // No fallback, delete, DAC/owner modify or arbitrary caller authority.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            right,
            &mut attributes,
            &mut io,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL.0,
            share,
            FILE_CREATE,
            options,
            std::ptr::null(),
            0,
        )
    };
    assert!(
        status >= 0 && !handle.is_invalid(),
        "fresh fixture creation failed"
    );
    // SAFETY: successful call owns one file handle, drop on any later failure.
    let file = unsafe { File::from_raw_handle(handle.0) };
    assert!(
        status == 0 && io.information == FILE_CREATED,
        "not an actual new fixture entry"
    );
    let item = entry(expected_parent.join(basename), file, directory).expect("ordinary new entry");
    let actual = ordinary(&item, directory, clock);
    assert!(
        actual.identity.volume_serial == id(parent).volume_serial
            && (directory || actual.logical == 0),
        "new fixture entry mismatch"
    );
    protected(&item, owner, clock);
    let _ = ordinary(parent, true, clock);
    item
}
struct Fixture {
    names: Names,
    owner: UserSid,
    parents: Vec<HeldPath>,
    root: HeldPath,
    drive: u16,
    mapping: String,
    clock: Clock,
}
impl Fixture {
    fn new() -> Self {
        let names = Names::authorized();
        let clock = Clock::new();
        let owner = review_owner().expect("ordinary current owner");
        let (drive, _) = qualified_prefixes(&names.target).expect("fixed project target");
        let mapping = direct_volume_mapping(drive).expect("fixed local direct drive");
        let parents = chain_exact(&names.target, false, || clock.active())
            .expect("existing ordinary project target");
        let target = parents.last().expect("held target");
        assert!(
            direct_volume_mapping(drive).as_ref() == Ok(&mapping),
            "fixture drive changed"
        );
        for item in &parents {
            clock.check();
            assert!(recheck(item, true).is_some(), "fixture parent changed");
        }
        let root = create(&names, target, Leaf::Root, &owner, &clock);
        let fixture = Self {
            names,
            owner,
            parents,
            root,
            drive,
            mapping,
            clock,
        };
        fixture.current();
        fixture
    }
    fn current(&self) {
        self.clock.check();
        assert!(
            review_owner().as_ref() == Ok(&self.owner),
            "fixture owner changed"
        );
        assert!(
            direct_volume_mapping(self.drive).as_ref() == Ok(&self.mapping),
            "fixture drive changed"
        );
        for item in &self.parents {
            self.clock.check();
            assert!(recheck(item, true).is_some(), "fixture parent changed");
        }
        let target = self.parents.last().expect("target");
        assert!(
            acl::selected_candidate_owner(HANDLE(target.file.as_raw_handle()), Some(&self.owner))
                .as_ref()
                == Ok(&self.owner),
            "unsafe target ACL"
        );
        let _ = ordinary(&self.root, true, &self.clock);
        protected(&self.root, &self.owner, &self.clock);
    }
    fn open_hive_leaf(&self, leaf: HiveLeaf) -> Option<HeldPath> {
        self.clock.check();
        let name: Vec<_> = leaf.name().encode_utf16().collect();
        let opened = open_native_checked(
            HANDLE(self.root.file.as_raw_handle()),
            &name,
            true,
            Access::Metadata,
        );
        self.clock.check();
        match opened {
            Err(NativeOpenFailure::Status(code)) if code == STATUS_OBJECT_NAME_NOT_FOUND.0 => None,
            Ok(file) => {
                let item = entry(self.names.root.join(leaf.name()), file, false)
                    .expect("ordinary hive or known log");
                let actual = qualified_os_file(&item, &self.owner, &self.clock);
                assert!(
                    actual.identity.volume_serial == id(&self.root).volume_serial,
                    "hive/log volume changed"
                );
                Some(item)
            }
            _ => panic!("hive or known log unavailable"),
        }
    }
    fn check_known_logs(&self) {
        // Exact three conventional names only; no enumeration or claim about
        // every possible file Windows may create. Protected inheritable root.
        for leaf in SIDECARS {
            let _ = self.open_hive_leaf(leaf);
        }
    }
    fn load(&self, prior: Option<&HeldPath>, writable: bool) -> Key {
        self.current();
        match prior {
            None => {
                for leaf in [
                    HiveLeaf::Hive,
                    HiveLeaf::Log,
                    HiveLeaf::Log1,
                    HiveLeaf::Log2,
                ] {
                    let name: Vec<_> = leaf.name().encode_utf16().collect();
                    absent(&self.root, &name, &self.clock);
                }
            }
            Some(held) => {
                let existing = self
                    .open_hive_leaf(HiveLeaf::Hive)
                    .expect("expected same hive");
                assert!(
                    qualified_os_file(held, &self.owner, &self.clock)
                        == qualified_os_file(&existing, &self.owner, &self.clock),
                    "hive changed before reload"
                );
                self.check_known_logs();
            }
        }
        self.current();
        let path: Vec<_> = self
            .names
            .root
            .join(HiveLeaf::Hive.name())
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        assert!(path.len() <= 32768 && !path[..path.len() - 1].contains(&0));
        let mut key = HKEY::default();
        let rights = KEY_QUERY_VALUE.0 | if writable { KEY_CREATE_SUB_KEY.0 } else { 0 };
        self.clock.check();
        // SAFETY: this is only the exact fixture.hiv path under the retained
        // protected generated directory, proven absent for initial creation or
        // same qualified one-link FileID for reload. REG_PROCESS_APPKEY permits
        // only this caller while loaded, and the returned root isn't navigable
        // through a predefined hive. Path load is not an atomic same-SID
        // boundary; no fallback if the held metadata handle prevents loading.
        let status = unsafe {
            RegLoadAppKeyW(
                PCWSTR(path.as_ptr()),
                &mut key,
                rights,
                REG_PROCESS_APPKEY,
                None,
            )
        };
        assert!(
            status == ERROR_SUCCESS && !key.is_invalid(),
            "private application hive load failed"
        );
        let key = Key(key);
        self.current();
        if let Some(held) = prior {
            let _ = qualified_os_file(held, &self.owner, &self.clock);
        }
        key
    }
    fn closed_hive(&self, expected: Option<&HeldPath>) -> HeldPath {
        self.current();
        let actual = self
            .open_hive_leaf(HiveLeaf::Hive)
            .expect("closed qualified hive file");
        if let Some(held) = expected {
            assert!(
                qualified_os_file(held, &self.owner, &self.clock)
                    == qualified_os_file(&actual, &self.owner, &self.clock),
                "closed hive identity or metadata changed"
            );
        }
        self.check_known_logs();
        self.current();
        actual
    }
    fn payload(&self, name: ValueName, raw: &RawValue) -> Receipt {
        self.current();
        let uuid = Uuid::new_v4();
        assert!(!uuid.is_nil());
        let mut item = create(
            &self.names,
            &self.root,
            Leaf::Payload(uuid),
            &self.owner,
            &self.clock,
        );
        self.clock.check();
        assert!(raw.bytes.len() <= MAX_VALUE_BYTES);
        if !raw.bytes.is_empty() {
            self.clock.reserve_raw(raw.bytes.len());
            assert!(
                item.file
                    .write(&raw.bytes)
                    .is_ok_and(|written| written == raw.bytes.len()),
                "synthetic payload short write"
            );
        }
        self.clock.check();
        item.file.flush().expect("payload writer flush");
        item.file.sync_all().expect("payload file flush");
        self.clock.check();
        let written = ordinary(&item, false, &self.clock);
        protected(&item, &self.owner, &self.clock);
        assert!(
            written.logical == raw.bytes.len() as u64 && written.last_write().is_some(),
            "payload metadata mismatch"
        );
        let expected = written.identity;
        drop(item);
        let metadata = self.open_payload(uuid, expected, Access::Metadata);
        let stamp = ordinary(&metadata, false, &self.clock);
        assert!(
            stamp.identity == expected
                && stamp.logical == raw.bytes.len() as u64
                && stamp.last_write().is_some(),
            "reopened payload mismatch"
        );
        let mut receipt = Receipt {
            name,
            kind: raw.kind,
            uuid,
            metadata,
            stamp,
            sha256: Sha256::digest(&raw.bytes).into(),
            verified_at: observed_now().expect("fixture sample clock"),
        };
        assert!(
            self.read_payload(&receipt) == raw.bytes,
            "reopened synthetic raw payload differs"
        );
        receipt.verified_at = observed_now().expect("verified sample clock");
        receipt
    }
    fn open_payload(&self, uuid: Uuid, expected: FileIdentity, access: Access) -> HeldPath {
        self.clock.check();
        let basename = self.names.basename(Leaf::Payload(uuid));
        let name = basename.encode_utf16().collect::<Vec<_>>();
        let item = open_relative(
            &self.root,
            &name,
            self.names.root.join(basename),
            false,
            access,
            false,
            Some(expected.file_id),
        )
        .expect("exact opaque payload reopen");
        assert!(id(&item) == expected, "payload FileID changed");
        protected(&item, &self.owner, &self.clock);
        item
    }
    fn read_payload(&self, receipt: &Receipt) -> Vec<u8> {
        self.current();
        assert!(
            ordinary(&receipt.metadata, false, &self.clock) == receipt.stamp,
            "retained payload changed"
        );
        protected(&receipt.metadata, &self.owner, &self.clock);
        let mut data = self.open_payload(receipt.uuid, receipt.stamp.identity, Access::FixtureRead);
        assert!(
            ordinary(&data, false, &self.clock) == receipt.stamp,
            "payload stamp changed"
        );
        let size = usize::try_from(receipt.stamp.logical).expect("payload size");
        assert!(size <= MAX_VALUE_BYTES);
        let mut bytes = vec![0; size];
        self.clock.check();
        if size != 0 {
            self.clock.reserve_raw(size);
            assert!(
                data.file.read(&mut bytes).is_ok_and(|read| read == size),
                "short payload read"
            );
        }
        self.clock.reserve_raw(1);
        assert!(
            data.file.read(&mut [0u8; 1]).is_ok_and(|read| read == 0),
            "exact payload EOF"
        );
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        assert!(
            digest == receipt.sha256
                && ordinary(&data, false, &self.clock) == receipt.stamp
                && ordinary(&receipt.metadata, false, &self.clock) == receipt.stamp,
            "payload digest or metadata changed"
        );
        protected(&data, &self.owner, &self.clock);
        protected(&receipt.metadata, &self.owner, &self.clock);
        self.current();
        bytes
    }
}
struct Receipt {
    name: ValueName,
    kind: REG_VALUE_TYPE,
    uuid: Uuid,
    metadata: HeldPath,
    stamp: Stamp,
    sha256: [u8; 32],
    verified_at: TimestampMs,
}

/// Private key handle obtained only from RegLoadAppKeyW or its fixed children.
struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}
impl Key {
    fn close(mut self) {
        let key = std::mem::take(&mut self.0);
        // SAFETY: relinquish the only owned handle exactly once.
        assert!(
            unsafe { RegCloseKey(key) } == ERROR_SUCCESS,
            "private key close failed"
        );
    }
    fn flush(&self, clock: &Clock) {
        clock.check();
        // SAFETY: only the process-exclusive synthetic hive, never live hives.
        assert!(
            unsafe { RegFlushKey(self.0) } == ERROR_SUCCESS,
            "private hive flush failed"
        );
        clock.check();
    }
    fn counts(&self, clock: &Clock) -> (u32, u32) {
        clock.check();
        let (mut children, mut values) = (0, 0);
        // SAFETY: fixed private hive key; counts only, no enumeration.
        assert!(
            unsafe {
                RegQueryInfoKeyW(
                    self.0,
                    None,
                    None,
                    None,
                    Some(&mut children),
                    None,
                    None,
                    Some(&mut values),
                    None,
                    None,
                    None,
                    None,
                )
            } == ERROR_SUCCESS,
            "private key metadata failed"
        );
        clock.check();
        (children, values)
    }
    fn no_link(&self, clock: &Clock) {
        clock.check();
        let mut size = 0;
        // SAFETY: literal link-marker size only, no raw buffer or redirection.
        assert!(
            unsafe {
                RegQueryValueExW(
                    self.0,
                    w!("SymbolicLinkValue"),
                    None,
                    None,
                    None,
                    Some(&mut size),
                )
            } == ERROR_FILE_NOT_FOUND,
            "unexpected private key link marker"
        );
        clock.check();
    }
    fn create_child(&self, name: KeyName, writable: bool, clock: &Clock) -> Creation {
        clock.check();
        let mut key = HKEY::default();
        let mut disposition = REG_CREATE_KEY_DISPOSITION::default();
        // SAFETY: exact one fixed relative child of process-exclusive app hive.
        // Inherit uniform hive key security, no link/volatile/privilege flags.
        let status = unsafe {
            RegCreateKeyExW(
                self.0,
                name.wide(),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                REG_SAM_FLAGS(KEY_QUERY_VALUE.0 | if writable { KEY_SET_VALUE.0 } else { 0 }),
                None,
                &mut key,
                Some(&mut disposition),
            )
        };
        assert!(
            status == ERROR_SUCCESS && !key.is_invalid(),
            "private child create failed"
        );
        let key = Key(key);
        clock.check();
        if disposition == REG_CREATED_NEW_KEY {
            assert!(writable, "unexpected new key during known conflict probe");
            key.no_link(clock);
            assert!(key.counts(clock) == (0, 0), "fresh private key not empty");
            Creation::New(FreshKey(key))
        } else if disposition == REG_OPENED_EXISTING_KEY {
            // No write or value read through the returned existing-open handle.
            key.close();
            Creation::Existing
        } else {
            panic!("unknown private-key creation outcome");
        }
    }
    fn open_child(&self, name: KeyName, clock: &Clock) -> Key {
        clock.check();
        let mut key = HKEY::default();
        // SAFETY: exact fixed relative child, no link following, query-only.
        let status = unsafe {
            RegOpenKeyExW(
                self.0,
                name.wide(),
                Some(REG_OPTION_OPEN_LINK.0),
                KEY_QUERY_VALUE,
                &mut key,
            )
        };
        assert!(
            status == ERROR_SUCCESS && !key.is_invalid(),
            "private child query failed"
        );
        let key = Key(key);
        key.no_link(clock);
        key
    }
    fn require_absent(&self, name: ValueName, clock: &Clock) {
        clock.check();
        let mut size = 0;
        // SAFETY: exact fixed value name, size-only absence proof; never read
        // an unexpected existing value's raw content or overwrite it.
        let status =
            unsafe { RegQueryValueExW(self.0, name.wide(), None, None, None, Some(&mut size)) };
        clock.check();
        assert!(
            status == ERROR_FILE_NOT_FOUND,
            "synthetic value not proven absent"
        );
    }
    fn read(&self, name: ValueName, clock: &Clock) -> Option<RawValue> {
        clock.check();
        let mut kind = REG_VALUE_TYPE(u32::MAX);
        let mut size = 0;
        // SAFETY: only the fixed synthetic value name, first obtain raw type/length.
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                name.wide(),
                None,
                Some(&mut kind),
                None,
                Some(&mut size),
            )
        };
        clock.check();
        if status == ERROR_FILE_NOT_FOUND {
            return None;
        }
        assert!(
            status == ERROR_SUCCESS && size as usize <= MAX_VALUE_BYTES,
            "synthetic raw size query failed"
        );
        let mut actual_kind = REG_VALUE_TYPE(u32::MAX);
        let mut written = size;
        // A non-null buffer even for a zero-byte value; the actual advertised
        // length is zero, not a missing/default value guess. No retries.
        let mut bytes = vec![0u8; (size as usize).max(1)];
        // SAFETY: live bounded output buffer, size exactly first observed extent.
        // Preserve actual native type and bytes, never expand/decode strings.
        clock.reserve_raw(size as usize);
        let status = unsafe {
            RegQueryValueExW(
                self.0,
                name.wide(),
                None,
                Some(&mut actual_kind),
                Some(bytes.as_mut_ptr()),
                Some(&mut written),
            )
        };
        clock.check();
        assert!(
            status == ERROR_SUCCESS && actual_kind == kind && written == size,
            "synthetic raw value changed or unavailable"
        );
        bytes.truncate(size as usize);
        Some(RawValue { kind, bytes })
    }
}
#[derive(Clone, Copy)]
enum KeyName {
    Source,
    Restored,
}
impl KeyName {
    fn wide(self) -> PCWSTR {
        match self {
            Self::Source => w!("Source"),
            Self::Restored => w!("Restored"),
        }
    }
}
enum Creation {
    New(FreshKey),
    Existing,
}
struct FreshKey(Key);
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetOutcome {
    Written,
    UnknownTypeUnsupported,
}
impl FreshKey {
    fn write_new(&self, name: ValueName, raw: &RawValue, clock: &Clock) -> SetOutcome {
        assert!(raw.bytes.len() <= MAX_VALUE_BYTES);
        self.0.require_absent(name, clock);
        clock.reserve_raw(raw.bytes.len());
        // SAFETY: ONLY a freshly created fixed subkey inside our process-
        // exclusive private hive, one isolated test/thread, exact value absence
        // observed before write. RegSetValueEx itself has no atomic CREATE_NEW,
        // so this is not a production no-overwrite primitive or race guarantee.
        let status =
            unsafe { RegSetValueExW(self.0.0, name.wide(), None, raw.kind, Some(&raw.bytes)) };
        clock.check();
        if status == ERROR_SUCCESS {
            SetOutcome::Written
        } else if raw.kind == UNKNOWN_TYPE
            && matches!(
                status,
                ERROR_INVALID_PARAMETER | ERROR_INVALID_DATATYPE | ERROR_UNSUPPORTED_TYPE
            )
        {
            self.0.require_absent(name, clock);
            SetOutcome::UnknownTypeUnsupported
        } else {
            panic!("synthetic value creation failed");
        }
    }
}
#[derive(Clone, Copy)]
enum ValueName {
    Default,
    Expand,
    Multi,
    Dword,
    Qword,
    Binary,
    Zero,
    None,
    Unknown,
}
impl ValueName {
    fn wide(self) -> PCWSTR {
        match self {
            Self::Default => PCWSTR::null(),
            Self::Expand => w!("Expand"),
            Self::Multi => w!("Multi"),
            Self::Dword => w!("Dword"),
            Self::Qword => w!("Qword"),
            Self::Binary => w!("Binary"),
            Self::Zero => w!("Zero"),
            Self::None => w!("None"),
            Self::Unknown => w!("Unknown"),
        }
    }
}
struct RawValue {
    kind: REG_VALUE_TYPE,
    bytes: Vec<u8>,
}
fn utf16_raw(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
fn samples() -> [(ValueName, RawValue); 9] {
    use ValueName::*;
    [
        (
            Default,
            RawValue {
                kind: REG_SZ,
                bytes: utf16_raw("synthetic\0"),
            },
        ),
        (
            Expand,
            RawValue {
                kind: REG_EXPAND_SZ,
                bytes: utf16_raw("%RUSTYCLEAR_QA_UNEXPANDED%\\fixture\0"),
            },
        ),
        (
            Multi,
            RawValue {
                kind: REG_MULTI_SZ,
                bytes: utf16_raw("one\0two\0\0"),
            },
        ),
        (
            Dword,
            RawValue {
                kind: REG_DWORD,
                bytes: 0xaabb_ccddu32.to_le_bytes().to_vec(),
            },
        ),
        (
            Qword,
            RawValue {
                kind: REG_QWORD,
                bytes: 0x1122_3344_5566_7788u64.to_le_bytes().to_vec(),
            },
        ),
        (
            Binary,
            RawValue {
                kind: REG_BINARY,
                bytes: (0..4097).map(|i| (i % 251) as u8).collect(),
            },
        ),
        (
            Zero,
            RawValue {
                kind: REG_BINARY,
                bytes: vec![],
            },
        ),
        (
            None,
            RawValue {
                kind: REG_NONE,
                bytes: vec![0, 255, 1, 0],
            },
        ),
        (
            Unknown,
            RawValue {
                kind: UNKNOWN_TYPE,
                bytes: vec![0, 255, 3, 7, 0],
            },
        ),
    ]
}
fn verify_values(key: &Key, fixture: &Fixture, receipts: &[Receipt]) {
    let count = u32::try_from(receipts.len()).expect("bounded receipt count");
    assert!(
        key.counts(&fixture.clock) == (0, count),
        "private value count changed"
    );
    for receipt in receipts {
        assert!(
            observed_now().is_some_and(|now| now >= receipt.verified_at),
            "fixture sample clock regressed"
        );
        let bytes = fixture.read_payload(receipt);
        let actual = key
            .read(receipt.name, &fixture.clock)
            .expect("expected exact synthetic value");
        assert!(
            actual.kind == receipt.kind && actual.bytes == bytes,
            "raw synthetic value mismatch"
        );
    }
}

#[test]
#[ignore = "isolated Windows host only; explicit fresh RUSTYCLEAR_QA_REGISTRY_FIXTURE UUID required"]
fn controlled_private_registry_backup_and_distinct_restore_no_overwrite() {
    let fixture = Fixture::new();
    // First create the empty app hive and unload it. Confirm the OS-created
    // file's actual physical identity and restrictive owner/DACL BEFORE any
    // synthetic value mutation. If lock/metadata prevents proof, stop.
    let empty = fixture.load(None, true);
    empty.no_link(&fixture.clock);
    assert!(
        empty.counts(&fixture.clock) == (0, 0),
        "new application hive not empty"
    );
    empty.flush(&fixture.clock);
    empty.close();
    let hive_file = fixture.closed_hive(None);
    let hive = fixture.load(Some(&hive_file), true);
    hive.no_link(&fixture.clock);
    assert!(
        hive.counts(&fixture.clock) == (0, 0),
        "application hive no longer empty"
    );
    let Creation::New(source) = hive.create_child(KeyName::Source, true, &fixture.clock) else {
        panic!("source not newly created");
    };
    let mut receipts = Vec::new();
    let mut total_bytes = 0usize;
    let mut unknown_supported = false;
    for (name, raw) in samples() {
        match source.write_new(name, &raw, &fixture.clock) {
            SetOutcome::UnknownTypeUnsupported => {
                // Optional unknown native type refusal is not successful proof.
                println!("optional unknown synthetic registry type unsupported");
                continue;
            }
            SetOutcome::Written => {
                if raw.kind == UNKNOWN_TYPE {
                    unknown_supported = true;
                }
            }
        }
        let actual = source
            .0
            .read(name, &fixture.clock)
            .expect("synthetic source readback");
        assert!(
            actual.kind == raw.kind && actual.bytes == raw.bytes,
            "source roundtrip changed raw bytes/type"
        );
        total_bytes = total_bytes
            .checked_add(actual.bytes.len())
            .expect("bounded fixture byte count");
        assert!(receipts.len() < MAX_VALUES && total_bytes <= MAX_PAYLOAD_BYTES);
        receipts.push(fixture.payload(name, &actual));
    }
    assert!(receipts.len() == if unknown_supported { 9 } else { 8 });
    verify_values(&source.0, &fixture, &receipts);
    source.0.close();
    hive.flush(&fixture.clock);
    hive.close();
    let same_hive = fixture.closed_hive(Some(&hive_file));
    // Re-load exact physical hive, verify source before attempting distinct
    // restore. The backup data is read from the exact retained opaque payload,
    // not reconstructed from the initial source sample or original registry.
    let hive = fixture.load(Some(&same_hive), true);
    hive.no_link(&fixture.clock);
    let source = hive.open_child(KeyName::Source, &fixture.clock);
    verify_values(&source, &fixture, &receipts);
    let Creation::New(restored) = hive.create_child(KeyName::Restored, true, &fixture.clock) else {
        panic!("restore not newly created");
    };
    for receipt in &receipts {
        let raw = RawValue {
            kind: receipt.kind,
            bytes: fixture.read_payload(receipt),
        };
        assert!(
            restored.write_new(receipt.name, &raw, &fixture.clock) == SetOutcome::Written,
            "restored value not written"
        );
    }
    verify_values(&restored.0, &fixture, &receipts);
    restored.0.close();
    // Actual existing-key disposition, not a guessed conflict. No value write
    // through this call; independently inspect the known synthetic destination.
    assert!(
        matches!(
            hive.create_child(KeyName::Restored, false, &fixture.clock),
            Creation::Existing
        ),
        "expected existing restore key / Skip"
    );
    let restored = hive.open_child(KeyName::Restored, &fixture.clock);
    verify_values(&restored, &fixture, &receipts);
    verify_values(&source, &fixture, &receipts);
    restored.close();
    source.close();
    hive.flush(&fixture.clock);
    hive.close();
    let same_hive = fixture.closed_hive(Some(&same_hive));
    // A final query-only load proves actual persisted raw source and restored
    // bytes and type after unload. No original deletion, overwrite, purge,
    // live hive, key security restoration or SQLite atomicity claim.
    let final_hive = fixture.load(Some(&same_hive), false);
    let source = final_hive.open_child(KeyName::Source, &fixture.clock);
    let restored = final_hive.open_child(KeyName::Restored, &fixture.clock);
    verify_values(&source, &fixture, &receipts);
    verify_values(&restored, &fixture, &receipts);
    restored.close();
    source.close();
    final_hive.close();
    let _ = fixture.closed_hive(Some(&same_hive));
    // Deliberately retain this small protected fixture for separate authorized
    // isolated-environment rollback. There is no cleanup/deletion code.
}
