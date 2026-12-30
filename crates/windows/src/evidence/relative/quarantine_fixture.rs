//! Ignored, explicitly authorized fixture ONLY. No production creation path,
//! original deletion, overwrite, purge or cleanup. A fresh private project
//! target UUID directory is retained for separate isolated-environment rollback.
//! Native byte proof is not an SQLite transaction or recovery/restore authority.
use super::{
    Access, FILE_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_TRAVERSE, HANDLE, IoStatusBlock, NativeOpenFailure, NtCreateFile, ObjectAttributes,
    QuarantineChild, READ_CONTROL, SHARE_READ_WRITE_NO_DELETE, SYNCHRONIZE, Stamp, UnicodeString,
    chain_exact, entry, id, open_native_checked, open_relative, quarantine_child,
    quarantine_payload, recheck,
};
use crate::{
    evidence::{limits::observed_now, quarantine::fixture_compare_bytes},
    helper::review_owner,
    security::acl,
    storage_guard::native::{HeldPath, direct_volume_mapping, qualified_prefixes},
};
use rustyclear_domain::{
    FileIdentity, QuarantineCopyIo, QuarantineCopyReason, QuarantineFileSourceSample,
    QuarantineMetadataStatus, QuarantinePayloadReceipt, QuarantineRestoreCopyDisposition, UserSid,
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Seek, SeekFrom, Write},
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use uuid::Uuid;
use windows::{
    Win32::{
        Foundation::{
            HLOCAL, LocalFree, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
        },
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            PSECURITY_DESCRIPTOR,
        },
        Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE},
    },
    core::PCWSTR,
};

const AUTHORIZATION_TOKEN: &str = "RUSTYCLEAR_QA_QUARANTINE_FIXTURE";
const FILE_CREATE: u32 = 2;
const FILE_CREATED: usize = 2;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const CHUNK: usize = 64 * 1024;
const SAMPLE_BYTES: usize = 2 * CHUNK + 17;
const FIXTURE_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Leaf {
    Root,
    Vault,
    Source,
    Payload,
    Restore,
}
impl Leaf {
    fn directory(self) -> bool {
        matches!(self, Self::Root | Self::Vault)
    }
}
struct Names {
    target: PathBuf,
    root: PathBuf,
    vault: PathBuf,
    root_name: String,
    backup_ref: Uuid,
}
impl Names {
    fn authorized() -> Self {
        // An ignored test alone is not a fixture authorization. The executor
        // supplies a fresh canonical UUID token explicitly, never a path.
        let token =
            std::env::var(AUTHORIZATION_TOKEN).expect("explicit fresh fixture token required");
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
            .expect("project workspace");
        let target = workspace.join("target");
        let root_name = format!("qa-quarantine-{uuid}");
        let root = target.join(&root_name);
        let vault = root.join("quarantine");
        let backup_ref = Uuid::new_v4();
        assert!(!backup_ref.is_nil() && backup_ref != uuid);
        Self {
            target,
            root,
            vault,
            root_name,
            backup_ref,
        }
    }
    fn basename(&self, leaf: Leaf) -> String {
        match leaf {
            Leaf::Root => self.root_name.clone(),
            Leaf::Vault => "quarantine".into(),
            Leaf::Source => "source.bin".into(),
            Leaf::Payload => format!("payload-{}.bin", self.backup_ref.hyphenated()),
            Leaf::Restore => "restored.bin".into(),
        }
    }
    fn parent(&self, leaf: Leaf) -> &Path {
        match leaf {
            Leaf::Root => &self.target,
            Leaf::Vault | Leaf::Source | Leaf::Restore => &self.root,
            Leaf::Payload => &self.vault,
        }
    }
    fn path(&self, leaf: Leaf) -> PathBuf {
        self.parent(leaf).join(self.basename(leaf))
    }
}
struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: owns this LocalAlloc security descriptor.
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}
fn protected_descriptor(owner: &UserSid) -> Descriptor {
    // All newly created entries have explicit protected DACL, no inheritance
    // dependency. Source/destination metadata are NOT copied as ownership.
    let sddl: Vec<u16> = format!(
        "O:{}D:P(A;;FA;;;{})(A;;FA;;;SY)(A;;FA;;;BA)",
        owner.as_str(),
        owner.as_str()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let mut descriptor = Descriptor(PSECURITY_DESCRIPTOR::default());
    // SAFETY: canonical verified current owner SID and fixed NUL-terminated
    // SDDL, initialized caller-owned output. Never set an existing object's ACL.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            1,
            &mut descriptor.0,
            None,
        )
    }
    .expect("fixture protected descriptor");
    assert!(!descriptor.0.is_invalid());
    descriptor
}
#[derive(Clone, Copy)]
enum CreateError {
    Collision,
    Unavailable,
}
struct Clock(Instant);
impl Clock {
    fn new() -> Self {
        Self(
            Instant::now()
                .checked_add(FIXTURE_DEADLINE)
                .expect("fixture clock"),
        )
    }
    fn active(&self) -> bool {
        Instant::now() < self.0
    }
    fn check(&self) {
        assert!(self.active(), "fixture deadline exhausted");
    }
}
fn confidential(item: &HeldPath, owner: &UserSid, clock: &Clock) -> bool {
    clock.active()
        && acl::check_quarantine_confidential(HANDLE(item.file.as_raw_handle()), owner).is_ok()
        && clock.active()
}
fn stamp(item: &HeldPath, directory: bool, clock: &Clock) -> Stamp {
    clock.check();
    let stamp = recheck(item, directory).expect("ordinary fixture identity/stamp");
    clock.check();
    assert!(
        stamp.links == 1 && stamp.attributes & 4 == 0,
        "unsafe fixture object"
    );
    stamp
}
/// Only the already verified ordinary synthetic destination metadata handle
/// may authorize the intentional second CREATE_NEW collision test. Its data
/// handle is closed, no write or delete is ever requested on this object.
struct KnownRestore {
    metadata: HeldPath,
    stamp: Stamp,
}
/// Only compiled for the explicit ignored fixture. A single fixed child
/// determined by internally constructed Names, never a provided filename.
/// FILE_CREATE is exclusive creation (not FILE_OPEN_IF/overwrite).
fn create_new(
    names: &Names,
    parent: &HeldPath,
    leaf: Leaf,
    owner: &UserSid,
    clock: &Clock,
    known_conflict: Option<&KnownRestore>,
) -> Result<HeldPath, CreateError> {
    clock.check();
    if parent.path.as_path() != names.parent(leaf) || recheck(parent, true).is_none() {
        return Err(CreateError::Unavailable);
    }
    let parent_ok = if leaf == Leaf::Root {
        acl::selected_candidate_owner(HANDLE(parent.file.as_raw_handle()), Some(owner)).as_ref()
            == Ok(owner)
    } else {
        confidential(parent, owner, clock)
    };
    if !parent_ok || !clock.active() || recheck(parent, true).is_none() {
        return Err(CreateError::Unavailable);
    }
    // Exact type-neutral relative metadata preflight with the existing
    // FILE_OPEN_REPARSE_POINT capability. Ordinary new creation requires
    // actual NAME_NOT_FOUND, never follow or proceed on unknown/existing.
    let mut name: Vec<u16> = names.basename(leaf).encode_utf16().collect();
    clock.check();
    let preflight = open_native_checked(
        HANDLE(parent.file.as_raw_handle()),
        &name,
        false,
        Access::Metadata,
    );
    clock.check();
    match (known_conflict, preflight) {
        (None, Err(NativeOpenFailure::Status(code))) if code == STATUS_OBJECT_NAME_NOT_FOUND.0 => {}
        (Some(existing), Ok(file)) if leaf == Leaf::Restore => {
            // Only the exact previously created, still held ordinary synthetic
            // restore destination is allowed for the intentional collision.
            let actual = entry(names.path(leaf), file, false).ok_or(CreateError::Unavailable)?;
            if existing.metadata.path != names.path(leaf)
                || recheck(&existing.metadata, false) != Some(existing.stamp)
                || recheck(&actual, false) != Some(existing.stamp)
                || !confidential(&existing.metadata, owner, clock)
                || !confidential(&actual, owner, clock)
            {
                return Err(CreateError::Unavailable);
            }
            // Drop this duplicate metadata handle; the prior exact observed
            // one remains held through the actual FILE_CREATE collision.
        }
        _ => return Err(CreateError::Unavailable),
    }
    clock.check();
    if recheck(parent, true).is_none() {
        return Err(CreateError::Unavailable);
    }
    let descriptor = protected_descriptor(owner);
    let bytes = u16::try_from(name.len() * 2).map_err(|_| CreateError::Unavailable)?;
    let mut string = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: name.as_mut_ptr(),
    };
    let mut attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: HANDLE(parent.file.as_raw_handle()),
        object_name: &mut string,
        attributes: 0, // exact case, no OBJ_OPENIF/inheritance
        security_descriptor: descriptor.0.0,
        security_quality_of_service: std::ptr::null(),
    };
    let mut result = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut handle = HANDLE::default();
    let right = FILE_READ_ATTRIBUTES
        | READ_CONTROL
        | SYNCHRONIZE
        | if leaf.directory() {
            FILE_TRAVERSE
        } else {
            // Exact documented mapped FILE_GENERIC_WRITE rights for this
            // fresh fixture regular file to support FlushFileBuffers, plus
            // FILE_READ_ATTRIBUTES above for metadata. No generic access bit,
            // delete, DAC/owner, execute or arbitrary target rights.
            FILE_GENERIC_WRITE.0
        };
    let share = if leaf.directory() {
        SHARE_READ_WRITE_NO_DELETE
    } else {
        0
    };
    let options = FILE_SYNCHRONOUS_IO_NONALERT
        | if leaf.directory() {
            FILE_DIRECTORY_FILE
        } else {
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT
        };
    clock.check();
    // SAFETY: exact single relative fixture child under held ordinary parent
    // opened by NtCreateFile, actual no-follow preflight and protected explicit
    // creation descriptor, FILE_CREATE fails on existing final object. Files
    // additionally specify OPEN_REPARSE_POINT. For directories the documented
    // DIRECTORY_FILE+sync combination does not admit OPEN_REPARSE_POINT; its
    // preflight -> create is NOT an atomic same-SID race boundary. This is
    // why the test is only for a controlled isolated host/fresh UUID, never
    // production. No DELETE/write-ACL/owner/overwrite/unsafe flag fallback.
    // File writer exclusive; directories deny DELETE sharing; outputs live.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            right,
            &mut attributes,
            &mut result,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL.0,
            share,
            FILE_CREATE,
            options,
            std::ptr::null(),
            0,
        )
    };
    if status < 0 {
        return if status == STATUS_OBJECT_NAME_COLLISION.0 {
            Err(CreateError::Collision)
        } else {
            Err(CreateError::Unavailable)
        };
    }
    if handle.is_invalid() {
        return Err(CreateError::Unavailable);
    }
    // SAFETY: successful call owns one file handle, close on every failure.
    let file = unsafe { File::from_raw_handle(handle.0) };
    if status != 0
        || result.information != FILE_CREATED
        || !clock.active()
        || known_conflict.is_some()
    {
        // The known-destination invocation must collide; even unexpected
        // success must never reach a write. No fallback or cleanup.
        return Err(CreateError::Unavailable);
    }
    let item = entry(names.path(leaf), file, leaf.directory()).ok_or(CreateError::Unavailable)?;
    if id(&item).volume_serial != id(parent).volume_serial
        || !confidential(&item, owner, clock)
        || recheck(parent, true).is_none()
    {
        return Err(CreateError::Unavailable);
    }
    let created = stamp(&item, leaf.directory(), clock);
    if !leaf.directory() && created.logical != 0 {
        return Err(CreateError::Unavailable);
    }
    Ok(item)
}
/// Only inside the existing fresh authorized synthetic UUID root. Exercise
/// the same actual fixed vault and payload CREATE_NEW primitive as BackupOnly,
/// with independently checked fixture scope; no production path/permit bypass.
fn shared_create_fixture(
    names: &Names,
    parent: &HeldPath,
    leaf: Leaf,
    owner: &UserSid,
    clock: &Clock,
) -> Result<HeldPath, CreateError> {
    clock.check();
    if parent.path.as_path() != names.parent(leaf)
        || !confidential(parent, owner, clock)
        || review_owner().as_ref() != Ok(owner)
    {
        return Err(CreateError::Unavailable);
    }
    let child = match leaf {
        Leaf::Vault => QuarantineChild::Vault,
        Leaf::Payload => QuarantineChild::Payload(names.backup_ref),
        _ => return Err(CreateError::Unavailable),
    };
    let before = stamp(parent, true, clock);
    let item = super::backup::create_fixed(parent, before, child, owner, || {
        if clock.active() {
            Ok(())
        } else {
            Err(QuarantineCopyReason::Limit)
        }
    })
    .map_err(|error| match error {
        super::backup::CreateFailure::Collision => CreateError::Collision,
        _ => CreateError::Unavailable,
    })?;
    if item.path != names.path(leaf)
        || id(&item).volume_serial != id(parent).volume_serial
        || !confidential(&item, owner, clock)
        || recheck(parent, true).is_none()
    {
        return Err(CreateError::Unavailable);
    }
    let created = stamp(&item, leaf.directory(), clock);
    if !super::backup::ordinary(created) || (!leaf.directory() && created.logical != 0) {
        return Err(CreateError::Unavailable);
    }
    Ok(item)
}
struct Fixture {
    names: Names,
    owner: UserSid,
    target_chain: Vec<HeldPath>,
    root: HeldPath,
    vault: HeldPath,
    drive: u16,
    mapping: String,
    clock: Clock,
}
impl Fixture {
    fn new() -> Self {
        let names = Names::authorized(); // before any filesystem/owner probe
        let clock = Clock::new();
        let owner = review_owner().expect("ordinary current user");
        let (drive, _) = qualified_prefixes(&names.target).expect("fixed project target");
        let mapping = direct_volume_mapping(drive).expect("ordinary local fixed target volume");
        let target_chain = chain_exact(&names.target, false, || clock.active())
            .expect("existing ordinary project target");
        let target = target_chain.last().expect("held project target");
        clock.check();
        assert!(
            direct_volume_mapping(drive).as_ref() == Ok(&mapping),
            "fixture target drive changed"
        );
        for ancestor in &target_chain {
            clock.check();
            assert!(
                recheck(ancestor, true).is_some(),
                "fixture target ancestor changed"
            );
        }
        clock.check();
        assert!(
            acl::selected_candidate_owner(HANDLE(target.file.as_raw_handle()), Some(&owner))
                .as_ref()
                == Ok(&owner),
            "unsafe target owner or ACL before creation"
        );
        clock.check();
        let root = create_new(&names, target, Leaf::Root, &owner, &clock, None)
            .unwrap_or_else(|_| panic!("fresh protected fixture root could not be created"));
        let vault = shared_create_fixture(&names, &root, Leaf::Vault, &owner, &clock)
            .unwrap_or_else(|_| panic!("fresh protected fixture vault could not be created"));
        let fixture = Self {
            names,
            owner,
            target_chain,
            root,
            vault,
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
        for item in &self.target_chain {
            self.clock.check();
            assert!(recheck(item, true).is_some(), "fixture parent changed");
        }
        let target = self.target_chain.last().expect("target");
        assert!(
            acl::selected_candidate_owner(HANDLE(target.file.as_raw_handle()), Some(&self.owner))
                .as_ref()
                == Ok(&self.owner),
            "unsafe target ACL"
        );
        for item in [&self.root, &self.vault] {
            let _ = stamp(item, true, &self.clock);
            assert!(
                confidential(item, &self.owner, &self.clock),
                "fixture confidentiality changed"
            );
        }
    }
    fn parent(&self, leaf: Leaf) -> &HeldPath {
        match leaf {
            Leaf::Root => self.target_chain.last().expect("target"),
            Leaf::Vault | Leaf::Source | Leaf::Restore => &self.root,
            Leaf::Payload => &self.vault,
        }
    }
    fn create(
        &self,
        leaf: Leaf,
        known_conflict: Option<&KnownRestore>,
    ) -> Result<HeldPath, CreateError> {
        self.current();
        if leaf == Leaf::Payload {
            if known_conflict.is_some() {
                return Err(CreateError::Unavailable);
            }
            return shared_create_fixture(
                &self.names,
                self.parent(leaf),
                leaf,
                &self.owner,
                &self.clock,
            );
        }
        create_new(
            &self.names,
            self.parent(leaf),
            leaf,
            &self.owner,
            &self.clock,
            known_conflict,
        )
    }
}
struct Retained {
    metadata: HeldPath,
    data: HeldPath,
    stamp: Stamp,
}
impl Retained {
    fn current(&self, fixture: &Fixture) {
        fixture.clock.check();
        assert!(
            stamp(&self.metadata, false, &fixture.clock) == self.stamp
                && stamp(&self.data, false, &fixture.clock) == self.stamp,
            "fixture file changed"
        );
        assert!(
            confidential(&self.metadata, &fixture.owner, &fixture.clock)
                && confidential(&self.data, &fixture.owner, &fixture.clock),
            "fixture file ACL changed"
        );
    }
}
fn read_fixture(fixture: &Fixture, leaf: Leaf, expected: FileIdentity) -> Retained {
    fixture.current();
    assert!(
        matches!(leaf, Leaf::Source | Leaf::Restore),
        "exact fixture source or restore only"
    );
    let parent = fixture.parent(leaf);
    let path = fixture.names.path(leaf);
    let name: Vec<_> = fixture.names.basename(leaf).encode_utf16().collect();
    let metadata = open_relative(
        parent,
        &name,
        path.clone(),
        false,
        Access::Metadata,
        false,
        Some(expected.file_id),
    )
    .expect("reopen exact fixture metadata");
    let before = stamp(&metadata, false, &fixture.clock);
    assert!(
        before.identity == expected
            && before.logical <= SAMPLE_BYTES as u64
            && confidential(&metadata, &fixture.owner, &fixture.clock),
        "fixture file proof"
    );
    let data = if leaf == Leaf::Source {
        super::backup::source_data(parent, &metadata, before, &fixture.owner, || {
            fixture.clock.active()
        })
    } else {
        open_relative(
            parent,
            &name,
            path,
            false,
            Access::FixtureRead,
            false,
            Some(expected.file_id),
        )
    }
    .expect("reopen exact test read handle");
    let retained = Retained {
        metadata,
        data,
        stamp: before,
    };
    retained.current(fixture);
    retained
}
fn read_payload(fixture: &Fixture, expected: FileIdentity) -> Retained {
    fixture.current();
    let metadata = quarantine_child(
        &fixture.vault,
        QuarantineChild::Payload(fixture.names.backup_ref),
        || fixture.clock.active(),
    )
    .unwrap_or_else(|_| panic!("reopen exact receipt payload metadata"));
    let before = stamp(&metadata, false, &fixture.clock);
    assert!(
        before.identity == expected
            && before.logical <= SAMPLE_BYTES as u64
            && confidential(&metadata, &fixture.owner, &fixture.clock),
        "fixture payload proof"
    );
    let data = quarantine_payload(
        &fixture.vault,
        fixture.names.backup_ref,
        &metadata,
        before,
        || fixture.clock.active(),
    )
    .unwrap_or_else(|_| panic!("reopen exact receipt content handle"));
    let retained = Retained {
        metadata,
        data,
        stamp: before,
    };
    retained.current(fixture);
    retained
}
/// One bounded exact sequential sample or copy flow, synthetic files only.
/// Short/extra stream or short write fails, never retry or compensate.
fn stream(reader: &mut File, bytes: u64, clock: &Clock) -> [u8; 32] {
    assert!(bytes <= SAMPLE_BYTES as u64);
    super::backup::stream(
        reader,
        None,
        super::backup::Input::Source,
        bytes,
        &mut QuarantineCopyIo::default(),
        || {
            if clock.active() {
                Ok(())
            } else {
                Err(QuarantineCopyReason::Limit)
            }
        },
    )
    .expect("fixture shared exact bounded stream")
}
fn finish_writer(mut item: HeldPath, fixture: &Fixture, expected_size: u64) -> FileIdentity {
    fixture.clock.check();
    // Exact exclusive newly created fixture file. Success of flush is
    // required; no retry or claim about power-loss/volume/DB atomicity.
    item.file.flush().expect("fixture writer flush");
    item.file.sync_all().expect("fixture file flush to storage");
    fixture.clock.check();
    verified_writer_metadata(item, fixture, expected_size)
}
fn verified_writer_metadata(item: HeldPath, fixture: &Fixture, expected_size: u64) -> FileIdentity {
    let actual = stamp(&item, false, &fixture.clock);
    assert!(
        actual.logical == expected_size && confidential(&item, &fixture.owner, &fixture.clock),
        "fixture written file metadata"
    );
    actual.identity // drop writer before reopening same actual ID
}
fn sample(fixture: &Fixture, file: &mut Retained) -> [u8; 32] {
    file.current(fixture);
    let sha = stream(&mut file.data.file, file.stamp.logical, &fixture.clock);
    file.current(fixture);
    sha
}
fn copy_new(
    fixture: &Fixture,
    from: &mut Retained,
    to: Leaf,
    expected: &[u8; 32],
    known_conflict: Option<&KnownRestore>,
) -> Result<FileIdentity, CreateError> {
    assert!(matches!(to, Leaf::Payload | Leaf::Restore));
    fixture.current();
    from.current(fixture);
    // Creation is the only potentially conflicting step. If name exists, no
    // existing destination handle or write occurs.
    let mut writer = fixture.create(to, known_conflict)?;
    let sha = super::backup::copy_flush(
        &mut from.data.file,
        &mut writer.file,
        from.stamp.logical,
        &mut QuarantineCopyIo::default(),
        || {
            if fixture.clock.active() {
                Ok(())
            } else {
                Err(QuarantineCopyReason::Limit)
            }
        },
    )
    .expect("fixture shared copy/flush");
    assert!(&sha == expected, "fixture copy input digest changed");
    from.current(fixture);
    Ok(verified_writer_metadata(
        writer,
        fixture,
        from.stamp.logical,
    ))
}
fn restore(
    fixture: &Fixture,
    payload: &mut Retained,
    receipt: &QuarantinePayloadReceipt,
    known_conflict: Option<&KnownRestore>,
) -> (QuarantineRestoreCopyDisposition, Option<Retained>) {
    fixture.current();
    payload.current(fixture);
    assert!(
        payload.stamp.identity == receipt.payload_identity
            && payload.stamp.logical == receipt.bytes
            && payload.stamp.last_write() == Some(receipt.payload_last_write)
            && id(&fixture.vault) == receipt.vault_identity
    );
    assert!(
        sample(fixture, payload) == receipt.sha256,
        "fixture payload changed before restore"
    );
    let destination = match copy_new(
        fixture,
        payload,
        Leaf::Restore,
        &receipt.sha256,
        known_conflict,
    ) {
        Ok(identity) => identity,
        Err(CreateError::Collision) => {
            return (QuarantineRestoreCopyDisposition::SkippedConflict, None);
        }
        Err(CreateError::Unavailable) => {
            return (QuarantineRestoreCopyDisposition::Uncertain, None);
        }
    };
    let mut restored = read_fixture(fixture, Leaf::Restore, destination);
    let sha = sample(fixture, &mut restored);
    assert!(
        sha == receipt.sha256 && restored.stamp.logical == receipt.bytes,
        "fixture restore bytes differ"
    );
    payload.current(fixture);
    (
        QuarantineRestoreCopyDisposition::VerifiedNewCopy {
            identity: destination,
            bytes: restored.stamp.logical,
            last_write: restored.stamp.last_write().expect("restore stamp"),
            sha256: sha,
            verified_at: observed_now().expect("restore verified timestamp"),
        },
        Some(restored),
    )
}

#[test]
#[ignore = "explicitly authorized isolated Windows project-target quarantine fixture only"]
fn controlled_quarantine_copy_and_distinct_restore_no_overwrite() {
    let fixture = Fixture::new();
    // Entirely synthetic deterministic bytes crossing two chunk boundaries.
    let bytes: Vec<u8> = (0..SAMPLE_BYTES).map(|i| (i % 251) as u8).collect();
    let mut writer = fixture
        .create(Leaf::Source, None)
        .unwrap_or_else(|_| panic!("create-new fixture source"));
    for chunk in bytes.chunks(CHUNK) {
        fixture.clock.check();
        assert!(
            writer
                .file
                .write(chunk)
                .is_ok_and(|written| written == chunk.len()),
            "fixture source write"
        );
    }
    let original = finish_writer(writer, &fixture, bytes.len() as u64);
    let mut source = read_fixture(&fixture, Leaf::Source, original);
    let original_stamp = source.stamp;
    let original_sha = sample(&fixture, &mut source);
    let expected: [u8; 32] = Sha256::digest(&bytes).into();
    assert!(original_sha == expected);

    // Native primitive proof only; durable Store intent/outcome are separately
    // exercised in storage tests, not implicitly claimed here.
    let payload_id = copy_new(&fixture, &mut source, Leaf::Payload, &original_sha, None)
        .unwrap_or_else(|_| panic!("create-new fixture payload"));
    let mut payload = read_payload(&fixture, payload_id);
    payload
        .data
        .file
        .seek(SeekFrom::Start(0))
        .expect("fixture payload seek");
    assert!(
        fixture_compare_bytes(
            &mut payload.data.file,
            payload.stamp.logical,
            &original_sha,
            || fixture.clock.active()
        ),
        "production receipt comparison failed on synthetic payload"
    );
    payload.current(&fixture);
    fixture.current();
    let receipt = QuarantinePayloadReceipt {
        backup_ref: fixture.names.backup_ref,
        vault_identity: id(&fixture.vault),
        payload_identity: payload.stamp.identity,
        bytes: payload.stamp.logical,
        payload_last_write: payload.stamp.last_write().expect("payload stamp"),
        sha256: original_sha,
        verified_at: observed_now().expect("payload verified timestamp"),
        metadata: QuarantineMetadataStatus::Partial,
    };
    assert!(receipt.validate().is_ok());
    // Actual source resample AFTER the copy receipt, no source mutation.
    let source_sha = sample(&fixture, &mut source);
    let source_evidence = QuarantineFileSourceSample {
        identity: source.stamp.identity,
        bytes: source.stamp.logical,
        last_write: source.stamp.last_write().expect("source stamp"),
        sha256: source_sha,
        observed_at: observed_now().expect("source sample timestamp"),
    };
    assert!(
        source.stamp == original_stamp
            && source_sha == original_sha
            && source_evidence.observed_at >= receipt.verified_at
    );
    assert!(
        source_evidence.identity != receipt.vault_identity
            && source_evidence.identity != receipt.payload_identity
            && source_evidence.identity.volume_serial == receipt.vault_identity.volume_serial
            && source_evidence.bytes == receipt.bytes
    );

    let (restored, retained) = restore(&fixture, &mut payload, &receipt, None);
    let QuarantineRestoreCopyDisposition::VerifiedNewCopy {
        identity,
        bytes,
        last_write,
        sha256,
        ..
    } = restored
    else {
        panic!("distinct fixture restore did not verify");
    };
    assert!(
        identity != source_evidence.identity
            && identity != receipt.payload_identity
            && identity != receipt.vault_identity
            && identity.volume_serial == receipt.vault_identity.volume_serial
    );
    assert!(bytes == receipt.bytes && sha256 == receipt.sha256);

    // No overwrite fallback. A second create-new request must actually
    // encounter a collision; separately reopen only our known synthetic
    // destination afterward to verify its same physical identity and bytes.
    let Retained {
        metadata,
        data,
        stamp: prior_stamp,
    } = retained.expect("retained verified ordinary fixture destination");
    drop(data); // only exact metadata handle held across create-new collision
    let known = KnownRestore {
        metadata,
        stamp: prior_stamp,
    };
    assert!(matches!(
        restore(&fixture, &mut payload, &receipt, Some(&known)),
        (QuarantineRestoreCopyDisposition::SkippedConflict, None)
    ));
    assert!(
        recheck(&known.metadata, false) == Some(prior_stamp),
        "held restore destination changed"
    );
    let mut same = read_fixture(&fixture, Leaf::Restore, identity);
    assert!(
        same.stamp.last_write() == Some(last_write)
            && same.stamp.logical == bytes
            && sample(&fixture, &mut same) == sha256
    );
    assert!(sample(&fixture, &mut source) == original_sha && source.stamp == original_stamp);
    assert!(sample(&fixture, &mut payload) == receipt.sha256);
    fixture.current();
    // Retain these protected synthetic files for explicitly authorized VM
    // rollback/cleanup. No deletion of source or any fixture object here.
}
