//! Isolated ignored standard-child fixture only. Exact reviewed build
//! artifact, fresh authorized UUID target child, no overwrite or cleanup.
//! No production mutator or runtime qualification bypass.
use super::{
    Access, FILE_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_TRAVERSE, IoStatusBlock, NativeOpenFailure, NtCreateFile, ObjectAttributes, READ_CONTROL,
    SHARE_READ_WRITE_NO_DELETE, SYNCHRONIZE, Stamp, UnicodeString, chain_exact, entry, id,
    open_native_checked, open_relative, recheck, standard_image,
};
use crate::{helper::review_owner, security::acl, storage_guard::native::HeldPath};
use rustyclear_domain::UserSid;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::Path,
    time::{Duration, Instant},
};
use uuid::Uuid;
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree, STATUS_OBJECT_NAME_NOT_FOUND},
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            PSECURITY_DESCRIPTOR,
        },
        Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE},
    },
    core::PCWSTR,
};

const MAX_BYTES: u64 = 64 * 1024 * 1024;
const TOKEN: &str = "RUSTYCLEAR_QA_STANDARD_FIXTURE";
const ARTIFACT_DIGEST: &str = "RUSTYCLEAR_QA_STANDARD_FIXTURE_SHA256";
const ARTIFACT: &str = "rustyclear-standard-fixture-child.exe";
const CHILD: &str = "child.exe";

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: owns exact LocalAlloc descriptor for new fixture only.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}
fn descriptor(owner: &UserSid) -> Option<Descriptor> {
    let sddl: Vec<u16> = format!(
        "O:{}D:P(A;;FA;;;{})(A;;FA;;;SY)(A;;FA;;;BA)",
        owner.as_str(),
        owner.as_str()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let mut value = PSECURITY_DESCRIPTOR::default();
    // SAFETY: fixed SDDL and actual validated current owner, initialized reply.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            1,
            &mut value,
            None,
        )
    }
    .ok()?;
    (!value.is_invalid()).then(|| Descriptor(value))
}
fn own(item: &HeldPath, owner: &UserSid) -> bool {
    acl::selected_candidate_owner(HANDLE(item.file.as_raw_handle()), Some(owner)).as_ref()
        == Ok(owner)
}
fn confidential(item: &HeldPath, owner: &UserSid) -> bool {
    acl::check_quarantine_confidential(HANDLE(item.file.as_raw_handle()), owner).is_ok()
}
#[derive(Clone, Copy)]
enum Leaf {
    Root(Uuid),
    Child,
}
fn new_entry(
    parent: &HeldPath,
    leaf: Leaf,
    owner: &UserSid,
    active: impl Fn() -> bool,
) -> Option<HeldPath> {
    let (basename, directory) = match leaf {
        Leaf::Root(uuid) => (format!("qa-standard-{uuid}"), true),
        Leaf::Child => (CHILD.into(), false),
    };
    if !active()
        || recheck(parent, true).is_none()
        || !(if directory {
            own(parent, owner)
        } else {
            confidential(parent, owner)
        })
    {
        return None;
    }
    let mut name: Vec<u16> = basename.encode_utf16().collect();
    match open_native_checked(
        HANDLE(parent.file.as_raw_handle()),
        &name,
        false,
        Access::Metadata,
    ) {
        Err(NativeOpenFailure::Status(code)) if code == STATUS_OBJECT_NAME_NOT_FOUND.0 => {}
        _ => return None,
    }
    if !active() || recheck(parent, true).is_none() {
        return None;
    }
    let sd = descriptor(owner)?;
    let bytes = u16::try_from(name.len() * 2).ok()?;
    let mut string = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: name.as_mut_ptr(),
    };
    let mut attrs = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: HANDLE(parent.file.as_raw_handle()),
        object_name: &mut string,
        attributes: 0,
        security_descriptor: sd.0.0,
        security_quality_of_service: std::ptr::null(),
    };
    let mut reply = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut handle = HANDLE::default();
    let rights = FILE_READ_ATTRIBUTES
        | READ_CONTROL
        | SYNCHRONIZE
        | if directory {
            FILE_TRAVERSE
        } else {
            FILE_GENERIC_WRITE.0
        };
    let share = if directory {
        SHARE_READ_WRITE_NO_DELETE
    } else {
        0
    };
    let flags = FILE_SYNCHRONOUS_IO_NONALERT
        | if directory {
            1
        } else {
            0x40 | FILE_OPEN_REPARSE_POINT
        };
    // SAFETY: only exact new protected UUID root or fixed child, held parent
    // and actual NAME_NOT_FOUND preflight, FILE_CREATE (never overwrite).
    // Directory preflight->create is not atomic against same-SID interference;
    // isolated host only. No executable mapping/write to existing source.
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            rights,
            &mut attrs,
            &mut reply,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL.0,
            share,
            2,
            flags,
            std::ptr::null(),
            0,
        )
    };
    if result < 0 || handle.is_invalid() {
        return None;
    }
    // SAFETY: exact successful returned owned file handle.
    let file = unsafe { File::from_raw_handle(handle.0) };
    if result != 0 || reply.information != 2 || !active() {
        return None;
    }
    let item = entry(parent.path.join(basename), file, directory)?;
    let stamp = recheck(&item, directory)?;
    if stamp.links != 1
        || stamp.attributes & 4 != 0
        || id(&item).volume_serial != id(parent).volume_serial
        || !confidential(&item, owner)
        || !active()
    {
        return None;
    }
    Some(item)
}
fn relative_child(
    parent: &HeldPath,
    leaf: &str,
    directory: bool,
    access: Access,
) -> Option<HeldPath> {
    let name: Vec<_> = leaf.encode_utf16().collect();
    open_relative(
        parent,
        &name,
        parent.path.join(leaf),
        directory,
        access,
        false,
        None,
    )
}
fn digest_token(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return None;
    }
    let mut digest = [0u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(value.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(digest)
}

pub(in crate::evidence) struct Fixture {
    owner: UserSid,
    target: Vec<HeldPath>,
    debug: HeldPath,
    examples: HeldPath,
    source: HeldPath,
    source_stamp: Stamp,
    root: HeldPath,
    child: HeldPath,
    child_stamp: Stamp,
    data: Option<HeldPath>,
    digest: [u8; 32],
}
impl Fixture {
    pub(in crate::evidence) fn create() -> Option<Self> {
        // Both actual fresh root-reviewed authorization tokens are mandatory
        // before any filesystem work. No arbitrary path or target override.
        let token = std::env::var(TOKEN).ok()?;
        let uuid = Uuid::parse_str(&token).ok()?;
        if uuid.is_nil()
            || uuid.hyphenated().to_string() != token
            || std::env::var_os("CARGO_TARGET_DIR").is_some()
        {
            return None;
        }
        let expected = digest_token(&std::env::var(ARTIFACT_DIGEST).ok()?)?;
        let owner = review_owner().ok()?;
        let end = Instant::now().checked_add(Duration::from_secs(30))?;
        let active = || Instant::now() < end;
        let target_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()?
            .parent()?
            .join("target");
        let target = chain_exact(&target_path, false, active)?;
        let parent = target.last()?;
        if !active() || !own(parent, &owner) {
            return None;
        }
        let debug = relative_child(parent, "debug", true, Access::Traverse)?;
        let examples = relative_child(&debug, "examples", true, Access::Traverse)?;
        if !active() || !own(&debug, &owner) || !own(&examples, &owner) {
            return None;
        }
        let mut source = relative_child(&examples, ARTIFACT, false, Access::FixtureRead)?;
        let source_stamp = recheck(&source, false)?;
        if !(64..=MAX_BYTES).contains(&source_stamp.logical)
            || source_stamp.links != 1
            || source_stamp.attributes & 4 != 0
            || !own(&source, &owner)
            || !active()
        {
            return None;
        }
        // Exact compile artifact bytes are bounded and checked against the
        // independently reviewed digest BEFORE creating any fixture entry.
        let mut bytes = vec![0u8; source_stamp.logical as usize];
        for chunk in bytes.chunks_mut(64 * 1024) {
            if !active() || source.file.read(chunk).ok()? != chunk.len() {
                return None;
            }
        }
        let mut extra = [0u8; 1];
        if !active()
            || source.file.read(&mut extra).ok()? != 0
            || <[u8; 32]>::from(Sha256::digest(&bytes)) != expected
            || recheck(&source, false)? != source_stamp
            || !own(&source, &owner)
        {
            return None;
        }
        let root = new_entry(parent, Leaf::Root(uuid), &owner, active)?;
        let mut writer = new_entry(&root, Leaf::Child, &owner, active)?;
        let writer_id = id(&writer);
        for chunk in bytes.chunks(64 * 1024) {
            if !active() {
                return None;
            }
            writer.file.write_all(chunk).ok()?;
        }
        if !active() {
            return None;
        }
        writer.file.sync_all().ok()?;
        let child_stamp = recheck(&writer, false)?;
        if child_stamp.identity != writer_id
            || child_stamp.logical != bytes.len() as u64
            || !confidential(&writer, &owner)
            || !active()
        {
            return None;
        }
        drop(bytes);
        drop(writer);
        let child = relative_child(&root, CHILD, false, Access::Metadata)?;
        if recheck(&child, false)? != child_stamp || !confidential(&child, &owner) {
            return None;
        }
        let data = standard_image(&root, &child, child_stamp, &owner, active)?;
        let fixture = Self {
            owner,
            target,
            debug,
            examples,
            source,
            source_stamp,
            root,
            child,
            child_stamp,
            data: Some(data),
            digest: expected,
        };
        fixture.current(active).then_some(fixture)
    }
    pub(in crate::evidence) fn owner(&self) -> &UserSid {
        &self.owner
    }
    pub(in crate::evidence) fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub(in crate::evidence) fn take_data(&mut self) -> Option<HeldPath> {
        self.data.take()
    }
    pub(in crate::evidence) fn current(&self, active: impl Fn() -> bool) -> bool {
        active()
            && self
                .target
                .iter()
                .all(|item| active() && recheck(item, true).is_some())
            && self
                .target
                .last()
                .is_some_and(|item| own(item, &self.owner))
            && [&self.debug, &self.examples]
                .into_iter()
                .all(|item| active() && recheck(item, true).is_some() && own(item, &self.owner))
            && active()
            && recheck(&self.source, false) == Some(self.source_stamp)
            && own(&self.source, &self.owner)
            && active()
            && recheck(&self.root, true).is_some()
            && confidential(&self.root, &self.owner)
            && recheck(&self.child, false) == Some(self.child_stamp)
            && confidential(&self.child, &self.owner)
            && active()
    }
}
