//! Private exact source read / fixed protected vault creation and bounded
//! copy-only stream primitive. Only the gated BackupOnly adapter and the
//! separately controlled synthetic fixture use these capabilities. No source
//! write/delete, existing payload open-for-write, name override, retry or purge.
use super::{
    Access, FILE_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SYNCHRONOUS_IO_NONALERT,
    FILE_TRAVERSE, HeldPath, IoStatusBlock, NativeOpenFailure, NtCreateFile, OBJ_CASE_INSENSITIVE,
    ObjectAttributes, QuarantineChild, READ_CONTROL, SHARE_READ_WRITE_NO_DELETE, SYNCHRONIZE,
    Stamp, UnicodeString, entry, id, open_native_checked, open_relative, proper_component, recheck,
};
use crate::security::acl;
use rustyclear_domain::{
    MAX_QUARANTINE_COPY_BYTES, QuarantineCopyIo as Io, QuarantineCopyReason as R, UserSid,
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
    },
};
use windows::{
    Win32::{
        Foundation::{
            HANDLE, HLOCAL, LocalFree, STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND,
        },
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            PSECURITY_DESCRIPTOR,
        },
        Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE},
    },
    core::PCWSTR,
};

const CHUNK: usize = 64 * 1024;
const FILE_CREATE: u32 = 2;
const FILE_CREATED: usize = 2;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
// Additional deliberately excluded system/compressed/sparse/encrypted attrs;
// retained relative::recheck already refuses known reparse/recall/device/offline.
const EXCLUDED: u32 = 4 | 0x200 | 0x800 | 0x4000;
pub(in crate::evidence) fn ordinary(stamp: Stamp) -> bool {
    stamp.links == 1 && stamp.attributes & EXCLUDED == 0
}

/// The exact prior selected source file, already bound below the retained
/// root, read-only sharing without write/delete. No arbitrary path or fallback.
pub(in crate::evidence) fn source_data(
    parent: &HeldPath,
    selected: &HeldPath,
    expected: Stamp,
    owner: &UserSid,
    mut checkpoint: impl FnMut() -> bool,
) -> Option<HeldPath> {
    if !checkpoint()
        || !ordinary(expected)
        || expected.logical > MAX_QUARANTINE_COPY_BYTES
        || selected.path.parent()? != parent.path.as_path()
        || recheck(selected, false)? != expected
    {
        return None;
    }
    let name: Vec<_> = selected.path.file_name()?.encode_wide().collect();
    if !proper_component(&name) || !checkpoint() {
        return None;
    }
    let item = open_relative(
        parent,
        &name,
        selected.path.clone(),
        false,
        Access::BackupRead,
        false,
        Some(expected.identity.file_id),
    )?;
    if !checkpoint()
        || recheck(&item, false)? != expected
        || !checkpoint()
        || acl::selected_candidate_owner(HANDLE(item.file.as_raw_handle()), Some(owner)).as_ref()
            != Ok(owner)
        || !checkpoint()
        || recheck(&item, false)? != expected
        || !checkpoint()
    {
        return None;
    }
    Some(item)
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
fn descriptor(owner: &UserSid) -> Option<Descriptor> {
    let sddl: Vec<u16> = format!(
        "O:{}D:P(A;;FA;;;{})(A;;FA;;;SY)(A;;FA;;;BA)",
        owner.as_str(),
        owner.as_str()
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let mut result = Descriptor(PSECURITY_DESCRIPTOR::default());
    // SAFETY: canonical actual current owner and fixed protected DACL. Applied
    // only at new object creation, never repair/change an existing ACL.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            1,
            &mut result.0,
            None,
        )
    }
    .ok()?;
    (!result.0.is_invalid()).then_some(result)
}
/// Exact fixed vault name, type-neutral metadata no-follow. Also check usual
/// case-insensitive aliases before creation, without enumerating or reading
/// contents. Only actual NAME_NOT_FOUND proves absence.
pub(in crate::evidence) fn vault_absent(
    parent: &HeldPath,
    mut checkpoint: impl FnMut() -> bool,
) -> bool {
    let name: Vec<u16> = "quarantine".encode_utf16().collect();
    checkpoint()
        && recheck(parent, true).is_some()
        && checkpoint()
        && matches!(open_native_checked(HANDLE(parent.file.as_raw_handle()), &name, true, Access::Metadata), Err(NativeOpenFailure::Status(code)) if code == STATUS_OBJECT_NAME_NOT_FOUND.0)
        && checkpoint()
        && recheck(parent, true).is_some()
        && checkpoint()
}
pub(in crate::evidence) enum CreateFailure {
    NotAttempted(R),
    Collision,
    Unconfirmed,
    CreatedUnverified,
}
fn parent_current(
    parent: &HeldPath,
    expected: Stamp,
    owner: &UserSid,
    vault_creation: bool,
    checkpoint: &mut impl FnMut() -> Result<(), R>,
) -> Result<(), R> {
    checkpoint()?;
    if recheck(parent, true) != Some(expected) || !ordinary(expected) {
        return Err(R::Changed);
    }
    checkpoint()?;
    let valid = if vault_creation {
        acl::selected_candidate_owner(HANDLE(parent.file.as_raw_handle()), Some(owner)).as_ref()
            == Ok(owner)
    } else {
        acl::check_quarantine_confidential(HANDLE(parent.file.as_raw_handle()), owner).is_ok()
    };
    checkpoint()?;
    if !valid || recheck(parent, true) != Some(expected) {
        return Err(R::Changed);
    }
    checkpoint()
}
/// The only two fixed create-new targets in this capability: ordinary
/// `quarantine` under the proven actual app directory, or the exact durable
/// manifest's UUID payload below its qualified protected vault. Never adopt
/// a collision. Directory no-follow absence preflight and held chain are
/// best-effort proof, not an atomic guarantee against same-SID interference.
pub(in crate::evidence) fn create_fixed(
    parent: &HeldPath,
    expected_parent: Stamp,
    child: QuarantineChild,
    owner: &UserSid,
    mut checkpoint: impl FnMut() -> Result<(), R>,
) -> Result<HeldPath, CreateFailure> {
    use CreateFailure as E;
    let directory = matches!(child, QuarantineChild::Vault);
    if matches!(child, QuarantineChild::App) {
        return Err(E::NotAttempted(R::UnsafeOrUnavailable));
    }
    let basename = child
        .basename()
        .ok_or(E::NotAttempted(R::UnsafeOrUnavailable))?;
    parent_current(parent, expected_parent, owner, directory, &mut checkpoint)
        .map_err(E::NotAttempted)?;
    if directory && !vault_absent(parent, || checkpoint().is_ok()) {
        return Err(E::NotAttempted(checkpoint().err().unwrap_or(R::Changed)));
    }
    let mut name: Vec<u16> = basename.encode_utf16().collect();
    let descriptor = descriptor(owner).ok_or(E::NotAttempted(R::UnsafeOrUnavailable))?;
    let bytes =
        u16::try_from(name.len() * 2).map_err(|_| E::NotAttempted(R::UnsafeOrUnavailable))?;
    let mut string = UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: name.as_mut_ptr(),
    };
    let mut attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: HANDLE(parent.file.as_raw_handle()),
        object_name: &mut string,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: descriptor.0.0,
        security_quality_of_service: std::ptr::null(),
    };
    let mut status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut handle = HANDLE::default();
    parent_current(parent, expected_parent, owner, directory, &mut checkpoint)
        .map_err(E::NotAttempted)?;
    // SAFETY: one fixed relative child under retained exact parent. FILE_CREATE
    // never overwrite/open-if, explicit protected DACL at creation, no
    // inherited handles, EA/delete/execute/DAC/owner mutation rights. Vault
    // directory uses documented DIRECTORY+SYNC after no-follow absent proof;
    // payload is exclusive regular file with OPEN_REPARSE_POINT, no preopen.
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_READ_ATTRIBUTES
                | READ_CONTROL
                | SYNCHRONIZE
                | if directory {
                    FILE_TRAVERSE
                } else {
                    FILE_GENERIC_WRITE.0
                },
            &mut attributes,
            &mut status,
            std::ptr::null(),
            if directory {
                0
            } else {
                FILE_ATTRIBUTE_NORMAL.0
            },
            if directory {
                SHARE_READ_WRITE_NO_DELETE
            } else {
                0
            },
            FILE_CREATE,
            FILE_SYNCHRONOUS_IO_NONALERT
                | if directory {
                    FILE_DIRECTORY_FILE
                } else {
                    FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT
                },
            std::ptr::null(),
            0,
        )
    };
    if result == STATUS_OBJECT_NAME_COLLISION.0 {
        return Err(E::Collision);
    }
    if result < 0 || handle.is_invalid() {
        return Err(E::Unconfirmed);
    }
    // SAFETY: successful native call returned an owned kernel file handle.
    let file = unsafe { File::from_raw_handle(handle.0) };
    if result != 0 || status.information != FILE_CREATED {
        return Err(E::Unconfirmed);
    }
    if checkpoint().is_err() {
        return Err(E::CreatedUnverified);
    }
    let item = entry(parent.path.join(basename), file, directory).ok_or(E::CreatedUnverified)?;
    if checkpoint().is_err() || id(&item).volume_serial != id(parent).volume_serial {
        return Err(E::CreatedUnverified);
    }
    Ok(item)
}

#[derive(Clone, Copy)]
pub(in crate::evidence) enum Input {
    Source,
    Payload,
}
fn read_once(
    reader: &mut File,
    input: Input,
    bytes: u64,
    buffer: &mut [u8],
    io: &mut Io,
    checkpoint: &mut impl FnMut() -> Result<(), R>,
) -> Result<usize, R> {
    checkpoint()?;
    let (requested, read, cap) = match input {
        Input::Source => (&mut io.source_requested, &mut io.source_read, 2 * bytes + 2),
        Input::Payload => (
            &mut io.payload_read_requested,
            &mut io.payload_read,
            bytes + 1,
        ),
    };
    *requested = requested
        .checked_add(buffer.len() as u64)
        .filter(|&value| value <= cap)
        .ok_or(R::Limit)?;
    let count = reader.read(buffer).map_err(|_| R::Io)?;
    if count > buffer.len() {
        return Err(R::Io);
    }
    *read += count as u64;
    checkpoint()?;
    Ok(count)
}
/// Bounded exact unnamed-stream copy or digest. Requests reserved before each
/// actual read/write including EOF and failures, successful counts independent;
/// short/extra streams and short writes fail, no retry. Only a source read may
/// write a new output. Used by the isolated controlled synthetic fixture too.
pub(in crate::evidence) fn stream(
    reader: &mut File,
    mut writer: Option<&mut File>,
    input: Input,
    bytes: u64,
    io: &mut Io,
    mut checkpoint: impl FnMut() -> Result<(), R>,
) -> Result<[u8; 32], R> {
    if bytes > MAX_QUARANTINE_COPY_BYTES || writer.is_some() && matches!(input, Input::Payload) {
        return Err(R::Limit);
    }
    checkpoint()?;
    if reader.seek(SeekFrom::Start(0)).map_err(|_| R::Io)? != 0 {
        return Err(R::Io);
    }
    checkpoint()?;
    let mut buffer = vec![0u8; CHUNK];
    let mut sha = Sha256::new();
    let mut remain = bytes;
    while remain > 0 {
        let count = remain.min(CHUNK as u64) as usize;
        if read_once(
            reader,
            input,
            bytes,
            &mut buffer[..count],
            io,
            &mut checkpoint,
        )? != count
        {
            return Err(R::Io);
        }
        if let Some(output) = writer.as_deref_mut() {
            checkpoint()?;
            io.payload_write_requested = io
                .payload_write_requested
                .checked_add(count as u64)
                .filter(|&value| value <= bytes)
                .ok_or(R::Limit)?;
            let written = output.write(&buffer[..count]).map_err(|_| R::Io)?;
            if written > count {
                return Err(R::Io);
            }
            io.payload_written += written as u64;
            checkpoint()?;
            if written != count {
                return Err(R::Io);
            }
        }
        sha.update(&buffer[..count]);
        remain -= count as u64;
    }
    if read_once(reader, input, bytes, &mut buffer[..1], io, &mut checkpoint)? != 0 {
        return Err(R::Io);
    }
    checkpoint()?;
    Ok(sha.finalize().into())
}
/// Actual shared source copy and flush. Caller independently proves a new
/// protected output, closes it, reopens exact same physical ID for readback,
/// repeats source and final binding; this primitive never creates anything.
pub(in crate::evidence) fn copy_flush(
    reader: &mut File,
    writer: &mut File,
    bytes: u64,
    io: &mut Io,
    mut checkpoint: impl FnMut() -> Result<(), R>,
) -> Result<[u8; 32], R> {
    let sha = stream(
        reader,
        Some(&mut *writer),
        Input::Source,
        bytes,
        io,
        &mut checkpoint,
    )?;
    checkpoint()?;
    writer.flush().map_err(|_| R::Io)?;
    checkpoint()?;
    writer.sync_all().map_err(|_| R::Io)?;
    checkpoint()?;
    Ok(sha)
}
