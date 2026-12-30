//! The single production creation primitive is this exact consented redacted
//! report leaf. No generic create/write path, pre-open existing destination,
//! overwrite, delete, rename, recovery or alternate path.
use super::{
    FILE_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SYNCHRONOUS_IO_NONALERT, HeldPath,
    IoStatusBlock, NtCreateFile, OBJ_CASE_INSENSITIVE, ObjectAttributes, READ_CONTROL, SYNCHRONIZE,
    Stamp, UnicodeString, entry, proper_component, recheck,
};
use crate::security::acl;
use rustyclear_domain::{
    SnapshotExportFormat, UserSid, WindowsText, snapshot_export_destination_label,
};
use std::{
    ffi::OsString,
    fs::File,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::PathBuf,
};
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree, STATUS_OBJECT_NAME_COLLISION},
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            PSECURITY_DESCRIPTOR,
        },
        Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE},
    },
    core::PCWSTR,
};

const FILE_CREATE: u32 = 2;
const FILE_CREATED: usize = 2;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_READ_DATA: u32 = 0x1;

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
    // SAFETY: canonical actual current owner, fixed protected DACL, initialized
    // output. Applied only at successful new-file creation, never to existing.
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

pub(in crate::evidence) enum CreateFailure {
    NotAttempted,
    AlreadyExists,
    Unconfirmed,
    CreatedUnverified,
}

/// The caller retains its independently qualified physical parent chain and
/// owner proof. FILE_CREATE atomically refuses existing names in its selected
/// parent; no preflight read of an existing destination, no retries. Ordinary
/// case-insensitive name collision protection, exact canonical spelling and
/// confidentiality of the returned object independently rechecked before bytes.
pub(in crate::evidence) fn create_report(
    parent: &HeldPath,
    expected_parent: Stamp,
    target: &WindowsText,
    format: SnapshotExportFormat,
    owner: &UserSid,
    mut checkpoint: impl FnMut() -> bool,
) -> Result<HeldPath, CreateFailure> {
    use CreateFailure as E;
    if !checkpoint() || snapshot_export_destination_label(target, format).is_none() {
        return Err(E::NotAttempted);
    }
    let path = PathBuf::from(OsString::from_wide(target.as_wide()));
    let mut name: Vec<u16> = path
        .file_name()
        .ok_or(E::NotAttempted)?
        .encode_wide()
        .collect();
    if !proper_component(&name)
        || name.contains(&92)
        || !parent
            .path
            .join(OsString::from_wide(&name))
            .as_os_str()
            .encode_wide()
            .eq(target.as_wide().iter().copied())
        || recheck(parent, true) != Some(expected_parent)
        || !checkpoint()
    {
        return Err(E::NotAttempted);
    }
    let descriptor = descriptor(owner).ok_or(E::NotAttempted)?;
    let bytes = u16::try_from(name.len() * 2).map_err(|_| E::NotAttempted)?;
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
    if !checkpoint() || recheck(parent, true) != Some(expected_parent) || !checkpoint() {
        return Err(E::NotAttempted);
    }
    let actual_owner =
        acl::selected_candidate_owner(HANDLE(parent.file.as_raw_handle()), Some(owner));
    if !checkpoint()
        || actual_owner.as_ref() != Ok(owner)
        || recheck(parent, true) != Some(expected_parent)
        || !checkpoint()
    {
        return Err(E::NotAttempted);
    }
    // SAFETY: documented one-component relative NtCreateFile FILE_CREATE,
    // retained ordinary parent, explicit protected owner DACL, initialized
    // outputs, no overwrite/open-if, no EA/inherit/delete/execute/DAC/owner
    // mutation rights. The exclusive newly created regular file permits only
    // writing this typed report, flush and same-handle readback.
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            FILE_GENERIC_WRITE.0
                | FILE_READ_DATA
                | FILE_READ_ATTRIBUTES
                | READ_CONTROL
                | SYNCHRONIZE,
            &mut attributes,
            &mut status,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL.0,
            0,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            std::ptr::null(),
            0,
        )
    };
    if result == STATUS_OBJECT_NAME_COLLISION.0 {
        return Err(E::AlreadyExists);
    }
    if result < 0 || handle.is_invalid() {
        return Err(E::Unconfirmed);
    }
    // SAFETY: successful native call returned an owned kernel file handle.
    let file = unsafe { File::from_raw_handle(handle.0) };
    if result != 0 || status.information != FILE_CREATED {
        return Err(E::Unconfirmed);
    }
    if !checkpoint() {
        return Err(E::CreatedUnverified);
    }
    // Known actual new output, even if metadata qualification fails now. Do
    // not write any bytes before the caller's independent exact path/ACL check.
    let item = entry(path, file, false).ok_or(E::CreatedUnverified)?;
    if !checkpoint() || super::id(&item).volume_serial != super::id(parent).volume_serial {
        return Err(E::CreatedUnverified);
    }
    Ok(item)
}
