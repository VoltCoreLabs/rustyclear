//! Handle-based owner and DACL metadata only. Unsupported ACL forms fail closed.
use super::FileSecurityError;
use rustyclear_domain::UserSid;
use std::ptr;
use windows::{
    Win32::{
        Foundation::{ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree},
        Security::{
            ACL,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorLength, IsValidAcl,
            IsValidSecurityDescriptor, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        },
    },
    core::HRESULT,
};

const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;
const MAX_ACES: usize = 256;
// File/directory data/append/EA/child-delete/attributes, DELETE, WRITE_DAC,
// WRITE_OWNER, generic-all/generic-write.
const MUTATING_MASK: u32 =
    0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x1000_0000 | 0x4000_0000;
// Documented file-specific, standard and generic access bits only. Reject
// MAXIMUM_ALLOWED, ACCESS_SYSTEM_SECURITY and unknown rights for all ACEs.
const KNOWN_FILE_RIGHTS: u32 = 0x001f_01ff | 0xf000_0000;

struct Descriptor(PSECURITY_DESCRIPTOR);
impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo returns LocalAlloc-owned descriptor with
        // pointers into it. No individual SID/ACL pointer is freed.
        if !self.0.is_invalid() {
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

fn bounded_offset(
    bytes: &[u8],
    pointer: *const u8,
    header: usize,
) -> Result<usize, FileSecurityError> {
    let offset = (pointer as usize)
        .checked_sub(bytes.as_ptr() as usize)
        .ok_or(FileSecurityError::UnsafeAcl)?;
    if offset < 20
        || !offset.is_multiple_of(4)
        || offset
            .checked_add(header)
            .is_none_or(|end| end > bytes.len())
    {
        return Err(FileSecurityError::UnsafeAcl);
    }
    Ok(offset)
}

fn sid_in_descriptor(bytes: &[u8], sid: PSID) -> Result<UserSid, FileSecurityError> {
    let offset = bounded_offset(bytes, sid.0.cast(), 8)?;
    let count = usize::from(bytes[offset + 1]);
    let length = 8 + 4 * count;
    if count == 0
        || count > 15
        || offset
            .checked_add(length)
            .is_none_or(|end| end > bytes.len())
    {
        return Err(FileSecurityError::UnsafeAcl);
    }
    crate::token_sid::decode_sid(&bytes[offset..offset + length])
        .ok_or(FileSecurityError::UnsafeAcl)
}

fn trusted_writer(sid: &UserSid, owner: &UserSid) -> bool {
    sid == owner || matches!(sid.as_str(), "S-1-5-18" | "S-1-5-32-544")
}

/// Metadata policy, not AccessCheck: reject permissive or unfamiliar writer
/// grants. A restricted DACL is never evidence of executable delete authority.
fn inspect_dacl(bytes: &[u8], owner: &UserSid) -> Result<(), FileSecurityError> {
    if bytes.len() < 8 || !matches!(bytes[0], 2 | 4) {
        return Err(FileSecurityError::UnsafeAcl);
    }
    let size = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    let count = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
    if size != bytes.len() || count > MAX_ACES {
        return Err(FileSecurityError::UnsafeAcl);
    }
    let mut cursor = 8usize;
    for _ in 0..count {
        let header = bytes
            .get(cursor..cursor + 4)
            .ok_or(FileSecurityError::UnsafeAcl)?;
        let ace_size = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if ace_size < 16 || !ace_size.is_multiple_of(4) || !matches!(header[0], 0 | 1) {
            // Callback, object, conditional and unknown ACEs need a fuller
            // Windows access-policy evaluator; never reinterpret as simple ACEs.
            return Err(FileSecurityError::UnsafeAcl);
        }
        let end = cursor
            .checked_add(ace_size)
            .ok_or(FileSecurityError::UnsafeAcl)?;
        let ace = bytes.get(cursor..end).ok_or(FileSecurityError::UnsafeAcl)?;
        let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
        if mask & !KNOWN_FILE_RIGHTS != 0 {
            return Err(FileSecurityError::UnsafeAcl);
        }
        let sid = crate::token_sid::decode_sid(&ace[8..]).ok_or(FileSecurityError::UnsafeAcl)?;
        // Conservatively reject broad mutating allows even if another deny ACE
        // appears to offset them. No attempt to claim effective access rights.
        if header[0] == 0 && mask & MUTATING_MASK != 0 && !trusted_writer(&sid, owner) {
            return Err(FileSecurityError::UnsafeAcl);
        }
        cursor = end;
    }
    Ok(())
}

pub(super) fn check(handle: HANDLE, expected_owner: &UserSid) -> Result<(), FileSecurityError> {
    let mut descriptor = Descriptor(PSECURITY_DESCRIPTOR::default());
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: live borrowed file/directory READ_CONTROL handle; owner/DACL
    // metadata only. Writable initialized outputs, owned descriptor guard.
    let code = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut descriptor.0),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(FileSecurityError::Native {
            operation: "GetSecurityInfo",
            hresult: HRESULT::from_win32(code.0).0,
        });
    }
    if descriptor.0.is_invalid() || owner.is_invalid() || dacl.is_null() {
        return Err(FileSecurityError::UnsafeAcl);
    }
    // SAFETY: successful documented OS result owns a security descriptor.
    if !unsafe { IsValidSecurityDescriptor(descriptor.0) }.as_bool() {
        return Err(FileSecurityError::UnsafeAcl);
    }
    let length = unsafe { GetSecurityDescriptorLength(descriptor.0) } as usize;
    if !(20..=MAX_DESCRIPTOR_BYTES).contains(&length) {
        return Err(FileSecurityError::UnsafeAcl);
    }
    // SAFETY: GetSecurityInfo returns descriptor and pointers into its allocated
    // buffer; the validated length bounds all subsequent pointer inspections.
    let bytes = unsafe { std::slice::from_raw_parts(descriptor.0.0.cast::<u8>(), length) };
    if sid_in_descriptor(bytes, owner)? != *expected_owner {
        return Err(FileSecurityError::OwnerMismatch);
    }
    let offset = bounded_offset(bytes, dacl.cast(), 8)?;
    let size = usize::from(u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]));
    if size < 8 || offset.checked_add(size).is_none_or(|end| end > length) {
        return Err(FileSecurityError::UnsafeAcl);
    }
    // SAFETY: entire ACL header and declared extent are within live descriptor.
    if !unsafe { IsValidAcl(dacl) }.as_bool() {
        return Err(FileSecurityError::UnsafeAcl);
    }
    inspect_dacl(&bytes[offset..offset + size], expected_owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn acl(ace_type: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let ace_size = (8 + sid.len()) as u16;
        let size = 8 + ace_size;
        let mut bytes = vec![2, 0];
        bytes.extend(size.to_le_bytes());
        bytes.extend([1, 0, 0, 0]);
        bytes.extend([ace_type, 0]);
        bytes.extend(ace_size.to_le_bytes());
        bytes.extend(mask.to_le_bytes());
        bytes.extend(sid);
        bytes
    }
    #[test]
    fn dacl_policy_rejects_unknown_writers_and_unsupported_aces() {
        let owner = UserSid::new("S-1-5-21-1".into()).expect("fixture SID");
        let own = [1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0];
        let everyone = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        assert!(inspect_dacl(&acl(0, 0x4000_0000, &own), &owner).is_ok());
        assert!(inspect_dacl(&acl(0, 1, &everyone), &owner).is_ok());
        assert_eq!(
            inspect_dacl(&acl(0, 0x10000, &everyone), &owner),
            Err(FileSecurityError::UnsafeAcl)
        );
        assert_eq!(
            inspect_dacl(&acl(5, 1, &own), &owner),
            Err(FileSecurityError::UnsafeAcl)
        );
        assert_eq!(
            inspect_dacl(&[2, 0, 16, 0, 1, 0, 0, 0], &owner),
            Err(FileSecurityError::UnsafeAcl)
        );
    }
}
