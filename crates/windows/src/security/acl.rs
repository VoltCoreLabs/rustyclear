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
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorLength,
            IsValidAcl, IsValidSecurityDescriptor, OWNER_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR, PSID, SE_DACL_PRESENT, SE_DACL_PROTECTED,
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
fn inspect_dacl_with_policy(
    bytes: &[u8],
    writer: impl Fn(&UserSid) -> bool,
    ignore_inherit_only: bool,
) -> Result<(), FileSecurityError> {
    inspect_dacl_with_mask(bytes, writer, ignore_inherit_only, MUTATING_MASK)
}
fn inspect_dacl_with_mask(
    bytes: &[u8],
    allowed: impl Fn(&UserSid) -> bool,
    ignore_inherit_only: bool,
    deny_mask: u32,
) -> Result<(), FileSecurityError> {
    // Every existing generic/confidential policy has exactly no exception.
    inspect_dacl_with_exception(bytes, allowed, ignore_inherit_only, deny_mask, |_, _| false)
}
fn inspect_dacl_with_exception(
    bytes: &[u8],
    allowed: impl Fn(&UserSid) -> bool,
    ignore_inherit_only: bool,
    deny_mask: u32,
    exception: impl Fn(&[u8], u32) -> bool,
) -> Result<(), FileSecurityError> {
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
        // Conservatively reject the configured kind of unrelated allow even
        // if another deny ACE seems to offset it. No effective-access claim.
        if header[0] == 0
            && mask & deny_mask != 0
            && !allowed(&sid)
            && !(ignore_inherit_only && header[1] & 8 != 0)
            && !exception(&ace[8..], mask)
        {
            return Err(FileSecurityError::UnsafeAcl);
        }
        cursor = end;
    }
    Ok(())
}

fn check_with_policy(
    handle: HANDLE,
    owner_allowed: impl Fn(&UserSid) -> bool,
    writer: impl Fn(&UserSid) -> bool,
    ignore_inherit_only: bool,
) -> Result<UserSid, FileSecurityError> {
    check_with_descriptor_policy(
        handle,
        owner_allowed,
        writer,
        ignore_inherit_only,
        DaclPolicy::WritersOnly,
    )
}
#[derive(Clone, Copy)]
enum DaclPolicy {
    WritersOnly,
    PackageFamilyData([u8; 40]),
    ProtectedConfidential,
    #[cfg(all(windows, test))]
    InheritedConfidentialFixture,
}
fn check_with_descriptor_policy(
    handle: HANDLE,
    owner_allowed: impl Fn(&UserSid) -> bool,
    allowed: impl Fn(&UserSid) -> bool,
    ignore_inherit_only: bool,
    policy: DaclPolicy,
) -> Result<UserSid, FileSecurityError> {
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
    let actual_owner = sid_in_descriptor(bytes, owner)?;
    if !owner_allowed(&actual_owner) {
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
    let ace_bytes = &bytes[offset..offset + size];
    if let DaclPolicy::PackageFamilyData(package_sid) = policy {
        // Only this D-specific physical subtree policy can make the exact
        // package SID exception. No inheritable or generic policy bypass.
        inspect_dacl_with_exception(ace_bytes, allowed, false, MUTATING_MASK, |binary, mask| {
            family_data_write(&package_sid, binary, mask)
        })?;
    } else if !matches!(policy, DaclPolicy::WritersOnly) {
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: already validated owned security descriptor, initialized
        // scalar outputs. Production confidentiality requires an observed
        // protected DACL; only the private OS-created fixture child may inherit.
        // Never modify the ACL or request WRITE_DAC/WRITE_OWNER.
        unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) }
            .map_err(|_| FileSecurityError::UnsafeAcl)?;
        let required = SE_DACL_PRESENT.0
            | if matches!(policy, DaclPolicy::ProtectedConfidential) {
                SE_DACL_PROTECTED.0
            } else {
                0
            };
        if revision != 1 || control & required != required {
            return Err(FileSecurityError::UnsafeAcl);
        }
        // Reject any unrelated allow, not merely mutating privileges; even
        // inherit-only foreign grants are refused. No effective-access/crypto
        // or protection from same-SID/admin processes is claimed.
        inspect_dacl_with_mask(ace_bytes, allowed, false, KNOWN_FILE_RIGHTS)?;
    } else {
        inspect_dacl_with_policy(ace_bytes, allowed, ignore_inherit_only)?;
    }
    Ok(actual_owner)
}

// D only: the exact binary SID derived from the actual registered package
// family. No public constructor, raw SID output, profile creation or ACL edit.
pub(crate) struct PackageFamilyDataSid([u8; 40]);
fn family_sid_shape(bytes: &[u8; 40]) -> bool {
    bytes[0] == 1
        && bytes[1] == 8
        && bytes[2..8] == [0, 0, 0, 0, 0, 15]
        && bytes[8..12] == 2u32.to_le_bytes()
}
fn family_data_write(expected: &[u8; 40], actual: &[u8], mask: u32) -> bool {
    // Exact SID and ordinary file data modifications only. DELETE and
    // DELETE_CHILD are part of ordinary file modification. GENERIC_WRITE
    // maps to ordinary file-specific write rights, never GENERIC_ALL.
    const ORDINARY_MUTATING: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x4000_0000;
    actual == expected
        && family_sid_shape(expected)
        && mask & !KNOWN_FILE_RIGHTS == 0
        && mask & MUTATING_MASK & !ORDINARY_MUTATING == 0
}
struct DerivedFamilySid(PSID);
impl Drop for DerivedFamilySid {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: exactly the allocation returned by the documented
            // DeriveAppContainerSidFromAppContainerName; FreeSid, not LocalFree.
            let _ = unsafe { windows::Win32::Security::FreeSid(self.0) };
        }
    }
}
/// Exact actual selected package-family name, after D's current registration
/// and owner proof. The result is a private bounded binary ACL comparison key.
/// No AppContainer profile creation, impersonation, launch or permission edit.
pub(crate) fn derive_package_family_data_sid(
    identity: &rustyclear_domain::PackageIdentity,
    expected_owner: &UserSid,
) -> Result<PackageFamilyDataSid, FileSecurityError> {
    use windows::{
        Win32::Security::{
            GetLengthSid, IsValidSid, Isolation::DeriveAppContainerSidFromAppContainerName,
        },
        core::PCWSTR,
    };
    identity
        .validate_owner(expected_owner)
        .map_err(|_| FileSecurityError::InvalidRecord)?;
    let name: Vec<u16> = identity.family_name.encode_utf16().chain([0]).collect();
    // SAFETY: validated bounded literal actual PFN, NUL-terminated. Native
    // returns allocated SID only, no profile creation or filesystem access.
    let sid = DerivedFamilySid(
        unsafe { DeriveAppContainerSidFromAppContainerName(PCWSTR(name.as_ptr())) }.map_err(
            |error| FileSecurityError::Native {
                operation: "DeriveAppContainerSidFromAppContainerName",
                hresult: error.code().0,
            },
        )?,
    );
    // SAFETY: successful documented owned SID output; validate native SID and
    // actual extent before copying exact SID revision/authority/subauthorities.
    if sid.0.is_invalid()
        || !unsafe { IsValidSid(sid.0) }.as_bool()
        || unsafe { GetLengthSid(sid.0) } != 40
    {
        return Err(FileSecurityError::UnsafeAcl);
    }
    let bytes = unsafe { std::slice::from_raw_parts(sid.0.0.cast::<u8>(), 40) };
    let bytes: [u8; 40] = bytes.try_into().map_err(|_| FileSecurityError::UnsafeAcl)?;
    if !family_sid_shape(&bytes)
        || crate::token_sid::decode_sid(&bytes).as_ref() == Some(expected_owner)
    {
        return Err(FileSecurityError::UnsafeAcl);
    }
    Ok(PackageFamilyDataSid(bytes))
}
/// D-only exact package-family root/category/direct child. Actual owner must
/// remain the current user; reject all other writer grants and any package SID
/// WRITE_DAC/WRITE_OWNER/GENERIC_ALL grant, including inherit-only. No authority
/// to alter ACLs or delete data; sampled metadata only.
pub(crate) fn check_package_family_data(
    handle: HANDLE,
    expected_owner: &UserSid,
    family: &PackageFamilyDataSid,
) -> Result<(), FileSecurityError> {
    check_with_descriptor_policy(
        handle,
        |sid| sid == expected_owner,
        |sid| trusted_writer(sid, expected_owner),
        false,
        DaclPolicy::PackageFamilyData(family.0),
    )
    .map(|_| ())
}
/// Only for the existing fixed per-user quarantine vault/payload. Exact
/// owner, protected DACL, and no unrelated read/list/execute/write grant.
/// This observes confidentiality metadata; it never creates/repairs ACLs.
pub(crate) fn check_quarantine_confidential(
    handle: HANDLE,
    expected_owner: &UserSid,
) -> Result<(), FileSecurityError> {
    check_with_descriptor_policy(
        handle,
        |sid| sid == expected_owner,
        |sid| trusted_writer(sid, expected_owner),
        false,
        DaclPolicy::ProtectedConfidential,
    )
    .map(|_| ())
}

/// Only the exact newly created redacted export output. Same strict actual
/// current-owner protected confidential DACL observation; no ACL repair.
pub(crate) fn check_report_confidential(
    handle: HANDLE,
    expected_owner: &UserSid,
) -> Result<(), FileSecurityError> {
    check_with_descriptor_policy(
        handle,
        |sid| sid == expected_owner,
        |sid| trusted_writer(sid, expected_owner),
        false,
        DaclPolicy::ProtectedConfidential,
    )
    .map(|_| ())
}

/// Test-only, private application-hive fixture files created by Windows under
/// the explicitly protected inheritable fixture directory. Observe the actual
/// owner/DACL and reject every unrelated grant; the OS-created child need not
/// itself have SE_DACL_PROTECTED. Never used by production vault checks.
#[cfg(all(windows, test))]
pub(crate) fn check_registry_fixture_inherited(
    handle: HANDLE,
    expected_owner: &UserSid,
) -> Result<(), FileSecurityError> {
    check_with_descriptor_policy(
        handle,
        |sid| sid == expected_owner,
        |sid| trusted_writer(sid, expected_owner),
        false,
        DaclPolicy::InheritedConfidentialFixture,
    )
    .map(|_| ())
}

pub(super) fn check(handle: HANDLE, expected_owner: &UserSid) -> Result<(), FileSecurityError> {
    check_with_policy(
        handle,
        |sid| sid == expected_owner,
        |sid| trusted_writer(sid, expected_owner),
        false,
    )
    .map(|_| ())
}

fn privileged_install_principal(sid: &UserSid) -> bool {
    // Exact Windows SYSTEM, BUILTIN Administrators, and TrustedInstaller service SID.
    // Never trust the ordinary current user, generic service prefixes or names.
    matches!(
        sid.as_str(),
        "S-1-5-18"
            | "S-1-5-32-544"
            | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    )
}

/// Separate strictly protective policy for the fixed installed helper and every
/// held ancestor. Inherit-only ACEs don't apply to the observed object; each child
/// is independently checked. An unusual/default volume ACL may fail closed.
/// This is conservative ACL metadata, not proof against an administrator.
pub(crate) fn check_protected_install(handle: HANDLE) -> Result<(), FileSecurityError> {
    check_with_policy(
        handle,
        privileged_install_principal,
        privileged_install_principal,
        true,
    )
    .map(|_| ())
}

/// Selected metadata evidence only. Return an actual read owner only when the
/// same bounded DACL policy accepts its scope; otherwise ownership remains
/// unknown. Neither ACL nor owner prove exclusive application ownership.
pub(crate) fn selected_candidate_owner(
    handle: HANDLE,
    own: Option<&UserSid>,
) -> Result<UserSid, FileSecurityError> {
    match own {
        Some(owner) => check_with_policy(
            handle,
            |sid| sid == owner,
            |sid| trusted_writer(sid, owner),
            false,
        ),
        None => check_with_policy(
            handle,
            privileged_install_principal,
            privileged_install_principal,
            true,
        ),
    }
}

#[cfg(test)]
fn inspect_dacl(bytes: &[u8], owner: &UserSid) -> Result<(), FileSecurityError> {
    inspect_dacl_with_policy(bytes, |sid| trusted_writer(sid, owner), false)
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
    fn exact_family_data_writer_exception_never_changes_generic_policy() {
        let owner = UserSid::new("S-1-5-21-1".into()).expect("synthetic owner");
        let mut package = [0u8; 40];
        package[..12].copy_from_slice(&[1, 8, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0]);
        package[12] = 1;
        let mut other = package;
        other[12] = 2;
        let ordinary = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x4000_0000;
        let inspect = |binary: &[u8], mask| {
            inspect_dacl_with_exception(
                &acl(0, mask, binary),
                |sid| trusted_writer(sid, &owner),
                false,
                MUTATING_MASK,
                |actual, rights| family_data_write(&package, actual, rights),
            )
        };
        assert!(inspect(&package, ordinary).is_ok());
        assert!(
            inspect_dacl_with_policy(
                &acl(0, ordinary, &package),
                |sid| trusted_writer(sid, &owner),
                false
            )
            .is_err()
        );
        assert!(inspect(&other, ordinary).is_err());
        for forbidden in [0x40000, 0x80000, 0x1000_0000, 0x0200_0000] {
            assert!(inspect(&package, ordinary | forbidden).is_err());
        }
        let mut inherited = acl(0, 0x40000, &package);
        inherited[9] = 8;
        assert!(
            inspect_dacl_with_exception(
                &inherited,
                |sid| trusted_writer(sid, &owner),
                false,
                MUTATING_MASK,
                |actual, mask| family_data_write(&package, actual, mask)
            )
            .is_err()
        );
    }
    #[test]
    fn quarantine_rejects_unrelated_read_grant_not_only_write() {
        let owner = UserSid::new("S-1-5-21-1".into()).expect("synthetic owner");
        let foreign = [1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 2, 0, 0, 0];
        let read = acl(0, 0x8000_0000, &foreign);
        assert!(inspect_dacl_with_policy(&read, |sid| trusted_writer(sid, &owner), false).is_ok());
        assert!(
            inspect_dacl_with_mask(
                &read,
                |sid| trusted_writer(sid, &owner),
                false,
                KNOWN_FILE_RIGHTS
            )
            .is_err()
        );
        let system = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert!(
            inspect_dacl_with_mask(
                &acl(0, 1, &system),
                |sid| trusted_writer(sid, &owner),
                false,
                KNOWN_FILE_RIGHTS
            )
            .is_ok()
        );
    }
    #[test]
    fn protected_install_does_not_trust_current_user_or_nonprivileged_writer() {
        let own = [1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0];
        let system = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        assert!(
            inspect_dacl_with_policy(
                &acl(0, 0x4000_0000, &system),
                privileged_install_principal,
                true
            )
            .is_ok()
        );
        for mask in [2, 0x40, 0x10000, 0x40000, 0x80000, 0x1000_0000] {
            assert_eq!(
                inspect_dacl_with_policy(&acl(0, mask, &own), privileged_install_principal, true),
                Err(FileSecurityError::UnsafeAcl)
            );
        }
        let mut inherit_only = acl(0, 0x4000_0000, &own);
        inherit_only[9] = 8;
        assert!(
            inspect_dacl_with_policy(&inherit_only, privileged_install_principal, true).is_ok()
        );
        assert!(inspect_dacl_with_policy(&inherit_only, |_| false, false).is_err());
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
