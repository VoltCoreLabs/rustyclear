//! Physical observation under verified current-user data roots. Opens only
//! metadata/READ_CONTROL handles, never file contents or write-capable handles.
use super::{FileSecurityError as E, FileSecurityObservation, Prepared, acl};
use crate::{
    DataPathError,
    data_path::{ReviewFolders, review_folders},
    helper::{HelperError, review_owner},
    storage_guard::native::{HeldPath, guard_metadata_chain, inspect_details, qualified_prefixes},
};
use rustyclear_domain::FileIdentity;
use std::{
    ffi::OsString,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
};
use windows::Win32::{
    Foundation::HANDLE,
    Globalization::{CSTR_EQUAL, CompareStringOrdinal},
    Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
        VOLUME_NAME_DOS,
    },
};

impl From<DataPathError> for E {
    fn from(error: DataPathError) -> Self {
        match error {
            DataPathError::Native { operation, hresult } => Self::Native { operation, hresult },
            DataPathError::Io { win32 } => Self::Io { win32 },
            DataPathError::UnsafePath | DataPathError::InvalidResponse => Self::UnsafePath,
            DataPathError::UnsupportedPlatform => Self::Unsupported,
        }
    }
}

fn current_owner() -> Result<rustyclear_domain::UserSid, E> {
    review_owner().map_err(|error| match error {
        HelperError::Native { operation, hresult } => E::Native { operation, hresult },
        HelperError::Unsupported => E::Unsupported,
        _ => E::UnsupportedScope,
    })
}

fn strip_verbatim(wide: &[u16]) -> &[u16] {
    wide.strip_prefix(&[92, 92, 63, 92]).unwrap_or(wide)
}

fn wide(path: &Path) -> Vec<u16> {
    let value: Vec<u16> = path.as_os_str().encode_wide().collect();
    strip_verbatim(&value).to_vec()
}

fn ordinal_equal(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    // SAFETY: explicit bounded UTF-16 lengths, no NUL or locale conversion.
    // Case-insensitive path comparison is only a conservative lexical guard;
    // physical ancestor IDs independently establish actual containment.
    unsafe { CompareStringOrdinal(a, b, true) == CSTR_EQUAL }
}

fn strict_descendant(base: &[u16], target: &[u16]) -> bool {
    target.len() > base.len() + 1
        && target[base.len()] == 92
        && ordinal_equal(base, &target[..base.len()])
}

fn blocked_namespace(base: &[u16], root: &[u16]) -> bool {
    if !strict_descendant(base, root) {
        return true;
    }
    let mut parts = root[base.len() + 1..].split(|unit| *unit == 92);
    let Some(first) = parts.next() else {
        return true;
    };
    let is =
        |part: &[u16], text: &str| ordinal_equal(part, &text.encode_utf16().collect::<Vec<_>>());
    if [
        "Microsoft",
        "Packages",
        "Windows",
        "WindowsApps",
        "Temp",
        "CrashDumps",
        "Common Files",
        "Shared",
        "Common",
        ".NET",
        "dotnet",
        "VCRedist",
        "DirectX",
        "WebView2",
    ]
    .iter()
    .any(|name| is(first, name))
    {
        return true;
    }
    if is(first, "Programs") {
        return parts.next().is_none_or(|second| {
            [
                "Common",
                "Common Files",
                "WindowsApps",
                "Microsoft",
                "Shared",
                ".NET",
                "dotnet",
                "VCRedist",
                "DirectX",
                "WebView2",
            ]
            .iter()
            .any(|name| is(second, name))
        });
    }
    false
}

fn chain(path: &Path, directory: bool, acl_access: bool) -> Result<Vec<HeldPath>, E> {
    guard_metadata_chain(path, directory, acl_access).map_err(Into::into)
}

fn physical_id(entry: &HeldPath) -> FileIdentity {
    FileIdentity {
        volume_serial: entry.identity.VolumeSerialNumber,
        file_id: entry.identity.FileId.Identifier,
    }
}

fn last(chain: &[HeldPath]) -> Result<&HeldPath, E> {
    chain.last().ok_or(E::UnsafePath)
}

fn ancestor(chain: &[HeldPath], identity: FileIdentity) -> Option<usize> {
    chain
        .iter()
        .take(chain.len().saturating_sub(1))
        .position(|entry| physical_id(entry) == identity)
}

pub(crate) fn canonical_matches(entry: &HeldPath) -> Result<(), E> {
    let handle = HANDLE(entry.file.as_raw_handle());
    let mut capacity = 512usize;
    for _ in 0..3 {
        let mut output = vec![0u16; capacity];
        // SAFETY: live borrowed metadata handle, writable initialized UTF-16
        // buffer. Query normalized DOS-volume name, never read file contents.
        let written = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                &mut output,
                GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
            )
        } as usize;
        if written == 0 {
            return Err(E::Native {
                operation: "GetFinalPathNameByHandleW",
                hresult: windows::core::Error::from_win32().code().0,
            });
        }
        if written >= output.len() {
            capacity = written.saturating_add(1).max(capacity.saturating_mul(2));
            if capacity > 32768 {
                return Err(E::UnsafePath);
            }
            continue;
        }
        if output[written] != 0 || output[..written].contains(&0) {
            return Err(E::UnsafePath);
        }
        output.truncate(written);
        let canonical = PathBuf::from(OsString::from_wide(&output));
        qualified_prefixes(&canonical)?;
        // Reject alternate short names or redirects, as well as comparison
        // failure. Physical identity checks additionally prevent case aliasing.
        if !ordinal_equal(strip_verbatim(&output), &wide(&entry.path)) {
            return Err(E::UnsafePath);
        }
        return Ok(());
    }
    Err(E::UnsafePath)
}

fn require_protected_absence(chain: &[HeldPath], protected: &[FileIdentity]) -> Result<(), E> {
    if chain
        .iter()
        .any(|entry| protected.contains(&physical_id(entry)))
    {
        return Err(E::ProtectedRoot);
    }
    Ok(())
}

pub(super) fn observe(input: Prepared<'_>) -> Result<FileSecurityObservation, E> {
    // All domain/scope prerequisites were checked before calling this adapter.
    if current_owner()? != *input.owner {
        return Err(E::OwnerMismatch);
    }
    observe_with_folders(input, review_folders()?)
}

#[cfg(test)]
pub(super) fn observe_fixture(
    input: Prepared<'_>,
    folders: ReviewFolders,
) -> Result<FileSecurityObservation, E> {
    if current_owner()? != *input.owner {
        return Err(E::OwnerMismatch);
    }
    observe_with_folders(input, folders)
}

// Only production call uses the actual fixed Known Folder results; injected
// synthetic roots are exposed solely via the cfg(test) private fixture.
fn observe_with_folders(
    input: Prepared<'_>,
    folders: ReviewFolders,
) -> Result<FileSecurityObservation, E> {
    let app_root = PathBuf::from(OsString::from_wide(input.root.as_wide()));
    let file_path = PathBuf::from(OsString::from_wide(input.path.as_wide()));
    // Refuse malformed/relative/device/network/ADS/alias syntax before opening
    // any supplied file or directory. Only known-folder metadata is queried.
    qualified_prefixes(&app_root)?;
    qualified_prefixes(&file_path)?;
    let root_wide = wide(&app_root);
    let target_wide = wide(&file_path);
    let local_wide = wide(&folders.local);
    let roaming_wide = wide(&folders.roaming);
    let use_local =
        strict_descendant(&local_wide, &root_wide) && !blocked_namespace(&local_wide, &root_wide);
    let use_roaming = strict_descendant(&roaming_wide, &root_wide)
        && !blocked_namespace(&roaming_wide, &root_wide);
    if !use_local && !use_roaming {
        return Err(E::ProtectedRoot);
    }
    if !strict_descendant(&root_wide, &target_wide) {
        return Err(E::OutsideInstallRoot);
    }
    for protected in &folders.protected {
        let protected = wide(protected);
        if ordinal_equal(&protected, &root_wide) || strict_descendant(&protected, &root_wide) {
            return Err(E::ProtectedRoot);
        }
    }

    // The verified profile and AppData actual ancestor identities, rather than
    // environment variable strings or display paths, constrain this observation.
    let profile = chain(&folders.profile, true, false)?;
    canonical_matches(last(&profile)?)?;
    let profile_id = physical_id(last(&profile)?);
    let base_path = if use_local {
        &folders.local
    } else {
        &folders.roaming
    };
    let base = chain(base_path, true, false)?;
    canonical_matches(last(&base)?)?;
    if ancestor(&base, profile_id).is_none() {
        return Err(E::ProtectedRoot);
    }
    let base_id = physical_id(last(&base)?);

    let mut protected_handles = Vec::new();
    let mut protected_ids = Vec::new();
    for protected in &folders.protected {
        let handles = chain(protected, true, false)?;
        canonical_matches(last(&handles)?)?;
        protected_ids.push(physical_id(last(&handles)?));
        protected_handles.push(handles);
    }

    // Open only the lexically scoped app root and exact selected file with
    // retained metadata/READ_CONTROL handles. No content reads, create, or write.
    let app_chain = chain(&app_root, true, true)?;
    canonical_matches(last(&app_chain)?)?;
    require_protected_absence(&app_chain, &protected_ids)?;
    if ancestor(&app_chain, base_id).is_none() {
        return Err(E::ProtectedRoot);
    }
    let app_id = physical_id(last(&app_chain)?);

    let target_chain = chain(&file_path, false, true)?;
    require_protected_absence(&target_chain, &protected_ids)?;
    let target = last(&target_chain)?;
    canonical_matches(target)?;
    let app_index = ancestor(&target_chain, app_id).ok_or(E::OutsideInstallRoot)?;
    if ancestor(&target_chain, base_id).is_none_or(|base_index| base_index >= app_index) {
        return Err(E::OutsideInstallRoot);
    }
    if physical_id(target) != input.expected {
        return Err(E::IdentityMismatch);
    }

    let logical = u64::try_from(target.standard.EndOfFile).map_err(|_| E::UnsafePath)?;
    let allocated = u64::try_from(target.standard.AllocationSize).map_err(|_| E::UnsafePath)?;
    if input.logical.is_some_and(|expected| expected != logical)
        || input
            .allocated
            .is_some_and(|expected| expected != allocated)
    {
        return Err(E::SnapshotChanged);
    }
    // Check owner and restricted ACL on the actual app root, descendant parent
    // directories and selected file. This is not an effective write-access
    // evaluation or proof that the app exclusively owns the target.
    for entry in &target_chain[app_index..] {
        acl::check(HANDLE(entry.file.as_raw_handle()), input.owner)?;
    }

    // Reinspect the retained ancestor handles, not reopened paths. Reparse and
    // volume/file identities must still match; a canonical-name check catches
    // observable redirection or drive-map changes. This is not an atomic
    // snapshot or a guarantee against in-place ACL changes/same-SID races.
    for entry in target_chain
        .iter()
        .take(target_chain.len().saturating_sub(1))
    {
        let (identity, _) = inspect_details(&entry.file, true)?;
        if identity.VolumeSerialNumber != entry.identity.VolumeSerialNumber
            || identity.FileId.Identifier != entry.identity.FileId.Identifier
        {
            return Err(E::IdentityMismatch);
        }
        canonical_matches(entry)?;
    }
    // Requery exact retained target handle after the metadata/ACL checks.
    let (identity, standard) = inspect_details(&target.file, false)?;
    if identity.VolumeSerialNumber != input.expected.volume_serial
        || identity.FileId.Identifier != input.expected.file_id
    {
        return Err(E::IdentityMismatch);
    }
    if u64::try_from(standard.EndOfFile).ok() != Some(logical)
        || u64::try_from(standard.AllocationSize).ok() != Some(allocated)
    {
        return Err(E::SnapshotChanged);
    }
    canonical_matches(target)?;
    // The named folder and full app/target ancestor handles are retained until
    // here. All are dropped on return; future execution must independently
    // revalidate on its own held handles. No same-SID TOCTOU guarantee.
    drop(protected_handles);
    Ok(FileSecurityObservation {
        identity: input.expected,
        logical_bytes: logical,
        allocated_bytes: allocated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn w(value: &str) -> Vec<u16> {
        value.encode_utf16().collect()
    }
    #[test]
    fn protected_and_shared_root_policy_has_exact_component_boundaries() {
        let base = w(r"C:\Synthetic\AppData\Local");
        assert!(strict_descendant(
            &base,
            &w(r"c:\synthetic\appdata\local\Programs\Example")
        ));
        for root in [
            r"C:\Synthetic\AppData\Local",
            r"C:\Synthetic\AppData\LocalOther\Example",
            r"C:\Synthetic\AppData\Local\Microsoft\Example",
            r"C:\Synthetic\AppData\Local\Packages\Example",
            r"C:\Synthetic\AppData\Local\Programs",
            r"C:\Synthetic\AppData\Local\Temp\Example",
        ] {
            assert!(blocked_namespace(&base, &w(root)));
        }
        assert!(!blocked_namespace(
            &base,
            &w(r"C:\Synthetic\AppData\Local\Programs\Example")
        ));
    }
}
