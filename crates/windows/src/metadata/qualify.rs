//! Physical, read-only qualification for registered metadata/file references.
//! Only known ordinary application roots or exact registered MSI cache paths.
use super::{FileStamp, MetadataError as E, VerifiedInstallLocation};
use crate::{
    DataPathError,
    data_path::{ReviewFolders, review_folders},
    helper::review_owner,
    security::{FileSecurityError, physical::canonical_matches},
    storage_guard::{
        guard_regular_storage_file,
        native::{HeldPath, guard_metadata_chain, inspect_details, qualified_prefixes},
    },
};
use rustyclear_domain::{
    Application, ApplicationScope, FileIdentity, IdentityKey, Protection, WindowsText,
};
use std::{
    ffi::OsString,
    fs::File,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};
use windows::Win32::{
    Foundation::HANDLE,
    Globalization::{CSTR_EQUAL, CompareStringOrdinal},
    Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle},
};

impl From<DataPathError> for E {
    fn from(error: DataPathError) -> Self {
        match error {
            DataPathError::Native { operation, hresult } => Self::Native { operation, hresult },
            DataPathError::Io { win32 } => Self::Io { win32 },
            DataPathError::UnsupportedPlatform => Self::Unsupported,
            _ => Self::UnsafePath,
        }
    }
}
impl From<FileSecurityError> for E {
    fn from(error: FileSecurityError) -> Self {
        match error {
            FileSecurityError::Native { operation, hresult } => Self::Native { operation, hresult },
            FileSecurityError::Io { win32 } => Self::Io { win32 },
            _ => Self::UnsafePath,
        }
    }
}
fn text_path(text: &WindowsText, directory: bool) -> Result<PathBuf, E> {
    let mut wide = text.as_wide().to_vec();
    if wide.iter().any(|c| matches!(*c, 34 | 37) || *c < 32) {
        return Err(E::UnsafePath);
    }
    let min = if wide.starts_with(&[92, 92, 63, 92]) {
        7
    } else {
        3
    };
    if directory {
        while wide.len() > min && wide.last() == Some(&92) {
            wide.pop();
        }
    }
    let path = PathBuf::from(OsString::from_wide(&wide));
    qualified_prefixes(&path)?;
    Ok(path)
}
fn wide(path: &Path) -> Vec<u16> {
    let text: Vec<u16> = path.as_os_str().encode_wide().collect();
    text.strip_prefix(&[92, 92, 63, 92])
        .unwrap_or(&text)
        .to_vec()
}
fn equal(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && !a.is_empty() && unsafe { CompareStringOrdinal(a, b, true) == CSTR_EQUAL }
}
pub(super) fn below(base: &Path, path: &Path) -> bool {
    let (a, b) = (wide(base), wide(path));
    b.len() > a.len() + 1 && b[a.len()] == 92 && equal(&a, &b[..a.len()])
}
fn same(a: &Path, b: &Path) -> bool {
    equal(&wide(a), &wide(b))
}
fn id(item: &HeldPath) -> FileIdentity {
    FileIdentity {
        volume_serial: item.identity.VolumeSerialNumber,
        file_id: item.identity.FileId.Identifier,
    }
}
fn last(chain: &[HeldPath]) -> Result<&HeldPath, E> {
    chain.last().ok_or(E::UnsafePath)
}
fn actual_ancestor(chain: &[HeldPath], expected: FileIdentity) -> bool {
    chain
        .iter()
        .take(chain.len().saturating_sub(1))
        .any(|entry| id(entry) == expected)
}
fn open_directory(path: &Path) -> Result<Vec<HeldPath>, E> {
    let chain = guard_metadata_chain(path, true, false)?;
    canonical_matches(last(&chain)?)?;
    Ok(chain)
}
fn ordinary_scope(application: &Application) -> Result<bool, E> {
    application.validate().map_err(|_| E::InvalidRecord)?;
    let own = review_owner().map_err(|_| E::UnsupportedScope)?;
    match &application.scope {
        ApplicationScope::Machine => Ok(false),
        ApplicationScope::User(sid) if *sid == own => Ok(true),
        _ => Err(E::UnsupportedScope),
    }
}
fn blocked_branch(base: &Path, root: &Path, user_data: bool) -> bool {
    let a = wide(base);
    let b = wide(root);
    if b.len() <= a.len() + 1 {
        return true;
    }
    let mut parts = b[a.len() + 1..].split(|c| *c == 92);
    let Some(first) = parts.next() else {
        return true;
    };
    let is = |part: &[u16], name: &str| equal(part, &name.encode_utf16().collect::<Vec<_>>());
    if [
        "Windows",
        "WindowsApps",
        "Common Files",
        "Microsoft Shared",
        "dotnet",
        ".NET",
        "VCRedist",
        "DirectX",
        "Windows Defender",
        "Temp",
        "Packages",
    ]
    .iter()
    .any(|name| is(first, name))
    {
        return true;
    }
    if user_data && is(first, "Microsoft") {
        return true;
    }
    if is(first, "Programs") {
        return parts.next().is_none_or(|second| {
            [
                "Common Files",
                "Common",
                "WindowsApps",
                "Microsoft",
                "dotnet",
            ]
            .iter()
            .any(|name| is(second, name))
        });
    }
    false
}
struct RootProof {
    path: PathBuf,
    chain: Vec<HeldPath>,
    _base: Vec<HeldPath>,
    _profile: Option<Vec<HeldPath>>,
}

fn root_proof(application: &Application) -> Result<RootProof, E> {
    let user = ordinary_scope(application)?;
    let path = text_path(
        application
            .install_location
            .as_ref()
            .ok_or(E::MissingLocation)?,
        true,
    )?;
    let folders = review_folders()?;
    let windows = folders.protected.first().ok_or(E::UnsafePath)?;
    if same(windows, &path) || below(windows, &path) {
        return Err(E::ProtectedPath);
    }
    let mut bases: Vec<(&Path, bool)> = folders
        .protected
        .iter()
        .skip(1)
        .map(|p| (p.as_path(), false))
        .collect();
    if user {
        bases.extend([
            (folders.local.as_path(), true),
            (folders.roaming.as_path(), true),
        ]);
    }
    let (base, user_data) = bases
        .into_iter()
        .find(|(base, user_data)| {
            below(base, &path)
                && !blocked_branch(
                    base,
                    &path,
                    *user_data
                        || folders
                            .protected
                            .last()
                            .is_some_and(|program_data| same(base, program_data)),
                )
        })
        .ok_or(E::ProtectedPath)?;
    if user_data && !below(&folders.profile, base) {
        return Err(E::ProtectedPath);
    }
    let base_chain = open_directory(base)?;
    let profile = if user_data {
        let profile = open_directory(&folders.profile)?;
        if !actual_ancestor(&base_chain, id(last(&profile)?)) {
            return Err(E::ProtectedPath);
        }
        Some(profile)
    } else {
        None
    };
    let chain = open_directory(&path)?;
    if !actual_ancestor(&chain, id(last(&base_chain)?)) {
        return Err(E::OutsideInstallRoot);
    }
    // Check actual Windows root identity too, not only lexical path.
    let system = open_directory(windows)?;
    let system_id = id(last(&system)?);
    if chain.iter().any(|entry| id(entry) == system_id) {
        return Err(E::ProtectedPath);
    }
    Ok(RootProof {
        path,
        chain,
        _base: base_chain,
        _profile: profile,
    })
}
pub(super) fn stamp(file: &File, directory: bool) -> Result<FileStamp, E> {
    let (identity, standard) = inspect_details(file, directory)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: live borrowed metadata/read handle, writable initialized output.
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.map_err(
        |error| E::Native {
            operation: "GetFileInformationByHandle",
            hresult: error.code().0,
        },
    )?;
    Ok(FileStamp {
        identity: FileIdentity {
            volume_serial: identity.VolumeSerialNumber,
            file_id: identity.FileId.Identifier,
        },
        logical_size: u64::try_from(standard.EndOfFile).map_err(|_| E::UnsafePath)?,
        last_write: (u64::from(info.ftLastWriteTime.dwHighDateTime) << 32)
            | u64::from(info.ftLastWriteTime.dwLowDateTime),
    })
}
fn root_stamp(root: &RootProof) -> Result<FileStamp, E> {
    let last = last(&root.chain)?;
    canonical_matches(last)?;
    stamp(&last.file, true)
}
fn windows_text(path: &Path) -> Result<WindowsText, E> {
    WindowsText::new(path.as_os_str().encode_wide().collect()).map_err(|_| E::UnsafePath)
}
pub(super) fn verify_install_location(
    application: &Application,
) -> Result<VerifiedInstallLocation, E> {
    if application.protection == Protection::Protected {
        return Err(E::ProtectedPath);
    }
    let root = root_proof(application)?;
    Ok(VerifiedInstallLocation {
        path: windows_text(&root.path)?,
        stamp: root_stamp(&root)?,
    })
}
pub(super) fn open_verified_install_folder(
    application: &Application,
    expected: &VerifiedInstallLocation,
    cancel: &AtomicBool,
) -> Result<(), E> {
    if cancel.load(Ordering::Acquire) {
        return Err(E::Cancelled);
    }
    if application.protection == Protection::Protected {
        return Err(E::ProtectedPath);
    }
    let root = root_proof(application)?;
    let first = root_stamp(&root)?;
    if first != expected.stamp || !same(&root.path, &text_path(expected.display_text(), true)?) {
        return Err(E::Changed);
    }
    let folders = review_folders()?;
    let system = folders.protected.first().ok_or(E::UnsafePath)?;
    let system_chain = open_directory(system)?;
    let explorer = system.join("explorer.exe");
    let explorer_chain = guard_metadata_chain(&explorer, false, false)?;
    let binary = last(&explorer_chain)?;
    canonical_matches(binary)?;
    if !actual_ancestor(&explorer_chain, id(last(&system_chain)?)) {
        return Err(E::ProtectedPath);
    }
    let explorer_stamp = stamp(&binary.file, false)?;
    let mut verified_path = wide(&root.path);
    // Explorer has its own command-line syntax; reject commas in the directory.
    if verified_path.contains(&44) {
        return Err(E::UnsafePath);
    }
    verified_path.push(92);
    let directory = OsString::from_wide(&verified_path);
    // Retain exact physical handles to the verified folder/system executable.
    // No ShellExecute, command shell, association, arguments from registry,
    // or PATH lookup. The only process candidate is Windows explorer.exe.
    if first != root_stamp(&root)? || explorer_stamp != stamp(&binary.file, false)? {
        return Err(E::Changed);
    }
    canonical_matches(binary)?;
    if cancel.load(Ordering::Acquire) {
        return Err(E::Cancelled);
    }
    std::process::Command::new(&explorer)
        .arg(directory)
        .spawn()
        .map_err(|error| E::Io {
            win32: error.raw_os_error(),
        })?;
    // Request submitted, not evidence that a GUI window was opened.
    Ok(())
}

pub(crate) struct VerifiedFile {
    pub(crate) file: File,
    pub(crate) stamp: FileStamp,
    path: PathBuf,
    target: Vec<HeldPath>,
    _root: RootProof,
}
impl VerifiedFile {
    pub(crate) fn path(&self) -> Result<WindowsText, E> {
        windows_text(&self.path)
    }
    pub(super) fn extension(&self) -> &str {
        self.path
            .extension()
            .and_then(|part| part.to_str())
            .unwrap_or("")
    }
    pub(crate) fn recheck(&self) -> Result<(), E> {
        canonical_matches(last(&self.target)?)?;
        if stamp(&self.file, false)? != self.stamp
            || stamp(&last(&self.target)?.file, false)? != self.stamp
        {
            return Err(E::Changed);
        }
        Ok(())
    }
}
fn open_in(root: RootProof, path: PathBuf, extensions: &[&str]) -> Result<VerifiedFile, E> {
    if !below(&root.path, &path) {
        return Err(E::OutsideInstallRoot);
    }
    let ext = path
        .extension()
        .and_then(|part| part.to_str())
        .ok_or(E::UnsupportedFormat)?;
    if !extensions
        .iter()
        .any(|expected| ext.eq_ignore_ascii_case(expected))
    {
        return Err(E::UnsupportedFormat);
    }
    let target = guard_metadata_chain(&path, false, false)?;
    canonical_matches(last(&target)?)?;
    if !actual_ancestor(&target, id(last(&root.chain)?)) {
        return Err(E::OutsideInstallRoot);
    }
    let expected = stamp(&last(&target)?.file, false)?;
    if expected.logical_size == 0 || expected.logical_size > 512 * 1024 * 1024 {
        return Err(E::Limit);
    }
    // Open content-read handle only after exact registered root containment,
    // fixed local disk, canonical path, single-link and physical identity checks.
    let file = guard_regular_storage_file(&path)?;
    if stamp(&file, false)? != expected {
        return Err(E::Changed);
    }
    Ok(VerifiedFile {
        file,
        stamp: expected,
        path,
        target,
        _root: root,
    })
}
fn installer_root(folders: &ReviewFolders, subdir: Option<&str>) -> Result<RootProof, E> {
    let windows = folders.protected.first().ok_or(E::UnsafePath)?;
    let windows_chain = open_directory(windows)?;
    let installer = windows.join("Installer");
    let base = open_directory(&installer)?;
    if !actual_ancestor(&base, id(last(&windows_chain)?)) {
        return Err(E::ProtectedPath);
    }
    if let Some(subdir) = subdir {
        let path = installer.join(subdir);
        let chain = open_directory(&path)?;
        if !actual_ancestor(&chain, id(last(&base)?)) {
            return Err(E::ProtectedPath);
        }
        Ok(RootProof {
            path,
            chain,
            _base: base,
            _profile: Some(windows_chain),
        })
    } else {
        Ok(RootProof {
            path: installer,
            chain: base,
            _base: windows_chain,
            _profile: None,
        })
    }
}
pub(super) fn open_icon(
    application: &Application,
    reference: &WindowsText,
) -> Result<VerifiedFile, E> {
    ordinary_scope(application)?;
    let path = text_path(reference, false)?;
    if let Ok(root) = root_proof(application)
        && below(&root.path, &path)
    {
        return open_in(root, path, &["ico", "exe", "dll", "icl"]);
    }
    // Registered MSI cached icons are only allowed below this exact product's
    // GUID directory, never arbitrary content beneath Windows/Installer.
    if let IdentityKey::Msi { product_code, .. } = &application.identity {
        let folders = review_folders()?;
        let root = installer_root(
            &folders,
            Some(&format!("{{{}}}", product_code.hyphenated())),
        )?;
        return open_in(root, path, &["ico", "exe", "dll", "icl"]);
    }
    Err(E::OutsideInstallRoot)
}
pub(super) fn candidate_under_location(application: &Application, reference: &WindowsText) -> bool {
    let Some(location) = application.install_location.as_ref() else {
        return false;
    };
    match (text_path(location, true), text_path(reference, false)) {
        (Ok(root), Ok(target)) => below(&root, &target),
        _ => false,
    }
}
pub(super) fn open_binary(
    application: &Application,
    reference: &WindowsText,
) -> Result<VerifiedFile, E> {
    let path = text_path(reference, false)?;
    let root = root_proof(application)?;
    open_in(root, path, &["exe"])
}
pub(crate) fn open_cached_msi(reference: &WindowsText) -> Result<VerifiedFile, E> {
    // Only the already verified installed product's LocalPackage property is
    // supplied by the MSI adapter. No enumeration of the Windows Installer cache.
    let path = text_path(reference, false)?;
    let root = installer_root(&review_folders()?, None)?;
    if !path.parent().is_some_and(|parent| same(parent, &root.path)) {
        return Err(E::OutsideInstallRoot);
    }
    open_in(root, path, &["msi"])
}
