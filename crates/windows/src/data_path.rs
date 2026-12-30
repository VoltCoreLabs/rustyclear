//! Current-user data location lookup. No directory creation or environment fallback.
use std::{fmt, path::PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataPathError {
    Native {
        operation: &'static str,
        hresult: i32,
    },
    InvalidResponse,
    UnsafePath,
    Io {
        win32: Option<i32>,
    },
    UnsupportedPlatform,
}

impl fmt::Display for DataPathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Native { operation, hresult } => {
                write!(formatter, "{operation}: HRESULT 0x{:08X}", hresult as u32)
            }
            Self::InvalidResponse => formatter.write_str("Invalid LocalAppData response"),
            Self::UnsafePath => formatter.write_str("Unsafe or unsupported local storage path"),
            Self::Io { win32 } => write!(formatter, "Local storage handle error: {win32:?}"),
            Self::UnsupportedPlatform => formatter.write_str("Known folders require Windows"),
        }
    }
}

impl std::error::Error for DataPathError {}

/// Query the current user's LocalAppData Known Folder, without creating it.
/// Call away from the UI thread. The caller owns validation of its own app directory.
#[cfg(windows)]
pub fn current_user_local_app_data() -> Result<PathBuf, DataPathError> {
    native::local_app_data()
}

#[cfg(not(windows))]
pub fn current_user_local_app_data() -> Result<PathBuf, DataPathError> {
    Err(DataPathError::UnsupportedPlatform)
}

#[cfg(windows)]
pub(crate) struct ReviewFolders {
    pub profile: PathBuf,
    pub local: PathBuf,
    pub roaming: PathBuf,
    pub protected: Vec<PathBuf>,
}

#[cfg(windows)]
pub(crate) fn review_folders() -> Result<ReviewFolders, DataPathError> {
    native::review_folders()
}
/// Fixed current-user Profile/LocalAppData metadata for the existing vault.
/// DONT_VERIFY only; a redirected or nonordinary physical base is refused by
/// the vault adapter, never queried for contents.
#[cfg(windows)]
pub(crate) fn quarantine_base_unverified(
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<(PathBuf, PathBuf), DataPathError> {
    native::quarantine_base_unverified(checkpoint)
}
/// D-only current Profile/LocalAppData DONT_VERIFY metadata. Reuse the exact
/// existing bounded two-folder query without probing or creating directories.
#[cfg(windows)]
pub(crate) fn package_family_base_unverified(
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<(PathBuf, PathBuf), DataPathError> {
    native::quarantine_base_unverified(checkpoint)
}
/// Only these two fixed current-user destinations may be considered by the
/// separate redacted report writer. No directory verification or creation.
#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnapshotExportFolder {
    Documents,
    Downloads,
}
#[cfg(windows)]
pub(crate) fn snapshot_export_profile_unverified() -> Result<PathBuf, DataPathError> {
    native::snapshot_export_profile_unverified()
}
#[cfg(windows)]
pub(crate) fn snapshot_export_folder_unverified(
    folder: SnapshotExportFolder,
) -> Result<PathBuf, DataPathError> {
    native::snapshot_export_folder_unverified(folder)
}
/// Fixed portable exclusion/own-profile roots from Known Folder metadata only.
/// No directory creation, existence probe or remote/redirected folder traversal.
#[cfg(windows)]
pub(crate) struct PortableFolders {
    pub review: ReviewFolders,
    pub profiles: PathBuf,
    pub low: PathBuf,
    pub blocked: Vec<PathBuf>,
}
#[cfg(windows)]
pub(crate) fn portable_folders(
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<PortableFolders, DataPathError> {
    native::portable_folders(checkpoint)
}
#[cfg(windows)]
pub(crate) struct SupplementalFolder {
    pub path: PathBuf,
    pub base: PathBuf,
    pub profile: Option<PathBuf>,
}
#[cfg(windows)]
pub(crate) fn supplemental_folders() -> [Result<SupplementalFolder, DataPathError>; 4] {
    native::supplemental_folders()
}
/// Optional F05 base only: existing review/F03 callers do not depend on LocalLow.
#[cfg(windows)]
pub(crate) fn local_low_unverified() -> Result<PathBuf, DataPathError> {
    native::local_low_unverified()
}
/// One fixed source selected by the explicit shortcut-proof request. No existence
/// verification or creation, and no lookup of any unrequested shortcut source.
#[cfg(windows)]
pub(crate) fn shortcut_folder_unverified(
    source: rustyclear_domain::EvidenceShortcutSource,
) -> Result<SupplementalFolder, DataPathError> {
    native::shortcut_folder_unverified(source)
}
/// Only the fixed, system-wide native x64 Program Files location; no creation
/// or existence/network verification. The helper adapter qualifies it physically.
#[cfg(windows)]
pub(crate) fn program_files_x64_unverified() -> Result<PathBuf, DataPathError> {
    native::program_files_x64_unverified()
}
#[cfg(windows)]
mod native {
    use super::{DataPathError, PathBuf, PortableFolders, ReviewFolders, SupplementalFolder};
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows::Win32::{
        Foundation::HANDLE,
        System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize},
        UI::Shell::{
            FOLDERID_CommonStartMenu, FOLDERID_Contacts, FOLDERID_Desktop, FOLDERID_Documents,
            FOLDERID_Downloads, FOLDERID_Favorites, FOLDERID_Links, FOLDERID_LocalAppData,
            FOLDERID_LocalAppDataLow, FOLDERID_Music, FOLDERID_OneDrive, FOLDERID_Pictures,
            FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_ProgramFiles,
            FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86, FOLDERID_Public,
            FOLDERID_PublicDesktop, FOLDERID_RoamingAppData, FOLDERID_SavedGames,
            FOLDERID_StartMenu, FOLDERID_UserProfiles, FOLDERID_Videos, FOLDERID_Windows,
            KF_FLAG_DONT_VERIFY,
        },
    };
    use windows::core::{GUID, HRESULT, PWSTR};

    // The generated convenience wrapper loses the output on failure. Windows documents
    // that the caller must free this allocation even when the HRESULT indicates failure.
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHGetKnownFolderPath(
            folder: *const GUID,
            flags: u32,
            token: HANDLE,
            path: *mut PWSTR,
        ) -> HRESULT;
    }

    struct ComApartment;
    impl Drop for ComApartment {
        fn drop(&mut self) {
            // SAFETY: balances precisely one successful CoInitializeEx on this thread.
            unsafe { CoUninitialize() };
        }
    }

    struct KnownFolder(PWSTR);
    impl Drop for KnownFolder {
        fn drop(&mut self) {
            // SAFETY: SHGetKnownFolderPath's output is allocated by CoTaskMemAlloc;
            // this guard owns that output on success and failure.
            if !self.0.is_null() {
                unsafe { CoTaskMemFree(Some(self.0.0.cast())) };
            }
        }
    }

    pub(super) fn local_app_data() -> Result<PathBuf, DataPathError> {
        known_folder(&FOLDERID_LocalAppData)
    }

    pub(super) fn quarantine_base_unverified(
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Result<(PathBuf, PathBuf), DataPathError> {
        if !checkpoint() {
            return Err(DataPathError::InvalidResponse);
        }
        let profile = unverified_path(&FOLDERID_Profile)?;
        if !checkpoint() {
            return Err(DataPathError::InvalidResponse);
        }
        let local = unverified_path(&FOLDERID_LocalAppData)?;
        if !checkpoint() {
            return Err(DataPathError::InvalidResponse);
        }
        Ok((profile, local))
    }
    pub(super) fn snapshot_export_profile_unverified() -> Result<PathBuf, DataPathError> {
        unverified_path(&FOLDERID_Profile)
    }
    pub(super) fn snapshot_export_folder_unverified(
        folder: super::SnapshotExportFolder,
    ) -> Result<PathBuf, DataPathError> {
        use super::SnapshotExportFolder;
        unverified_path(match folder {
            SnapshotExportFolder::Documents => &FOLDERID_Documents,
            SnapshotExportFolder::Downloads => &FOLDERID_Downloads,
        })
    }
    pub(super) fn program_files_x64_unverified() -> Result<PathBuf, DataPathError> {
        unverified_path(&FOLDERID_ProgramFilesX64)
    }
    pub(super) fn local_low_unverified() -> Result<PathBuf, DataPathError> {
        unverified_path(&FOLDERID_LocalAppDataLow)
    }

    pub(super) fn shortcut_folder_unverified(
        source: rustyclear_domain::EvidenceShortcutSource,
    ) -> Result<SupplementalFolder, DataPathError> {
        use rustyclear_domain::EvidenceShortcutSource as S;
        let (id, base, own_profile) = match source {
            S::StartMenuCurrentUser => (&FOLDERID_StartMenu, &FOLDERID_RoamingAppData, true),
            S::StartMenuCommon => (&FOLDERID_CommonStartMenu, &FOLDERID_ProgramData, false),
            S::DesktopCurrentUser => (&FOLDERID_Desktop, &FOLDERID_Profile, false),
            S::DesktopCommon => (&FOLDERID_PublicDesktop, &FOLDERID_Public, false),
        };
        Ok(SupplementalFolder {
            path: unverified_path(id)?,
            base: unverified_path(base)?,
            profile: if own_profile {
                Some(unverified_path(&FOLDERID_Profile)?)
            } else {
                None
            },
        })
    }

    pub(super) fn review_folders() -> Result<ReviewFolders, DataPathError> {
        Ok(ReviewFolders {
            profile: unverified_path(&FOLDERID_Profile)?,
            local: unverified_path(&FOLDERID_LocalAppData)?,
            roaming: unverified_path(&FOLDERID_RoamingAppData)?,
            protected: vec![
                unverified_path(&FOLDERID_Windows)?,
                unverified_path(&FOLDERID_ProgramFiles)?,
                unverified_path(&FOLDERID_ProgramFilesX86)?,
                unverified_path(&FOLDERID_ProgramData)?,
            ],
        })
    }

    pub(super) fn portable_folders(
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Result<PortableFolders, DataPathError> {
        let mut query = |id: &GUID| {
            if !checkpoint() {
                return Err(DataPathError::InvalidResponse);
            }
            let result = unverified_path(id);
            if !checkpoint() {
                return Err(DataPathError::InvalidResponse);
            }
            result
        };
        let review = ReviewFolders {
            profile: query(&FOLDERID_Profile)?,
            local: query(&FOLDERID_LocalAppData)?,
            roaming: query(&FOLDERID_RoamingAppData)?,
            protected: vec![
                query(&FOLDERID_Windows)?,
                query(&FOLDERID_ProgramFiles)?,
                query(&FOLDERID_ProgramFilesX86)?,
                query(&FOLDERID_ProgramData)?,
            ],
        };
        let profiles = query(&FOLDERID_UserProfiles)?;
        let low = query(&FOLDERID_LocalAppDataLow)?;
        let mut blocked = Vec::new();
        // These are exclusion names only, never opened as personal sources.
        // Query fixed DONT_VERIFY metadata even when redirected/network paths
        // exist; the portable policy compares strings and never browses them.
        for id in [
            &FOLDERID_Public,
            &FOLDERID_ProgramFilesX64,
            &FOLDERID_Desktop,
            &FOLDERID_Documents,
            &FOLDERID_Downloads,
            &FOLDERID_Pictures,
            &FOLDERID_Music,
            &FOLDERID_Videos,
            &FOLDERID_SavedGames,
            &FOLDERID_Contacts,
            &FOLDERID_Favorites,
            &FOLDERID_Links,
            &FOLDERID_StartMenu,
            &FOLDERID_CommonStartMenu,
        ] {
            blocked.push(query(id)?);
        }
        // OneDrive is optional on supported Windows. Its ordinary namespace
        // is independently denied even when not registered.
        if let Ok(path) = query(&FOLDERID_OneDrive) {
            blocked.push(path);
        }
        Ok(PortableFolders {
            review,
            profiles,
            low,
            blocked,
        })
    }
    pub(super) fn supplemental_folders() -> [Result<SupplementalFolder, DataPathError>; 4] {
        use rustyclear_domain::EvidenceShortcutSource as S;
        [
            S::StartMenuCurrentUser,
            S::StartMenuCommon,
            S::DesktopCurrentUser,
            S::DesktopCommon,
        ]
        .map(shortcut_folder_unverified)
    }
    fn unverified_path(id: &GUID) -> Result<PathBuf, DataPathError> {
        known_folder_flags(id, KF_FLAG_DONT_VERIFY.0 as u32)
    }
    fn known_folder(id: &GUID) -> Result<PathBuf, DataPathError> {
        known_folder_flags(id, 0)
    }
    fn known_folder_flags(id: &GUID, flags: u32) -> Result<PathBuf, DataPathError> {
        // SAFETY: COM is initialized on the calling background thread with no reserved pointer.
        let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if result.is_err() {
            return Err(DataPathError::Native {
                operation: "CoInitializeEx",
                hresult: result.0,
            });
        }
        let _apartment = ComApartment;
        let mut folder = KnownFolder(PWSTR::null());
        // SAFETY: static folder GUID, fixed flags (never CREATE), null current-user token,
        // initialized writable PWSTR output whose guard frees it on every exit.
        let result = unsafe { SHGetKnownFolderPath(id, flags, HANDLE::default(), &mut folder.0) };
        if result.is_err() {
            return Err(DataPathError::Native {
                operation: "SHGetKnownFolderPath",
                hresult: result.0,
            });
        }
        if folder.0.is_null() {
            return Err(DataPathError::InvalidResponse);
        }
        // SAFETY: a successful Known Folder query returns an owned NUL-terminated
        // UTF-16 string. No pointer outlives the guard; preserve unpaired UTF-16 units.
        let wide = unsafe { folder.0.as_wide() };
        let path = PathBuf::from(OsString::from_wide(wide));
        if !path.is_absolute() {
            return Err(DataPathError::InvalidResponse);
        }
        Ok(path)
    }
}
