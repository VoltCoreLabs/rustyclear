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
#[cfg(windows)]
mod native {
    use super::{DataPathError, PathBuf, ReviewFolders};
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows::Win32::{
        Foundation::HANDLE,
        System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize},
        UI::Shell::{
            FOLDERID_LocalAppData, FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_ProgramFiles,
            FOLDERID_ProgramFilesX86, FOLDERID_RoamingAppData, FOLDERID_Windows,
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

    pub(super) fn review_folders() -> Result<ReviewFolders, DataPathError> {
        Ok(ReviewFolders {
            profile: known_folder(&FOLDERID_Profile)?,
            local: known_folder(&FOLDERID_LocalAppData)?,
            roaming: known_folder(&FOLDERID_RoamingAppData)?,
            protected: vec![
                known_folder(&FOLDERID_Windows)?,
                known_folder(&FOLDERID_ProgramFiles)?,
                known_folder(&FOLDERID_ProgramFilesX86)?,
                known_folder(&FOLDERID_ProgramData)?,
            ],
        })
    }

    fn known_folder(id: &GUID) -> Result<PathBuf, DataPathError> {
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
        // SAFETY: static folder GUID, flags zero (not CREATE), null current-user token,
        // initialized writable PWSTR output whose guard frees it on every exit.
        let result = unsafe { SHGetKnownFolderPath(id, 0, HANDLE::default(), &mut folder.0) };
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
