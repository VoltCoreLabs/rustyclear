//! Local SQLite read-only guards and narrowly scoped bootstrap publication.
//! These handles are not general access authority or protection from same-SID writers.
use crate::DataPathError;
use std::{fs::File, path::Path};

/// Open an existing directory without following a reparse point. Hold the returned
/// file and the independently qualified ancestors throughout SQLite use.
#[cfg(windows)]
pub fn guard_local_storage_dir(path: &Path) -> Result<File, DataPathError> {
    native::guard(path, true)
}

/// Open an existing regular, non-reparse, single-link file with read access.
/// No write or create access is requested; the handle denies rename/delete sharing.
#[cfg(windows)]
pub fn guard_regular_storage_file(path: &Path) -> Result<File, DataPathError> {
    native::guard(path, false)
}

#[cfg(not(windows))]
pub fn guard_local_storage_dir(_: &Path) -> Result<File, DataPathError> {
    Err(DataPathError::UnsupportedPlatform)
}

#[cfg(not(windows))]
pub fn guard_regular_storage_file(_: &Path) -> Result<File, DataPathError> {
    Err(DataPathError::UnsupportedPlatform)
}

/// Publish one closed, verified RustyClear bootstrap DB to the final basename.
/// Caller retains the qualified ancestor guards and validates the staged schema.
/// MoveFileW never replaces an existing destination; there is no overwrite fallback.
/// This is not a security boundary against arbitrary processes running as this SID.
#[cfg(windows)]
pub fn publish_new_storage_db(staging: &Path, destination: &Path) -> Result<(), DataPathError> {
    native::publish(staging, destination)
}

#[cfg(not(windows))]
pub fn publish_new_storage_db(_: &Path, _: &Path) -> Result<(), DataPathError> {
    Err(DataPathError::UnsupportedPlatform)
}

#[cfg(windows)]
pub(crate) mod native {
    use super::{DataPathError, File, Path};
    use std::{
        ffi::OsString,
        fs::OpenOptions,
        os::windows::{
            ffi::{OsStrExt, OsStringExt},
            fs::OpenOptionsExt,
            io::AsRawHandle,
        },
        path::PathBuf,
    };
    use windows::{
        Win32::{
            Foundation::HANDLE,
            Storage::FileSystem::{
                BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO,
                FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
                FILE_TYPE_DISK, FileIdInfo, FileStandardInfo, GetDriveTypeW,
                GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType, MoveFileW,
                QueryDosDeviceW, READ_CONTROL,
            },
        },
        core::PCWSTR,
    };

    // GetDriveTypeW's documented value for a fixed disk, not a removable/remote drive.
    const DRIVE_FIXED: u32 = 3;

    pub(crate) fn proper_component(component: &[u16]) -> bool {
        if component.is_empty()
            || matches!(component.last(), Some(32 | 46))
            || component
                .iter()
                .any(|unit| *unit < 32 || matches!(*unit, 34 | 42 | 47 | 58 | 60 | 62 | 63 | 124))
        {
            return false;
        }
        // Reject Win32 device aliases, including names with an extension.
        // This is a conservative filter, not identity canonicalization. Preserve UTF-16 for paths.
        let name = String::from_utf16_lossy(component).to_ascii_uppercase();
        let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
        if matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
            return false;
        }
        for prefix in ["COM", "LPT"] {
            if let Some(suffix) = stem.strip_prefix(prefix)
                && matches!(
                    suffix,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            {
                return false;
            }
        }
        true
    }

    pub(crate) fn qualified_prefixes(path: &Path) -> Result<(u16, Vec<PathBuf>), DataPathError> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        // Only direct DOS disk paths and their exact canonical verbatim disk form.
        // Network, other device/extended namespaces, relative, ADS and traversal fail closed.
        let offset = if wide.starts_with(&[92, 92, 63, 92]) {
            4
        } else {
            0
        };
        let root_len = offset + 3;
        if wide.len() < root_len
            || wide.len() > 32767
            || wide[offset + 1..root_len] != [58, 92]
            || !matches!(wide[offset], 65..=90 | 97..=122)
        {
            return Err(DataPathError::UnsafePath);
        }
        // Bound cumulative prefix copies before building any of them (including
        // pure preflight calls). A 32K UTF-16 input of tiny path components
        // would otherwise cause quadratic allocation.
        if wide.len() > root_len && wide[root_len..].split(|unit| *unit == 92).count() > 127 {
            return Err(DataPathError::UnsafePath);
        }
        let mut current = PathBuf::from(OsString::from_wide(&wide[..root_len]));
        let mut paths = vec![current.clone()];
        if wide.len() > root_len {
            for part in wide[root_len..].split(|unit| *unit == 92) {
                if !proper_component(part) {
                    return Err(DataPathError::UnsafePath);
                }
                current.push(OsString::from_wide(part));
                paths.push(current.clone());
            }
        }
        Ok((wide[offset], paths))
    }

    pub(crate) fn validate_drive(letter: u16) -> Result<(), DataPathError> {
        direct_volume_mapping(letter).map(|_| ())
    }

    /// Local drive-letter device metadata only. Never opens a path/volume or
    /// enumerates drives. Reject per-logon SUBST/network/device aliases before
    /// asking for the fixed drive type. Mapping is an observation, not stable authority.
    pub(crate) fn direct_volume_mapping(letter: u16) -> Result<String, DataPathError> {
        if !matches!(letter,65..=90|97..=122) {
            return Err(DataPathError::UnsafePath);
        }
        let root = [letter, 58, 92, 0];
        let name = [letter, 58, 0];
        let mut target = [0u16; 1024];
        // SAFETY: literal bounded drive label and initialized output buffer.
        let count = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut target)) };
        if count == 0 {
            return Err(DataPathError::Io {
                win32: std::io::Error::last_os_error().raw_os_error(),
            });
        }
        if count as usize > target.len() {
            return Err(DataPathError::UnsafePath);
        }
        let end = target[..count as usize]
            .iter()
            .position(|unit| *unit == 0)
            .ok_or(DataPathError::UnsafePath)?;
        let name = String::from_utf16(&target[..end])
            .map_err(|_| DataPathError::UnsafePath)?
            .to_ascii_lowercase();
        let direct = name
            .strip_prefix(r"\device\harddiskvolume")
            .is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
            });
        if !direct {
            return Err(DataPathError::UnsafePath);
        }
        // SAFETY: exact NUL-terminated drive root, already known direct local
        // device mapping (never a network/substituted path).
        if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } != DRIVE_FIXED {
            return Err(DataPathError::UnsafePath);
        }
        Ok(name)
    }

    fn native_error(operation: &'static str, error: windows::core::Error) -> DataPathError {
        DataPathError::Native {
            operation,
            hresult: error.code().0,
        }
    }

    pub(crate) fn inspect_details(
        file: &File,
        directory: bool,
    ) -> Result<(FILE_ID_INFO, FILE_STANDARD_INFO), DataPathError> {
        inspect_metadata_details(file, directory, false)
    }

    /// Candidate metadata only. The caller must never treat an observed hard
    /// link as an exclusive deletion target. Existing storage/physical guards
    /// use inspect_details and continue to reject every multi-link file.
    pub(crate) fn inspect_candidate_details(
        file: &File,
        directory: bool,
    ) -> Result<(FILE_ID_INFO, FILE_STANDARD_INFO), DataPathError> {
        inspect_metadata_details(file, directory, true)
    }

    fn inspect_metadata_details(
        file: &File,
        directory: bool,
        allow_links: bool,
    ) -> Result<(FILE_ID_INFO, FILE_STANDARD_INFO), DataPathError> {
        let handle = HANDLE(file.as_raw_handle());
        let mut attributes = BY_HANDLE_FILE_INFORMATION::default();
        let mut standard = FILE_STANDARD_INFO::default();
        let mut identity = FILE_ID_INFO::default();

        // SAFETY: live borrowed file handle and correctly sized initialized output records.
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
            return Err(DataPathError::UnsafePath);
        }
        unsafe { GetFileInformationByHandle(handle, &mut attributes) }
            .map_err(|error| native_error("GetFileInformationByHandle", error))?;
        unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileStandardInfo,
                (&mut standard as *mut FILE_STANDARD_INFO).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        }
        .map_err(|error| native_error("GetFileInformationByHandleEx(FileStandardInfo)", error))?;
        unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&mut identity as *mut FILE_ID_INFO).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        }
        .map_err(|error| native_error("GetFileInformationByHandleEx(FileIdInfo)", error))?;

        let is_directory = attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
        if attributes.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
            || directory != is_directory
            || directory != standard.Directory
            || standard.DeletePending
            || identity.FileId.Identifier == [0; 16]
            || (!directory
                && (attributes.nNumberOfLinks != standard.NumberOfLinks
                    || standard.NumberOfLinks == 0
                    || (!allow_links && standard.NumberOfLinks != 1)))
        {
            return Err(DataPathError::UnsafePath);
        }
        Ok((identity, standard))
    }

    fn inspect(file: &File, directory: bool) -> Result<FILE_ID_INFO, DataPathError> {
        inspect_details(file, directory).map(|(identity, _)| identity)
    }

    /// Retained crate-private metadata chain. Never expose handles through the
    /// public physical-review API. Storage retains its original read mode.
    pub(crate) struct HeldPath {
        pub path: PathBuf,
        pub file: File,
        pub identity: FILE_ID_INFO,
        pub standard: FILE_STANDARD_INFO,
    }

    pub(super) fn guard(path: &Path, directory: bool) -> Result<File, DataPathError> {
        let mut held = open_chain(path, directory, true, false)?;
        held.pop()
            .map(|entry| entry.file)
            .ok_or(DataPathError::UnsafePath)
    }

    pub(crate) fn guard_metadata_chain(
        path: &Path,
        directory: bool,
        read_acl: bool,
    ) -> Result<Vec<HeldPath>, DataPathError> {
        open_chain(path, directory, false, read_acl)
    }

    fn open_chain(
        path: &Path,
        directory: bool,
        read_content: bool,
        read_acl: bool,
    ) -> Result<Vec<HeldPath>, DataPathError> {
        let (letter, prefixes) = qualified_prefixes(path)?;
        if (!directory && prefixes.len() < 2) || (!read_content && prefixes.len() > 128) {
            return Err(DataPathError::UnsafePath);
        }
        validate_drive(letter)?;
        let mut held = Vec::with_capacity(prefixes.len());
        let mut volume = None;
        for (index, prefix) in prefixes.iter().enumerate() {
            let is_directory = directory || index + 1 < prefixes.len();
            let mut options = OpenOptions::new();
            options
                .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
                .custom_flags(
                    FILE_FLAG_OPEN_REPARSE_POINT.0
                        | if is_directory {
                            FILE_FLAG_BACKUP_SEMANTICS.0
                        } else {
                            0
                        },
                );
            if !is_directory && read_content {
                options.read(true);
            } else {
                options.access_mode(
                    FILE_READ_ATTRIBUTES.0 | if read_acl { READ_CONTROL.0 } else { 0 },
                );
            }
            // No create, truncate, write, or DELETE sharing. Parents are held while
            // opening each child, so a detected junction is never traversed intentionally.
            let file = options.open(prefix).map_err(|error| DataPathError::Io {
                win32: error.raw_os_error(),
            })?;
            let (identity, standard) = inspect_details(&file, is_directory)?;
            if volume.is_some_and(|expected| identity.VolumeSerialNumber != expected) {
                return Err(DataPathError::UnsafePath);
            }
            volume = Some(identity.VolumeSerialNumber);
            held.push(HeldPath {
                path: prefix.clone(),
                file,
                identity,
                standard,
            });
        }
        Ok(held)
    }

    fn staging_basename(name: &str) -> bool {
        let Some(id) = name.strip_prefix("state.sqlite3.init-") else {
            return false;
        };
        id.len() == 36
            && id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
                }
            })
            && id != "00000000-0000-0000-0000-000000000000"
    }

    fn validate_publish_paths<'a>(
        staging: &'a Path,
        destination: &Path,
    ) -> Result<&'a Path, DataPathError> {
        qualified_prefixes(staging)?;
        qualified_prefixes(destination)?;
        let parent = staging.parent().ok_or(DataPathError::UnsafePath)?;
        if destination.parent() != Some(parent)
            || destination.file_name().and_then(|name| name.to_str()) != Some("state.sqlite3")
            || !staging
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(staging_basename)
        {
            return Err(DataPathError::UnsafePath);
        }
        Ok(parent)
    }

    fn verbatim_nul(path: &Path) -> Vec<u16> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if !wide.starts_with(&[92, 92, 63, 92]) {
            let mut prefixed = vec![92, 92, 63, 92];
            prefixed.extend(wide);
            wide = prefixed;
        }
        wide.push(0);
        wide
    }

    pub(super) fn publish(staging: &Path, destination: &Path) -> Result<(), DataPathError> {
        let parent = validate_publish_paths(staging, destination)?;
        let _parent = guard(parent, true)?;
        let source = guard(staging, false)?;
        let expected = inspect(&source, false)?;
        match std::fs::symlink_metadata(destination) {
            Ok(_) => return Err(DataPathError::UnsafePath),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(DataPathError::Io {
                    win32: error.raw_os_error(),
                });
            }
        }
        let source_wide = verbatim_nul(staging);
        let destination_wide = verbatim_nul(destination);
        // Release the source's no-delete-sharing handle for the narrowly scoped
        // rename; parent guards remain held. Same-SID races remain a limitation.
        drop(source);
        // SAFETY: validated same-parent fixed RustyClear names, NUL-terminated
        // UTF-16 buffers live throughout the call. MoveFileW fails if destination
        // exists. No replace, copy fallback, arbitrary filenames, or shell calls.
        unsafe {
            MoveFileW(
                PCWSTR(source_wide.as_ptr()),
                PCWSTR(destination_wide.as_ptr()),
            )
        }
        .map_err(|error| native_error("MoveFileW", error))?;
        let published = guard(destination, false)?;
        let actual = inspect(&published, false)?;
        if expected.VolumeSerialNumber != actual.VolumeSerialNumber
            || expected.FileId != actual.FileId
        {
            return Err(DataPathError::UnsafePath);
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn publish_accepts_only_fixed_same_parent_bootstrap_names() {
            let destination = Path::new(r"C:\Synthetic\state.sqlite3");
            let staging =
                Path::new(r"C:\Synthetic\state.sqlite3.init-01234567-89ab-cdef-0123-456789abcdef");
            assert!(validate_publish_paths(staging, destination).is_ok());
            for wrong in [
                r"C:\Other\state.sqlite3",
                r"C:\Synthetic\other.sqlite3",
                r"C:\Synthetic\state.sqlite3:stream",
            ] {
                assert!(validate_publish_paths(staging, Path::new(wrong)).is_err());
            }
            assert!(!staging_basename(
                "state.sqlite3.init-00000000-0000-0000-0000-000000000000"
            ));
        }

        #[test]
        fn reject_unsafe_path_forms_without_touching_filesystem() {
            for path in [
                r"C:relative",
                r"C:\test\..\data",
                r"C:\test\file:ads",
                r"C:\test\NUL.db",
                r"C:\test\name.",
                r"\\server\share\app",
                r"\\?\GLOBALROOT\Device\HarddiskVolume1\app",
                r"\\?\UNC\server\share\app",
            ] {
                assert!(qualified_prefixes(Path::new(path)).is_err(), "{path}");
            }
            assert!(qualified_prefixes(Path::new(r"C:\Users\Synthetic\Database")).is_ok());
            assert!(qualified_prefixes(Path::new(r"\\?\C:\Users\Synthetic\Database")).is_ok());
        }
        #[test]
        fn prefix_depth_is_bounded_before_cumulative_allocation() {
            let too_deep = format!(
                "C:\\{}",
                std::iter::repeat_n("x", 128).collect::<Vec<_>>().join("\\")
            );
            assert!(qualified_prefixes(Path::new(&too_deep)).is_err());
            let bounded = format!(
                "C:\\{}",
                std::iter::repeat_n("x", 127).collect::<Vec<_>>().join("\\")
            );
            assert_eq!(
                qualified_prefixes(Path::new(&bounded)).map(|(_, paths)| paths.len()),
                Ok(128)
            );
        }
    }
}
