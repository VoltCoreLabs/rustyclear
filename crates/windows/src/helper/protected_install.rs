//! Explicit read-only verification of the sole protected installed helper.
//! No generic executable/path API or launch method exists here.
use super::{
    HelperError as E, ProtectedHelperReadiness, ProtectedInstallationStatus as Install,
    ProtectedLaunchStatus, ProtectedReleaseStatus as Release, native_error, release_identity,
    token,
};
use crate::{
    DataPathError,
    data_path::program_files_x64_unverified,
    metadata::{
        EmbeddedSignature, FileStamp, MetadataError, inspect_executable_header,
        verify_held_executable_signature,
    },
    security::{FileSecurityError, acl::check_protected_install, physical::canonical_matches},
    storage_guard::native::{HeldPath, guard_metadata_chain, inspect_details},
};
use rustyclear_domain::{Architecture, FileIdentity, SignatureStatus, WindowsText};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
    sync::atomic::{AtomicBool, Ordering},
};
use windows::{
    Win32::{
        Foundation::HANDLE,
        Globalization::{CSTR_EQUAL, CompareStringOrdinal},
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
            FILE_SHARE_READ, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFileInformationByHandle,
            GetFinalPathNameByHandleW, VOLUME_NAME_NT,
        },
        System::Threading::{GetCurrentProcess, PROCESS_NAME_NATIVE, QueryFullProcessImageNameW},
    },
    core::PWSTR,
};

const MAX_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_NATIVE_PATH: usize = 32768;
const PRODUCT_FOLDER: &str = "RustyClear";
const HELPER_BASENAME: &str = "rustyclear-helper.exe";

enum Failure {
    Installation(Install),
    Fatal(E),
}
impl From<E> for Failure {
    fn from(error: E) -> Self {
        Self::Fatal(error)
    }
}
impl From<DataPathError> for Failure {
    fn from(error: DataPathError) -> Self {
        match error {
            DataPathError::Io { win32: Some(2 | 3) } => Self::Installation(Install::Missing),
            DataPathError::Io { .. }
            | DataPathError::UnsafePath
            | DataPathError::InvalidResponse => Self::Installation(Install::UnsafePath),
            DataPathError::Native { operation, hresult } => {
                Self::Fatal(E::Native { operation, hresult })
            }
            DataPathError::UnsupportedPlatform => Self::Fatal(E::Unsupported),
        }
    }
}
impl From<FileSecurityError> for Failure {
    fn from(error: FileSecurityError) -> Self {
        match error {
            FileSecurityError::UnsafeAcl | FileSecurityError::OwnerMismatch => {
                Self::Installation(Install::UnsafeAcl)
            }
            FileSecurityError::Native { operation, hresult } => {
                Self::Fatal(E::Native { operation, hresult })
            }
            _ => Self::Installation(Install::UnsafePath),
        }
    }
}
impl From<MetadataError> for Failure {
    fn from(error: MetadataError) -> Self {
        match error {
            MetadataError::Native { operation, hresult } => {
                Self::Fatal(E::Native { operation, hresult })
            }
            MetadataError::Io { .. } => Self::Installation(Install::UnsafePath),
            _ => Self::Installation(Install::InvalidImage),
        }
    }
}
fn cancellation(cancel: &AtomicBool) -> Result<(), E> {
    if cancel.load(Ordering::Acquire) {
        Err(E::Cancelled)
    } else {
        Ok(())
    }
}
fn same_identity(a: &HeldPath, b: &HeldPath) -> bool {
    a.identity.VolumeSerialNumber == b.identity.VolumeSerialNumber
        && a.identity.FileId.Identifier == b.identity.FileId.Identifier
}
fn stamp(entry: &HeldPath, directory: bool) -> Result<FileStamp, Failure> {
    let (identity, standard) = inspect_details(&entry.file, directory)?;
    if identity.VolumeSerialNumber != entry.identity.VolumeSerialNumber
        || identity.FileId.Identifier != entry.identity.FileId.Identifier
    {
        return Err(Failure::Installation(Install::UnsafePath));
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: retained read-only file handle and writable initialized metadata output.
    unsafe { GetFileInformationByHandle(HANDLE(entry.file.as_raw_handle()), &mut info) }
        .map_err(|error| native_error("GetFileInformationByHandle(helper image)", error))?;
    Ok(FileStamp {
        identity: FileIdentity {
            volume_serial: identity.VolumeSerialNumber,
            file_id: identity.FileId.Identifier,
        },
        logical_size: u64::try_from(standard.EndOfFile)
            .map_err(|_| Failure::Installation(Install::InvalidImage))?,
        last_write: (u64::from(info.ftLastWriteTime.dwHighDateTime) << 32)
            | u64::from(info.ftLastWriteTime.dwLowDateTime),
    })
}
pub(super) struct ProtectedImage {
    ancestors: Vec<HeldPath>,
    data: HeldPath,
    snapshot: FileStamp,
    embedded: EmbeddedSignature,
}
impl ProtectedImage {
    fn open(cancel: &AtomicBool) -> Result<Self, Failure> {
        cancellation(cancel)?;
        let root = program_files_x64_unverified()?;
        let path = root.join(PRODUCT_FOLDER).join(HELPER_BASENAME);
        // Metadata chain validates fixed direct local volume, every path component,
        // no reparse point, exact same volume, ordinary file and one link.
        let chain = guard_metadata_chain(&path, false, true)?;
        for entry in &chain {
            cancellation(cancel)?;
            canonical_matches(entry)?;
            check_protected_install(HANDLE(entry.file.as_raw_handle()))?;
        }
        let leaf = chain
            .last()
            .ok_or(Failure::Installation(Install::UnsafePath))?;
        let snapshot = stamp(leaf, false)?;
        if !(64..=MAX_IMAGE_BYTES).contains(&snapshot.logical_size) {
            return Err(Failure::Installation(Install::InvalidImage));
        }
        // Additional retained data handle denies both write and delete sharing.
        // No contents were read before every held component passed ACL policy.
        let mut options = OpenOptions::new();
        options
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0);
        let file = options.open(&path).map_err(|error| DataPathError::Io {
            win32: error.raw_os_error(),
        })?;
        let (identity, standard) = inspect_details(&file, false)?;
        let mut data = HeldPath {
            path,
            file,
            identity,
            standard,
        };
        if !same_identity(leaf, &data) || stamp(&data, false)? != snapshot {
            return Err(Failure::Installation(Install::UnsafePath));
        }
        canonical_matches(&data)?;
        check_protected_install(HANDLE(data.file.as_raw_handle()))?;
        cancellation(cancel)?;
        let (architecture, embedded) =
            inspect_executable_header(&mut data.file, snapshot.logical_size)?;
        if architecture != Architecture::X64 {
            return Err(Failure::Installation(Install::InvalidImage));
        }
        let image = Self {
            ancestors: chain,
            data,
            snapshot,
            embedded,
        };
        image.recheck(cancel)?;
        Ok(image)
    }
    fn recheck(&self, cancel: &AtomicBool) -> Result<(), Failure> {
        for (index, entry) in self.ancestors.iter().enumerate() {
            cancellation(cancel)?;
            let directory = index + 1 < self.ancestors.len();
            // Reinspect the retained metadata handles, not new paths.
            let (identity, _) = inspect_details(&entry.file, directory)?;
            if identity.VolumeSerialNumber != entry.identity.VolumeSerialNumber
                || identity.FileId.Identifier != entry.identity.FileId.Identifier
            {
                return Err(Failure::Installation(Install::UnsafePath));
            }
            canonical_matches(entry)?;
            check_protected_install(HANDLE(entry.file.as_raw_handle()))?;
        }
        canonical_matches(&self.data)?;
        check_protected_install(HANDLE(self.data.file.as_raw_handle()))?;
        if stamp(&self.data, false)? != self.snapshot {
            return Err(Failure::Installation(Install::UnsafePath));
        }
        cancellation(cancel)?;
        Ok(())
    }
    fn digest(&mut self, cancel: &AtomicBool) -> Result<[u8; 32], Failure> {
        self.recheck(cancel)?;
        self.data
            .file
            .seek(SeekFrom::Start(0))
            .map_err(|_| Failure::Installation(Install::UnsafePath))?;
        let mut remaining = self.snapshot.logical_size;
        let mut hash = Sha256::new();
        let mut bytes = [0u8; 64 * 1024];
        while remaining != 0 {
            cancellation(cancel)?;
            let count = remaining.min(bytes.len() as u64) as usize;
            self.data
                .file
                .read_exact(&mut bytes[..count])
                .map_err(|_| Failure::Installation(Install::UnsafePath))?;
            hash.update(&bytes[..count]);
            remaining -= count as u64;
        }
        if self
            .data
            .file
            .read(&mut bytes[..1])
            .map_err(|_| Failure::Installation(Install::UnsafePath))?
            != 0
        {
            return Err(Failure::Installation(Install::UnsafePath));
        }
        self.recheck(cancel)?;
        Ok(hash.finalize().into())
    }
    fn offline_signature(&self, cancel: &AtomicBool) -> Result<bool, Failure> {
        self.recheck(cancel)?;
        let path = WindowsText::new(self.data.path.as_os_str().encode_wide().collect())
            .map_err(|_| Failure::Installation(Install::UnsafePath))?;
        let status = verify_held_executable_signature(&self.data.file, &path, self.embedded);
        self.recheck(cancel)?;
        Ok(status == SignatureStatus::Verified)
    }
    fn native_image_name(&self) -> Result<Vec<u16>, E> {
        let mut wide = vec![0u16; MAX_NATIVE_PATH];
        // SAFETY: actual retained read-only file handle, initialized bounded native path buffer.
        let count = unsafe {
            GetFinalPathNameByHandleW(
                HANDLE(self.data.file.as_raw_handle()),
                &mut wide,
                GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_NT.0),
            )
        } as usize;
        if count == 0 || count >= wide.len() || wide[count] != 0 || wide[..count].contains(&0) {
            return Err(E::ScopeMismatch);
        }
        wide.truncate(count);
        Ok(wide)
    }
    fn verifies_process_image(&self, process: HANDLE) -> Result<(), E> {
        let expected = self.native_image_name()?;
        let mut actual = vec![0u16; MAX_NATIVE_PATH];
        let mut count = actual.len() as u32;
        // SAFETY: live own/actual transport-peer process handle with query-only access;
        // ask for native name (not a logon-specific DOS drive alias).
        unsafe {
            QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_NATIVE,
                PWSTR(actual.as_mut_ptr()),
                &mut count,
            )
        }
        .map_err(|error| native_error("QueryFullProcessImageNameW(helper)", error))?;
        let count = count as usize;
        if count == 0
            || count >= actual.len()
            || actual[count] != 0
            || actual[..count].contains(&0)
            || count != expected.len()
        {
            return Err(E::ScopeMismatch);
        }
        // SAFETY: bounded valid UTF-16 slices, ordinal Windows name comparison.
        if unsafe { CompareStringOrdinal(&actual[..count], &expected, true) } != CSTR_EQUAL {
            return Err(E::ScopeMismatch);
        }
        Ok(())
    }
}
fn failure_for_transport(failure: Failure) -> E {
    match failure {
        Failure::Fatal(error) => error,
        Failure::Installation(_) => E::ScopeMismatch,
    }
}

/// Private launch prerequisite: exactly the approved pinned signed artifact,
/// retained across the eventual exchange. No caller path/pin or launch method.
/// Qualification gates remain unavailable in this source revision.
pub(super) fn prepare_pinned_release(cancel: &AtomicBool) -> Result<ProtectedImage, E> {
    let expected = release_identity::APPROVED_HELPER_SHA256.ok_or(E::SigningIdentityUnavailable)?;
    release_identity::require_high_qualification()?;
    token::current_identity()?;
    let mut image = ProtectedImage::open(cancel).map_err(failure_for_transport)?;
    if image.digest(cancel).map_err(failure_for_transport)? != expected
        || !image
            .offline_signature(cancel)
            .map_err(failure_for_transport)?
    {
        return Err(E::SigningIdentityUnavailable);
    }
    Ok(image)
}

impl ProtectedImage {
    /// Corroborate the actual retained child against our approved *held* file
    /// and native device path, rather than accepting a claimed PID/DOS path.
    pub(super) fn verify_launched(&self, process: HANDLE, cancel: &AtomicBool) -> Result<(), E> {
        self.recheck(cancel).map_err(failure_for_transport)?;
        self.verifies_process_image(process)?;
        self.recheck(cancel).map_err(failure_for_transport)
    }
}

fn release_unchecked() -> Release {
    if release_identity::APPROVED_HELPER_SHA256.is_none() {
        Release::SigningIdentityUnavailable
    } else {
        Release::NotChecked
    }
}
fn readiness(installation: Install, release: Release) -> ProtectedHelperReadiness {
    ProtectedHelperReadiness {
        installation,
        release,
        launch: ProtectedLaunchStatus::LaunchQualificationUnavailable,
    }
}
pub(super) fn check(cancel: &AtomicBool) -> Result<ProtectedHelperReadiness, E> {
    cancellation(cancel)?;
    // Ordinary current medium x64 process only; no impersonation.
    token::current_identity()?;
    let verify = || -> Result<Release, Failure> {
        let mut image = ProtectedImage::open(cancel)?;
        let Some(expected) = release_identity::APPROVED_HELPER_SHA256 else {
            return Ok(Release::SigningIdentityUnavailable);
        };
        if image.digest(cancel)? != expected {
            return Ok(Release::ArtifactMismatch);
        }
        if !image.offline_signature(cancel)? {
            return Ok(Release::SignatureUnverified);
        }
        Ok(Release::OfflineReleaseVerified)
    };
    match verify() {
        Ok(release) => Ok(readiness(Install::PhysicalChecksPassed, release)),
        Err(Failure::Installation(status)) => Ok(readiness(status, release_unchecked())),
        Err(Failure::Fatal(error)) => Err(error),
    }
}
/// Independently check the high endpoint's own fixed protected signed image.
/// The trusted desktop must also retain and pin the release artifact before a
/// future launch. This alone is never authorization and never starts a process.
pub(super) fn verify_current_high_image(cancel: &AtomicBool) -> Result<(), E> {
    let verify = || -> Result<(), Failure> {
        let image = ProtectedImage::open(cancel)?;
        if !image.offline_signature(cancel)? {
            return Err(Failure::Fatal(E::SigningIdentityUnavailable));
        }
        // SAFETY: own current process pseudohandle, never closed.
        image.verifies_process_image(unsafe { GetCurrentProcess() })?;
        image.recheck(cancel)?;
        Ok(())
    };
    verify().map_err(failure_for_transport)
}
