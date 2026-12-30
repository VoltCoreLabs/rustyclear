//! Retained independently qualified image and fixed protected Windows cwd.
//! A same-name native child observation is not an atomic mapped-file hash.
use super::super::super::{
    relative::{self, Stamp},
    scope::wide,
};
use super::super::Budget;
use super::budget_error;
use crate::{
    data_path::review_folders,
    metadata::{EmbeddedSignature, inspect_executable_header},
    security::acl,
    storage_guard::native::HeldPath,
};
use rustyclear_domain::{Architecture, StandardPreparationStatus as E, UserSid};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Seek, SeekFrom},
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
};
use windows::{
    Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{
            FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
            VOLUME_NAME_NT,
        },
        System::Threading::{PROCESS_NAME_NATIVE, QueryFullProcessImageNameW},
    },
    core::PWSTR,
};

const MAX_IMAGE: u64 = 64 * 1024 * 1024;
const MAX_NATIVE: usize = 32768;

fn check(budget: &Budget<'_>) -> Result<(), E> {
    if budget.active() {
        Ok(())
    } else {
        Err(budget_error(budget))
    }
}

pub(super) struct WorkingDirectory {
    path: PathBuf,
    held: Vec<HeldPath>,
}
impl WorkingDirectory {
    pub(super) fn open(budget: &Budget<'_>) -> Result<Self, E> {
        check(budget)?;
        let folders = review_folders().map_err(|_| E::Unavailable)?;
        let path = folders.protected.first().ok_or(E::Unavailable)?.clone();
        if wide(&path).len() > 259 {
            return Err(E::Unavailable);
        }
        let held = relative::chain_exact(&path, false, || budget.active()).ok_or(E::Unavailable)?;
        let cwd = Self { path, held };
        cwd.current(budget)?;
        Ok(cwd)
    }
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
    pub(super) fn trust_module(&self, budget: &Budget<'_>) -> Result<relative::TrustModule, E> {
        self.current(budget)?;
        relative::TrustModule::open(self.held.last().ok_or(E::Unavailable)?, || budget.active())
            .ok_or(E::SignatureUnavailable)
    }
    pub(super) fn current(&self, budget: &Budget<'_>) -> Result<(), E> {
        check(budget)?;
        for item in &self.held {
            check(budget)?;
            if relative::recheck(item, true).is_none()
                || acl::check_protected_install(HANDLE(item.file.as_raw_handle())).is_err()
            {
                return Err(E::Unavailable);
            }
        }
        check(budget)?;
        let folders = review_folders().map_err(|_| E::Unavailable)?;
        if folders.protected.first() != Some(&self.path) {
            return Err(E::Changed);
        }
        check(budget)
    }
}

pub(super) struct Image {
    data: HeldPath,
    stamp: Stamp,
    owner: UserSid,
    digest: [u8; 32],
    embedded: EmbeddedSignature,
}
impl Image {
    /// Data already came from the exact selected/fixture relative held
    /// handle, FILE_SHARE_READ only. No path open occurs in this constructor.
    pub(super) fn new(mut data: HeldPath, owner: &UserSid, budget: &Budget<'_>) -> Result<Self, E> {
        check(budget)?;
        let stamp = relative::recheck(&data, false).ok_or(E::Changed)?;
        if !(64..=MAX_IMAGE).contains(&stamp.logical)
            || stamp.links != 1
            || stamp.attributes & 4 != 0
            || acl::selected_candidate_owner(HANDLE(data.file.as_raw_handle()), Some(owner))
                .as_ref()
                != Ok(owner)
        {
            return Err(E::Changed);
        }
        check(budget)?;
        let (architecture, embedded) =
            inspect_executable_header(&mut data.file, stamp.logical).map_err(|_| E::Ineligible)?;
        if architecture != Architecture::X64 {
            return Err(E::Ineligible);
        }
        let mut image = Self {
            data,
            stamp,
            owner: owner.clone(),
            digest: [0; 32],
            embedded,
        };
        image.digest = image.hash(budget)?;
        Ok(image)
    }
    pub(super) fn path(&self) -> &Path {
        &self.data.path
    }
    pub(super) fn file(&self) -> &std::fs::File {
        &self.data.file
    }
    pub(super) fn embedded(&self) -> EmbeddedSignature {
        self.embedded
    }
    #[cfg(test)]
    pub(super) fn fixture_digest(&self) -> [u8; 32] {
        self.digest
    }
    pub(super) fn current(&self, budget: &Budget<'_>) -> Result<(), E> {
        check(budget)?;
        if relative::recheck(&self.data, false) != Some(self.stamp)
            || acl::selected_candidate_owner(
                HANDLE(self.data.file.as_raw_handle()),
                Some(&self.owner),
            )
            .as_ref()
                != Ok(&self.owner)
            || relative::recheck(&self.data, false) != Some(self.stamp)
        {
            return Err(E::Changed);
        }
        check(budget)
    }
    fn hash(&mut self, budget: &Budget<'_>) -> Result<[u8; 32], E> {
        self.current(budget)?;
        self.data
            .file
            .seek(SeekFrom::Start(0))
            .map_err(|_| E::Unavailable)?;
        let mut remaining = self.stamp.logical;
        let mut hash = Sha256::new();
        let mut bytes = [0u8; 64 * 1024];
        while remaining != 0 {
            check(budget)?;
            let count = remaining.min(bytes.len() as u64) as usize;
            if self
                .data
                .file
                .read(&mut bytes[..count])
                .map_err(|_| E::Unavailable)?
                != count
            {
                return Err(E::Unavailable);
            }
            hash.update(&bytes[..count]);
            remaining -= count as u64;
        }
        check(budget)?;
        if self
            .data
            .file
            .read(&mut bytes[..1])
            .map_err(|_| E::Unavailable)?
            != 0
        {
            return Err(E::Changed);
        }
        self.current(budget)?;
        Ok(hash.finalize().into())
    }
    pub(super) fn same_bytes(&mut self, budget: &Budget<'_>) -> Result<(), E> {
        if self.hash(budget)? != self.digest {
            return Err(E::Changed);
        }
        Ok(())
    }
    /// Native device pathname corroboration of actual returned process;
    /// QueryFullProcessImageName is NOT a mapped image FileID/hash proof.
    pub(super) fn corroborate(&self, process: HANDLE, budget: &Budget<'_>) -> Result<(), E> {
        self.current(budget)?;
        let mut expected = vec![0u16; MAX_NATIVE];
        // SAFETY: retained read-only held image, initialized bounded native path.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                HANDLE(self.data.file.as_raw_handle()),
                &mut expected,
                GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_NT.0),
            )
        } as usize;
        if len == 0 || len >= expected.len() || expected[len] != 0 || expected[..len].contains(&0) {
            return Err(E::Changed);
        }
        check(budget)?;
        let mut actual = vec![0u16; MAX_NATIVE];
        let mut count = actual.len() as u32;
        // SAFETY: exact newly returned owned process handle; query only.
        unsafe {
            QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_NATIVE,
                PWSTR(actual.as_mut_ptr()),
                &mut count,
            )
        }
        .map_err(|_| E::Unavailable)?;
        let count = count as usize;
        if count != len
            || count >= actual.len()
            || actual[count] != 0
            || actual[..count] != expected[..len]
        {
            return Err(E::Changed);
        }
        self.current(budget)
    }
}
