//! Exact selected own ARP locator/protection and physical prior file witness.
//! No uninstall/quiet/URL/other raw registry value, LIST, path search or alias.
use super::{Budget, Review as R, check, exact_canonical, owner_current, review_failure};
use crate::{
    discovery::{SelectedArp, open_selected_arp},
    evidence::{
        files::HeldTree,
        registry,
        relative::{self, Stamp, backup},
        scope::wide,
    },
    security::acl,
    storage_guard::native::{HeldPath, qualified_prefixes},
};
use rustyclear_domain::{
    EvidenceFileOrigin, FileIdentity, ObjectLocation, QuarantineFileCopyBinding, UserSid,
    WindowsText, quarantine_copy_path_safe,
};
use std::{
    ffi::OsString,
    os::windows::{ffi::OsStringExt, io::AsRawHandle},
    path::PathBuf,
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE,
        },
        System::Registry::{HKEY, REG_VALUE_TYPE, RegQueryValueExW},
    },
    core::{PCWSTR, w},
};

const MAX_VALUE: u32 = 64 * 1024;
const MAX_ATTEMPTS: u8 = 16;
const MAX_RESERVED: u64 = 4 * (3 * 4 + MAX_VALUE as u64);
#[derive(Default)]
struct Tally {
    samples: u8,
    attempts: u8,
    reserved: u64,
}
impl Tally {
    fn reserve(&mut self, n: u32) -> Result<(), R> {
        if self.attempts >= MAX_ATTEMPTS || self.reserved + u64::from(n) > MAX_RESERVED {
            return Err(R::Limit);
        }
        self.attempts += 1;
        self.reserved += u64::from(n);
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum Property {
    System,
    NoRemove,
    Installer,
    Location,
}
impl Property {
    fn name(self) -> PCWSTR {
        match self {
            Self::System => w!("SystemComponent"),
            Self::NoRemove => w!("NoRemove"),
            Self::Installer => w!("WindowsInstaller"),
            Self::Location => w!("InstallLocation"),
        }
    }
}
fn raw(
    key: HKEY,
    property: Property,
    tally: &mut Tally,
    budget: &Budget<'_>,
) -> Result<Option<Vec<u8>>, R> {
    check(budget)?;
    let mut kind = REG_VALUE_TYPE(u32::MAX);
    let mut size = 0;
    // SAFETY: exact selected held key and one fixed approved value, metadata
    // only first. No command, enumeration, expand or arbitrary value access.
    let code = unsafe {
        RegQueryValueExW(
            key,
            property.name(),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
    };
    check(budget)?;
    match code {
        ERROR_FILE_NOT_FOUND => return Ok(None),
        ERROR_ACCESS_DENIED => return Err(R::AccessDenied),
        ERROR_SUCCESS => {}
        _ => return Err(R::UnsafeOrUnavailable),
    }
    let valid = match property {
        Property::Location => {
            kind.0 == 1 && (2..=MAX_VALUE).contains(&size) && size.is_multiple_of(2)
        }
        _ => kind.0 == 4 && size == 4,
    };
    if !valid {
        return Err(R::UnsafeOrUnavailable);
    }
    let mut bytes = vec![0u8; size as usize];
    let mut actual_kind = REG_VALUE_TYPE(u32::MAX);
    let mut actual_size = size;
    check(budget)?;
    tally.reserve(size)?;
    // SAFETY: exact fixed value, initialized bounded buffer, no retry. Every
    // attempted payload reserves capacity even on failure/short reply.
    let code = unsafe {
        RegQueryValueExW(
            key,
            property.name(),
            None,
            Some(&mut actual_kind),
            Some(bytes.as_mut_ptr()),
            Some(&mut actual_size),
        )
    };
    check(budget)?;
    match code {
        ERROR_ACCESS_DENIED => return Err(R::AccessDenied),
        ERROR_FILE_NOT_FOUND | ERROR_MORE_DATA => return Err(R::Changed),
        ERROR_SUCCESS => {}
        _ => return Err(R::UnsafeOrUnavailable),
    }
    if actual_kind != kind || actual_size != size {
        return Err(R::Changed);
    }
    Ok(Some(bytes))
}
fn literal_locator(raw: &[u8]) -> Option<WindowsText> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut wide: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    if wide.last() == Some(&0) {
        wide.pop();
    }
    let text = WindowsText::new(wide).ok()?;
    quarantine_copy_path_safe(&text).then_some(text)
}
#[derive(PartialEq, Eq)]
struct SavedKey {
    stamp: registry::Stamp,
    flags: [bool; 3],
    locator: Vec<u8>,
}
fn key_current(
    selected: &SelectedArp,
    expected: registry::Stamp,
    budget: &Budget<'_>,
) -> Result<(), R> {
    check(budget)?;
    let key = selected.handle().ok_or(R::UnsafeOrUnavailable)?;
    if !selected.still_ordinary(budget.cancel, budget.end) {
        return Err(review_failure(budget.fail(super::Failure::Unsafe)));
    }
    check(budget)?;
    let actual = registry::stamp(key);
    check(budget)?;
    match actual {
        Some(stamp) if stamp == expected => Ok(()),
        Some(_) => Err(R::Changed),
        None => Err(R::UnsafeOrUnavailable),
    }
}
fn read_key(
    selected: &SelectedArp,
    root: &WindowsText,
    tally: &mut Tally,
    budget: &Budget<'_>,
) -> Result<SavedKey, R> {
    check(budget)?;
    if tally.samples >= 4 {
        return Err(R::Limit);
    }
    tally.samples += 1;
    let key = selected.handle().ok_or(R::UnsafeOrUnavailable)?;
    let stamp = registry::stamp(key).ok_or(R::UnsafeOrUnavailable)?;
    key_current(selected, stamp, budget)?;
    let mut flags = [false; 3];
    for (flag, property) in
        flags
            .iter_mut()
            .zip([Property::System, Property::NoRemove, Property::Installer])
    {
        // Missing and actual DWORD zero only. Unknown type/size/read or any
        // nonzero bit fails closed. Preserve Missing vs Zero across samples.
        match raw(key, property, tally, budget)? {
            None => {}
            Some(value) if value.as_slice() == [0, 0, 0, 0] => *flag = true,
            Some(_) => return Err(R::UnsafeOrUnavailable),
        }
    }
    let locator = raw(key, Property::Location, tally, budget)?.ok_or(R::Changed)?;
    if literal_locator(&locator).as_ref() != Some(root) {
        return Err(R::Changed);
    }
    key_current(selected, stamp, budget)?;
    Ok(SavedKey {
        stamp,
        flags,
        locator,
    })
}
fn open_key(binding: &QuarantineFileCopyBinding, budget: &Budget<'_>) -> Result<SelectedArp, R> {
    owner_current(&binding.owner, budget)?;
    let selected = open_selected_arp(
        &binding.scope.application.identity,
        budget.cancel,
        budget.end,
    )
    .map_err(|_| review_failure(budget.fail(super::Failure::Unsafe)))?;
    check(budget)?;
    Ok(selected)
}
fn path_ref(location: &ObjectLocation) -> Result<(&WindowsText, FileIdentity), R> {
    let ObjectLocation::File {
        path,
        identity: Some(identity),
        ..
    } = location
    else {
        return Err(R::UnsafeOrUnavailable);
    };
    Ok((path, *identity))
}
fn observed(
    item: &HeldPath,
    directory: bool,
    owner: Option<&UserSid>,
    budget: &Budget<'_>,
) -> Result<Stamp, R> {
    check(budget)?;
    let actual = relative::recheck(item, directory).ok_or(R::UnsafeOrUnavailable)?;
    exact_canonical(item, budget)?;
    if actual.links != 1 || owner.is_some() && !backup::ordinary(actual) {
        return Err(R::UnsafeOrUnavailable);
    }
    if let Some(owner) = owner {
        check(budget)?;
        let actual_owner =
            acl::selected_candidate_owner(HANDLE(item.file.as_raw_handle()), Some(owner));
        check(budget)?;
        if actual_owner.as_ref() != Ok(owner) {
            return Err(R::UnsafeOrUnavailable);
        }
    }
    if relative::recheck(item, directory) != Some(actual) {
        return Err(R::Changed);
    }
    check(budget)?;
    Ok(actual)
}
fn root_stamps(held: &HeldTree, owner: &UserSid, budget: &Budget<'_>) -> Result<Vec<Stamp>, R> {
    let profile = held.profile_identity().ok_or(R::UnsafeOrUnavailable)?;
    let index = held
        .root
        .iter()
        .position(|item| relative::id(item) == profile)
        .ok_or(R::UnsafeOrUnavailable)?;
    let mut stamps = Vec::with_capacity(held.root.len());
    for (i, item) in held.root.iter().enumerate() {
        stamps.push(observed(item, true, (i >= index).then_some(owner), budget)?);
    }
    Ok(stamps)
}
fn source_stamps(
    chain: &[HeldPath],
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<Vec<Stamp>, R> {
    let mut stamps = Vec::with_capacity(chain.len());
    for (i, item) in chain.iter().enumerate() {
        stamps.push(observed(item, i + 1 < chain.len(), Some(owner), budget)?);
    }
    Ok(stamps)
}
pub(super) struct SourceProof {
    selected: SelectedArp,
    key: SavedKey,
    tally: Tally,
    tree: HeldTree,
    chain: Vec<HeldPath>,
    root_stamps: Vec<Stamp>,
    file_stamps: Vec<Stamp>,
    profile_id: FileIdentity,
    drive: u16,
    mapping: String,
}
impl SourceProof {
    pub(super) fn open(
        binding: &QuarantineFileCopyBinding,
        budget: &Budget<'_>,
    ) -> Result<Self, R> {
        let (root_path, root_id) = path_ref(&binding.root.location)?;
        let (file_path, file_id) = path_ref(&binding.source.location)?;
        let selected = open_key(binding, budget)?;
        let mut tally = Tally::default();
        let key = read_key(&selected, root_path, &mut tally, budget)?;
        // Same proven F05 exact physical source classification used by F07,
        // Standard ordinary own nonredirected Local/Roaming only, no LIST.
        let tree = HeldTree::open_uninstall_preflight(
            &binding.scope,
            EvidenceFileOrigin::StandardInstallRoot,
            || budget.active(),
        )
        .ok_or_else(|| review_failure(budget.fail(super::Failure::Unsafe)))?;
        let root = tree.root.last().ok_or(R::UnsafeOrUnavailable)?;
        let profile_id = tree.profile_identity().ok_or(R::UnsafeOrUnavailable)?;
        check(budget)?;
        let (drive, mapping) = tree
            .tree
            .reference_mapping(&root.path)
            .ok_or(R::UnsafeOrUnavailable)?;
        check(budget)?;
        if wide(&root.path) != root_path.as_wide() || relative::id(root) != root_id {
            return Err(R::Changed);
        }
        let path = PathBuf::from(OsString::from_wide(file_path.as_wide()));
        qualified_prefixes(&path).map_err(|_| R::UnsafeOrUnavailable)?;
        let chain = relative::exact_reference_chain(
            root,
            &path,
            file_id,
            |path, name| !tree.tree.competing(path) && !tree.tree.excluded(name),
            || budget.active(),
        )
        .ok_or_else(|| review_failure(budget.fail(super::Failure::Unsafe)))?;
        let last = chain.last().ok_or(R::UnsafeOrUnavailable)?;
        if wide(&last.path) != file_path.as_wide() {
            return Err(R::Changed);
        }
        let root_stamps = root_stamps(&tree, &binding.owner, budget)?;
        let file_stamps = source_stamps(&chain, &binding.owner, budget)?;
        let file = file_stamps.last().ok_or(R::UnsafeOrUnavailable)?;
        if file.identity != file_id
            || Some(file.logical) != binding.source.snapshot.logical_bytes
            || Some(file.allocated) != binding.source.snapshot.allocated_bytes
            || file.last_write().is_none()
        {
            return Err(R::Changed);
        }
        key_current(&selected, key.stamp, budget)?;
        Ok(Self {
            selected,
            key,
            tally,
            tree,
            chain,
            root_stamps,
            file_stamps,
            profile_id,
            drive,
            mapping,
        })
    }
    pub(super) fn stamp(&self) -> Stamp {
        self.file_stamps[self.file_stamps.len() - 1]
    }
    /// Same held actual Profile, exact literal path and actual direct DOS
    /// device mapping, not a comparison of volume serials alone. Both sides
    /// separately reprove current retained chains and mappings.
    pub(super) fn profile_binding(&self) -> Result<(FileIdentity, &std::path::Path, u16, &str), R> {
        Ok((
            self.profile_id,
            self.tree
                .tree
                .profile
                .as_deref()
                .ok_or(R::UnsafeOrUnavailable)?,
            self.drive,
            &self.mapping,
        ))
    }
    pub(super) fn metadata_current(
        &self,
        binding: &QuarantineFileCopyBinding,
        budget: &Budget<'_>,
    ) -> Result<(), R> {
        owner_current(&binding.owner, budget)?;
        if !self
            .tree
            .uninstall_preflight_current(&binding.scope, || budget.active())
        {
            return Err(review_failure(budget.fail(super::Failure::Unsafe)));
        }
        if self.tree.profile_identity() != Some(self.profile_id)
            || root_stamps(&self.tree, &binding.owner, budget)? != self.root_stamps
            || source_stamps(&self.chain, &binding.owner, budget)? != self.file_stamps
        {
            return Err(R::Changed);
        }
        key_current(&self.selected, self.key.stamp, budget)?;
        owner_current(&binding.owner, budget)
    }
    /// A fresh exact same selected ARP key snapshot, not an alias. Original
    /// key's ordinary links/stamp still retained. Four total samples maximum.
    pub(super) fn current(
        &mut self,
        binding: &QuarantineFileCopyBinding,
        budget: &Budget<'_>,
    ) -> Result<(), R> {
        self.metadata_current(binding, budget)?;
        let (root_path, _) = path_ref(&binding.root.location)?;
        let fresh = open_key(binding, budget)?;
        if read_key(&fresh, root_path, &mut self.tally, budget)? != self.key {
            return Err(R::Changed);
        }
        self.metadata_current(binding, budget)
    }
    pub(super) fn data(
        &self,
        binding: &QuarantineFileCopyBinding,
        budget: &Budget<'_>,
    ) -> Result<HeldPath, R> {
        self.metadata_current(binding, budget)?;
        let target = self.chain.last().ok_or(R::UnsafeOrUnavailable)?;
        let parent = self
            .chain
            .get(self.chain.len().saturating_sub(2))
            .filter(|_| self.chain.len() >= 2)
            .or_else(|| self.tree.root.last())
            .ok_or(R::UnsafeOrUnavailable)?;
        let data = backup::source_data(parent, target, self.stamp(), &binding.owner, || {
            budget.active()
        })
        .ok_or_else(|| review_failure(budget.fail(super::Failure::Unsafe)))?;
        self.data_current(&data, binding, budget)?;
        Ok(data)
    }
    pub(super) fn data_current(
        &self,
        item: &HeldPath,
        binding: &QuarantineFileCopyBinding,
        budget: &Budget<'_>,
    ) -> Result<(), R> {
        self.metadata_current(binding, budget)?;
        if observed(item, false, Some(&binding.owner), budget)? != self.stamp() {
            return Err(R::Changed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_locator_literal_and_attempted_budget_are_strict() {
        let path = r"C:\Users\Fixture\AppData\Local\SyntheticProduct";
        let mut bytes: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let expected = WindowsText::new(path.encode_utf16().collect()).unwrap();
        assert_eq!(literal_locator(&bytes), Some(expected.clone()));
        bytes.extend([0, 0]);
        assert_eq!(literal_locator(&bytes), Some(expected));
        bytes.extend([0, 0]);
        assert!(literal_locator(&bytes).is_none());
        for invalid in [
            r"C:\%USERPROFILE%\Product",
            r"\\server\share\Product",
            r"C:\Fixture\..\Product",
            r"C:\Fixture\Product:stream",
        ] {
            let raw: Vec<u8> = invalid.encode_utf16().flat_map(u16::to_le_bytes).collect();
            assert!(literal_locator(&raw).is_none());
        }
        let mut tally = Tally::default();
        for _ in 0..4 {
            for size in [4, 4, 4, MAX_VALUE] {
                tally.reserve(size).unwrap();
            }
        }
        assert_eq!(tally.attempts, MAX_ATTEMPTS);
        assert_eq!(tally.reserved, MAX_RESERVED);
        assert_eq!(tally.reserve(0), Err(R::Limit));
    }
}
