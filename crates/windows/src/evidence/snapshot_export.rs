//! Explicit new-file writer for the closed redacted historical report only.
//! No existing destination or source content, filesystem enumeration, folder
//! creation, overwrite, deletion, rename, recovery, open-after-save or retry.
use super::relative::{
    self, Stamp,
    report_export::{CreateFailure, create_report},
};
use crate::{
    data_path::{
        SnapshotExportFolder, snapshot_export_folder_unverified, snapshot_export_profile_unverified,
    },
    helper::review_owner,
    security::acl,
    storage_guard::native::{HeldPath, direct_volume_mapping, qualified_prefixes},
};
use rustyclear_domain::{
    MAX_SNAPSHOT_EXPORT_BYTES, SnapshotExportDocument, SnapshotExportEncodingError,
    SnapshotExportFormat, SnapshotExportWriteResult as ResultPacket,
    SnapshotExportWriteStatus as S, UserSid, WindowsText, encode_snapshot_export_as,
    snapshot_export_destination_label, snapshot_literal_file_path_valid,
};
use std::{
    ffi::OsString,
    io::{Read, Seek, SeekFrom, Write},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
        VOLUME_NAME_DOS,
    },
};

const QA_PROFILE: &str = "RUSTYCLEAR_QA_PROFILE";
const LIMIT: Duration = Duration::from_secs(20);
const CHUNK: usize = 64 * 1024;
const MAX_PATH_UNITS: usize = 259;

struct Budget<'a> {
    cancel: &'a AtomicBool,
    end: Instant,
}
impl Budget<'_> {
    fn check(&self) -> Result<(), S> {
        if self.cancel.load(Ordering::Acquire) {
            Err(S::CancelledBeforeCreate)
        } else if Instant::now() >= self.end {
            Err(S::ExpiredBeforeCreate)
        } else {
            Ok(())
        }
    }
    fn active(&self) -> bool {
        self.check().is_ok()
    }
    fn fail(&self) -> S {
        self.check().err().unwrap_or(S::UnsafeOrUnavailable)
    }
}
fn packet(status: S, bytes_written: u32) -> ResultPacket {
    ResultPacket {
        status,
        bytes_written,
    }
}
fn owner_current(expected: &UserSid, budget: &Budget<'_>) -> Result<(), S> {
    budget.check()?;
    let actual = review_owner();
    budget.check()?;
    match actual {
        Ok(owner) if &owner == expected => Ok(()),
        Ok(_) => Err(S::OwnerChangedBeforeCreate),
        Err(_) => Err(S::UnsafeOrUnavailable),
    }
}
fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().collect()
}
fn exact_path(a: &Path, b: &Path) -> bool {
    a.as_os_str().encode_wide().eq(b.as_os_str().encode_wide())
}
fn literal(path: &Path) -> bool {
    let raw = wide(path);
    (4..=MAX_PATH_UNITS).contains(&raw.len())
        && matches!(raw[0], 65..=90 | 97..=122)
        && raw[1..3] == [58, 92]
        && WindowsText::new(raw).is_ok_and(|text| snapshot_literal_file_path_valid(&text))
}
fn strictly_below(root: &Path, child: &Path) -> bool {
    let raw = wide(child);
    raw.strip_prefix(wide(root).as_slice())
        .and_then(|rest| rest.strip_prefix(&[92]))
        .is_some_and(|rest| !rest.is_empty())
}
/// Exact actual normalized DOS spelling and retained physical metadata;
/// allow only the fixed OS-returned verbatim prefix, not path aliases/casefold.
fn canonical_exact(item: &HeldPath, budget: &Budget<'_>) -> Result<(), S> {
    budget.check()?;
    let mut output = [0u16; MAX_PATH_UNITS + 5];
    // SAFETY: live borrowed own/qualified metadata or newly created output
    // handle, bounded initialized UTF-16. No file contents or namespace search.
    let count = unsafe {
        GetFinalPathNameByHandleW(
            HANDLE(item.file.as_raw_handle()),
            &mut output,
            GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
        )
    } as usize;
    budget.check()?;
    if count == 0 || count >= output.len() || output[count] != 0 || output[..count].contains(&0) {
        return Err(S::UnsafeOrUnavailable);
    }
    let Some(actual) = output[..count].strip_prefix(&[92, 92, 63, 92]) else {
        return Err(S::UnsafeOrUnavailable);
    };
    if !actual
        .iter()
        .copied()
        .eq(item.path.as_os_str().encode_wide())
    {
        return Err(S::UnsafeOrUnavailable);
    }
    Ok(())
}
struct KnownRoot {
    profile: PathBuf,
    folder: PathBuf,
    kind: SnapshotExportFolder,
}
fn known_root(target: &Path, budget: &Budget<'_>) -> Result<KnownRoot, S> {
    // Only actual current Profile and one selected fixed KnownFolder metadata
    // query with DONT_VERIFY. Do not follow or probe redirected locations.
    budget.check()?;
    let profile = snapshot_export_profile_unverified().map_err(|_| budget.fail())?;
    budget.check()?;
    if !literal(&profile) {
        return Err(S::UnsafeOrUnavailable);
    }
    let documents = profile.join("Documents");
    let downloads = profile.join("Downloads");
    let (kind, expected) = if strictly_below(&documents, target) {
        (SnapshotExportFolder::Documents, documents)
    } else if strictly_below(&downloads, target) {
        (SnapshotExportFolder::Downloads, downloads)
    } else {
        return Err(S::UnsafeOrUnavailable);
    };
    let folder = snapshot_export_folder_unverified(kind).map_err(|_| budget.fail())?;
    budget.check()?;
    if !literal(&folder) || !exact_path(&folder, &expected) {
        return Err(S::UnsafeOrUnavailable);
    }
    Ok(KnownRoot {
        profile,
        folder,
        kind,
    })
}
struct Scope {
    target: PathBuf,
    known: KnownRoot,
    owner: UserSid,
    letter: u16,
    mapping: String,
    profile_index: usize,
    chain: Vec<HeldPath>,
}
impl Scope {
    fn open(
        target: &WindowsText,
        format: SnapshotExportFormat,
        expected: &UserSid,
        budget: &Budget<'_>,
    ) -> Result<Self, S> {
        owner_current(expected, budget)?;
        if snapshot_export_destination_label(target, format).is_none() {
            return Err(S::UnsafeOrUnavailable);
        }
        let target = PathBuf::from(OsString::from_wide(target.as_wide()));
        let known = known_root(&target, budget)?;
        let parent = target.parent().ok_or(S::UnsafeOrUnavailable)?;
        let (letter, prefixes) = qualified_prefixes(parent).map_err(|_| S::UnsafeOrUnavailable)?;
        let (_, profile_prefixes) =
            qualified_prefixes(&known.profile).map_err(|_| S::UnsafeOrUnavailable)?;
        let profile_index = profile_prefixes
            .len()
            .checked_sub(1)
            .ok_or(S::UnsafeOrUnavailable)?;
        if profile_index == 0
            || prefixes
                .get(profile_index)
                .is_none_or(|entry| !exact_path(entry, &known.profile))
            || prefixes
                .get(profile_index + 1)
                .is_none_or(|entry| !exact_path(entry, &known.folder))
        {
            return Err(S::UnsafeOrUnavailable);
        }
        budget.check()?;
        let mapping = direct_volume_mapping(letter).map_err(|_| budget.fail())?;
        budget.check()?;
        // Metadata/traverse only, no list rights and no selected file open.
        let chain = relative::chain_exact(parent, false, || budget.active())
            .ok_or_else(|| budget.fail())?;
        budget.check()?;
        if chain.len() != prefixes.len()
            || chain
                .iter()
                .zip(&prefixes)
                .any(|(held, expected)| !exact_path(&held.path, expected))
        {
            return Err(S::UnsafeOrUnavailable);
        }
        Ok(Self {
            target,
            known,
            owner: expected.clone(),
            letter,
            mapping,
            profile_index,
            chain,
        })
    }
    fn parent(&self) -> Result<&HeldPath, S> {
        self.chain.last().ok_or(S::UnsafeOrUnavailable)
    }
    /// All held outer physical ancestors are rechecked. At and below actual
    /// own Profile, enforce the existing strict current-owner mutation ACL
    /// policy. A new file legitimately changes parent directory metadata; only
    /// that last stamp may be resampled immediately after known creation.
    fn current(
        &self,
        before: Option<&[Stamp]>,
        after_create: bool,
        budget: &Budget<'_>,
    ) -> Result<Vec<Stamp>, S> {
        owner_current(&self.owner, budget)?;
        let current = known_root(&self.target, budget)?;
        if current.kind != self.known.kind
            || !exact_path(&current.profile, &self.known.profile)
            || !exact_path(&current.folder, &self.known.folder)
            || before.is_some_and(|stamps| stamps.len() != self.chain.len())
        {
            return Err(S::UnsafeOrUnavailable);
        }
        budget.check()?;
        let mapping = direct_volume_mapping(self.letter).map_err(|_| budget.fail())?;
        budget.check()?;
        if mapping != self.mapping {
            return Err(S::UnsafeOrUnavailable);
        }
        let parent_volume = relative::id(self.parent()?).volume_serial;
        let mut stamps = Vec::with_capacity(self.chain.len());
        for (index, item) in self.chain.iter().enumerate() {
            budget.check()?;
            let stamp = relative::recheck(item, true).ok_or_else(|| budget.fail())?;
            canonical_exact(item, budget)?;
            if stamp.identity.volume_serial != parent_volume || stamp.links != 1 {
                return Err(S::UnsafeOrUnavailable);
            }
            if index >= self.profile_index {
                if stamp.attributes & 4 != 0 {
                    return Err(S::UnsafeOrUnavailable);
                }
                budget.check()?;
                let actual = acl::selected_candidate_owner(
                    HANDLE(item.file.as_raw_handle()),
                    Some(&self.owner),
                );
                budget.check()?;
                if actual.as_ref() != Ok(&self.owner) {
                    return Err(S::UnsafeOrUnavailable);
                }
            }
            let rechecked = relative::recheck(item, true).ok_or_else(|| budget.fail())?;
            budget.check()?;
            if rechecked != stamp
                || before.is_some_and(|old| {
                    !(after_create && index + 1 == self.chain.len()) && old[index] != stamp
                })
            {
                return Err(S::UnsafeOrUnavailable);
            }
            stamps.push(stamp);
        }
        owner_current(&self.owner, budget)?;
        Ok(stamps)
    }
}

/// The exact newly created object, not any preexisting file, must remain
/// ordinary one-link, same held physical identity and actual protected
/// confidential owner DACL. Requested sharing/metadata checks are not a claim
/// against all filesystem filters, privileged or same-user races.
fn output_stamp(
    item: &HeldPath,
    owner: &UserSid,
    length: u64,
    budget: &Budget<'_>,
) -> Result<Stamp, S> {
    budget.check()?;
    let before = relative::recheck(item, false).ok_or_else(|| budget.fail())?;
    canonical_exact(item, budget)?;
    if before.logical != length || before.links != 1 || before.attributes & 4 != 0 {
        return Err(S::UnsafeOrUnavailable);
    }
    budget.check()?;
    let actual = acl::check_report_confidential(HANDLE(item.file.as_raw_handle()), owner);
    budget.check()?;
    if actual.is_err() || relative::recheck(item, false) != Some(before) {
        return Err(S::UnsafeOrUnavailable);
    }
    budget.check()?;
    Ok(before)
}
fn finish_new(
    item: &mut HeldPath,
    scope: &Scope,
    before: &[Stamp],
    bytes: &[u8],
    written: &mut u32,
    budget: &Budget<'_>,
) -> Result<(), S> {
    let after_create = scope.current(Some(before), true, budget)?;
    output_stamp(item, &scope.owner, 0, budget)?;
    for chunk in bytes.chunks(CHUNK) {
        budget.check()?;
        let count = item.file.write(chunk).map_err(|_| S::UnsafeOrUnavailable)?;
        if count > chunk.len() {
            return Err(S::UnsafeOrUnavailable);
        }
        *written += count as u32;
        budget.check()?;
        // No retry or append after short write/uncertain result. Preserve the
        // actual successful count; a partial new artifact may remain.
        if count != chunk.len() {
            return Err(S::UnsafeOrUnavailable);
        }
    }
    budget.check()?;
    item.file.sync_all().map_err(|_| S::UnsafeOrUnavailable)?;
    budget.check()?;
    let expected = output_stamp(item, &scope.owner, bytes.len() as u64, budget)?;
    budget.check()?;
    if item
        .file
        .seek(SeekFrom::Start(0))
        .map_err(|_| S::UnsafeOrUnavailable)?
        != 0
    {
        return Err(S::UnsafeOrUnavailable);
    }
    let mut buffer = vec![0u8; CHUNK];
    for chunk in bytes.chunks(CHUNK) {
        budget.check()?;
        let count = item
            .file
            .read(&mut buffer[..chunk.len()])
            .map_err(|_| S::UnsafeOrUnavailable)?;
        budget.check()?;
        if count != chunk.len() || &buffer[..count] != chunk {
            return Err(S::UnsafeOrUnavailable);
        }
    }
    budget.check()?;
    if item
        .file
        .read(&mut buffer[..1])
        .map_err(|_| S::UnsafeOrUnavailable)?
        != 0
    {
        return Err(S::UnsafeOrUnavailable);
    }
    budget.check()?;
    if output_stamp(item, &scope.owner, bytes.len() as u64, budget)? != expected {
        return Err(S::UnsafeOrUnavailable);
    }
    scope.current(Some(&after_create), false, budget)?;
    if output_stamp(item, &scope.owner, bytes.len() as u64, budget)? != expected {
        return Err(S::UnsafeOrUnavailable);
    }
    owner_current(&scope.owner, budget)?;
    Ok(())
}
fn attempt(
    document: &SnapshotExportDocument,
    format: SnapshotExportFormat,
    target: &WindowsText,
    expected_owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<ResultPacket, S> {
    budget.check()?;
    if std::env::var_os(QA_PROFILE).is_some() {
        return Err(S::UnsafeOrUnavailable);
    }
    let bytes = encode_snapshot_export_as(document, format).map_err(|error| match error {
        SnapshotExportEncodingError::Unavailable => S::UnsafeOrUnavailable,
        SnapshotExportEncodingError::InvalidDocument | SnapshotExportEncodingError::Limit => {
            S::InvalidDocument
        }
    })?;
    budget.check()?;
    if bytes.is_empty() || bytes.len() > MAX_SNAPSHOT_EXPORT_BYTES {
        return Err(S::InvalidDocument);
    }
    let scope = Scope::open(target, format, expected_owner, budget)?;
    let before = scope.current(None, false, budget)?;
    // Re-establish the complete same qualified parent immediately before the
    // one create attempt. Existing names are never opened; collision refuses.
    scope.current(Some(&before), false, budget)?;
    budget.check()?;
    let expected_parent = *before.last().ok_or(S::UnsafeOrUnavailable)?;
    let created = create_report(
        scope.parent()?,
        expected_parent,
        target,
        format,
        &scope.owner,
        || budget.active(),
    );
    let mut item = match created {
        Ok(item) => item,
        Err(CreateFailure::AlreadyExists) => return Ok(packet(S::AlreadyExists, 0)),
        Err(CreateFailure::Unconfirmed) => return Ok(packet(S::CreationUnconfirmed, 0)),
        Err(CreateFailure::CreatedUnverified) => return Ok(packet(S::CreatedUnverified, 0)),
        Err(CreateFailure::NotAttempted) => return Err(budget.fail()),
    };
    // A real FILE_CREATED handle exists. Even cancellation before the first
    // byte or any later unavailable proof may leave an unverified artifact.
    let mut written = 0;
    let status = if finish_new(&mut item, &scope, &before, &bytes, &mut written, budget).is_ok() {
        S::Saved
    } else {
        S::CreatedUnverified
    };
    Ok(packet(status, written))
}
pub(crate) fn write(
    document: &SnapshotExportDocument,
    format: SnapshotExportFormat,
    target: &WindowsText,
    expected_owner: &UserSid,
    deadline: Instant,
    cancel: &AtomicBool,
) -> ResultPacket {
    let Some(local) = Instant::now().checked_add(LIMIT) else {
        return packet(S::ExpiredBeforeCreate, 0);
    };
    let budget = Budget {
        cancel,
        end: deadline.min(local),
    };
    attempt(document, format, target, expected_owner, &budget)
        .unwrap_or_else(|status| packet(status, 0))
}
