//! Exact user-selected Portable metadata, independent of ARP/MSI evidence.
//! Folder observations are immediate aggregates only, with no child path/name,
//! recursive source, contents, execution, installation or cleanup authority.
mod policy;
use super::{
    files,
    limits::observed_now,
    relative::{self, Stamp},
};
use crate::{
    helper::review_owner,
    security::acl,
    storage_guard::native::{HeldPath, proper_component},
};
use rustyclear_domain::{
    Architecture, FileIdentity, MAX_PORTABLE_IMMEDIATE_ENTRIES, PortableCoverage,
    PortableCoverageStatus as Status, PortableObservation, PortableObserveError as E,
    PortablePeStatus as Pe, PortableSelection, PortableTargetKind as Kind, UserSid,
};
use std::{
    collections::{HashMap, HashSet, hash_map::RandomState},
    ffi::OsString,
    hash::BuildHasher,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsRawHandle,
    },
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::Win32::Foundation::HANDLE;

const LIMIT: Duration = Duration::from_secs(20);
const FINAL_RESERVE: Duration = Duration::from_secs(2);
const ATTR_DIRECTORY: u32 = 0x10;
// Known device, system, reparse, offline, recall-on-open/data and unpinned
// entries are skipped before any child handle request. No hydration fallback.
const SKIP_ATTRIBUTES: u32 = 0x4 | 0x40 | 0x400 | 0x1000 | 0x0004_0000 | 0x0040_0000 | 0x0010_0000;
const DIR_WORDS: usize = 2048; // fixed 16KiB immediate metadata batch
struct Budget<'a> {
    cancel: &'a AtomicBool,
    work: Instant,
    end: Instant,
}
impl<'a> Budget<'a> {
    fn new(cancel: &'a AtomicBool) -> Result<Self, E> {
        let start = Instant::now();
        let end = start.checked_add(LIMIT).ok_or(E::Limit)?;
        let work = end.checked_sub(FINAL_RESERVE).ok_or(E::Limit)?;
        Ok(Self { cancel, work, end })
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }
    fn check(&self) -> bool {
        !self.cancelled() && Instant::now() < self.end
    }
    fn work(&self) -> bool {
        !self.cancelled() && Instant::now() < self.work
    }
    fn failure(&self, fallback: E) -> E {
        if self.cancelled() {
            E::Cancelled
        } else if !self.check() {
            E::Limit
        } else {
            fallback
        }
    }
}
fn owned(entry: &HeldPath, owner: &UserSid) -> bool {
    acl::selected_candidate_owner(HANDLE(entry.file.as_raw_handle()), Some(owner)).as_ref()
        == Ok(owner)
}
fn empty() -> PortableCoverage {
    PortableCoverage {
        status: Status::Partial,
        entries_seen: 0,
        files: 0,
        directories: 0,
        skipped: 0,
        unique_files: 0,
        hardlinked_entries: 0,
        unknown_size_files: 0,
        issues: 0,
        logical_bytes: 0,
        allocated_bytes: 0,
    }
}
fn skipped(out: &mut PortableCoverage, known_file: bool, issue: bool, hardlinked: bool) {
    out.skipped += 1;
    out.unknown_size_files += u32::from(known_file);
    out.issues += u32::from(issue);
    out.hardlinked_entries += u32::from(hardlinked);
}
/// Only actual direct ordinary child metadata. Enumeration names and IDs
/// never leave this function or become Portable catalogue objects.
fn folder(
    dir: &HeldPath,
    expected: Stamp,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<PortableCoverage, E> {
    let mut out = empty();
    // No accumulated child filename list, even in RAM. A per-scan keyed
    // fingerprint detects repeats; a collision conservatively omits an entry.
    // The native batch name itself is transient solely for one relative open.
    let mut names = HashSet::<u64>::new();
    let name_fingerprint = RandomState::new();
    let mut identities: HashMap<FileIdentity, Stamp> = HashMap::new();
    let mut buffer = vec![0u64; DIR_WORDS];
    let mut first = true;
    let mut exhausted = false;
    let mut limited = false;
    'scan: loop {
        if budget.cancelled() {
            return Err(E::Cancelled);
        }
        if !budget.work() {
            limited = true;
            break;
        }
        if relative::recheck(dir, true) != Some(expected) {
            return Err(budget.failure(E::Changed));
        }
        if !budget.work() {
            limited = true;
            break;
        }
        let restarting = first;
        let batch = files::next_entries(dir, first, &mut buffer);
        first = false;
        if budget.cancelled() {
            return Err(E::Cancelled);
        }
        if !budget.work() {
            limited = true;
            break;
        }
        let entries = match batch {
            Ok(None) => {
                exhausted = true;
                break;
            }
            Ok(Some(entries)) => entries,
            Err(()) => {
                out.issues += 1;
                break;
            }
        };
        let mut progressed = false;
        for entry in entries {
            if entry.name.as_slice() == [46] || entry.name.as_slice() == [46, 46] {
                continue;
            }
            if out.entries_seen >= MAX_PORTABLE_IMMEDIATE_ENTRIES || !budget.work() {
                limited = true;
                break 'scan;
            }
            out.entries_seen += 1;
            let directory = entry.attributes & ATTR_DIRECTORY != 0;
            let ordinary_file = !directory && entry.attributes & (0x40 | 0x400) == 0;
            if !names.insert(name_fingerprint.hash_one(&entry.name)) {
                skipped(&mut out, ordinary_file, true, false);
                continue;
            }
            progressed = true;
            if entry.attributes & SKIP_ATTRIBUTES != 0
                || !proper_component(&entry.name)
                || policy::excluded(&entry.name)
                || entry.name.iter().any(|&u| matches!(u, 37 | 126))
            {
                skipped(&mut out, ordinary_file, false, false);
                continue;
            }
            let path = dir.path.join(OsString::from_wide(&entry.name));
            if path.as_os_str().encode_wide().count() > 32767 {
                skipped(&mut out, ordinary_file, false, false);
                continue;
            }
            let Some(child) =
                relative::portable_child(dir, &entry.name, path, directory, entry.identity, || {
                    budget.work()
                })
            else {
                skipped(&mut out, ordinary_file, true, false);
                continue;
            };
            if !budget.work() {
                skipped(&mut out, ordinary_file, false, false);
                limited = true;
                break 'scan;
            }
            let Some(before) = relative::recheck(&child, directory) else {
                skipped(&mut out, ordinary_file, true, false);
                continue;
            };
            if before.attributes & SKIP_ATTRIBUTES != 0 || !budget.work() {
                skipped(&mut out, ordinary_file, false, false);
                continue;
            }
            if !directory && before.links != 1 {
                // Even though metadata provided an actual link count, these
                // bytes may be shared outside the selected folder. Never sum.
                skipped(&mut out, true, false, true);
                continue;
            }
            let accepted = owned(&child, owner);
            if !budget.work() {
                skipped(&mut out, ordinary_file, false, false);
                limited = true;
                break 'scan;
            }
            if !accepted || relative::recheck(&child, directory) != Some(before) {
                skipped(&mut out, ordinary_file, true, false);
                continue;
            }
            if directory {
                out.directories += 1;
                continue;
            }
            if let Some(prior) = identities.get(&before.identity) {
                // Same one-link identity observed under another name can be
                // a concurrent rename. Keep one sampled size, mark partial;
                // inconsistent physical metadata invalidates the observation.
                if *prior != before {
                    return Err(E::Changed);
                }
                out.issues += 1;
                out.files += 1;
                continue;
            }
            let Some(logical) = out.logical_bytes.checked_add(before.logical) else {
                skipped(&mut out, true, true, false);
                continue;
            };
            let Some(allocated) = out.allocated_bytes.checked_add(before.allocated) else {
                skipped(&mut out, true, true, false);
                continue;
            };
            out.logical_bytes = logical;
            out.allocated_bytes = allocated;
            out.unique_files += 1;
            out.files += 1;
            identities.insert(before.identity, before);
        }
        if !progressed {
            // An empty folder may return only the initial dot records before
            // the actual NO_MORE_FILES terminator. Permit that one batch.
            if restarting && out.entries_seen == 0 {
                continue;
            }
            // Duplicate/no-progress enumeration is never called complete.
            out.issues += 1;
            break;
        }
    }
    if budget.cancelled() {
        return Err(E::Cancelled);
    }
    out.status = if limited {
        Status::Truncated
    } else if exhausted && out.skipped == 0 && out.issues == 0 && out.unique_files == out.files {
        Status::Complete
    } else {
        Status::Partial
    };
    Ok(out)
}

fn executable(
    chain: &[HeldPath],
    stamp: Stamp,
    selection: &PortableSelection,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<(PortableCoverage, Pe), E> {
    let selected = chain.last().ok_or(E::UnsafePath)?;
    if stamp.links != 1 {
        return Err(E::UnsafePath);
    }
    let pe = if !selection.inspect_pe {
        Pe::NotRequested
    } else {
        let parent = chain
            .get(chain.len().checked_sub(2).ok_or(E::UnsafePath)?)
            .ok_or(E::UnsafePath)?;
        match relative::portable_header(parent, selected, stamp, owner, || budget.work()) {
            Some(Ok(Architecture::Unknown | Architecture::Neutral)) => Pe::UnsupportedMachine,
            Some(Ok(architecture)) => Pe::Observed(architecture),
            Some(Err(
                crate::metadata::MetadataError::MalformedPe
                | crate::metadata::MetadataError::UnsupportedFormat,
            )) => Pe::NotPe,
            _ => Pe::Unavailable,
        }
    };
    if budget.cancelled() {
        return Err(E::Cancelled);
    }
    Ok((
        PortableCoverage {
            status: Status::Complete,
            entries_seen: 1,
            files: 1,
            unique_files: 1,
            logical_bytes: stamp.logical,
            allocated_bytes: stamp.allocated,
            ..empty()
        },
        pe,
    ))
}
pub(crate) fn observe(
    selection: &PortableSelection,
    expected: Option<FileIdentity>,
    cancel: &AtomicBool,
) -> Result<PortableObservation, E> {
    selection.validate().map_err(|_| E::InvalidPath)?;
    let budget = Budget::new(cancel)?;
    if !budget.work() {
        return Err(budget.failure(E::Limit));
    }
    let owner = review_owner().map_err(|_| E::ProtectedOrForeign)?;
    if !budget.work() {
        return Err(budget.failure(E::Limit));
    }
    let scope = policy::Scope::new(selection, || budget.work()).map_err(|e| budget.failure(e))?;
    let directory = selection.kind == Kind::Folder;
    let parent = if directory {
        scope.path()
    } else {
        scope.path().parent().ok_or(E::InvalidPath)?
    };
    let mut chain = relative::chain_exact(parent, false, || budget.work())
        .ok_or_else(|| budget.failure(E::AccessDeniedOrUnavailable))?;
    if !directory {
        let file =
            relative::portable_file(chain.last().ok_or(E::UnsafePath)?, scope.path(), || {
                budget.work()
            })
            .ok_or_else(|| budget.failure(E::AccessDeniedOrUnavailable))?;
        chain.push(file);
    }
    if !budget.work() {
        return Err(budget.failure(E::Limit));
    }
    if !scope.physical_base(&chain, || budget.work()) {
        return Err(budget.failure(E::ProtectedOrForeign));
    }
    let root = chain.last().ok_or(E::UnsafePath)?;
    if !budget.work() {
        return Err(budget.failure(E::Limit));
    }
    let stamp = relative::recheck(root, directory).ok_or_else(|| budget.failure(E::UnsafePath))?;
    if expected.is_some_and(|id| id != stamp.identity) {
        return Err(E::Changed);
    }
    if stamp.attributes & SKIP_ATTRIBUTES != 0 || stamp.links != 1 {
        return Err(E::UnsafePath);
    }
    if !budget.work() {
        return Err(budget.failure(E::Limit));
    }
    if !owned(root, &owner) {
        return Err(budget.failure(E::ProtectedOrForeign));
    }
    if !budget.work() {
        return Err(budget.failure(E::Limit));
    }
    if relative::recheck(root, directory) != Some(stamp) {
        return Err(budget.failure(E::Changed));
    }
    // LIST is obtained only after the actual selected root ID/type/ACL passed.
    // The original root and every ancestor remain held throughout.
    let (coverage, pe, list) = if directory {
        let parent = chain
            .get(chain.len().checked_sub(2).ok_or(E::UnsafePath)?)
            .ok_or(E::UnsafePath)?;
        let list = relative::portable_list(parent, root, stamp, || budget.work())
            .ok_or_else(|| budget.failure(E::AccessDeniedOrUnavailable))?;
        if !budget.work() {
            return Err(budget.failure(E::Limit));
        }
        if !owned(&list, &owner) {
            return Err(budget.failure(E::ProtectedOrForeign));
        }
        let coverage = folder(&list, stamp, &owner, &budget)?;
        (coverage, Pe::NotRequested, Some(list))
    } else {
        let (coverage, pe) = executable(&chain, stamp, selection, &owner, &budget)?;
        (coverage, pe, None)
    };
    // A changed target/owner/base/drive binding discards all sampled aggregates;
    // not merely a partial result. Final checks use the reserved time only.
    if !budget.check() {
        return Err(budget.failure(E::Limit));
    }
    if review_owner().as_ref() != Ok(&owner)
        || !scope.current(selection, || budget.check())
        || !scope.physical_base(&chain, || budget.check())
    {
        return Err(budget.failure(E::Changed));
    }
    for (index, item) in chain.iter().enumerate() {
        if !budget.check() {
            return Err(budget.failure(E::Limit));
        }
        let leaf = index + 1 == chain.len();
        let actual = relative::recheck(item, !leaf || directory);
        if actual.is_none() || (leaf && actual != Some(stamp)) {
            return Err(budget.failure(E::Changed));
        }
    }
    if !budget.check() || !owned(root, &owner) {
        return Err(budget.failure(E::Changed));
    }
    if let Some(list) = list.as_ref()
        && (!budget.check() || relative::recheck(list, true) != Some(stamp) || !owned(list, &owner))
    {
        return Err(budget.failure(E::Changed));
    }
    if !budget.check() || relative::recheck(root, directory) != Some(stamp) || !budget.check() {
        return Err(budget.failure(E::Changed));
    }
    let observation = PortableObservation {
        selection: selection.clone(),
        identity: stamp.identity,
        last_write: stamp.last_write().ok_or(E::AccessDeniedOrUnavailable)?,
        observed_at: observed_now().ok_or(E::AccessDeniedOrUnavailable)?,
        coverage,
        pe,
    };
    observation
        .validate()
        .map_err(|_| E::AccessDeniedOrUnavailable)?;
    Ok(observation)
}
