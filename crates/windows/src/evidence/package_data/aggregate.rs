//! Immediate fixed category metadata only; names are transient solely for
//! one exact relative metadata handle, not retained or returned. No child
//! contents, listing, recursion, filesystem ownership or reclaimable bytes.
use super::super::{
    files,
    relative::{self, Stamp},
};
use super::{Budget, scope::Family};
use crate::storage_guard::native::{HeldPath, proper_component};
use rustyclear_domain::{
    FileIdentity, MAX_PORTABLE_IMMEDIATE_ENTRIES, PackageDataCategoryOutcome as Outcome,
    PackageDataStatus as Status, PortableCoverage, PortableCoverageStatus as Coverage,
    PortableTargetKind,
};
use std::{
    collections::{HashMap, HashSet, hash_map::RandomState},
    ffi::OsString,
    hash::BuildHasher,
    os::windows::ffi::{OsStrExt, OsStringExt},
};

const DIRECTORY: u32 = 0x10;
const SKIP_ATTRIBUTES: u32 = 0x4 | 0x40 | 0x400 | 0x1000 | 0x0004_0000 | 0x0040_0000 | 0x0010_0000;
const DIR_WORDS: usize = 2048; // fixed 16KiB metadata batch
// Documented FILE_ID_EXTD_DIR_INFO name offset 88, nonempty UTF16 name and
// 8-byte continuation alignment mean at least 96 bytes per nonfinal record.
// Limit the next buffer by remaining entry budget as well as fixed batch size.
const MIN_RECORD_WORDS: usize = 12;
fn empty() -> PortableCoverage {
    PortableCoverage {
        status: Coverage::Partial,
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
fn skip(out: &mut PortableCoverage, known_file: bool, issue: bool, hardlink: bool) {
    out.skipped += 1;
    out.unknown_size_files += u32::from(known_file);
    out.issues += u32::from(issue);
    out.hardlinked_entries += u32::from(hardlink);
}
pub(super) fn scan(
    dir: &HeldPath,
    expected: Stamp,
    family: &Family,
    budget: &Budget<'_>,
) -> Result<Outcome, Status> {
    let mut out = empty();
    let mut names = HashSet::<u64>::new();
    let fingerprint = RandomState::new();
    let mut ids = HashMap::<FileIdentity, Stamp>::new();
    let mut words = vec![0u64; DIR_WORDS];
    let mut first = true;
    let mut exhausted = false;
    let mut limited = false;
    'scan: loop {
        if budget.cancelled() {
            return Err(Status::Cancelled);
        }
        if !budget.work() || out.entries_seen >= MAX_PORTABLE_IMMEDIATE_ENTRIES {
            limited = true;
            break;
        }
        if relative::recheck(dir, true) != Some(expected) {
            return Ok(Outcome::Changed);
        }
        if !budget.work() {
            limited = true;
            break;
        }
        let remaining = (MAX_PORTABLE_IMMEDIATE_ENTRIES - out.entries_seen) as usize;
        let buffer_words = DIR_WORDS.min(remaining * MIN_RECORD_WORDS);
        let restarting = first;
        let batch = files::next_entries(dir, first, &mut words[..buffer_words]);
        first = false;
        if budget.cancelled() {
            return Err(Status::Cancelled);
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
            let directory = entry.attributes & DIRECTORY != 0;
            let known_file = !directory && entry.attributes & (0x40 | 0x400) == 0;
            if !names.insert(fingerprint.hash_one(&entry.name)) {
                skip(&mut out, known_file, true, false);
                continue;
            }
            progressed = true;
            // Known unsafe/system/reparse/recall placeholders never opened.
            if entry.attributes & SKIP_ATTRIBUTES != 0
                || !proper_component(&entry.name)
                || entry.name.iter().any(|&u| matches!(u, 37 | 126))
            {
                skip(&mut out, known_file, false, false);
                continue;
            }
            let path = dir.path.join(OsString::from_wide(&entry.name));
            if path.as_os_str().encode_wide().count() > 32767 {
                skip(&mut out, known_file, false, false);
                continue;
            }
            let Some(child) =
                relative::portable_child(dir, &entry.name, path, directory, entry.identity, || {
                    budget.work()
                })
            else {
                skip(&mut out, known_file, true, false);
                continue;
            };
            if !budget.work() {
                skip(&mut out, known_file, false, false);
                limited = true;
                break 'scan;
            }
            let Some(before) = relative::recheck(&child, directory) else {
                skip(&mut out, known_file, true, false);
                continue;
            };
            if before.attributes & SKIP_ATTRIBUTES != 0 {
                skip(&mut out, known_file, false, false);
                continue;
            }
            if before.links != 1 {
                skip(&mut out, known_file, false, !directory);
                continue;
            }
            let accepted = family.child_metadata(&child, directory, budget);
            if !budget.work() {
                skip(&mut out, known_file, false, false);
                limited = true;
                break 'scan;
            }
            if accepted != Some(before) {
                skip(&mut out, known_file, true, false);
                continue;
            }
            if directory {
                // Actual qualified directory entry count only, never list it
                // or add directory allocation to ordinary-file size sums.
                out.directories += 1;
                continue;
            }
            if let Some(prior) = ids.get(&before.identity) {
                // A concurrent rename can expose the same one-link physical
                // object again. Never double count; inconsistent metadata
                // invalidates this category rather than keeping stale sizes.
                if *prior != before {
                    return Ok(Outcome::Changed);
                }
                skip(&mut out, true, true, false);
                continue;
            }
            let Some(logical) = out.logical_bytes.checked_add(before.logical) else {
                skip(&mut out, true, true, false);
                continue;
            };
            let Some(allocated) = out.allocated_bytes.checked_add(before.allocated) else {
                skip(&mut out, true, true, false);
                continue;
            };
            ids.insert(before.identity, before);
            out.logical_bytes = logical;
            out.allocated_bytes = allocated;
            out.files += 1;
            out.unique_files += 1;
        }
        if !progressed {
            // One initial dot-only batch is not evidence of empty folder.
            if restarting && out.entries_seen == 0 {
                continue;
            }
            out.issues += 1;
            break;
        }
    }
    if budget.cancelled() {
        return Err(Status::Cancelled);
    }
    if out.entries_seen == 0 && !exhausted {
        return Ok(if limited {
            Outcome::NotRunLimit
        } else {
            Outcome::Unavailable
        });
    }
    out.status = if limited {
        Coverage::Truncated
    } else if exhausted && out.skipped == 0 && out.issues == 0 {
        Coverage::Complete
    } else {
        Coverage::Partial
    };
    if out.validate(PortableTargetKind::Folder).is_err() {
        return Ok(Outcome::Unavailable);
    }
    Ok(Outcome::Sampled(out))
}
