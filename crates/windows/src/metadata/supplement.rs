//! Supplemental registrations only. Fixed roots, bounded local traversal and
//! direct Shell Link parsing. No Shell Link Resolve, shell handler, executable
//! launch, network path, or names-only identity inference.
use super::{
    AssociatedExecutable, AssociationSource as S, MetadataError as E, SupplementalCoverage,
    SupplementalIndex, SupplementalLink, SupplementalStatus as Status, pe, qualify, trust,
};
use crate::{
    data_path::{SupplementalFolder, supplemental_folders},
    discovery::RawRegistryValue,
    helper::review_owner,
    security::physical::canonical_matches,
    storage_guard::{
        guard_regular_storage_file,
        native::{guard_metadata_chain, qualified_prefixes},
    },
};
use rustyclear_domain::{Application, ApplicationScope, WindowsText};
use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    io::Read,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME},
        System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE,
            REG_LINK, REG_OPTION_OPEN_LINK, REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW,
            RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW,
        },
    },
    core::{PCWSTR, PWSTR, w},
};

const MAX_LINKS: usize = 2048;
const MAX_ENTRIES: u32 = 3000;
const MAX_SHORTCUT: usize = 64 * 1024;
const MAX_PATH_UNITS: usize = 4096;
const TIME_LIMIT: Duration = Duration::from_secs(15);
struct State<'a> {
    cancel: &'a AtomicBool,
    started: Instant,
    index: SupplementalIndex,
}
impl State<'_> {
    fn active(&self) -> bool {
        !self.cancel.load(Ordering::Acquire)
            && self.started.elapsed() < TIME_LIMIT
            && self.index.links.len() < MAX_LINKS
    }
    fn stop_status(&self) -> Status {
        if self.cancel.load(Ordering::Acquire) {
            Status::Cancelled
        } else {
            Status::Truncated
        }
    }
    fn add(&mut self, source: S, target: WindowsText, coverage: &mut SupplementalCoverage) {
        if target.as_wide().len() > MAX_PATH_UNITS || !self.active() {
            coverage.issue_count += 1;
            return;
        }
        self.index.links.push(SupplementalLink { source, target });
        coverage.accepted += 1;
    }
}
fn coverage(source: S) -> SupplementalCoverage {
    SupplementalCoverage {
        source,
        status: Status::Complete,
        observed: 0,
        accepted: 0,
        issue_count: 0,
    }
}
fn finish(state: &State<'_>, row: &mut SupplementalCoverage) {
    if !state.active() {
        row.status = state.stop_status();
    } else if row.status == Status::Complete && row.issue_count > 0 {
        row.status = Status::Partial;
    }
}
struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.0) };
    }
}
fn key(parent: HKEY, part: &[u16], enumerate: bool) -> Option<Key> {
    if part.is_empty() || part.contains(&0) || part.contains(&92) {
        return None;
    }
    let mut name = part.to_vec();
    name.push(0);
    let mut out = HKEY::default();
    let access = KEY_QUERY_VALUE
        | if enumerate {
            KEY_ENUMERATE_SUB_KEYS
        } else {
            windows::Win32::System::Registry::REG_SAM_FLAGS(0)
        };
    // SAFETY: single fixed/enum component, read/query rights only, link itself not destination.
    if unsafe {
        RegOpenKeyExW(
            parent,
            PCWSTR(name.as_ptr()),
            Some(REG_OPTION_OPEN_LINK.0),
            access,
            &mut out,
        )
    } != ERROR_SUCCESS
        || out.is_invalid()
    {
        return None;
    }
    let opened = Key(out);
    let mut kind = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    let check = unsafe {
        RegQueryValueExW(
            opened.0,
            w!("SymbolicLinkValue"),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
    };
    if check != ERROR_FILE_NOT_FOUND && (check != ERROR_SUCCESS || kind == REG_LINK) {
        return None;
    }
    Some(opened)
}
fn app_path_root(hive: HKEY) -> Option<Key> {
    let mut current: Option<Key> = None;
    // Microsoft documents App Paths shared on modern Windows; one logical view.
    for part in [
        "Software",
        "Microsoft",
        "Windows",
        "CurrentVersion",
        "App Paths",
    ] {
        current = Some(key(
            current.as_ref().map_or(hive, |k| k.0),
            &part.encode_utf16().collect::<Vec<_>>(),
            true,
        )?);
    }
    current
}
fn registry_default(key: HKEY) -> Option<WindowsText> {
    let mut kind = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    // SAFETY: fixed default property of live owned App Paths key, metadata only.
    if unsafe {
        RegQueryValueExW(
            key,
            PCWSTR::null(),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
    } != ERROR_SUCCESS
        || size as usize > MAX_PATH_UNITS * 2
    {
        return None;
    }
    let mut bytes = vec![0u8; (size as usize).max(1)];
    let mut actual_kind = REG_VALUE_TYPE::default();
    let mut count = size;
    if unsafe {
        RegQueryValueExW(
            key,
            PCWSTR::null(),
            None,
            Some(&mut actual_kind),
            Some(bytes.as_mut_ptr()),
            Some(&mut count),
        )
    } != ERROR_SUCCESS
        || actual_kind != kind
        || count > size
    {
        return None;
    }
    bytes.truncate(count as usize);
    let text = RawRegistryValue::new(kind.0, bytes)
        .ok()?
        .text_utf16()
        .ok()??;
    target_text(text.as_wide())
}
fn target_text(raw: &[u16]) -> Option<WindowsText> {
    let raw = if raw.first() == Some(&34) && raw.last() == Some(&34) && raw.len() > 2 {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };
    if raw.is_empty()
        || raw.len() > MAX_PATH_UNITS
        || raw.iter().any(|u| *u < 32 || matches!(*u, 34 | 37))
    {
        return None;
    }
    let path = PathBuf::from(OsString::from_wide(raw));
    qualified_prefixes(&path).ok()?;
    if !path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return None;
    }
    WindowsText::new(raw.to_vec()).ok()
}
fn registry_stamp(root: HKEY) -> Option<(u32, u64)> {
    let mut keys = 0;
    let mut timestamp = FILETIME::default();
    // SAFETY: held read/query key; initialized outputs; no class or ACL reads.
    if unsafe {
        RegQueryInfoKeyW(
            root,
            None,
            None,
            None,
            Some(&mut keys),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut timestamp),
        )
    } != ERROR_SUCCESS
    {
        return None;
    }
    Some((
        keys,
        (u64::from(timestamp.dwHighDateTime) << 32) | u64::from(timestamp.dwLowDateTime),
    ))
}
fn registry_source(state: &mut State<'_>, source: S, hive: HKEY) -> SupplementalCoverage {
    let mut row = coverage(source);
    if !state.active() {
        row.status = Status::NotRun;
        return row;
    }
    let Some(root) = app_path_root(hive) else {
        row.status = Status::Unavailable;
        row.issue_count += 1;
        return row;
    };
    let before = registry_stamp(root.0);
    for index in 0..MAX_ENTRIES {
        if !state.active() {
            break;
        }
        let mut name = [0u16; 256];
        let mut size = name.len() as u32;
        // SAFETY: bounded UTF16 subkey output, fixed App Paths root only.
        let result = unsafe {
            RegEnumKeyExW(
                root.0,
                index,
                Some(PWSTR(name.as_mut_ptr())),
                &mut size,
                None,
                None,
                None,
                None,
            )
        };
        if result == ERROR_NO_MORE_ITEMS {
            if before.is_none() || before != registry_stamp(root.0) {
                row.issue_count += 1;
            }
            finish(state, &mut row);
            return row;
        }
        if result != ERROR_SUCCESS || size == 0 || size as usize >= name.len() {
            row.issue_count += 1;
            break;
        }
        row.observed += 1;
        if let Some(app) =
            key(root.0, &name[..size as usize], false).and_then(|k| registry_default(k.0))
        {
            state.add(source, app, &mut row);
        } else {
            row.issue_count += 1;
        }
    }
    if row.observed >= MAX_ENTRIES {
        row.status = Status::Truncated;
    }
    if before.is_none() || before != registry_stamp(root.0) {
        row.issue_count += 1;
    }
    finish(state, &mut row);
    row
}
fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn unicode(bytes: &[u8], at: usize) -> Option<Vec<u16>> {
    if at == 0 || at >= bytes.len() || !at.is_multiple_of(2) {
        return None;
    }
    let mut text = Vec::new();
    for pair in bytes[at..]
        .as_chunks::<2>()
        .0
        .iter()
        .take(MAX_PATH_UNITS + 1)
    {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            return Some(text);
        }
        text.push(unit);
    }
    None
}
fn shortcut_target(bytes: &[u8]) -> Option<WindowsText> {
    // MS-SHLLINK header CLSID, local LinkInfo Unicode offsets only.
    const CLSID: [u8; 16] = [
        0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
    ];
    if bytes.len() < 76
        || bytes.len() > MAX_SHORTCUT
        || u32_at(bytes, 0)? != 76
        || bytes.get(4..20)? != CLSID
    {
        return None;
    }
    let flags = u32_at(bytes, 20)?;
    // No arguments, ForceNoLinkInfo, environment/darwin/runas.
    if flags & 2 == 0 || flags & (0x20 | 0x100 | 0x200 | 0x1000 | 0x2000) != 0 {
        return None;
    }
    let mut at = 76usize;
    if flags & 1 != 0 {
        at = at.checked_add(2 + usize::from(u16_at(bytes, at)?))?;
    }
    let length = u32_at(bytes, at)? as usize;
    let link = bytes.get(at..at.checked_add(length)?)?;
    if length < 36
        || u32_at(link, 4)? < 36
        || u32_at(link, 4)? as usize > length
        || u32_at(link, 8)? != 1
        || u32_at(link, 20)? != 0
    {
        return None;
    }
    let header = u32_at(link, 4)? as usize;
    let volume = u32_at(link, 12)? as usize;
    if volume < header || volume.checked_add(20)? > link.len() {
        return None;
    }
    let volume_size = u32_at(link, volume)? as usize;
    // Fixed local drive only, not remote/removable/CD/unknown volume.
    if volume_size < 20
        || volume.checked_add(volume_size)? > link.len()
        || u32_at(link, volume + 4)? != 3
    {
        return None;
    }
    let base_offset = u32_at(link, 28)? as usize;
    let suffix_offset = u32_at(link, 32)? as usize;
    if base_offset < header || suffix_offset < header {
        return None;
    }
    let mut target = unicode(link, base_offset)?;
    let suffix = unicode(link, suffix_offset)?;
    // Reject overlapping/contradictory ranges, including a Unicode string
    // embedded in VolumeID or alternate ANSI offsets. Never consult network fields.
    let mut ranges = vec![
        (volume, volume.checked_add(volume_size)?),
        (
            base_offset,
            base_offset.checked_add((target.len() + 1) * 2)?,
        ),
        (
            suffix_offset,
            suffix_offset.checked_add((suffix.len() + 1) * 2)?,
        ),
    ];
    for at in [u32_at(link, 16)? as usize, u32_at(link, 24)? as usize] {
        if at == 0 {
            continue;
        }
        if at < header || at >= length {
            return None;
        }
        let size = link[at..]
            .iter()
            .take(MAX_PATH_UNITS + 1)
            .position(|byte| *byte == 0)?
            .checked_add(1)?;
        ranges.push((at, at.checked_add(size)?));
    }
    ranges.sort_unstable();
    if ranges
        .iter()
        .any(|&(first, end)| first < header || end > length || first >= end)
        || ranges.windows(2).any(|pair| pair[0].1 > pair[1].0)
    {
        return None;
    }
    if !suffix.is_empty() {
        // LinkInfo defines concatenation. Accept only if the stored separator
        // is unambiguous; never search for an executable or resolve an ID list.
        if target.last() != Some(&92) && suffix.first() != Some(&92) {
            return None;
        }
        target.extend(suffix);
    }
    target_text(&target)
}
fn physical_id(entry: &crate::storage_guard::native::HeldPath) -> rustyclear_domain::FileIdentity {
    rustyclear_domain::FileIdentity {
        volume_serial: entry.identity.VolumeSerialNumber,
        file_id: entry.identity.FileId.Identifier,
    }
}
fn read_shortcut(path: &Path, root: rustyclear_domain::FileIdentity) -> Option<WindowsText> {
    let chain = guard_metadata_chain(path, false, false).ok()?;
    let item = chain.last()?;
    if !chain
        .iter()
        .take(chain.len().saturating_sub(1))
        .any(|entry| physical_id(entry) == root)
    {
        return None;
    }
    canonical_matches(item).ok()?;
    let stamp = qualify::stamp(&item.file, false).ok()?;
    if stamp.logical_size == 0 || stamp.logical_size > MAX_SHORTCUT as u64 {
        return None;
    }
    let mut file = guard_regular_storage_file(path).ok()?;
    if qualify::stamp(&file, false).ok()? != stamp {
        return None;
    }
    let mut bytes = Vec::with_capacity(stamp.logical_size as usize);
    (&mut file)
        .take(stamp.logical_size + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 != stamp.logical_size || qualify::stamp(&file, false).ok()? != stamp {
        return None;
    }
    shortcut_target(&bytes)
}
fn directory_source(
    state: &mut State<'_>,
    source: S,
    folder: &SupplementalFolder,
) -> SupplementalCoverage {
    let mut row = coverage(source);
    if !state.active() {
        row.status = Status::NotRun;
        return row;
    }
    // Known folders may be redirected. Validate source-specific lexical containment
    // before any filesystem call, and retain strictly local physical ancestor chains.
    let path = &folder.path;
    let valid_path = |candidate: &Path| {
        qualified_prefixes(candidate).is_ok_and(|(_, prefixes)| prefixes.len() > 1)
    };
    if !valid_path(path)
        || !valid_path(&folder.base)
        || !qualify::below(&folder.base, path)
        || folder
            .profile
            .as_ref()
            .is_some_and(|profile| !valid_path(profile) || !qualify::below(profile, &folder.base))
    {
        row.status = Status::Unavailable;
        row.issue_count += 1;
        return row;
    }
    let profile = if let Some(profile) = &folder.profile {
        match guard_metadata_chain(profile, true, false) {
            Ok(chain)
                if chain
                    .last()
                    .is_some_and(|entry| canonical_matches(entry).is_ok()) =>
            {
                Some(chain)
            }
            _ => {
                row.status = Status::Unavailable;
                row.issue_count += 1;
                return row;
            }
        }
    } else {
        None
    };
    let Ok(base) = guard_metadata_chain(&folder.base, true, false) else {
        row.status = Status::Unavailable;
        row.issue_count += 1;
        return row;
    };
    let Some(base_item) = base.last() else {
        row.status = Status::Unavailable;
        row.issue_count += 1;
        return row;
    };
    if canonical_matches(base_item).is_err()
        || profile.as_ref().is_some_and(|chain| {
            chain.last().is_none_or(|profile_item| {
                !base
                    .iter()
                    .take(base.len().saturating_sub(1))
                    .any(|entry| physical_id(entry) == physical_id(profile_item))
            })
        })
    {
        row.status = Status::Unavailable;
        row.issue_count += 1;
        return row;
    }
    let Ok(root) = guard_metadata_chain(path, true, false) else {
        row.status = Status::Unavailable;
        row.issue_count += 1;
        return row;
    };
    let Some(last) = root.last() else {
        row.status = Status::Unavailable;
        return row;
    };
    if canonical_matches(last).is_err()
        || !root
            .iter()
            .take(root.len().saturating_sub(1))
            .any(|entry| physical_id(entry) == physical_id(base_item))
    {
        row.status = Status::Unavailable;
        row.issue_count += 1;
        return row;
    }
    let Ok(root_before) = qualify::stamp(&last.file, true) else {
        row.status = Status::Unavailable;
        row.issue_count += 1;
        return row;
    };
    let root_id = physical_id(last);
    let mut stack = vec![(path.clone(), 0u8)];
    let mut seen = HashSet::new();
    while let Some((dir, depth)) = stack.pop() {
        if !state.active() || row.observed >= MAX_ENTRIES {
            break;
        }
        let Ok(chain) = guard_metadata_chain(&dir, true, false) else {
            row.issue_count += 1;
            continue;
        };
        let Some(last) = chain.last() else {
            row.issue_count += 1;
            continue;
        };
        let current = physical_id(last);
        if current != root_id
            && !chain
                .iter()
                .take(chain.len().saturating_sub(1))
                .any(|entry| physical_id(entry) == root_id)
        {
            row.issue_count += 1;
            continue;
        }
        if !seen.insert(current) || canonical_matches(last).is_err() {
            row.issue_count += 1;
            continue;
        }
        let Ok(before) = qualify::stamp(&last.file, true) else {
            row.issue_count += 1;
            continue;
        };
        let Ok(entries) = fs::read_dir(&dir) else {
            row.issue_count += 1;
            continue;
        };
        for entry in entries {
            if !state.active() || row.observed >= MAX_ENTRIES {
                break;
            }
            row.observed += 1;
            let Ok(entry) = entry else {
                row.issue_count += 1;
                continue;
            };
            let Ok(kind) = entry.file_type() else {
                row.issue_count += 1;
                continue;
            };
            let path = entry.path();
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                if depth < 4 && stack.len() < 512 {
                    stack.push((path, depth + 1));
                } else {
                    row.status = Status::Truncated;
                }
            } else if kind.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
            {
                if let Some(target) = read_shortcut(&path, root_id) {
                    state.add(source, target, &mut row);
                } else {
                    row.issue_count += 1;
                }
            }
        }
        if qualify::stamp(&last.file, true) != Ok(before) || canonical_matches(last).is_err() {
            row.issue_count += 1;
        }
    }
    if qualify::stamp(&last.file, true) != Ok(root_before) || canonical_matches(last).is_err() {
        row.issue_count += 1;
    }
    if row.observed >= MAX_ENTRIES {
        row.status = Status::Truncated;
    }
    finish(state, &mut row);
    row
}
pub(super) fn gather(cancel: &AtomicBool) -> SupplementalIndex {
    let mut state = State {
        cancel,
        started: Instant::now(),
        index: SupplementalIndex::default(),
    };
    let Ok(sid) = review_owner() else {
        state.index.coverage = [
            S::AppPathsMachine,
            S::AppPathsCurrentUser,
            S::StartMenuCurrentUser,
            S::StartMenuCommon,
            S::DesktopCurrentUser,
            S::DesktopCommon,
        ]
        .into_iter()
        .map(|source| SupplementalCoverage {
            status: Status::Unavailable,
            ..coverage(source)
        })
        .collect();
        return state.index;
    };
    let row = registry_source(&mut state, S::AppPathsMachine, HKEY_LOCAL_MACHINE);
    state.index.coverage.push(row);
    let own = if state.active() {
        key(
            HKEY_USERS,
            &sid.as_str().encode_utf16().collect::<Vec<_>>(),
            true,
        )
    } else {
        None
    };
    let row = if let Some(own) = own {
        registry_source(&mut state, S::AppPathsCurrentUser, own.0)
    } else {
        SupplementalCoverage {
            status: if state.active() {
                Status::Unavailable
            } else {
                Status::NotRun
            },
            ..coverage(S::AppPathsCurrentUser)
        }
    };
    state.index.coverage.push(row);
    let dirs = if state.active() {
        Some(supplemental_folders())
    } else {
        None
    };
    for (index, source) in [
        S::StartMenuCurrentUser,
        S::StartMenuCommon,
        S::DesktopCurrentUser,
        S::DesktopCommon,
    ]
    .into_iter()
    .enumerate()
    {
        let row = if !state.active() {
            SupplementalCoverage {
                status: Status::NotRun,
                ..coverage(source)
            }
        } else {
            match dirs.as_ref().and_then(|dirs| dirs[index].as_ref().ok()) {
                Some(folder) => directory_source(&mut state, source, folder),
                None => SupplementalCoverage {
                    status: Status::Unavailable,
                    issue_count: 1,
                    ..coverage(source)
                },
            }
        };
        state.index.coverage.push(row);
    }
    state.index
}
fn matches_scope(app: &Application, source: S) -> bool {
    matches!(
        (&app.scope, source),
        (
            ApplicationScope::Machine,
            S::AppPathsMachine | S::StartMenuCommon | S::DesktopCommon
        ) | (
            ApplicationScope::User(_),
            S::AppPathsCurrentUser | S::StartMenuCurrentUser | S::DesktopCurrentUser
        )
    )
}
pub(super) fn inspect_associated(
    app: &Application,
    index: &SupplementalIndex,
) -> Result<Option<AssociatedExecutable>, E> {
    let mut selected: Option<(qualify::VerifiedFile, AssociatedExecutable)> = None;
    let mut seen = HashSet::new();
    let mut considered = 0u32;
    for link in &index.links {
        if !matches_scope(app, link.source)
            || !qualify::candidate_under_location(app, &link.target)
            || !seen.insert(link.target.clone())
        {
            continue;
        }
        considered += 1;
        if considered > 16 {
            return Err(E::Ambiguous);
        }
        let mut file = qualify::open_binary(app, &link.target)?;
        let stamp = file.stamp;
        if selected
            .as_ref()
            .is_some_and(|(_, selected)| selected.identity == stamp.identity)
        {
            continue;
        }
        let (architecture, embedded_signature, version) =
            pe::read_pe(&mut file.file, stamp.logical_size)?;
        file.recheck()?;
        if selected.is_some() {
            return Err(E::Ambiguous);
        }
        let evidence = AssociatedExecutable {
            identity: stamp.identity,
            stamp,
            path: file.path()?,
            architecture,
            signature: rustyclear_domain::SignatureStatus::Unknown,
            embedded_signature,
            version,
            provenance: link.source,
        };
        selected = Some((file, evidence));
    }
    let Some((file, mut evidence)) = selected else {
        return Ok(None);
    };
    evidence.signature = trust::verify(&file, evidence.embedded_signature)?;
    file.recheck()?;
    Ok(Some(evidence))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shortcut_target_requires_exact_local_unicode_structure() {
        assert!(shortcut_target(&[0; 76]).is_none());
        let mut bytes = vec![0u8; 76 + 56];
        let put = |bytes: &mut [u8], at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes())
        };
        put(&mut bytes, 0, 76);
        bytes[4..20].copy_from_slice(&[1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]);
        put(&mut bytes, 20, 2);
        put(&mut bytes, 76 + 4, 36);
        put(&mut bytes, 76 + 8, 1);
        put(&mut bytes, 76 + 12, 36);
        put(&mut bytes, 76 + 36, 20);
        put(&mut bytes, 76 + 36 + 4, 3);
        put(&mut bytes, 76 + 28, 56);
        for unit in r"C:\App\app.exe".encode_utf16().chain([0]) {
            bytes.extend(unit.to_le_bytes());
        }
        let suffix = (bytes.len() - 76) as u32;
        bytes.extend([0, 0]);
        put(&mut bytes, 76 + 32, suffix);
        let len = (bytes.len() - 76) as u32;
        put(&mut bytes, 76, len);
        assert!(shortcut_target(&bytes).is_some());
        put(&mut bytes, 76 + 20, 36);
        assert!(shortcut_target(&bytes).is_none());
        put(&mut bytes, 76 + 20, 0);
        put(&mut bytes, 76 + 32, 56);
        assert!(shortcut_target(&bytes).is_none());
        put(&mut bytes, 76 + 32, suffix);
        put(&mut bytes, 20, 2 | 0x20);
        assert!(shortcut_target(&bytes).is_none());
        assert!(
            target_text(&r"\\server\share\app.exe".encode_utf16().collect::<Vec<_>>()).is_none()
        );
        assert!(target_text(&r"C:\App\app.exe --run".encode_utf16().collect::<Vec<_>>()).is_none());
        assert!(target_text(&r"C:\App\app.exe".encode_utf16().collect::<Vec<_>>()).is_some());
    }
}
