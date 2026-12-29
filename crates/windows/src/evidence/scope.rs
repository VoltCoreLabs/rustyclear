//! Scope-bound lexical policy before any filesystem observation. Actual held
//! relative path identities are verified separately by the native file walker.
use crate::{
    data_path::review_folders,
    helper::review_owner,
    storage_guard::native::{direct_volume_mapping, qualified_prefixes},
};
use rustyclear_domain::{ApplicationScope, EvidenceScanScope, Protection, UserSid, WindowsText};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};
use windows::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};

pub(super) fn verify_owner(scope: &EvidenceScanScope) -> Option<UserSid> {
    scope.validate().ok()?;
    if scope.application.protection == Protection::Protected {
        return None;
    }
    let actual = review_owner().ok()?;
    match &scope.application.scope {
        ApplicationScope::Machine => Some(actual),
        ApplicationScope::User(sid) if *sid == actual => Some(actual),
        _ => None,
    }
}
fn unprefix(wide: &[u16]) -> &[u16] {
    wide.strip_prefix(&[92, 92, 63, 92]).unwrap_or(wide)
}
pub(super) fn wide(path: &Path) -> Vec<u16> {
    let raw: Vec<u16> = path.as_os_str().encode_wide().collect();
    unprefix(&raw).to_vec()
}
pub(super) fn equal(a: &[u16], b: &[u16]) -> bool {
    // SAFETY: explicit bounded UTF-16 lengths, no locale-dependent conversion.
    a.len() == b.len() && !a.is_empty() && unsafe { CompareStringOrdinal(a, b, true) } == CSTR_EQUAL
}
fn below_or_equal(base: &[u16], path: &[u16]) -> bool {
    equal(base, path)
        || (path.len() > base.len() + 1
            && path[base.len()] == 92
            && equal(base, &path[..base.len()]))
}
fn below(base: &Path, path: &Path) -> bool {
    let (a, b) = (wide(base), wide(path));
    a.len() < b.len() && below_or_equal(&a, &b)
}
fn directory_path(text: &WindowsText) -> Option<PathBuf> {
    let mut raw = text.as_wide().to_vec();
    let min = if raw.starts_with(&[92, 92, 63, 92]) {
        7
    } else {
        3
    };
    while raw.len() > min && raw.last() == Some(&92) {
        raw.pop();
    }
    // No env-variable expansion or unresolved 8.3-style aliases in hints.
    if raw.contains(&37) || raw.contains(&126) {
        return None;
    }
    let path = PathBuf::from(OsString::from_wide(&raw));
    let (_, prefixes) = qualified_prefixes(&path).ok()?;
    if prefixes.len() < 2 {
        return None;
    } // never volume root as selected/competing app
    Some(path)
}
fn word_is(part: &[u16], name: &str) -> bool {
    equal(part, &name.encode_utf16().collect::<Vec<_>>())
}
/// Always skip these namespaces inside an app tree; they may be data/roaming
/// profiles, common/system runtimes or shared stores, not selected app program files.
pub(super) fn excluded_component(part: &[u16]) -> bool {
    [
        "Windows",
        "WindowsApps",
        "System32",
        "SysWOW64",
        "WinSxS",
        "Installer",
        "DriverStore",
        "Common Files",
        "Microsoft Shared",
        "Microsoft",
        "dotnet",
        ".NET",
        "VCRedist",
        "DirectX",
        "WebView2",
        "Windows Defender",
        "Packages",
        "Temp",
        "CrashDumps",
        "Documents",
        "Projects",
        "Saves",
        "Saved Games",
        "Profiles",
        "User Data",
        "AppData",
        "Users",
        "ProgramData",
        "RustyClear",
    ]
    .iter()
    .any(|name| word_is(part, name))
}
fn blocked_relative(base: &Path, root: &Path) -> bool {
    let (a, b) = (wide(base), wide(root));
    if !below_or_equal(&a, &b) || a.len() >= b.len() {
        return true;
    }
    let mut parts = b[a.len() + 1..].split(|unit| *unit == 92);
    let Some(first) = parts.next() else {
        return true;
    };
    if excluded_component(first) {
        return true;
    }
    if word_is(first, "Programs") && parts.clone().next().is_none() {
        return true;
    }
    parts.any(excluded_component)
}
pub(super) struct TreeScope {
    pub root: PathBuf,
    pub base: PathBuf,
    pub profile: Option<PathBuf>,
    pub windows: PathBuf,
    competing: Vec<Vec<u16>>,
    mappings: BTreeMap<u16, String>,
}
impl TreeScope {
    /// Re-sample only previously declared drive labels, no competitor paths.
    pub(super) fn mappings_still_current(&self, mut checkpoint: impl FnMut() -> bool) -> bool {
        self.mappings.iter().all(|(letter, expected)| {
            checkpoint() && direct_volume_mapping(*letter).is_ok_and(|actual| &actual == expected)
        })
    }
    pub(super) fn competing(&self, path: &Path) -> bool {
        let path = wide(path);
        self.competing
            .iter()
            .any(|root| below_or_equal(root, &path))
    }
}
fn personal_or_system_base(path: &Path) -> bool {
    let Ok((_, prefixes)) = qualified_prefixes(path) else {
        return true;
    };
    prefixes.iter().skip(1).any(|prefix| {
        prefix.file_name().is_none_or(|name| {
            let component: Vec<u16> = name.encode_wide().collect();
            [
                "Users",
                "Documents",
                "Profiles",
                "AppData",
                "ProgramData",
                "Windows",
                "WindowsApps",
                "System32",
                "SysWOW64",
                "WinSxS",
                "Installer",
                "DriverStore",
                "RustyClear",
            ]
            .iter()
            .any(|name| word_is(&component, name))
        })
    })
}
fn drive_letter(path: &Path) -> Option<u16> {
    let (letter, _) = qualified_prefixes(path).ok()?;
    Some(u16::from((letter as u8).to_ascii_uppercase()))
}
pub(super) fn tree(
    scope: &EvidenceScanScope,
    mut checkpoint: impl FnMut() -> bool,
) -> Option<TreeScope> {
    if !checkpoint() {
        return None;
    }
    let root = directory_path(scope.application.install_location.as_ref()?)?;
    let folders = review_folders().ok()?;
    let windows = folders.protected.first()?.clone();
    let user = matches!(scope.application.scope, ApplicationScope::User(_));
    let (base, profile) = if user {
        // A redirected Known Folder may point to personal Documents or another
        // profile subtree. This narrow slice accepts only exact ordinary AppData
        // Local/Roaming beneath the actual current profile; custom redirects are unavailable.
        let expected_local = folders.profile.join("AppData").join("Local");
        let expected_roaming = folders.profile.join("AppData").join("Roaming");
        let base = [
            (&folders.local, &expected_local),
            (&folders.roaming, &expected_roaming),
        ]
        .into_iter()
        .find(|(base, expected)| {
            equal(&wide(base), &wide(expected))
                && below(base, &root)
                && !blocked_relative(base, &root)
        })?
        .0
        .clone();
        if !below(&folders.profile, &base) {
            return None;
        }
        (base, Some(folders.profile))
    } else {
        // Exact machine Program Files x64 or x86 only; no ProgramData broad root.
        let base = folders
            .protected
            .iter()
            .skip(1)
            .take(2)
            .find(|base| {
                !personal_or_system_base(base)
                    && !below_or_equal(&wide(&folders.profile), &wide(base))
                    && !below_or_equal(&wide(base), &wide(&folders.profile))
                    && below(base, &root)
                    && !blocked_relative(base, &root)
            })?
            .clone();
        (base, None)
    };
    if below_or_equal(&wide(&windows), &wide(&root)) {
        return None;
    }
    let mut competing = Vec::new();
    let root_wide = wide(&root);
    let root_letter = drive_letter(&root)?;
    if !checkpoint() {
        return None;
    }
    let root_mapping = direct_volume_mapping(root_letter).ok()?;
    let mut mappings = BTreeMap::new();
    mappings.insert(root_letter, root_mapping.clone());
    for hint in &scope.competing_roots {
        if !checkpoint() {
            return None;
        }
        // Malformed/unverified/incompatible declaration cannot be silently
        // discarded. Verify only direct fixed drive mapping metadata, never open
        // a competing app path. Same device/different letter is ambiguous alias.
        let path = directory_path(hint)?;
        let letter = drive_letter(&path)?;
        if let std::collections::btree_map::Entry::Vacant(slot) = mappings.entry(letter) {
            let mapping = direct_volume_mapping(letter).ok()?;
            if letter != root_letter && mapping == root_mapping {
                return None;
            }
            slot.insert(mapping);
        }
        let text = wide(&path);
        // Same/containing registered app root means this selected root cannot be
        // safely isolated. Nested competing roots are excluded before opening.
        if below_or_equal(&text, &root_wide) {
            return None;
        }
        if below_or_equal(&root_wide, &text) {
            competing.push(text);
        }
    }
    Some(TreeScope {
        root,
        base,
        profile,
        windows,
        competing,
        mappings,
    })
}
