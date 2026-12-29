//! Scope-bound lexical policy before any filesystem observation. Actual held
//! relative path identities are verified separately by the native file walker.
use crate::{
    data_path::{local_low_unverified, review_folders},
    helper::review_owner,
    storage_guard::native::{direct_volume_mapping, qualified_prefixes},
};
use rustyclear_domain::{
    ApplicationScope, EvidenceFileOrigin as FileOrigin, EvidenceFileScope, EvidenceScanScope,
    Protection, UserSid, WindowsText,
};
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
pub(super) fn below_or_equal(base: &[u16], path: &[u16]) -> bool {
    equal(base, path)
        || (path.len() > base.len() + 1
            && path[base.len()] == 92
            && equal(base, &path[..base.len()]))
}
pub(super) fn below(base: &Path, path: &Path) -> bool {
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
fn excluded_for(origin: FileOrigin, part: &[u16]) -> bool {
    excluded_component(part)
        || (matches!(
            origin,
            FileOrigin::SelectedProgramDataRoot | FileOrigin::SelectedLocalLowRoot
        ) && [
            "Package Cache",
            "Application Data",
            "Start Menu",
            "Desktop",
            "Templates",
            "Shared",
            "Common",
            "Public",
            "All Users",
            "Default",
            "Default User",
            "Pictures",
            "Videos",
            "Music",
            "Downloads",
        ]
        .iter()
        .any(|name| word_is(part, name)))
}
fn blocked_relative(base: &Path, root: &Path, origin: FileOrigin) -> bool {
    let (a, b) = (wide(base), wide(root));
    if !below_or_equal(&a, &b) || a.len() >= b.len() {
        return true;
    }
    let mut parts = b[a.len() + 1..].split(|unit| *unit == 92);
    let Some(first) = parts.next() else {
        return true;
    };
    if excluded_for(origin, first) {
        return true;
    }
    if word_is(first, "Programs") && parts.clone().next().is_none() {
        return true;
    }
    parts.any(|part| excluded_for(origin, part))
}
pub(super) struct TreeScope {
    pub root: PathBuf,
    pub base: PathBuf,
    pub origin: FileOrigin,
    pub exact_paths: bool,
    pub profile: Option<PathBuf>,
    pub windows: PathBuf,
    competing: Vec<Vec<u16>>,
    mappings: BTreeMap<u16, String>,
}
impl TreeScope {
    /// Additional Known Folder roots require current configuration as well as
    /// retained physical handles. Requery fixed metadata only, no path opens.
    pub(super) fn selected_base_still_current(
        &self,
        request: &EvidenceScanScope,
        checkpoint: impl FnMut() -> bool,
    ) -> bool {
        if !self.exact_paths {
            return true;
        }
        tree(request, checkpoint).is_some_and(|new| {
            new.origin == self.origin
                && wide(&new.root) == wide(&self.root)
                && wide(&new.base) == wide(&self.base)
                && new.profile.as_ref().map(|path| wide(path))
                    == self.profile.as_ref().map(|path| wide(path))
                && wide(&new.windows) == wide(&self.windows)
                && new.mappings == self.mappings
                && new.competing == self.competing
        })
    }
    pub(super) fn excluded(&self, part: &[u16]) -> bool {
        excluded_for(self.origin, part)
    }
    /// Re-sample only previously declared drive labels, no competitor paths.
    pub(super) fn mappings_still_current(&self, mut checkpoint: impl FnMut() -> bool) -> bool {
        self.mappings.iter().all(|(letter, expected)| {
            checkpoint() && direct_volume_mapping(*letter).is_ok_and(|actual| &actual == expected)
        })
    }
    /// Independently sampled direct source volume, no competing path opens.
    /// A different drive alias to any declared app's device is ambiguous.
    pub(super) fn reference_mapping(&self, path: &Path) -> Option<(u16, String)> {
        let letter = drive_letter(path)?;
        let mapping = direct_volume_mapping(letter).ok()?;
        if self.mappings.iter().any(|(other, expected)| {
            if *other == letter {
                expected != &mapping
            } else {
                expected == &mapping
            }
        }) {
            return None;
        }
        Some((letter, mapping))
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
pub(super) fn drive_letter(path: &Path) -> Option<u16> {
    let (letter, _) = qualified_prefixes(path).ok()?;
    Some(u16::from((letter as u8).to_ascii_uppercase()))
}
pub(super) fn tree(
    scope: &EvidenceScanScope,
    checkpoint: impl FnMut() -> bool,
) -> Option<TreeScope> {
    classified_tree(scope, checkpoint).1
}
/// Current Known Folders only. Classify the selected declared locator before
/// any physical traversal, including a failed explicitly selected extra root.
pub(super) fn classified_tree(
    scope: &EvidenceScanScope,
    mut checkpoint: impl FnMut() -> bool,
) -> (FileOrigin, Option<TreeScope>) {
    let mut origin = FileOrigin::StandardInstallRoot;
    let tree = (|| {
        if !checkpoint() {
            return None;
        }
        let root = directory_path(scope.application.install_location.as_ref()?)?;
        let folders = review_folders().ok()?;
        let windows = folders.protected.first()?.clone();
        let user = matches!(scope.application.scope, ApplicationScope::User(_));
        let expanded = scope.file_scope == EvidenceFileScope::ExpandedVerifiedFiles;
        let (base, profile) = if user {
            // Exact nonredirected descendants of current profile only. Extra
            // LocalLow Known Folder queried only for a selected LocalLow locator.
            let expected_local = folders.profile.join("AppData").join("Local");
            let expected_roaming = folders.profile.join("AppData").join("Roaming");
            let expected_low = folders.profile.join("AppData").join("LocalLow");
            let base = if expanded && below_or_equal(&wide(&expected_low), &wide(&root)) {
                origin = FileOrigin::SelectedLocalLowRoot;
                if !checkpoint() {
                    return None;
                }
                let base = local_low_unverified().ok()?;
                if !equal(&wide(&base), &wide(&expected_low)) || !below(&base, &root) {
                    return None;
                }
                base
            } else {
                [
                    (&folders.local, &expected_local),
                    (&folders.roaming, &expected_roaming),
                ]
                .into_iter()
                .find(|(base, expected)| equal(&wide(base), &wide(expected)) && below(base, &root))?
                .0
                .clone()
            };
            if !below(&folders.profile, &base) || blocked_relative(&base, &root, origin) {
                return None;
            }
            (base, Some(folders.profile))
        } else {
            // Machine ProgramData is only the ordinary default on the Windows
            // volume, never redirected, shared broad base or a profile subtree.
            let program_data = folders.protected.get(3)?;
            let expected_data = qualified_prefixes(&windows)
                .ok()?
                .1
                .first()?
                .join("ProgramData");
            let base = if expanded
                && (below_or_equal(&wide(program_data), &wide(&root))
                    || below_or_equal(&wide(&expected_data), &wide(&root)))
            {
                origin = FileOrigin::SelectedProgramDataRoot;
                if !equal(&wide(program_data), &wide(&expected_data)) || !below(program_data, &root)
                {
                    return None;
                }
                program_data.clone()
            } else {
                folders
                    .protected
                    .iter()
                    .skip(1)
                    .take(2)
                    .find(|base| !personal_or_system_base(base) && below(base, &root))?
                    .clone()
            };
            if below_or_equal(&wide(&folders.profile), &wide(&base))
                || below_or_equal(&wide(&base), &wide(&folders.profile))
                || blocked_relative(&base, &root, origin)
            {
                return None;
            }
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
            // Keep every declared locator as an exclusion. Ordinary tree
            // checks are unchanged; exact shortcut paths can be on another
            // approved source, never within a competing declared app root.
            competing.push(text);
        }
        Some(TreeScope {
            root,
            base,
            origin,
            exact_paths: expanded,
            profile,
            windows,
            competing,
            mappings,
        })
    })();
    (origin, tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expanded_roots_never_allow_broad_or_shared_branches() {
        let base = Path::new(r"C:\ProgramData");
        let origin = FileOrigin::SelectedProgramDataRoot;
        assert!(blocked_relative(base, base, origin));
        assert!(!blocked_relative(
            base,
            Path::new(r"C:\ProgramData\SyntheticProduct"),
            origin
        ));
        for path in [
            r"C:\ProgramData\Package Cache",
            r"C:\ProgramData\SyntheticProduct\Common",
            r"C:\ProgramData\SyntheticProduct\Microsoft",
            r"C:\ProgramData\RustyClear",
            r"C:\SyntheticProduct",
        ] {
            assert!(blocked_relative(base, Path::new(path), origin));
        }
        let low = Path::new(r"C:\Users\Synthetic\AppData\LocalLow");
        assert!(!blocked_relative(
            low,
            Path::new(r"C:\Users\Synthetic\AppData\LocalLow\SyntheticProduct"),
            FileOrigin::SelectedLocalLowRoot
        ));
        assert!(blocked_relative(
            low,
            Path::new(r"C:\Users\Synthetic\AppData\LocalLow\SyntheticProduct\Shared"),
            FileOrigin::SelectedLocalLowRoot
        ));
    }
}
