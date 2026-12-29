//! Strict current-user-selected local app-specific path policy. Known Folder
//! names are only exclusion metadata; redirected personal paths are never
//! opened. Physical identity and ACL checks are independent of this predicate.
use super::super::{
    relative,
    scope::{below_or_equal, equal, wide},
};
use crate::storage_guard::native::HeldPath;
use crate::{
    data_path::{PortableFolders, portable_folders},
    storage_guard::native::{direct_volume_mapping, qualified_prefixes},
};
use rustyclear_domain::{PortableObserveError as E, PortableSelection, PortableTargetKind};
use std::{
    ffi::OsString,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
};

fn literal(path: &Path) -> bool {
    let units = wide(path);
    !units.iter().any(|&u| matches!(u, 37 | 126)) && qualified_prefixes(path).is_ok()
}
fn word(part: &[u16], name: &str) -> bool {
    equal(part, &name.encode_utf16().collect::<Vec<_>>())
}
pub(super) fn excluded(part: &[u16]) -> bool {
    super::super::scope::excluded_component(part)
        || [
            "Program Files",
            "Program Files (x86)",
            "Program Files (Arm)",
            "ProgramData",
            "System Volume Information",
            "$Recycle.Bin",
            "Recovery",
            "PerfLogs",
            "Public",
            "Shared",
            "Common",
            "Default",
            "Default User",
            "All Users",
            "Desktop",
            "Download",
            "Downloads",
            "Pictures",
            "Videos",
            "Music",
            "Contacts",
            "Favorites",
            "Links",
            "OneDrive",
            "Start Menu",
            "Package Cache",
            "Application Data",
            "Local Settings",
            "Roaming",
            "LocalLow",
            "Local",
            "Templates",
            "Personal",
            "Documents and Settings",
            "System",
            "SystemApps",
            "Windows Kits",
            "Windows.old",
        ]
        .iter()
        .any(|name| word(part, name))
}
fn broad_leaf(part: &[u16]) -> bool {
    [
        "Data",
        "Files",
        "Applications",
        "Apps",
        "Software",
        "Programs",
        "Portable",
        "PortableApps",
        "Tools",
        "Utilities",
        "Games",
        "Backup",
        "Backups",
        "Archive",
        "Archives",
        "Storage",
        "Work",
        "Home",
        "User",
        "User Files",
        "Users",
        "Profiles",
    ]
    .iter()
    .any(|name| word(part, name))
}
fn below(base: &Path, path: &Path) -> bool {
    let a = wide(base);
    let b = wide(path);
    b.len() > a.len() && below_or_equal(&a, &b)
}
fn same(a: &Path, b: &Path) -> bool {
    equal(&wide(a), &wide(b))
}
fn parts_after<'a>(base: &[u16], raw: &'a [u16]) -> Option<Vec<&'a [u16]>> {
    if !below_or_equal(base, raw) || raw.len() <= base.len() + 1 {
        return None;
    }
    Some(raw[base.len() + 1..].split(|u| *u == 92).collect())
}
fn accepted_parts(parts: &[&[u16]], kind: PortableTargetKind, minimum: usize) -> bool {
    parts.len() >= minimum
        && parts.iter().all(|p| !excluded(p))
        && match kind {
            PortableTargetKind::Folder => parts.last().is_some_and(|p| !broad_leaf(p)),
            PortableTargetKind::Executable => true,
        }
}
/// Reject local alternate drive aliases of any known exclusion/profile root.
/// Nonliteral UNC/device redirects cannot be established disjoint (a loopback
/// share can name the same local disk); fail closed without probing the share.
/// Literal local mappings use only QueryDosDevice/drive type.
fn compare_anchor(path: &Path, letter: u16, mapping: &str) -> Result<(), E> {
    if !literal(path) {
        return Err(E::ProtectedOrForeign);
    }
    let (other, _) = qualified_prefixes(path).map_err(|_| E::ProtectedOrForeign)?;
    let lower = |u: u16| if matches!(u, 65..=90) { u + 32 } else { u };
    if lower(other) == lower(letter) {
        return Ok(());
    }
    // An unqualified other drive cannot be asserted different. Fail closed
    // rather than following a redirected source or guessing equivalence.
    let other_mapping = direct_volume_mapping(other).map_err(|_| E::ProtectedOrForeign)?;
    if other_mapping == mapping {
        return Err(E::ProtectedOrForeign);
    }
    Ok(())
}

pub(super) struct Scope {
    path: PathBuf,
    letter: u16,
    mapping: String,
    /// Optional exact physical own profile/AppData base. External app-specific
    /// directory still requires exact current-owner ACL on the target.
    base: Option<PathBuf>,
    profile: Option<PathBuf>,
    blocked: Vec<PathBuf>,
    profiles: PathBuf,
}
impl Scope {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
    pub(super) fn current(
        &self,
        selection: &PortableSelection,
        checkpoint: impl FnMut() -> bool,
    ) -> bool {
        Self::new(selection, checkpoint).is_ok_and(|new| {
            self.mapping == new.mapping
                && wide(&self.path) == wide(&new.path)
                && self.letter == new.letter
                && self.base == new.base
                && self.profile == new.profile
                && self.blocked == new.blocked
                && self.profiles == new.profiles
        })
    }
    pub(super) fn new(
        selection: &PortableSelection,
        mut checkpoint: impl FnMut() -> bool,
    ) -> Result<Self, E> {
        selection.validate().map_err(|_| E::InvalidPath)?;
        let path = PathBuf::from(OsString::from_wide(selection.path.as_wide()));
        let (letter, prefixes) = qualified_prefixes(&path).map_err(|_| E::InvalidPath)?;
        if !checkpoint() {
            return Err(E::Limit);
        }
        let mapping = direct_volume_mapping(letter).map_err(|_| E::UnsafePath)?;
        if !checkpoint() {
            return Err(E::Limit);
        }
        let PortableFolders {
            review,
            profiles,
            low,
            mut blocked,
        } = portable_folders(&mut checkpoint).map_err(|_| E::ProtectedOrForeign)?;
        // Fixed protected roots, including the actual configured locations.
        blocked.extend(review.protected);
        if !checkpoint() {
            return Err(E::Limit);
        }
        for anchor in blocked.iter().chain([
            &profiles,
            &review.profile,
            &review.local,
            &review.roaming,
            &low,
        ]) {
            if !checkpoint() {
                return Err(E::Limit);
            }
            compare_anchor(anchor, letter, &mapping)?;
        }
        let raw = wide(&path);
        // Folder metadata includes immediate children. Do not select a
        // containing folder whose actual configured protected/personal root
        // is nested under it, even if that root uses an ordinary child name.
        if blocked.iter().any(|anchor| {
            let anchor = wide(anchor);
            below_or_equal(&anchor, &raw)
                || (selection.kind == PortableTargetKind::Folder && below_or_equal(&raw, &anchor))
        }) || (selection.kind == PortableTargetKind::Folder
            && [
                &profiles,
                &review.profile,
                &review.local,
                &review.roaming,
                &low,
            ]
            .into_iter()
            .any(|anchor| below_or_equal(&raw, &wide(anchor))))
        {
            return Err(E::ProtectedOrForeign);
        }
        // The entire profile container for other accounts is excluded.
        // Only the exact own ordinary profile can contain an admitted target.
        let in_profile = below(&review.profile, &path);
        if !in_profile && below_or_equal(&wide(&profiles), &wide(&path)) {
            return Err(E::ProtectedOrForeign);
        }
        let mut base = None;
        let mut profile = None;
        if in_profile {
            if !literal(&review.profile) || !below(&profiles, &review.profile) {
                return Err(E::ProtectedOrForeign);
            }
            profile = Some(review.profile.clone());
            // Only default nonredirected AppData subroots, with an actual
            // app-specific descendant. A redirected path is never substituted.
            let expected = [
                (review.local, review.profile.join("AppData").join("Local")),
                (
                    review.roaming,
                    review.profile.join("AppData").join("Roaming"),
                ),
                (low, review.profile.join("AppData").join("LocalLow")),
            ];
            let selected_base = expected
                .iter()
                .find(|(actual, _)| below_or_equal(&wide(actual), &raw));
            if let Some((actual, standard)) = selected_base {
                if !literal(actual)
                    || !same(actual, standard)
                    || !parts_after(&wide(actual), &raw).is_some_and(|parts| {
                        accepted_parts(
                            &parts,
                            selection.kind,
                            1 + usize::from(selection.kind == PortableTargetKind::Executable),
                        )
                    })
                {
                    return Err(E::ProtectedOrForeign);
                }
                base = Some(actual.clone());
            } else {
                // A custom app-specific nested path inside the owned profile,
                // never profile itself, AppData container, or personal folders.
                if !parts_after(&wide(&review.profile), &raw)
                    .is_some_and(|parts| accepted_parts(&parts, selection.kind, 2))
                {
                    return Err(E::ProtectedOrForeign);
                }
                base = profile.clone();
            }
        } else {
            if [&review.local, &review.roaming, &low]
                .into_iter()
                .any(|anchor| below_or_equal(&wide(anchor), &raw))
            {
                return Err(E::ProtectedOrForeign);
            }
            // Exact app-specific fixed drive descendant; at least two
            // components, never a generic volume/data/profile root.
            if prefixes.len() < 3
                || !accepted_parts(
                    &raw[3..].split(|u| *u == 92).collect::<Vec<_>>(),
                    selection.kind,
                    2,
                )
            {
                return Err(E::ProtectedOrForeign);
            }
        }
        Ok(Self {
            path,
            letter,
            mapping,
            base,
            profile,
            blocked,
            profiles,
        })
    }
    /// Physical relation to the independently observed actual own profile/base,
    /// using only metadata handles. Never browse a blocked known folder.
    pub(super) fn physical_base(
        &self,
        chain: &[HeldPath],
        mut checkpoint: impl FnMut() -> bool,
    ) -> bool {
        for base in [&self.profile, &self.base].into_iter().flatten() {
            if !checkpoint() {
                return false;
            }
            let Some(known) = relative::chain_exact(base, false, &mut checkpoint) else {
                return false;
            };
            let Some(last) = known.last() else {
                return false;
            };
            if !chain
                .iter()
                .any(|entry| relative::id(entry) == relative::id(last))
            {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn app_specific_relative_scope_excludes_broad_and_protected_names() {
        let allows = |names: &[&str], kind| {
            let units: Vec<Vec<u16>> = names
                .iter()
                .map(|name| name.encode_utf16().collect())
                .collect();
            let parts: Vec<_> = units.iter().map(Vec::as_slice).collect();
            accepted_parts(&parts, kind, 2)
        };
        assert!(allows(&["Portable", "Fixture"], PortableTargetKind::Folder));
        assert!(allows(
            &["Tools", "Fixture.exe"],
            PortableTargetKind::Executable
        ));
        for names in [
            &["Portable"][..],
            &["Portable", "Data"],
            &["Portable", "RustyClear"],
            &["Portable", "Documents", "Fixture"],
            &["Users", "Other", "Fixture"],
        ] {
            assert!(!allows(names, PortableTargetKind::Folder));
        }
    }
}
