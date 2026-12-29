//! Explicit exact shortcut evidence. Only current consented F03 RAM hints are
//! reopened, no menu/profile enumeration, target resolution or execution.
use super::{
    app_paths,
    files::{self, HeldTree},
    limits::Scan,
    registry,
    relative::{self, ShortcutContent, Stamp},
    scope,
};
use crate::{
    data_path::{review_folders, shortcut_folder_unverified},
    metadata::strict_shortcut_target,
    security::acl,
    storage_guard::native::{HeldPath, direct_volume_mapping, qualified_prefixes},
};
use rustyclear_domain::{
    ApplicationScope, EvidenceCoverageStatus as Status, EvidenceFileOrigin as FileOrigin,
    EvidenceNativeEvent, EvidenceNativeObject, EvidenceObjectKind, EvidenceOrigin,
    EvidenceOriginReason as Reason, EvidenceScanScope, EvidenceShortcutHint, EvidenceShortcutProof,
    EvidenceShortcutSource as ShortcutSource, EvidenceSourceKind as Source,
    MAX_EVIDENCE_SHORTCUT_BYTES, ObjectLocation, UserSid,
};
use std::{
    ffi::OsString,
    ops::ControlFlow,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsRawHandle,
    },
    path::{Path, PathBuf},
};
use windows::Win32::Foundation::HANDLE;

const SOURCE: Source = Source::InstallTree;
const ORIGIN: FileOrigin = FileOrigin::DirectShortcut;
#[derive(PartialEq, Eq)]
struct SourcePlan {
    root: PathBuf,
    base: PathBuf,
    profile: Option<PathBuf>,
}
fn same_path(left: &Path, right: &Path) -> bool {
    scope::wide(left) == scope::wide(right)
}
/// Current fixed source only, with strict nonredirected ordinary default
/// spelling. Known Folder retrieval uses DONT_VERIFY and never creates.
fn plan(
    source: ShortcutSource,
    tree: &scope::TreeScope,
    request: &EvidenceScanScope,
) -> Option<SourcePlan> {
    if !source.matches_scope(&request.application.scope) {
        return None;
    }
    let folders = review_folders().ok()?;
    if !same_path(folders.protected.first()?, &tree.windows) {
        return None;
    }
    if matches!(request.application.scope, ApplicationScope::User(_))
        && tree
            .profile
            .as_ref()
            .is_none_or(|profile| !same_path(profile, &folders.profile))
    {
        return None;
    }
    let current_profile = folders.profile.clone();
    let actual = shortcut_folder_unverified(source).ok()?;
    let volume = qualified_prefixes(&tree.windows)
        .ok()?
        .1
        .into_iter()
        .next()?;
    let (base, root, profile) = match source {
        ShortcutSource::StartMenuCurrentUser => {
            let base = folders.profile.join("AppData").join("Roaming");
            if !same_path(&folders.roaming, &base)
                || actual
                    .profile
                    .as_ref()
                    .is_none_or(|profile| !same_path(profile, &folders.profile))
            {
                return None;
            }
            let root = base.join("Microsoft").join("Windows").join("Start Menu");
            (base, root, Some(folders.profile))
        }
        ShortcutSource::DesktopCurrentUser => {
            let root = folders.profile.join("Desktop");
            (folders.profile, root, None)
        }
        ShortcutSource::StartMenuCommon => {
            let base = volume.join("ProgramData");
            if !same_path(folders.protected.get(3)?, &base) {
                return None;
            }
            let root = base.join("Microsoft").join("Windows").join("Start Menu");
            (base, root, None)
        }
        ShortcutSource::DesktopCommon => {
            let base = volume.join("Users").join("Public");
            let root = base.join("Desktop");
            (base, root, None)
        }
    };
    if matches!(request.application.scope, ApplicationScope::Machine)
        && (scope::below_or_equal(&scope::wide(&current_profile), &scope::wide(&base))
            || scope::below_or_equal(&scope::wide(&base), &scope::wide(&current_profile)))
    {
        return None;
    }
    if !same_path(&actual.base, &base)
        || !same_path(&actual.path, &root)
        || !scope::below(&base, &root)
        || scope::below_or_equal(&scope::wide(&tree.windows), &scope::wide(&root))
    {
        return None;
    }
    Some(SourcePlan {
        root,
        base,
        profile,
    })
}
struct ReadBudget {
    attempts: u32,
    reserved: u64,
}
impl ReadBudget {
    fn reserve(&mut self, length: u64) -> bool {
        if !(1..=MAX_EVIDENCE_SHORTCUT_BYTES).contains(&length)
            || self.attempts >= 16
            || self.reserved.saturating_add(length) > 16 * MAX_EVIDENCE_SHORTCUT_BYTES
        {
            return false;
        }
        self.attempts += 1;
        self.reserved += length;
        true
    }
}
struct HeldShortcut {
    source: ShortcutSource,
    plan: SourcePlan,
    mapping: (u16, String),
    base: Vec<HeldPath>,
    root: Vec<HeldPath>,
    profile: Option<Vec<HeldPath>>,
    child: Vec<HeldPath>,
    stamp: Stamp,
    content: ShortcutContent,
}
impl HeldShortcut {
    fn open<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        hint: &EvidenceShortcutHint,
        request: &EvidenceScanScope,
        held_tree: &HeldTree,
        scan: &mut Scan<'_, F>,
    ) -> Option<Self> {
        let tree = &held_tree.tree;
        hint.validate().ok()?;
        if !scan.checkpoint() || !hint.source.matches_scope(&request.application.scope) {
            return None;
        }
        let raw = hint.path.as_wide();
        if raw
            .iter()
            .any(|unit| *unit < 32 || matches!(*unit, 34 | 37 | 126))
        {
            return None;
        }
        let path = PathBuf::from(OsString::from_wide(raw));
        let (_, prefixes) = qualified_prefixes(&path).ok()?;
        if !path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
            || tree.competing(&path)
            || scope::below_or_equal(&scope::wide(&tree.root), &scope::wide(&path))
        {
            return None;
        }
        let plan = plan(hint.source, tree, request)?;
        let (_, root_prefixes) = qualified_prefixes(&plan.root).ok()?;
        if prefixes.len() <= root_prefixes.len()
            || !same_path(prefixes.get(root_prefixes.len() - 1)?, &plan.root)
        {
            return None;
        }
        if !scan.checkpoint() {
            return None;
        }
        let mapping = tree.reference_mapping(&path)?;
        let base = relative::chain_exact(&plan.base, false, || scan.checkpoint())?;
        let base_id = relative::id(base.last()?);
        let profile = if let Some(path) = plan.profile.as_ref() {
            let chain = relative::chain_exact(path, false, || scan.checkpoint())?;
            if !files::ancestor(&base, relative::id(chain.last()?)) {
                return None;
            }
            Some(chain)
        } else {
            None
        };
        if matches!(request.application.scope, ApplicationScope::User(_)) {
            let profile_id = profile
                .as_ref()
                .and_then(|chain| chain.last())
                .map_or(base_id, relative::id);
            if Some(profile_id) != held_tree.profile_identity() {
                return None;
            }
        } else if Some(relative::id(base.first()?)) != held_tree.windows_volume_identity() {
            return None;
        }
        let root = relative::chain_exact(&plan.root, false, || scan.checkpoint())?;
        if !files::ancestor(&root, base_id) {
            return None;
        }
        let root_leaf = root.last()?;
        let child = relative::exact_reference_chain(
            root_leaf,
            &path,
            hint.identity,
            |path, part| !tree.competing(path) && !scope::excluded_component(part),
            || scan.checkpoint(),
        )?;
        if !child.iter().enumerate().all(|(index, entry)| {
            scan.checkpoint()
                && relative::recheck(entry, index + 1 < child.len())
                    .is_some_and(|stamp| stamp.attributes & 4 == 0)
        }) {
            return None;
        }
        let leaf = child.last()?;
        let stamp = relative::recheck(leaf, false)?;
        if stamp.identity != hint.identity
            || stamp.links != 1
            || stamp.logical != hint.logical_bytes
            || stamp.last_write()? != hint.last_write
            || stamp.attributes & 4 != 0
        {
            return None;
        }
        let parent = if child.len() == 1 {
            root_leaf
        } else {
            child.get(child.len() - 2)?
        };
        if !scan.checkpoint() {
            return None;
        }
        let content = ShortcutContent::open(parent, leaf, stamp)?;
        Some(Self {
            source: hint.source,
            plan,
            mapping,
            base,
            root,
            profile,
            child,
            stamp,
            content,
        })
    }
    fn current<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &self,
        request: &EvidenceScanScope,
        tree: &scope::TreeScope,
        scan: &mut Scan<'_, F>,
    ) -> bool {
        scan.binding_checkpoint()
            && direct_volume_mapping(self.mapping.0).is_ok_and(|value| value == self.mapping.1)
            && plan(self.source, tree, request).is_some_and(|actual| actual == self.plan)
            && files::chain_still_valid(&self.base, scan)
            && files::chain_still_valid(&self.root, scan)
            && self
                .profile
                .as_ref()
                .is_none_or(|profile| files::chain_still_valid(profile, scan))
            && app_paths::exe_chain_current(&self.child, self.stamp, scan)
            && scan.binding_checkpoint()
            && self.content.current()
    }
    fn read<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &mut self,
        budget: &mut ReadBudget,
        scan: &mut Scan<'_, F>,
    ) -> Option<Vec<u8>> {
        if !scan.binding_checkpoint() || !budget.reserve(self.stamp.logical) {
            return None;
        }
        let bytes = self.content.read()?;
        scan.record_shortcut_read(bytes.len() as u64);
        if !scan.binding_checkpoint() || !self.content.current() {
            return None;
        }
        Some(bytes)
    }
}
fn matches_target(bytes: &[u8], executable: &Path) -> bool {
    let actual: Vec<_> = executable.as_os_str().encode_wide().collect();
    strict_shortcut_target(bytes)
        .is_some_and(|target| app_paths::same_exact_dos_spelling(target.as_wide(), &actual))
}
/// Keep only bounded transient proof bytes and held file/ancestor handles until
/// the last callback and final exact reread. No raw bytes or target string
/// escapes the worker. Any lost emitted binding discards the entire scan.
pub(super) fn scan<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    request: &EvidenceScanScope,
    owner: &UserSid,
    root_confirmed: bool,
    held_tree: Option<&HeldTree>,
    scan: &mut Scan<'_, F>,
) -> (Status, Reason) {
    if request.shortcut_hints_limited {
        return (Status::Truncated, Reason::Limit);
    }
    if request.shortcut_hints.is_empty() {
        return (Status::Unavailable, Reason::NoExactAnchor);
    }
    let Some(executable) = request.executable_hint.as_ref() else {
        return (Status::Unavailable, Reason::NoExactAnchor);
    };
    if !root_confirmed || !scan.checkpoint() {
        return (Status::Unavailable, Reason::ScopeUnavailable);
    }
    if !registry::verify_root(request, scan) {
        scan.invalidate_binding(SOURCE);
        return (Status::Partial, Reason::Invalidated);
    }
    let Some(path) = app_paths::literal_path(&executable.path) else {
        scan.issue(SOURCE);
        return (Status::Unavailable, Reason::ReferenceMismatch);
    };
    // No reopen or alternative selected root after a tree batch. Only the
    // exact source chain retained by this same scan may corroborate a link.
    let Some(tree) = held_tree else {
        scan.issue(SOURCE);
        return (Status::Unavailable, Reason::ScopeUnavailable);
    };
    let Some(root) = tree.root.last() else {
        scan.issue(SOURCE);
        return (Status::Unavailable, Reason::ScopeUnavailable);
    };
    let Some(exe_chain) = relative::exact_reference_chain(
        root,
        &path,
        executable.identity,
        |path, part| !tree.tree.competing(path) && !tree.tree.excluded(part),
        || scan.checkpoint(),
    ) else {
        scan.issue(SOURCE);
        return (Status::Unavailable, Reason::ReferenceMismatch);
    };
    let Some(exe) = exe_chain.last() else {
        scan.issue(SOURCE);
        return (Status::Unavailable, Reason::ReferenceMismatch);
    };
    let Some(exe_stamp) = relative::recheck(exe, false).filter(|stamp| {
        stamp.identity == executable.identity && stamp.links == 1 && stamp.attributes & 4 == 0
    }) else {
        scan.issue(SOURCE);
        return (Status::Unavailable, Reason::ReferenceMismatch);
    };
    let own = matches!(request.application.scope, ApplicationScope::User(_)).then_some(owner);
    let mut budget = ReadBudget {
        attempts: 0,
        reserved: 0,
    };
    let mut retained = Vec::new();
    let mut omitted = false;
    for hint in &request.shortcut_hints {
        if !scan.observe(SOURCE) {
            omitted = true;
            break;
        }
        let Some(mut item) = HeldShortcut::open(hint, request, tree, scan) else {
            scan.skip(SOURCE);
            omitted = true;
            continue;
        };
        let Some(bytes) = item.read(&mut budget, scan) else {
            scan.skip(SOURCE);
            omitted = true;
            continue;
        };
        if !matches_target(&bytes, &exe.path)
            || !item.current(request, &tree.tree, scan)
            || !app_paths::exe_chain_current(&exe_chain, exe_stamp, scan)
        {
            scan.skip(SOURCE);
            omitted = true;
            continue;
        }
        let Some(leaf) = item.child.last() else {
            scan.skip(SOURCE);
            omitted = true;
            continue;
        };
        let owner_sid = match acl::selected_candidate_owner(HANDLE(leaf.file.as_raw_handle()), own)
        {
            Ok(owner) => Some(owner),
            Err(_) => {
                scan.issue(SOURCE);
                None
            }
        };
        let Some(snapshot) = files::snapshot(item.stamp, false) else {
            scan.skip(SOURCE);
            omitted = true;
            continue;
        };
        if !scan.checkpoint() || !item.content.current() {
            scan.skip(SOURCE);
            omitted = true;
            continue;
        }
        let object = EvidenceNativeObject {
            source: SOURCE,
            kind: EvidenceObjectKind::File,
            location: ObjectLocation::File {
                path: hint.path.clone(),
                identity: Some(item.stamp.identity),
                owner_sid,
            },
            snapshot,
            link_count: Some(1),
            origins: vec![EvidenceOrigin::InstallTree],
            registry_proof: None,
            value_read: None,
            file_origin: Some(ORIGIN),
            shortcut_proof: Some(EvidenceShortcutProof {
                source: hint.source,
                last_write: hint.last_write,
                target_identity: exe_stamp.identity,
            }),
        };
        if scan.push_shortcut(object) {
            retained.push((item, bytes));
        } else {
            omitted = true;
            break;
        }
    }
    let stable = retained.iter_mut().all(|(item, before)| {
        item.current(request, &tree.tree, scan)
            && item
                .read(&mut budget, scan)
                .is_some_and(|after| &after == before && matches_target(&after, &exe.path))
            && item.current(request, &tree.tree, scan)
    }) && app_paths::exe_chain_current(&exe_chain, exe_stamp, scan)
        && tree.binding_still_current(request, scan);
    if !stable {
        scan.invalidate_binding(SOURCE);
        return (Status::Partial, Reason::Invalidated);
    }
    if retained.is_empty() {
        (Status::Unavailable, Reason::ReferenceMismatch)
    } else if omitted {
        (Status::Partial, Reason::ReferenceMismatch)
    } else {
        (Status::Complete, Reason::Completed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shortcut_budget_reserves_failed_attempts_and_never_refunds() {
        let mut budget = ReadBudget {
            attempts: 0,
            reserved: 0,
        };
        assert!(!budget.reserve(0));
        assert!(!budget.reserve(MAX_EVIDENCE_SHORTCUT_BYTES + 1));
        for _ in 0..16 {
            assert!(budget.reserve(MAX_EVIDENCE_SHORTCUT_BYTES));
        }
        assert!(!budget.reserve(1));
        assert_eq!(budget.reserved, 16 * MAX_EVIDENCE_SHORTCUT_BYTES);
    }
}
