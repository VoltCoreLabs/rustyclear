//! Selected install-tree metadata only. Directory reads are handle-bound, child
//! opens single relative components, no following reparse/hardlink destinations.
use super::{
    directory,
    limits::{Scan, observed_now},
    registry,
    relative::{self, Stamp},
    scope::{self, TreeScope},
};
use crate::{
    security::acl,
    storage_guard::native::{HeldPath, proper_component},
};
use rustyclear_domain::{
    ApplicationScope, EvidenceCoverageStatus as Status, EvidenceFileOrigin as FileOrigin,
    EvidenceNativeEvent, EvidenceNativeObject, EvidenceObjectKind as Kind,
    EvidenceOrigin as Origin, EvidenceScanScope, EvidenceSourceKind as Source, FileIdentity,
    ObjectLocation, ObjectSnapshot, UserSid, WindowsText,
};
use std::{
    collections::HashSet,
    ffi::OsString,
    ops::ControlFlow,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsRawHandle,
    },
};
use windows::{
    Win32::{
        Foundation::{ERROR_NO_MORE_FILES, HANDLE},
        Storage::FileSystem::{
            FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, GetFileInformationByHandleEx,
        },
    },
    core::HRESULT,
};

const SOURCE: Source = Source::InstallTree;
const MAX_DEPTH: usize = 16;
const MAX_DIRS: usize = 512;
const DIR_WORDS: usize = 8192; // bounded aligned 64KiB directory metadata buffer
// System/device/reparse/offline, recall-on-open/data-access and unpinned.
// A directory metadata open/list can otherwise fetch remote placeholder data.
const SKIP_ATTRIBUTES: u32 = 0x4 | 0x40 | 0x400 | 0x1000 | 0x0004_0000 | 0x0040_0000 | 0x0010_0000;
const DIRECTORY: u32 = 0x10;
struct Walker {
    seen: HashSet<FileIdentity>,
    directories: usize,
    limited: bool,
}
pub(super) fn ancestor(chain: &[HeldPath], id: FileIdentity) -> bool {
    chain
        .iter()
        .take(chain.len().saturating_sub(1))
        .any(|entry| relative::id(entry) == id)
}
pub(super) fn chain_still_valid<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    chain: &[HeldPath],
    scan: &mut Scan<'_, F>,
) -> bool {
    chain
        .iter()
        .all(|entry| scan.binding_checkpoint() && relative::recheck(entry, true).is_some())
}
pub(super) fn snapshot(stamp: Stamp, directory: bool) -> Option<ObjectSnapshot> {
    Some(ObjectSnapshot {
        observed_at: observed_now()?,
        logical_bytes: (!directory).then_some(stamp.logical),
        allocated_bytes: (!directory).then_some(stamp.allocated),
        content_sha256: None,
    })
}
/// Emit only stable exact held metadata. Owner evidence is restricted to actual
/// bounded owner/DACL observations; absence is unknown, never fabricated.
fn record<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    entry: &HeldPath,
    directory: bool,
    origin: FileOrigin,
    own: Option<&UserSid>,
    scan: &mut Scan<'_, F>,
) -> Option<EvidenceNativeObject> {
    if !scan.checkpoint() {
        return None;
    }
    let before = relative::recheck(entry, directory)?;
    if before.attributes & SKIP_ATTRIBUTES != 0 {
        return None;
    }
    if !scan.checkpoint() {
        return None;
    }
    let owner = match acl::selected_candidate_owner(HANDLE(entry.file.as_raw_handle()), own) {
        Ok(owner) => Some(owner),
        Err(_) => {
            scan.issue(SOURCE);
            None
        }
    };
    if !scan.checkpoint() {
        return None;
    }
    let after = relative::recheck(entry, directory)?;
    if before != after {
        return None;
    }
    if !directory && before.links > 1 {
        scan.issue(SOURCE);
    }
    let path = WindowsText::new(entry.path.as_os_str().encode_wide().collect()).ok()?;
    Some(EvidenceNativeObject {
        source: SOURCE,
        kind: if directory {
            Kind::Directory
        } else {
            Kind::File
        },
        location: ObjectLocation::File {
            path,
            identity: Some(before.identity),
            owner_sid: owner,
        },
        snapshot: snapshot(before, directory)?,
        link_count: Some(before.links),
        origins: vec![Origin::InstallTree],
        registry_proof: None,
        value_read: None,
        file_origin: Some(origin),
        shortcut_proof: None,
    })
}
pub(super) fn next_entries(
    dir: &HeldPath,
    first: bool,
    words: &mut [u64],
) -> Result<Option<Vec<directory::Entry>>, ()> {
    words.fill(0);
    // SAFETY: held verified ordinary directory with list access, 8-byte aligned
    // initialized bounded metadata buffer. Native continuation on same handle.
    let result = unsafe {
        GetFileInformationByHandleEx(
            HANDLE(dir.file.as_raw_handle()),
            if first {
                FileIdExtdDirectoryRestartInfo
            } else {
                FileIdExtdDirectoryInfo
            },
            words.as_mut_ptr().cast(),
            std::mem::size_of_val(words) as u32,
        )
    };
    match result {
        Err(error) if error.code() == HRESULT::from_win32(ERROR_NO_MORE_FILES.0) => Ok(None),
        Err(_) => Err(()),
        Ok(()) => {
            // SAFETY: all words initialized before call; bytes remain in live aligned allocation.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    words.as_ptr().cast::<u8>(),
                    std::mem::size_of_val(words),
                )
            };
            directory::parse(bytes).map(Some).ok_or(())
        }
    }
}
fn walk<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    dir: &HeldPath,
    depth: usize,
    tree: &TreeScope,
    own: Option<&UserSid>,
    state: &mut Walker,
    scan: &mut Scan<'_, F>,
) {
    if !scan.checkpoint() {
        return;
    }
    if state.directories >= MAX_DIRS {
        state.limited = true;
        scan.issue(SOURCE);
        return;
    }
    state.directories += 1;
    let Some(before) = relative::recheck(dir, true) else {
        scan.issue(SOURCE);
        return;
    };
    let mut buffer = vec![0u64; DIR_WORDS];
    let mut first = true;
    let mut names = HashSet::new();
    loop {
        if !scan.checkpoint() {
            break;
        }
        if relative::recheck(dir, true).is_none() {
            scan.issue(SOURCE);
            break;
        }
        let entries = match next_entries(dir, first, &mut buffer) {
            Ok(None) => break,
            Ok(Some(entries)) => entries,
            Err(_) => {
                scan.issue(SOURCE);
                break;
            }
        };
        let mut progress = false;
        for entry in entries {
            if entry.name.as_slice() == [46] || entry.name.as_slice() == [46, 46] {
                continue;
            }
            if !scan.observe(SOURCE) {
                return;
            }
            if !names.insert(entry.name.clone()) {
                scan.skip(SOURCE);
                continue;
            }
            progress = true;
            if entry.attributes & SKIP_ATTRIBUTES != 0
                || !proper_component(&entry.name)
                || tree.excluded(&entry.name)
            {
                scan.skip(SOURCE);
                continue;
            }
            let path = dir.path.join(OsString::from_wide(&entry.name));
            if tree.competing(&path) || path.as_os_str().encode_wide().count() > 32767 {
                scan.skip(SOURCE);
                continue;
            }
            let directory = entry.attributes & DIRECTORY != 0;
            if directory && (depth >= MAX_DEPTH || state.directories >= MAX_DIRS) {
                state.limited = true;
                scan.skip(SOURCE);
                continue;
            }
            // The actual ID from this directory record is compared with the
            // opened child. Never take a name, case fold or claimed path as identity.
            let Some(child) =
                relative::observed_child(dir, &entry.name, path, directory, entry.identity, || {
                    scan.checkpoint()
                })
            else {
                scan.skip(SOURCE);
                continue;
            };
            let identity = relative::id(&child);
            if !state.seen.insert(identity) {
                scan.skip(SOURCE);
                continue;
            }
            let Some(object) = record(&child, directory, tree.origin, own, scan) else {
                scan.skip(SOURCE);
                continue;
            };
            if !scan.push(object) {
                return;
            }
            if directory {
                walk(&child, depth + 1, tree, own, state, scan);
            }
        }
        if !progress && !first {
            scan.issue(SOURCE);
            break;
        }
        first = false;
    }
    // Changed last-write/change/size/link metadata or canonical identity means
    // no complete traversal claim. This is not an atomic filesystem snapshot.
    if scan.binding_checkpoint() && relative::recheck(dir, true) != Some(before) {
        scan.issue(SOURCE);
    }
}
/// Retain the same independently scoped physical base/profile/system/root
/// handles for both tree enumeration and a single exact executable reference.
/// Opening this proof alone never lists directories or reads file contents.
pub(super) struct HeldTree {
    pub tree: TreeScope,
    pub root: Vec<HeldPath>,
    base: Vec<HeldPath>,
    profile: Option<Vec<HeldPath>>,
    windows: Vec<HeldPath>,
}
impl HeldTree {
    pub(super) fn open<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        request: &EvidenceScanScope,
        list_root: bool,
        scan: &mut Scan<'_, F>,
    ) -> Option<Self> {
        if !scan.checkpoint() {
            return None;
        }
        let tree = scope::tree(request, || scan.checkpoint())?;
        Self::open_scoped(tree, list_root, scan)
    }
    fn open_scoped<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        tree: TreeScope,
        list_root: bool,
        scan: &mut Scan<'_, F>,
    ) -> Option<Self> {
        Self::open_scoped_checked(tree, list_root, &mut || scan.checkpoint())
    }
    fn open_scoped_checked<C: FnMut() -> bool>(
        tree: TreeScope,
        list_root: bool,
        checkpoint: &mut C,
    ) -> Option<Self> {
        if !tree.mappings_still_current(&mut *checkpoint) {
            return None;
        }
        // Preserve ordinary F05 path qualification; explicitly expanded C2
        // uses exact component spelling for its complete source chain.
        let open = |path: &std::path::Path, list: bool, checkpoint: &mut C| {
            if tree.exact_paths {
                relative::chain_exact(path, list, checkpoint)
            } else {
                relative::chain(path, list, checkpoint)
            }
        };
        let base = open(&tree.base, false, checkpoint)?;
        let base_id = relative::id(base.last()?);
        let profile = if let Some(path) = &tree.profile {
            let chain = open(path, false, checkpoint)?;
            if !ancestor(&base, relative::id(chain.last()?)) {
                return None;
            }
            Some(chain)
        } else {
            None
        };
        let windows = open(&tree.windows, false, checkpoint)?;
        let windows_id = relative::id(windows.last()?);
        if tree.origin == FileOrigin::SelectedProgramDataRoot
            && relative::id(base.first()?) != relative::id(windows.first()?)
        {
            return None;
        }
        if !tree.mappings_still_current(&mut *checkpoint) {
            return None;
        }
        let root = open(&tree.root, list_root, checkpoint)?;
        if !ancestor(&root, base_id)
            || root.iter().any(|entry| relative::id(entry) == windows_id)
            || (tree.exact_paths && relative::recheck(root.last()?, true)?.attributes & 4 != 0)
        {
            return None;
        }
        Some(Self {
            tree,
            root,
            base,
            profile,
            windows,
        })
    }
    /// F07/F06 BackupOnly exact review: caller has separately verified the current primary's
    /// literal locator and a prior accepted root/file witness. Reuse the
    /// existing classified source without adding scope or LIST rights, force
    /// exact component spelling for this specific preflight chain.
    pub(super) fn open_uninstall_preflight(
        request: &EvidenceScanScope,
        expected_origin: FileOrigin,
        mut checkpoint: impl FnMut() -> bool,
    ) -> Option<Self> {
        if !checkpoint() {
            return None;
        }
        let mut tree = scope::tree(request, &mut checkpoint)?;
        if tree.origin != expected_origin {
            return None;
        }
        tree.exact_paths = true;
        Self::open_scoped_checked(tree, false, &mut checkpoint)
    }
    /// Physical portion only. F07/F06 independently repeat the same selected
    /// registration/locator bytes and key stamps; do not re-read aliases or
    /// duplicate locator values here. No LIST or new physical path opens.
    pub(super) fn uninstall_preflight_current(
        &self,
        request: &EvidenceScanScope,
        mut checkpoint: impl FnMut() -> bool,
    ) -> bool {
        fn current(chain: &[HeldPath], checkpoint: &mut impl FnMut() -> bool) -> bool {
            chain
                .iter()
                .all(|entry| checkpoint() && relative::recheck(entry, true).is_some())
        }
        checkpoint()
            && self.tree.mappings_still_current(&mut checkpoint)
            && current(&self.root, &mut checkpoint)
            && current(&self.base, &mut checkpoint)
            && current(&self.windows, &mut checkpoint)
            && self
                .profile
                .as_ref()
                .is_none_or(|chain| current(chain, &mut checkpoint))
            && self
                .tree
                .selected_base_still_current(request, &mut checkpoint)
            && checkpoint()
    }
    pub(super) fn profile_identity(&self) -> Option<FileIdentity> {
        self.profile.as_ref()?.last().map(relative::id)
    }
    pub(super) fn windows_volume_identity(&self) -> Option<FileIdentity> {
        self.windows.first().map(relative::id)
    }
    pub(super) fn binding_still_current<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &self,
        request: &EvidenceScanScope,
        scan: &mut Scan<'_, F>,
    ) -> bool {
        scan.binding_checkpoint()
            && self
                .tree
                .mappings_still_current(|| scan.binding_checkpoint())
            && chain_still_valid(&self.root, scan)
            && chain_still_valid(&self.base, scan)
            && chain_still_valid(&self.windows, scan)
            && self
                .profile
                .as_ref()
                .is_none_or(|chain| chain_still_valid(chain, scan))
            && self
                .tree
                .selected_base_still_current(request, || scan.binding_checkpoint())
            && registry::verify_root_final(request, scan)
    }
}

pub(super) fn scan<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    request: &EvidenceScanScope,
    owner: &UserSid,
    scan: &mut Scan<'_, F>,
) -> (Status, Option<HeldTree>) {
    if !scan.checkpoint() {
        return (Status::Partial, None);
    }
    // Reacquire explicit live registration after preceding progress callbacks.
    if !registry::verify_root(request, scan) {
        scan.invalidate_binding(SOURCE);
        return (Status::Unavailable, None);
    }
    let (origin, tree) = scope::classified_tree(request, || scan.checkpoint());
    if !scan.begin_file_origin(origin) {
        return (Status::Partial, None);
    }
    let Some(held) = tree.and_then(|tree| HeldTree::open_scoped(tree, true, scan)) else {
        scan.issue(SOURCE);
        return (Status::Unavailable, None);
    };
    let Some(dir) = held.root.last() else {
        scan.issue(SOURCE);
        return (Status::Unavailable, None);
    };
    let own = matches!(request.application.scope, ApplicationScope::User(_)).then_some(owner);
    let mut state = Walker {
        seen: HashSet::new(),
        directories: 0,
        limited: false,
    };
    state.seen.insert(relative::id(dir));
    if !scan.observe(SOURCE) {
        return (Status::Partial, None);
    }
    let Some(object) = record(dir, true, origin, own, scan) else {
        scan.skip(SOURCE);
        return (Status::Unavailable, None);
    };
    let root_emitted = scan.push_root(object, origin);
    if root_emitted {
        walk(dir, 0, &held.tree, own, &mut state, scan);
    }
    // Deliver the final batch before releasing the source-chain handles.
    scan.flush_before_binding();
    // If final exact binding fails, all previously emitted rows are stale, not Partial.
    if !held.binding_still_current(request, scan) {
        scan.invalidate_binding(SOURCE);
    }
    let status = if !root_emitted {
        Status::Unavailable
    } else if state.limited {
        Status::Truncated
    } else {
        Status::Complete
    };
    (status, root_emitted.then_some(held))
}
