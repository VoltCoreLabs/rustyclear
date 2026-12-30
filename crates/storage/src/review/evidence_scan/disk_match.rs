//! Bounded grouping of one previously accepted historical file observation.
//! No filesystem, registry, token or provider reads, no path normalization,
//! and no inference about current existence, ownership or reclaimable bytes.
use super::snapshots::SnapshotRowWitness;
use crate::StorageError;
use rustyclear_domain::{
    DiskBranch, DiskFile, DiskObservation, DiskTotals, EvidenceFileOrigin, EvidenceObjectKind,
    FileIdentity, MAX_EVIDENCE_OBJECTS, MAX_EVIDENCE_PATH_UNITS, ObjectLocation,
    SnapshotCapturedOrigin, SnapshotOwnerMetadata, UserSid, WindowsText, snapshot_label_safe,
    snapshot_literal_file_path_valid,
};
use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_WORK: Duration = Duration::from_secs(20);
const MAX_LABEL_UNITS: usize = 4096;

struct Budget<'a> {
    deadline: Instant,
    cancel: &'a AtomicBool,
}
impl Budget<'_> {
    fn check(&self) -> Result<(), StorageError> {
        if self.cancel.load(Ordering::Acquire) {
            Err(StorageError::SnapshotCancelled)
        } else if Instant::now() >= self.deadline {
            Err(StorageError::SnapshotLimit)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy)]
struct FileRow<'a> {
    witness: &'a SnapshotRowWitness,
    path: &'a [u16],
    id: FileIdentity,
    owner: Option<&'a UserSid>,
    origin: EvidenceFileOrigin,
    literal: bool,
    links: u32,
}
impl FileRow<'_> {
    fn is_file(&self) -> bool {
        self.witness.metadata.kind == EvidenceObjectKind::File
    }
    fn known_owner(&self) -> bool {
        self.witness.metadata.owner == SnapshotOwnerMetadata::KnownCurrentUser
            && self.owner.is_some()
    }
}

/// The exact raw literal path group. Retain the representative only for
/// testing equality; it is never selected as the winner of a duplicate group.
struct PathGroup {
    first: usize,
    count: usize,
    different_id_or_kind: bool,
    has_file: bool,
}
struct Index<'a> {
    rows: Vec<FileRow<'a>>,
    paths: HashMap<&'a [u16], PathGroup>,
    physical: HashMap<FileIdentity, Vec<usize>>,
}
fn scan_rows<'a>(
    witnesses: &'a [SnapshotRowWitness],
    budget: &Budget<'_>,
) -> Result<Index<'a>, StorageError> {
    if witnesses.len() > MAX_EVIDENCE_OBJECTS {
        return Err(StorageError::SnapshotLimit);
    }
    let mut index = Index {
        rows: Vec::new(),
        paths: HashMap::new(),
        physical: HashMap::new(),
    };
    let mut ordinals = HashSet::new();
    let mut objects = HashSet::new();
    let mut units = 0usize;
    for witness in witnesses {
        budget.check()?;
        if !ordinals.insert(witness.ordinal) || !objects.insert(witness.object_id) {
            return Err(StorageError::CorruptDatabase);
        }
        let origin = match witness.origin {
            SnapshotCapturedOrigin::Registry(_) => {
                // Registry snapshots are not disk files and contribute no
                // metrics. The caller verifies their stored shape separately.
                if !matches!(
                    &witness.location,
                    ObjectLocation::RegistryKey { .. } | ObjectLocation::RegistryValue { .. }
                ) {
                    return Err(StorageError::CorruptDatabase);
                }
                continue;
            }
            SnapshotCapturedOrigin::File(
                origin @ (EvidenceFileOrigin::StandardInstallRoot
                | EvidenceFileOrigin::SelectedLocalLowRoot),
            ) => origin,
            _ => return Err(StorageError::CorruptDatabase),
        };
        let ObjectLocation::File {
            path,
            identity: Some(id),
            owner_sid,
        } = &witness.location
        else {
            return Err(StorageError::CorruptDatabase);
        };
        let metadata = witness.metadata;
        let Some(links) = metadata.link_count.filter(|&n| n > 0) else {
            return Err(StorageError::CorruptDatabase);
        };
        if id.file_id == [0; 16]
            || metadata.registry_type.is_some()
            || metadata.value_read.is_some()
            || metadata.owner == SnapshotOwnerMetadata::NotApplicable
            || match metadata.kind {
                EvidenceObjectKind::File => metadata.logical_bytes.is_none(),
                EvidenceObjectKind::Directory => {
                    metadata.logical_bytes.is_some() || metadata.allocated_bytes.is_some()
                }
                _ => true,
            }
        {
            return Err(StorageError::CorruptDatabase);
        }
        units = units
            .checked_add(path.as_wide().len())
            .filter(|&n| n <= MAX_EVIDENCE_PATH_UNITS)
            .ok_or(StorageError::SnapshotLimit)?;
        let row = FileRow {
            witness,
            path: path.as_wide(),
            id: *id,
            owner: owner_sid.as_ref(),
            origin,
            literal: snapshot_literal_file_path_valid(path),
            links,
        };
        let position = index.rows.len();
        let group = index.paths.entry(row.path).or_insert(PathGroup {
            first: position,
            count: 0,
            different_id_or_kind: false,
            has_file: false,
        });
        if group.count > 0 {
            let first = index.rows[group.first];
            group.different_id_or_kind |= first.id != row.id || first.is_file() != row.is_file();
        }
        group.count += 1;
        group.has_file |= row.is_file();
        index.physical.entry(row.id).or_default().push(position);
        index.rows.push(row);
    }
    Ok(index)
}

fn relative<'a>(root: &[u16], path: &'a [u16]) -> Option<&'a [u16]> {
    // Strict same UTF-16 spelling incl any recorded DOS prefix/case; a
    // boundary must be an actual separator. No alternate spelling lookup.
    let rest = path.strip_prefix(root)?.strip_prefix(&[92])?;
    (!rest.is_empty()).then_some(rest)
}
fn branch_path<'a>(root: &[u16], path: &'a [u16]) -> Option<&'a [u16]> {
    let rest = relative(root, path)?;
    let first_separator = rest.iter().position(|&unit| unit == 92)?;
    (first_separator > 0).then_some(&path[..root.len() + 1 + first_separator])
}
fn qualified(root: FileRow<'_>, row: FileRow<'_>) -> bool {
    row.literal
        && row.known_owner()
        && row.owner == root.owner
        && row.origin == root.origin
        && row.id.volume_serial == root.id.volume_serial
        && relative(root.path, row.path).is_some()
}
fn safe_label(units: &[u16]) -> Option<String> {
    if units.len() > MAX_LABEL_UNITS {
        return None;
    }
    String::from_utf16(units)
        .ok()
        .filter(|value| snapshot_label_safe(value))
}
fn add(target: &mut DiskTotals, value: DiskTotals) -> Result<(), StorageError> {
    *target = target
        .checked_add(value)
        .map_err(|_| StorageError::CorruptDatabase)?;
    Ok(())
}

/// A direct file and a literal nested descendant are contradictory recorded
/// shapes. Both physical groups are withheld; neither creates a branch or a
/// ranked file. Invalid literal paths cannot manufacture this relation.
fn direct_type_conflicts(
    index: &Index<'_>,
    root: FileRow<'_>,
    budget: &Budget<'_>,
) -> Result<HashSet<FileIdentity>, StorageError> {
    let mut conflicts = HashSet::new();
    let mut direct = HashSet::new();
    for row in &index.rows {
        budget.check()?;
        if row.literal
            && let Some(prefix) = branch_path(root.path, row.path)
            && index.paths.get(prefix).is_some_and(|group| group.has_file)
        {
            conflicts.insert(row.id);
            direct.insert(prefix);
        }
    }
    for row in &index.rows {
        budget.check()?;
        if direct.contains(row.path) {
            conflicts.insert(row.id);
        }
    }
    Ok(conflicts)
}

fn unique_branch<'a>(index: &Index<'a>, root: FileRow<'_>, path: &[u16]) -> Option<FileRow<'a>> {
    let prefix = branch_path(root.path, path)?;
    let group = index.paths.get(prefix)?;
    let branch = index.rows[group.first];
    (group.count == 1
        && !branch.is_file()
        && qualified(root, branch)
        && index
            .physical
            .get(&branch.id)
            .is_some_and(|rows| rows.len() == 1))
    .then_some(branch)
}

/// Group metrics use each physical ID at most once. A missing or unequal
/// value withholds that metric independently; no known-size visit wins.
fn group_totals(
    index: &Index<'_>,
    members: &[usize],
    root: FileRow<'_>,
    conflicts: &HashSet<FileIdentity>,
    budget: &Budget<'_>,
) -> Result<Option<(DiskTotals, bool, bool)>, StorageError> {
    let mut file_rows = 0u32;
    let mut outside = false;
    let mut ambiguous = members.len() != 1;
    let mut contradictory = false;
    let mut multi = false;
    let mut sizes: Option<(Option<u64>, Option<u64>)> = None;
    for &position in members {
        budget.check()?;
        let row = index.rows[position];
        let group = &index.paths[row.path];
        outside |= !qualified(root, row);
        ambiguous |= group.count != 1;
        contradictory |= group.different_id_or_kind || conflicts.contains(&row.id);
        multi |= row.links > 1;
        if row.is_file() {
            file_rows += 1;
            let current = (
                row.witness.metadata.logical_bytes,
                row.witness.metadata.allocated_bytes,
            );
            sizes = Some(match sizes {
                None => current,
                Some((logical, allocated)) => (
                    logical.filter(|&value| current.0 == Some(value)),
                    allocated.filter(|&value| current.1 == Some(value)),
                ),
            });
        }
    }
    let Some((mut logical, mut allocated)) = sizes else {
        return Ok(None);
    };
    // Any file/directory identity conflict or contradictory logical path
    // withholds both metrics. Ordinary same-ID repeats may retain only
    // consistent measured values in the unassigned ambiguous aggregate.
    contradictory |= members.len() != file_rows as usize;
    ambiguous |= contradictory;
    if contradictory || outside {
        logical = None;
        allocated = None;
    }
    let mut totals = DiskTotals::from_file(logical, allocated, if multi { 2 } else { 1 });
    totals.file_rows = file_rows;
    Ok(Some((totals, outside, ambiguous)))
}

/// Each physical file group is represented exactly once in disjoint sums.
/// Only an actual unique ordinary direct Directory supports a branch; a
/// missing/ambiguous directory is never reconstructed from path text alone.
pub(super) fn analyze_rows(
    rows: &[SnapshotRowWitness],
    root_path: &WindowsText,
    root_id: FileIdentity,
    origin: EvidenceFileOrigin,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<DiskObservation, StorageError> {
    let local = Instant::now()
        .checked_add(MAX_WORK)
        .ok_or(StorageError::SnapshotLimit)?;
    let budget = Budget {
        deadline: deadline.min(local),
        cancel,
    };
    budget.check()?;
    let index = scan_rows(rows, &budget)?;
    let group = index
        .paths
        .get(root_path.as_wide())
        .ok_or(StorageError::CorruptDatabase)?;
    let root = index.rows[group.first];
    if group.count != 1
        || root.id != root_id
        || root.origin != origin
        || root.is_file()
        || !root.literal
        || !root.known_owner()
        || index
            .physical
            .get(&root.id)
            .is_none_or(|rows| rows.len() != 1)
    {
        return Err(StorageError::CorruptDatabase);
    }
    let conflicts = direct_type_conflicts(&index, root, &budget)?;
    let mut report = DiskObservation {
        root_label: safe_label(root.path),
        origin,
        totals: DiskTotals::default(),
        root_files: DiskTotals::default(),
        branches: Vec::new(),
        files: Vec::new(),
        ambiguous: DiskTotals::default(),
        unclassified: DiskTotals::default(),
        outside_qualified_scope: DiskTotals::default(),
    };
    let mut branches = HashMap::<u32, DiskBranch>::new();
    for members in index.physical.values() {
        budget.check()?;
        let Some((totals, outside, ambiguous)) =
            group_totals(&index, members, root, &conflicts, &budget)?
        else {
            continue;
        };
        add(&mut report.totals, totals)?;
        if outside {
            add(&mut report.outside_qualified_scope, totals)?;
            continue;
        }
        if ambiguous {
            add(&mut report.ambiguous, totals)?;
            continue;
        }
        let row = index.rows[members[0]];
        let rest = relative(root.path, row.path).ok_or(StorageError::CorruptDatabase)?;
        let branch_ordinal = if rest.contains(&92) {
            let Some(branch) = unique_branch(&index, root, row.path) else {
                add(&mut report.unclassified, totals)?;
                continue;
            };
            let selected = branches
                .entry(branch.witness.ordinal)
                .or_insert_with(|| DiskBranch {
                    directory_ordinal: branch.witness.ordinal,
                    directory_object: branch.witness.object_id,
                    label: relative(root.path, branch.path).and_then(safe_label),
                    totals: DiskTotals::default(),
                });
            add(&mut selected.totals, totals)?;
            Some(branch.witness.ordinal)
        } else {
            add(&mut report.root_files, totals)?;
            None
        };
        report.files.push(DiskFile {
            ordinal: row.witness.ordinal,
            object: row.witness.object_id,
            branch_ordinal,
            label: safe_label(rest),
            logical_bytes: row.witness.metadata.logical_bytes,
            allocated_bytes: row.witness.metadata.allocated_bytes,
            link_count: row.links,
        });
    }
    report.branches = branches.into_values().collect();
    report
        .branches
        .sort_unstable_by_key(|branch| branch.directory_ordinal);
    report.files.sort_unstable_by_key(|file| file.ordinal);
    budget.check()?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{DiskRowCounts, ObjectId, SnapshotRecordedMeta};

    const ORIGIN: EvidenceFileOrigin = EvidenceFileOrigin::StandardInstallRoot;
    fn text(value: &str) -> WindowsText {
        WindowsText::new(value.encode_utf16().collect()).expect("synthetic path")
    }
    fn id(value: u8) -> FileIdentity {
        FileIdentity {
            volume_serial: 0, // A recorded serial need not globally be nonzero.
            file_id: [value; 16],
        }
    }
    fn row(
        ordinal: u32,
        path: &str,
        physical: u8,
        logical: Option<u64>,
        allocated: Option<u64>,
    ) -> SnapshotRowWitness {
        SnapshotRowWitness {
            ordinal,
            object_id: ObjectId::new(),
            location: ObjectLocation::File {
                path: text(path),
                identity: Some(id(physical)),
                owner_sid: Some(UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("fixture SID")),
            },
            origin: SnapshotCapturedOrigin::File(ORIGIN),
            metadata: SnapshotRecordedMeta {
                kind: if logical.is_some() {
                    EvidenceObjectKind::File
                } else {
                    EvidenceObjectKind::Directory
                },
                logical_bytes: logical,
                allocated_bytes: allocated,
                link_count: Some(1),
                registry_type: None,
                owner: SnapshotOwnerMetadata::KnownCurrentUser,
                value_read: None,
            },
        }
    }

    #[test]
    fn one_saved_root_groups_physical_ids_without_reclaim_inference() {
        let root = text(r"C:\Fixture");
        let mut rows = vec![
            row(0, r"C:\Fixture", 1, None, None),
            row(1, r"C:\Fixture\direct", 2, Some(u64::MAX), Some(0)),
            row(2, r"C:\Fixture\branch", 3, None, None),
            row(3, r"C:\Fixture\branch\file", 4, Some(u64::MAX), Some(6)),
            row(4, r"C:\Fixture\missing\orphan", 5, Some(8), None),
            row(5, r"C:\Fixture\branch\alias-a", 6, Some(20), Some(4)),
            row(6, r"C:\Fixture\branch\alias-b", 6, Some(20), None),
            row(7, r"C:\Fixture\same-path", 7, Some(30), Some(10)),
            row(8, r"C:\Fixture\same-path", 8, Some(30), Some(10)),
            row(9, r"C:\Fixture\branch\inside", 9, Some(40), Some(20)),
            row(10, r"C:\Elsewhere\outside", 9, Some(40), Some(20)),
            row(11, r"C:\Fixture\not-dir", 10, Some(50), Some(20)),
            row(12, r"C:\Fixture\not-dir\child", 11, Some(60), Some(30)),
            row(13, r"C:\Fixture\mixed-dir", 12, None, None),
            row(14, r"C:\Fixture\mixed-file", 12, Some(70), Some(35)),
            row(15, r"C:\Fixture\unknown-owner", 13, Some(80), Some(40)),
            row(16, r"C:\Fixture\S-1-5-21-1", 14, Some(1), Some(1)),
        ];
        rows[3].metadata.link_count = Some(2);
        rows[5].metadata.link_count = Some(2);
        rows[15].metadata.owner = SnapshotOwnerMetadata::Unknown;
        let cancel = AtomicBool::new(false);
        let deadline = Instant::now() + MAX_WORK;
        let report = analyze_rows(&rows, &root, id(1), ORIGIN, deadline, &cancel)
            .expect("bounded synthetic report");
        report
            .validate(
                DiskRowCounts {
                    file_rows: 14,
                    directory_rows: 3,
                    ..Default::default()
                },
                17,
            )
            .expect("disjoint count/metric parity");
        assert_eq!(report.totals.physical_ids, 12);
        assert_eq!(report.totals.multi_link_ids, 2);
        assert_eq!(
            report.totals.logical.known_bytes,
            2 * u128::from(u64::MAX) + 29
        );
        assert_eq!(report.totals.allocated.known_bytes, 7);
        assert_eq!(report.ambiguous.file_rows, 7);
        assert_eq!(report.ambiguous.logical.known_bytes, 20);
        assert_eq!(report.ambiguous.allocated.known_ids, 0);
        assert_eq!(report.outside_qualified_scope.file_rows, 3);
        assert_eq!(report.outside_qualified_scope.logical.known_ids, 0);
        assert_eq!(report.unclassified.logical.known_bytes, 8);
        assert_eq!(report.branches.len(), 1);
        assert_eq!(report.branches[0].directory_ordinal, 2);
        assert_eq!(report.files.len(), 3);
        assert_eq!(report.files[1].branch_ordinal, Some(2));
        assert!(report.files[2].label.is_none());
        rows.push(row(17, r"C:\Fixture", 1, None, None));
        assert!(matches!(
            analyze_rows(&rows, &root, id(1), ORIGIN, deadline, &cancel),
            Err(StorageError::CorruptDatabase)
        ));
        cancel.store(true, Ordering::Release);
        assert!(matches!(
            analyze_rows(&rows, &root, id(1), ORIGIN, deadline, &cancel),
            Err(StorageError::SnapshotCancelled)
        ));
    }
}
