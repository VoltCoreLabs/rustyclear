//! An evidence scan is an explicit, read-only OS observation with local metadata
//! persistence, not an operation or a privilege authorization.
use super::*;
mod backup_copy;
pub(crate) use backup_copy::read_copy_graph;
pub use backup_copy::{
    QuarantineCopyAnchor, QuarantineCopyConfirmation, QuarantineCopyDraft,
    QuarantineCopyDurableAttempt, QuarantineCopyRequest, QuarantineCopyReviewReport,
};
mod disk_match;
mod msi;
mod msi_registry;
mod msi_service;
mod rules;
mod snapshot_match;
mod snapshots;
pub use snapshots::{
    DiskAnalysisReport, DiskAnalysisRequest, ManualSnapshotPurpose, ManualSnapshotSession,
    ManualSnapshotSessions, ManualSnapshotState, ManualSnapshotTarget, PreparedSnapshotExport,
    SnapshotChoice, SnapshotCompareReport, SnapshotCompareRequest, SnapshotCoverage,
    SnapshotExportRequest, SnapshotHistoryCursor, SnapshotHistoryPage, SnapshotHistoryRequest,
    project_snapshot_export,
};
mod uninstall;
pub use rules::{
    RuleActivationRequest, RuleAuthorRequest, RuleCatalog, RuleChange, RuleChangeKind, RuleDetail,
    RuleDraft, RuleSaveMode, RuleSummary,
};
use rustyclear_domain::{
    Candidate, Evidence, EvidenceCoverage, EvidenceDeclaredRoot, EvidenceExecutableHint,
    EvidenceFileOrigin, EvidenceFileOriginCoverage, EvidenceFileScope, EvidenceGraphRow,
    EvidenceObjectKind, EvidenceOrigin, EvidenceOriginCoverage, EvidenceOriginReason,
    EvidenceOwnerEdge, EvidenceRelationship, EvidenceScanId, EvidenceScanMode, EvidenceScanResult,
    EvidenceScanScope, EvidenceShortcutHint, EvidenceShortcutProof, EvidenceSourceKind,
    EvidenceValueRead, MAX_EVIDENCE_COMPETING_ROOTS, MAX_EVIDENCE_OBJECTS, MAX_EVIDENCE_PATH_UNITS,
    MAX_EVIDENCE_SHORTCUT_HINTS, ObjectLocation, RegistryHive, RegistryLinkProof,
    RegistryValueName, RegistryView, WindowsText, validate_shortcut_hints,
};
use rustyclear_domain::{EvidenceMsiRegistryReport, EvidenceMsiRegistryScope};
use rustyclear_domain::{
    EvidenceMsiReport, EvidenceMsiScope, EvidenceMsiServiceReport, EvidenceMsiServiceScope,
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
    time::Duration,
};
pub use uninstall::{
    StandardActionConfirmation, StandardAttemptDraft, StandardDurableAttempt,
    StandardUninstallReviewReport, UninstallPreflightAnchor, UninstallPreflightReport,
    UninstallPreflightTarget, UninstallProviderRequest, UninstallProviderRequestScope,
};
pub(crate) use uninstall::{
    ensure_no_unresolved_standard, read_standard_attempt, reject_standard_operation,
    reject_standard_plan,
};

const PAGE_LIMIT: u32 = 100;
const GRAPH_BYTES: usize = 40 * 1024 * 1024;

pub struct EvidencePrepareRequest {
    pub msi_service_scope: EvidenceMsiServiceScope,
    pub msi_registry_scope: EvidenceMsiRegistryScope,
    pub msi_scope: EvidenceMsiScope,
    pub msi_selected: Option<IdentityKey>,
    pub review: DryRunRequest,
    pub version: PlanVersion,
    pub mode: EvidenceScanMode,
    pub file_scope: EvidenceFileScope,
    pub executable_hint: Option<EvidenceExecutableHint>,
    pub shortcut_hints: Vec<EvidenceShortcutHint>,
    pub shortcut_hints_limited: bool,
    pub declared_install_location: Option<WindowsText>,
    pub competing_roots: Vec<EvidenceDeclaredRoot>,
}

/// Private Store-issued binding. All material is checked again before the
/// result transaction; paths are merely RAM discovery hints, not authority.
pub struct EvidenceScanAnchor {
    id: EvidenceScanId,
    request: DryRunRequest,
    version: PlanVersion,
    seal: ReviewSeal,
    scope: EvidenceScanScope,
    declared_roots: Vec<EvidenceDeclaredRoot>,
    prepared_at: TimestampMs,
    expires_at: TimestampMs,
    deadline: Instant,
    manual: Option<snapshots::ManualCaptureBinding>,
}
impl EvidenceScanAnchor {
    /// Actual Store-issued purpose; ordinary F05 anchors carry None.
    pub fn manual_snapshot_purpose(&self) -> Option<ManualSnapshotPurpose> {
        self.manual
            .as_ref()
            .map(snapshots::ManualCaptureBinding::purpose)
    }
    pub const fn id(&self) -> EvidenceScanId {
        self.id
    }
    pub const fn scope(&self) -> &EvidenceScanScope {
        &self.scope
    }
    pub fn competing_roots(&self) -> &[EvidenceDeclaredRoot] {
        &self.declared_roots
    }
    pub const fn expires_at(&self) -> TimestampMs {
        self.expires_at
    }
    pub const fn prepared_at(&self) -> TimestampMs {
        self.prepared_at
    }
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }
}
pub struct EvidenceScanHeader {
    /// None is pre-v14 legacy, not actual service evidence.
    pub msi_service_scope: Option<EvidenceMsiServiceScope>,
    pub msi_services: Option<EvidenceMsiServiceReport>,
    /// None means pre-v12, not an actual registry context scan.
    pub msi_registry_scope: Option<EvidenceMsiRegistryScope>,
    pub msi_registry: Option<EvidenceMsiRegistryReport>,
    /// None means pre-v11 legacy report, not a component scan.
    pub msi_scope: Option<EvidenceMsiScope>,
    pub msi: Option<EvidenceMsiReport>,
    pub id: EvidenceScanId,
    pub application_id: ApplicationId,
    pub version: PlanVersion,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
    pub row_count: u32,
    pub coverage: Vec<EvidenceCoverage>,
    /// None means exact historical v8 broad-only mode; no invented origins.
    pub mode: Option<EvidenceScanMode>,
    pub origin_coverage: Vec<EvidenceOriginCoverage>,
    /// None means historical broad-only filesystem origin (v8/v9).
    pub file_scope: Option<EvidenceFileScope>,
    pub file_origin_coverage: Vec<EvidenceFileOriginCoverage>,
}
pub struct EvidenceScanPage {
    pub header: EvidenceScanHeader,
    pub rows: Vec<EvidenceGraphRow>,
    /// Next ordinal (exclusive cursor into this immutable scan), if present.
    pub next: Option<u32>,
}
#[derive(Serialize, Deserialize)]
struct StoredObject {
    candidate: Candidate,
    kind: EvidenceObjectKind,
    source: EvidenceSourceKind,
    link_count: Option<u32>,
}

fn compare_text(left: &WindowsText, right: &WindowsText) -> Result<Ordering, StorageError> {
    rustyclear_windows::discovery::registry_key_order(left, right)
        .map_err(|_| StorageError::Conflict("evidence ordinal comparison"))
}
fn dos_path(text: &WindowsText) -> Option<&[u16]> {
    let bs = u16::from(b'\\');
    let mut path = text.as_wide();
    if path.starts_with(&[bs, bs, u16::from(b'?'), bs]) {
        path = &path[4..];
    }
    if path.len() < 3
        || !u8::try_from(path[0]).is_ok_and(|letter| letter.is_ascii_alphabetic())
        || path[1] != u16::from(b':')
        || path[2] != bs
    {
        return None;
    }
    if path.len() > 3 && path.last() == Some(&bs) {
        path = &path[..path.len() - 1];
    }
    if path.len() > 3
        && path[3..].split(|unit| *unit == bs).any(|component| {
            component.is_empty()
                || component == [u16::from(b'.')]
                || component == [u16::from(b'.'), u16::from(b'.')]
                || component
                    .iter()
                    .any(|unit| *unit == u16::from(b':') || *unit == u16::from(b'/'))
        })
    {
        return None;
    }
    Some(path)
}
/// Lexical ordinal containment of already-declared DOS paths only. Neither
/// this routine nor an inferred edge is a physical or ACL validation.
pub fn evidence_path_contains(
    root: &WindowsText,
    child: &WindowsText,
) -> Result<bool, StorageError> {
    let Some(root) = dos_path(root) else {
        return Ok(false);
    };
    let Some(child) = dos_path(child) else {
        return Ok(false);
    };
    if child.len() < root.len()
        || (child.len() > root.len() && root.len() > 3 && child[root.len()] != u16::from(b'\\'))
    {
        return Ok(false);
    }
    let root = WindowsText::new(root.to_vec())
        .map_err(|_| StorageError::InvalidRecord("evidence root"))?;
    let prefix = WindowsText::new(child[..root.as_wide().len()].to_vec())
        .map_err(|_| StorageError::InvalidRecord("evidence child"))?;
    Ok(compare_text(&root, &prefix)? == Ordering::Equal)
}
/// Exact declared DOS spelling after the same optional verbatim prefix and
/// terminal separator handling, not a physical path/ACL validation.
pub fn evidence_same_declared_path(left: &WindowsText, right: &WindowsText) -> bool {
    matches!((dos_path(left),dos_path(right)),(Some(left),Some(right)) if left==right)
}
/// Lexical expected App Paths key only; native still must establish a current
/// actual executable FileID and literal registry reference under held root.
pub fn evidence_app_paths_key(hint: &EvidenceExecutableHint) -> Result<WindowsText, StorageError> {
    let path =
        dos_path(&hint.path).ok_or(StorageError::InvalidRecord("evidence executable path"))?;
    let leaf = path
        .rsplit(|unit| *unit == u16::from(b'\\'))
        .next()
        .ok_or(StorageError::InvalidRecord("evidence executable leaf"))?;
    let suffix = WindowsText::new(".exe".encode_utf16().collect())
        .map_err(|_| StorageError::CorruptDatabase)?;
    if leaf.len() <= 4
        || leaf.len() > 255
        || compare_text(
            &WindowsText::new(leaf[leaf.len() - 4..].to_vec())
                .map_err(|_| StorageError::InvalidRecord("evidence executable leaf"))?,
            &suffix,
        )? != Ordering::Equal
    {
        return Err(StorageError::InvalidRecord("evidence executable leaf"));
    }
    let mut key: Vec<u16> = r"Software\Microsoft\Windows\CurrentVersion\App Paths\"
        .encode_utf16()
        .collect();
    key.extend_from_slice(leaf);
    WindowsText::new(key).map_err(|_| StorageError::InvalidRecord("evidence app paths key"))
}
#[derive(Clone, PartialEq, Eq, Deserialize)]
struct SourceExecutableProjection {
    executable_source: Option<crate::ExecutableOrigin>,
    // Legacy F03 records had executable provenance but not shortcut counts.
    shortcut_sources: Option<Vec<crate::inventory::ShortcutSourceCount>>,
    shortcut_hints_limited: Option<bool>,
}
impl SourceExecutableProjection {
    fn validate_shortcut_counts(&self, scope: &ApplicationScope) -> Result<(), StorageError> {
        match (&self.shortcut_sources, self.shortcut_hints_limited) {
            (None, None) => Ok(()),
            (Some(counts), Some(limited)) => {
                let mut seen = HashSet::new();
                if (limited && !counts.is_empty())
                    || counts.len() > 4
                    || counts.iter().any(|entry| {
                        entry.count == 0
                            || !entry.source.matches_scope(scope)
                            || !seen.insert(entry.source)
                    })
                    || counts
                        .iter()
                        .map(|entry| usize::from(entry.count))
                        .sum::<usize>()
                        > MAX_EVIDENCE_SHORTCUT_HINTS
                {
                    return Err(StorageError::CorruptDatabase);
                }
                Ok(())
            }
            _ => Err(StorageError::CorruptDatabase),
        }
    }
}
fn current_executable_provenance(
    connection: &Connection,
    evidence: &CurrentEvidence,
) -> Result<Option<SourceExecutableProjection>, StorageError> {
    // F03 retains typed executable provenance but deliberately no path/FileID.
    // The RAM hint still needs independent actual native physical proof.
    use crate::ExecutableOrigin as O;
    let mut statement=sql("evidence_executable_sources",connection.prepare(
        "SELECT m.record,s.source FROM source_metadata m JOIN sources s ON s.identity=m.identity AND s.source=m.source WHERE s.identity=?1 AND s.application_id=?2 AND s.last_scan=?3 AND m.last_scan=?3 AND s.observed_at=?4 ORDER BY s.source LIMIT 8"
    ))?;
    let records = sql(
        "evidence_executable_rows",
        statement.query_map(
            params![
                &evidence.identity,
                evidence.application.id.to_string(),
                &evidence.scan,
                evidence.observed.get()
            ],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, u8>(1)?)),
        ),
    )?;
    let mut chosen = None;
    let mut count = 0usize;
    for record in records {
        let (record, source) = sql("evidence_executable_row", record)?;
        count += 1;
        if count > 7 {
            return Err(StorageError::CorruptDatabase);
        }
        if !evidence.coverage.iter().any(|entry| {
            entry.source as u8 == source && entry.status == InventoryCoverageStatus::Complete
        }) {
            continue;
        }
        let projection: SourceExecutableProjection = decode(&record)?;
        projection.validate_shortcut_counts(&evidence.application.scope)?;
        let Some(origin) = projection.executable_source else {
            return Ok(None);
        };
        let compatible = matches!(
            (&evidence.application.scope, origin),
            (
                ApplicationScope::Machine,
                O::AppPathsMachine | O::StartMenuCommon | O::DesktopCommon
            ) | (
                ApplicationScope::User(_),
                O::AppPathsCurrentUser | O::StartMenuCurrentUser | O::DesktopCurrentUser
            )
        );
        if !compatible || chosen.as_ref().is_some_and(|prior| prior != &projection) {
            return Ok(None);
        }
        chosen = Some(projection);
    }
    Ok(chosen)
}
fn current_scope(
    connection: &Connection,
    request: &EvidencePrepareRequest,
    now: TimestampMs,
    effective: TimestampMs,
) -> Result<(EvidenceScanScope, ReviewSeal, TimestampMs), StorageError> {
    if request
        .review
        .previous
        .is_some_and(|version| version != request.version)
        || request.competing_roots.len() > MAX_EVIDENCE_COMPETING_ROOTS
        || request
            .competing_roots
            .iter()
            .map(|root| root.path.as_wide().len())
            .sum::<usize>()
            > MAX_EVIDENCE_PATH_UNITS
    {
        return Err(StorageError::InvalidRecord("evidence scope"));
    }
    verify_review_high_water(connection, now)?;
    verify_latest_revision(connection, request.version)?;
    let evidence = current_evidence(connection, &request.review, now, effective)?;
    let binding = seal::read(connection, request.version)?;
    let comparison = binding.compare_current(
        &request.review,
        &evidence.scan,
        &evidence.identity,
        evidence.material,
        now,
        effective,
    )?;
    let executable_provenance = if (request.mode == EvidenceScanMode::ExpandedRegistry
        || request.file_scope == EvidenceFileScope::ExpandedVerifiedFiles)
        && request.executable_hint.is_some()
    {
        current_executable_provenance(connection, &evidence)?
    } else {
        None
    };
    let mut application = evidence.application.clone();
    application.identity = request.review.expected_identity.clone();
    application.install_location = request.declared_install_location.clone();
    application.executable = None;
    let app_id = application.id.to_string();
    let mut statement = sql("evidence_registrations", connection.prepare(
        "SELECT identity,source FROM sources WHERE application_id=?1 AND last_scan=?2 AND observed_at=?3 ORDER BY identity,source LIMIT 33"
    ))?;
    let records = sql(
        "evidence_registration_rows",
        statement.query_map(
            params![&app_id, &evidence.scan, evidence.observed.get()],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, u8>(1)?)),
        ),
    )?;
    let mut registrations = Vec::new();
    let mut count = 0usize;
    for record in records {
        let (raw, source) = sql("evidence_registration_row", record)?;
        count += 1;
        if count > 32 {
            return Err(StorageError::Limit("evidence registration"));
        }
        let identity: IdentityKey = decode(&raw)?;
        identity
            .validate()
            .map_err(|_| StorageError::CorruptDatabase)?;
        if encode(&identity)? != raw
            || !identity.matches_scope(&application.scope)
            || (matches!(&identity, IdentityKey::Arp { .. })
                && crate::inventory::arp_child(&identity).is_none())
        {
            return Err(StorageError::CorruptDatabase);
        }
        let source_coverage = evidence
            .coverage
            .iter()
            .find(|entry| {
                entry.source as u8 == source
                    && entry.status.usable()
                    && entry.source.matches(&identity)
            })
            .ok_or(StorageError::CorruptDatabase)?;
        let owner_count: i64 = sql("evidence_registration_owner", connection.query_row(
            "SELECT COUNT(*) FROM (SELECT application_id FROM identities WHERE identity=?1 UNION ALL SELECT application_id FROM identity_aliases WHERE identity=?1) WHERE application_id=?2", params![&raw,&app_id], |row| row.get(0)
        ))?;
        let mapping_count: i64 = sql("evidence_registration_binding", connection.query_row(
            "SELECT (SELECT COUNT(*) FROM identities WHERE identity=?1)+(SELECT COUNT(*) FROM identity_aliases WHERE identity=?1)", [&raw], |row| row.get(0)
        ))?;
        if owner_count != 1 || mapping_count != 1 {
            return Err(StorageError::Conflict("evidence registration owner"));
        }
        // The narrow scan does not broaden a selected stable identity using
        // incomplete source traversal. Native revalidates the live exact key.
        if source_coverage.status == InventoryCoverageStatus::Complete
            && !registrations.contains(&identity)
        {
            registrations.push(identity);
        }
    }
    let mut competing = HashSet::new();
    let mut competing_roots = Vec::new();
    for root in &request.competing_roots {
        if root.application_id == application.id || !competing.insert(root.application_id) {
            return Err(StorageError::InvalidRecord("evidence competing root"));
        }
        let current: bool = sql(
            "evidence_competing_owner",
            connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM sources WHERE application_id=?1 AND last_scan=?2)",
                params![root.application_id.to_string(), &evidence.scan],
                |row| row.get(0),
            ),
        )?;
        if !current {
            return Err(StorageError::Conflict("evidence competing owner stale"));
        }
        competing_roots.push(root.path.clone());
    }
    let executable_hint = if executable_provenance.is_some()
        && let (Some(root), Some(hint)) = (
            application.install_location.as_ref(),
            request.executable_hint.as_ref(),
        )
        && hint.identity.file_id != [0; 16]
        && evidence_app_paths_key(hint).is_ok()
        && evidence_path_contains(root, &hint.path)?
    {
        let mut excluded = false;
        for other in &competing_roots {
            if evidence_path_contains(other, &hint.path)? {
                excluded = true;
                break;
            }
        }
        if excluded { None } else { Some(hint.clone()) }
    } else {
        None
    };
    // Current safe F03 summaries carry only exact shortcut source counts.
    // Consent paths must be the full bounded supplied list; never substitute,
    // truncate silently or derive a shortcut from a displayed application name.
    let (shortcut_hints, shortcut_hints_limited) =
        if request.file_scope == EvidenceFileScope::ExpandedVerifiedFiles {
            let reported = executable_provenance
                .as_ref()
                .and_then(|projection| projection.shortcut_sources.as_ref());
            let reported_limited = executable_provenance
                .as_ref()
                .and_then(|projection| projection.shortcut_hints_limited)
                .unwrap_or(false);
            let valid = executable_hint.is_some()
                && validate_shortcut_hints(
                    &request.shortcut_hints,
                    request.shortcut_hints_limited,
                    &application.scope,
                )
                .is_ok();
            let same = valid
                && reported.is_some_and(|counts| {
                    *counts == crate::inventory::shortcut_source_counts(&request.shortcut_hints)
                });
            if request.shortcut_hints_limited
                || reported_limited
                || (!same && !request.shortcut_hints.is_empty())
                || (!same && reported.is_some_and(|counts| !counts.is_empty()))
            {
                (Vec::new(), true)
            } else if same {
                (request.shortcut_hints.clone(), false)
            } else {
                (Vec::new(), false)
            }
        } else {
            if !request.shortcut_hints.is_empty() || request.shortcut_hints_limited {
                return Err(StorageError::InvalidRecord("unrequested shortcuts"));
            }
            (Vec::new(), false)
        };
    let msi_binding = msi::prepare_binding(
        connection,
        request,
        &evidence,
        &registrations,
        application.id,
    )?;
    let scope = EvidenceScanScope {
        msi_service_scope: request.msi_service_scope,
        msi_registry_scope: request.msi_registry_scope,
        msi_scope: request.msi_scope,
        msi_binding,
        mode: request.mode,
        file_scope: request.file_scope,
        application,
        registrations,
        competing_roots,
        executable_hint,
        shortcut_hints,
        shortcut_hints_limited,
    };
    scope
        .validate()
        .map_err(|_| StorageError::InvalidRecord("evidence scope"))?;
    Ok((scope, comparison, evidence.expires))
}
fn check_scope_row(
    anchor: &EvidenceScanAnchor,
    row: &EvidenceGraphRow,
) -> Result<(), StorageError> {
    match &row.candidate.object.location {
        ObjectLocation::File { path, identity, .. } => {
            if row.file_origin == Some(EvidenceFileOrigin::DirectShortcut) {
                let proof = row
                    .shortcut_proof
                    .ok_or(StorageError::Conflict("evidence shortcut proof"))?;
                let root = anchor
                    .scope
                    .application
                    .install_location
                    .as_ref()
                    .ok_or(StorageError::Conflict("evidence declared root"))?;
                if evidence_path_contains(root, path)? {
                    return Err(StorageError::Conflict("evidence shortcut in tree"));
                }
                for other in &anchor.scope.competing_roots {
                    if evidence_path_contains(other, path)? {
                        return Err(StorageError::Conflict("evidence competing shortcut"));
                    }
                }
                let target = anchor
                    .scope
                    .executable_hint
                    .as_ref()
                    .ok_or(StorageError::Conflict("evidence shortcut target"))?;
                if anchor.scope.file_scope != EvidenceFileScope::ExpandedVerifiedFiles
                    || anchor.scope.shortcut_hints_limited
                    || !proof.source.matches_scope(&anchor.scope.application.scope)
                    || proof.target_identity != target.identity
                    || row.link_count != Some(1)
                    || !anchor.scope.shortcut_hints.iter().any(|hint| {
                        &hint.path == path
                            && Some(hint.identity) == *identity
                            && hint.source == proof.source
                            && hint.last_write == proof.last_write
                            && Some(hint.logical_bytes)
                                == row.candidate.object.snapshot.logical_bytes
                    })
                {
                    return Err(StorageError::Conflict("evidence shortcut scope"));
                }
            } else {
                if (row.file_origin == Some(EvidenceFileOrigin::SelectedLocalLowRoot)
                    && (!matches!(anchor.scope.application.scope, ApplicationScope::User(_))
                        || anchor.scope.file_scope != EvidenceFileScope::ExpandedVerifiedFiles))
                    || (row.file_origin == Some(EvidenceFileOrigin::SelectedProgramDataRoot)
                        && (anchor.scope.application.scope != ApplicationScope::Machine
                            || anchor.scope.file_scope != EvidenceFileScope::ExpandedVerifiedFiles))
                {
                    return Err(StorageError::Conflict("evidence file root scope"));
                }
                let root = anchor
                    .scope
                    .application
                    .install_location
                    .as_ref()
                    .ok_or(StorageError::Conflict("evidence root unavailable"))?;
                if dos_path(root).is_none_or(|path| path.len() <= 3)
                    || !evidence_path_contains(root, path)?
                {
                    return Err(StorageError::Conflict("evidence root mismatch"));
                }
                // Native deliberately excludes overlapping/nested competing roots.
                for other in &anchor.scope.competing_roots {
                    if evidence_path_contains(other, path)? {
                        return Err(StorageError::Conflict("evidence competing root"));
                    }
                }
            }
        }
        ObjectLocation::RegistryKey { hive, view, key }
        | ObjectLocation::RegistryValue {
            hive, view, key, ..
        } => {
            if row.registry_proof == Some(RegistryLinkProof::ExactExecutableReference) {
                let hint = anchor
                    .scope
                    .executable_hint
                    .as_ref()
                    .ok_or(StorageError::Conflict("evidence executable anchor absent"))?;
                let expected_hive = match &anchor.scope.application.scope {
                    ApplicationScope::Machine => RegistryHive::Machine,
                    ApplicationScope::User(sid) => RegistryHive::User(sid.clone()),
                    _ => return Err(StorageError::Conflict("evidence scope")),
                };
                if anchor.scope.mode != EvidenceScanMode::ExpandedRegistry
                    || !evidence_path_contains(
                        anchor
                            .scope
                            .application
                            .install_location
                            .as_ref()
                            .ok_or(StorageError::Conflict("evidence root absent"))?,
                        &hint.path,
                    )?
                    || hive != &expected_hive
                    || *view != RegistryView::Shared
                    || compare_text(key, &evidence_app_paths_key(hint)?)? != Ordering::Equal
                    || matches!(&row.candidate.object.location,ObjectLocation::RegistryValue{value,value_type,..} if *value!=RegistryValueName::Default || *value_type!=1)
                {
                    return Err(StorageError::Conflict("evidence App Paths scope"));
                }
            } else {
                let mut found = false;
                for identity in &anchor.scope.registrations {
                    if let IdentityKey::Arp {
                        hive: expected_hive,
                        view: expected_view,
                        key: expected_key,
                    } = identity
                        && hive == expected_hive
                        && view == expected_view
                        && compare_text(key, expected_key)? == Ordering::Equal
                    {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return Err(StorageError::Conflict("evidence registration mismatch"));
                }
            }
        }
        ObjectLocation::Native { .. } => {
            return Err(StorageError::InvalidRecord("evidence native target"));
        }
    }
    if anchor.scope.application.protection == rustyclear_domain::Protection::Protected
        && row.candidate.protection != rustyclear_domain::Protection::Protected
    {
        return Err(StorageError::Conflict("evidence app protection"));
    }
    if let ObjectLocation::File { path, .. } = &row.candidate.object.location
        && row.kind == EvidenceObjectKind::Directory
    {
        for other in &anchor.declared_roots {
            if evidence_path_contains(path, &other.path)?
                && !row.owners.iter().any(|edge| {
                    edge.application_id == other.application_id
                        && edge.relationship == EvidenceRelationship::Inferred
                })
            {
                return Err(StorageError::Conflict("evidence missing competing edge"));
            }
        }
    }
    // A competing graph edge may only refer to the bounded, current catalogue
    // hints, never arbitrary IDs. They remain inferred, not verified owners.
    for edge in &row.owners {
        if edge.application_id != anchor.scope.application.id {
            let other = anchor
                .declared_roots
                .iter()
                .find(|root| root.application_id == edge.application_id)
                .ok_or(StorageError::Conflict("evidence graph owner"))?;
            let ObjectLocation::File { path, .. } = &row.candidate.object.location else {
                return Err(StorageError::Conflict("evidence graph owner"));
            };
            if edge.relationship != EvidenceRelationship::Inferred
                || row.kind != EvidenceObjectKind::Directory
                || !evidence_path_contains(path, &other.path)?
            {
                return Err(StorageError::Conflict("evidence graph owner"));
            }
        }
    }
    Ok(())
}
fn binding_error(error: StorageError) -> StorageError {
    match error {
        StorageError::Conflict(_) | StorageError::NotFound(_) => StorageError::EvidenceStale,
        other => other,
    }
}
fn check_save(anchor: &EvidenceScanAnchor, cancel: &AtomicBool) -> Result<(), StorageError> {
    if cancel.load(AtomicOrdering::Acquire) {
        return Err(StorageError::EvidenceCancelled);
    }
    if Instant::now() >= anchor.deadline {
        return Err(StorageError::EvidenceStale);
    }
    Ok(())
}
impl Store {
    pub fn prepare_evidence_scan(
        &mut self,
        request: &EvidencePrepareRequest,
    ) -> Result<EvidenceScanAnchor, StorageError> {
        let (now, effective) = self.review_clock.now().map_err(binding_error)?;
        self.prepare_evidence_scan_times(request, now, effective, None)
            .map_err(binding_error)
    }
    /// The ordinary snapshot route uses the same F05 consented scan, with a
    /// separate own-user binding before any selected graph metadata is read.
    pub fn prepare_manual_snapshot_capture(
        &mut self,
        request: &EvidencePrepareRequest,
        purpose: ManualSnapshotPurpose,
        cancel: &AtomicBool,
    ) -> Result<EvidenceScanAnchor, StorageError> {
        if cancel.load(AtomicOrdering::Acquire) {
            return Err(StorageError::SnapshotCancelled);
        }
        let owner = snapshots::manual_owner()?;
        let (now, effective) = self.review_clock.now().map_err(binding_error)?;
        let anchor = self
            .prepare_evidence_scan_times(
                request,
                now,
                effective,
                Some(snapshots::ManualPrepare {
                    purpose,
                    owner: &owner,
                    cancel,
                }),
            )
            .map_err(binding_error)?;
        if cancel.load(AtomicOrdering::Acquire) {
            return Err(StorageError::SnapshotCancelled);
        }
        if Instant::now() >= anchor.deadline {
            return Err(StorageError::SnapshotChanged);
        }
        anchor
            .manual
            .as_ref()
            .ok_or(StorageError::CorruptDatabase)?
            .verify_owner()?;
        if cancel.load(AtomicOrdering::Acquire) {
            return Err(StorageError::SnapshotCancelled);
        }
        if Instant::now() >= anchor.deadline {
            return Err(StorageError::SnapshotChanged);
        }
        Ok(anchor)
    }
    fn prepare_evidence_scan_times(
        &self,
        request: &EvidencePrepareRequest,
        now: TimestampMs,
        effective: TimestampMs,
        manual: Option<snapshots::ManualPrepare<'_>>,
    ) -> Result<EvidenceScanAnchor, StorageError> {
        let prepared_mono = Instant::now();
        let txn = sql("evidence_prepare", self.connection.unchecked_transaction())?;
        let manual_deadline = prepared_mono + Duration::from_secs(20);
        let manual_binding = if let Some(manual) = manual {
            Some(snapshots::prepare_manual(
                &txn,
                request,
                manual,
                now,
                manual_deadline,
            )?)
        } else {
            None
        };
        let (scope, seal, expires_at) = current_scope(&txn, request, now, effective)?;
        let remaining = expires_at
            .get()
            .checked_sub(effective.get())
            .filter(|value| *value > 0)
            .ok_or(StorageError::EvidenceStale)?;
        let deadline = prepared_mono
            .checked_add(Duration::from_millis(remaining as u64))
            .ok_or(StorageError::EvidenceStale)?;
        if Instant::now() >= deadline
            || (manual_binding.is_some() && Instant::now() >= manual_deadline)
        {
            return Err(StorageError::EvidenceStale);
        }
        sql("evidence_prepare_end", txn.commit())?;
        Ok(EvidenceScanAnchor {
            id: EvidenceScanId::new(),
            request: request.review.clone(),
            version: request.version,
            seal,
            scope,
            declared_roots: request.competing_roots.clone(),
            prepared_at: now,
            expires_at,
            deadline,
            manual: manual_binding,
        })
    }
    #[cfg(test)]
    pub(crate) fn prepare_manual_snapshot_capture_at(
        &self,
        request: &EvidencePrepareRequest,
        purpose: ManualSnapshotPurpose,
        owner: &rustyclear_domain::UserSid,
        now: TimestampMs,
        cancel: &AtomicBool,
    ) -> Result<EvidenceScanAnchor, StorageError> {
        self.prepare_evidence_scan_times(
            request,
            now,
            now,
            Some(snapshots::ManualPrepare {
                purpose,
                owner,
                cancel,
            }),
        )
    }
    #[cfg(test)]
    pub(crate) fn prepare_evidence_scan_at(
        &self,
        request: &EvidencePrepareRequest,
        now: TimestampMs,
    ) -> Result<EvidenceScanAnchor, StorageError> {
        self.prepare_evidence_scan_times(request, now, now, None)
    }
    #[cfg(test)]
    pub(crate) fn commit_evidence_scan_at(
        &mut self,
        anchor: &EvidenceScanAnchor,
        result: &EvidenceScanResult,
        now: TimestampMs,
    ) -> Result<EvidenceScanId, StorageError> {
        self.commit_evidence_scan_times(anchor, result, &AtomicBool::new(false), now, now, false)
    }
    #[cfg(test)]
    pub(crate) fn commit_evidence_scan_cancelled_at(
        &mut self,
        anchor: &EvidenceScanAnchor,
        result: &EvidenceScanResult,
        now: TimestampMs,
    ) -> Result<EvidenceScanId, StorageError> {
        self.commit_evidence_scan_times(anchor, result, &AtomicBool::new(true), now, now, false)
    }
    pub fn commit_evidence_scan(
        &mut self,
        anchor: &EvidenceScanAnchor,
        result: &EvidenceScanResult,
        cancel: &AtomicBool,
    ) -> Result<EvidenceScanId, StorageError> {
        check_save(anchor, cancel)?;
        let (now, effective) = self.review_clock.now().map_err(binding_error)?;
        self.commit_evidence_scan_times(anchor, result, cancel, now, effective, true)
            .map_err(binding_error)
    }
    fn commit_evidence_scan_times(
        &mut self,
        anchor: &EvidenceScanAnchor,
        result: &EvidenceScanResult,
        cancel: &AtomicBool,
        mut now: TimestampMs,
        mut effective: TimestampMs,
        refresh_clock: bool,
    ) -> Result<EvidenceScanId, StorageError> {
        check_save(anchor, cancel)?;
        result
            .validate()
            .map_err(|_| StorageError::InvalidRecord("evidence scan"))?;
        rustyclear_domain::validate_file_origin_scope(
            &anchor.scope.application.scope,
            &result.file_origin_coverage,
        )
        .map_err(|_| StorageError::Conflict("evidence file origin scope"))?;
        if result.requires_emitted_root() {
            let root = anchor
                .scope
                .application
                .install_location
                .as_ref()
                .ok_or(StorageError::Conflict("evidence declared root"))?;
            let first = result
                .rows
                .iter()
                .find(|row| {
                    row.source == EvidenceSourceKind::InstallTree
                        && row.file_origin != Some(EvidenceFileOrigin::DirectShortcut)
                })
                .ok_or(StorageError::Conflict("evidence emitted root"))?;
            if first.kind != EvidenceObjectKind::Directory
                || !matches!(&first.candidate.object.location,ObjectLocation::File{path,..} if evidence_same_declared_path(root,path))
            {
                return Err(StorageError::Conflict("evidence emitted root"));
            }
        }

        if let Some(proof) = result
            .origin_coverage
            .iter()
            .find(|entry| entry.origin == EvidenceOrigin::AppPaths)
        {
            let refs: Vec<_> = result
                .rows
                .iter()
                .filter(|row| row.origins.contains(&EvidenceOrigin::AppPaths))
                .collect();
            rustyclear_domain::validate_app_paths_pair(
                &refs,
                proof,
                Some(&anchor.scope.application.scope),
            )
            .map_err(|_| StorageError::InvalidRecord("evidence app paths pair"))?;
        }
        // Validation may take time; recheck cancellation and actual effective
        // clock before the transaction can begin, not just at queue receipt.
        check_save(anchor, cancel)?;
        if refresh_clock {
            (now, effective) = self.review_clock.now().map_err(binding_error)?;
        }
        if result.id != anchor.id
            || result.mode != anchor.scope.mode
            || result.file_scope != anchor.scope.file_scope
            || result.msi_scope != anchor.scope.msi_scope
            || result.msi_registry_scope != anchor.scope.msi_registry_scope
            || result.msi_service_scope != anchor.scope.msi_service_scope
            || result.application_id != anchor.scope.application.id
            || result.cancelled()
            || result.started_at < anchor.prepared_at
            || result.finished_at > now
            || result.finished_at >= anchor.expires_at
        {
            return Err(StorageError::Conflict("evidence scan stale/cancelled"));
        }
        let request = EvidencePrepareRequest {
            msi_service_scope: anchor.scope.msi_service_scope,
            msi_registry_scope: anchor.scope.msi_registry_scope,
            msi_scope: anchor.scope.msi_scope,
            msi_selected: anchor
                .scope
                .msi_binding
                .as_ref()
                .map(|binding| binding.selected.clone()),
            review: anchor.request.clone(),
            version: anchor.version,
            mode: anchor.scope.mode,
            file_scope: anchor.scope.file_scope,
            executable_hint: anchor.scope.executable_hint.clone(),
            shortcut_hints: anchor.scope.shortcut_hints.clone(),
            shortcut_hints_limited: anchor.scope.shortcut_hints_limited,
            declared_install_location: anchor.scope.application.install_location.clone(),
            competing_roots: anchor.declared_roots.clone(),
        };
        check_save(anchor, cancel)?;
        if refresh_clock && let Some(binding) = &anchor.manual {
            binding.verify_owner()?;
            check_save(anchor, cancel)?;
        }
        let txn = sql(
            "evidence_commit_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let (scope, seal, expires) = current_scope(&txn, &request, now, effective)?;
        if seal != anchor.seal
            || expires != anchor.expires_at
            || scope.application != anchor.scope.application
            || scope.mode != anchor.scope.mode
            || scope.file_scope != anchor.scope.file_scope
            || scope.msi_scope != anchor.scope.msi_scope
            || scope.msi_registry_scope != anchor.scope.msi_registry_scope
            || scope.msi_service_scope != anchor.scope.msi_service_scope
            || scope.msi_binding != anchor.scope.msi_binding
            || scope.shortcut_hints != anchor.scope.shortcut_hints
            || scope.shortcut_hints_limited != anchor.scope.shortcut_hints_limited
            || scope.executable_hint != anchor.scope.executable_hint
            || scope.registrations != anchor.scope.registrations
            || scope.competing_roots != anchor.scope.competing_roots
        {
            return Err(StorageError::Conflict("evidence scope changed"));
        }
        // One immutable, bounded graph transaction. No operations or inventory
        // changes, no raw registry/file contents or pending action/authority.
        let scan_id = result.id.to_string();
        let coverage = encode(&result.coverage)?;
        sql("evidence_scan_insert",txn.execute(
            "INSERT INTO evidence_scans(id,application_id,plan_id,revision,inventory_scan_id,started_at,finished_at,row_count,coverage) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![&scan_id,result.application_id.to_string(),anchor.version.id.to_string(),anchor.version.revision.get(),anchor.request.observation.0.to_string(),result.started_at.get(),result.finished_at.get(),result.rows.len() as u32,coverage]))?;
        let mode = match result.mode {
            EvidenceScanMode::Quick => 1,
            EvidenceScanMode::ExpandedRegistry => 2,
        };
        sql(
            "evidence_mode_insert",
            txn.execute(
                "INSERT INTO evidence_scan_modes(scan_id,mode) VALUES(?1,?2)",
                params![&scan_id, mode],
            ),
        )?;
        for origin in &result.origin_coverage {
            sql(
                "evidence_origin_coverage_insert",
                txn.execute(
                    "INSERT INTO evidence_origin_coverage(scan_id,origin,record) VALUES(?1,?2,?3)",
                    params![&scan_id, origin.origin as u8, encode(origin)?],
                ),
            )?;
        }
        let file_mode = match result.file_scope {
            EvidenceFileScope::InstallTreeOnly => 1,
            EvidenceFileScope::ExpandedVerifiedFiles => 2,
        };
        sql(
            "evidence_file_mode_insert",
            txn.execute(
                "INSERT INTO evidence_file_scan_modes(scan_id,mode) VALUES(?1,?2)",
                params![&scan_id, file_mode],
            ),
        )?;
        for origin in &result.file_origin_coverage {
            sql("evidence_file_coverage_insert",txn.execute("INSERT INTO evidence_file_origin_coverage(scan_id,origin,record) VALUES(?1,?2,?3)",params![&scan_id,origin.origin as u8,encode(origin)?]))?;
        }
        let mut bytes = 0usize;
        for (ordinal, row) in result.rows.iter().enumerate() {
            check_save(anchor, cancel)?;
            check_scope_row(anchor, row)?;
            let mut candidate = row.candidate.clone();
            candidate.evidence.clear();
            let stored = StoredObject {
                candidate,
                kind: row.kind,
                source: row.source,
                link_count: row.link_count,
            };
            let record = encode(&stored)?;
            bytes = bytes
                .checked_add(record.len())
                .ok_or(StorageError::Limit("evidence graph bytes"))?;
            if bytes > GRAPH_BYTES {
                return Err(StorageError::Limit("evidence graph bytes"));
            }
            sql("evidence_object_insert",txn.execute("INSERT INTO evidence_objects(scan_id,ordinal,object_id,candidate_id,source,record) VALUES(?1,?2,?3,?4,?5,?6)",params![&scan_id,ordinal as u32,row.candidate.object.id.to_string(),row.candidate.id.to_string(),source_code(row.source),record]))?;
            let proof = row.registry_proof.map(|proof| match proof {
                RegistryLinkProof::SelectedRegistration => 1,
                RegistryLinkProof::ExactExecutableReference => 2,
            });
            let value_read = row.value_read.map(|read| match read {
                EvidenceValueRead::MetadataOnly => 1,
                EvidenceValueRead::RawBytesValidated => 2,
            });
            for origin in &row.origins {
                sql("evidence_object_origin_insert",txn.execute("INSERT INTO evidence_object_origins(scan_id,ordinal,origin,proof,value_read) VALUES(?1,?2,?3,?4,?5)",params![&scan_id,ordinal as u32,*origin as u8,proof,value_read]))?;
            }
            if let Some(origin) = row.file_origin {
                let proof = row.shortcut_proof.as_ref().map(encode).transpose()?;
                sql("evidence_file_provenance_insert",txn.execute("INSERT INTO evidence_file_object_provenance(scan_id,ordinal,origin,shortcut_proof) VALUES(?1,?2,?3,?4)",params![&scan_id,ordinal as u32,origin as u8,proof]))?;
            }
            for (index, fact) in row.candidate.evidence.iter().enumerate() {
                let record = encode(fact)?;
                bytes = bytes
                    .checked_add(record.len())
                    .ok_or(StorageError::Limit("evidence graph bytes"))?;
                if bytes > GRAPH_BYTES {
                    return Err(StorageError::Limit("evidence graph bytes"));
                }
                sql("evidence_fact_insert",txn.execute("INSERT INTO evidence_facts(scan_id,ordinal,fact_index,record) VALUES(?1,?2,?3,?4)",params![&scan_id,ordinal as u32,index as u32,record]))?;
            }
            for edge in &row.owners {
                let relationship = match edge.relationship {
                    EvidenceRelationship::Declared => 1,
                    EvidenceRelationship::Inferred => 2,
                };
                bytes += 48;
                if bytes > GRAPH_BYTES {
                    return Err(StorageError::Limit("evidence graph bytes"));
                }
                sql("evidence_dependency_insert",txn.execute("INSERT INTO evidence_dependencies(scan_id,ordinal,application_id,relationship) VALUES(?1,?2,?3,?4)",params![&scan_id,ordinal as u32,edge.application_id.to_string(),relationship]))?;
            }
        }
        msi::persist(&txn, anchor, result, cancel)?;
        msi_registry::persist(&txn, anchor, result, cancel)?;
        msi_service::persist(&txn, anchor, result, cancel)?;
        rules::persist_evaluation(&txn, anchor, result, cancel)?;
        if let Some(binding) = &anchor.manual {
            // The new immutable graph and its manual session link either
            // commit together or neither does. No separate replayable tag.
            let recorded_at = if refresh_clock {
                let (wall, effective) = self.review_clock.now().map_err(binding_error)?;
                if wall < now || effective >= anchor.expires_at {
                    return Err(StorageError::EvidenceStale);
                }
                wall
            } else {
                now
            };
            check_save(anchor, cancel)?;
            snapshots::persist_manual(&txn, anchor, binding, recorded_at, cancel)?;
            check_save(anchor, cancel)?;
        }
        if refresh_clock {
            let (last_wall, last_effective) = self.review_clock.now().map_err(binding_error)?;
            if last_wall < now || last_effective >= anchor.expires_at {
                return Err(StorageError::EvidenceStale);
            }
        }
        if refresh_clock && let Some(binding) = &anchor.manual {
            binding.verify_owner()?;
        }
        // An accepted COMMIT may finish even if cancellation arrives after
        // this final check; never claim it was rolled back after success.
        check_save(anchor, cancel)?;
        sql("evidence_commit", txn.commit())?;
        Ok(result.id)
    }
    /// Read an immutable historical page. No check here confers current
    /// ownership, freshness, permission or a new operation.
    pub fn evidence_scan_page(
        &self,
        id: EvidenceScanId,
        start: u32,
        limit: u32,
    ) -> Result<EvidenceScanPage, StorageError> {
        if !(1..=PAGE_LIMIT).contains(&limit) {
            return Err(StorageError::Limit("evidence page"));
        }
        let txn = sql(
            "evidence_page_begin",
            self.connection.unchecked_transaction(),
        )?;
        let header = read_header(&txn, id)?;
        if start > header.row_count {
            return Err(StorageError::InvalidRecord("evidence page cursor"));
        }
        let end = header.row_count.min(start.saturating_add(limit));
        let mut rows = Vec::new();
        for ordinal in start..end {
            rows.push(read_object(&txn, &header, ordinal)?);
        }
        sql("evidence_page_end", txn.commit())?;
        let next = (end < header.row_count).then_some(end);
        Ok(EvidenceScanPage { header, rows, next })
    }
}
fn source_code(source: EvidenceSourceKind) -> u8 {
    match source {
        EvidenceSourceKind::InstallTree => 1,
        EvidenceSourceKind::Registration => 2,
    }
}
fn read_header(
    connection: &Connection,
    id: EvidenceScanId,
) -> Result<EvidenceScanHeader, StorageError> {
    type HeaderRow = (String, String, u32, String, i64, i64, u32, Vec<u8>);
    let raw:Option<HeaderRow>=sql("evidence_header",connection.query_row("SELECT application_id,plan_id,revision,inventory_scan_id,started_at,finished_at,row_count,coverage FROM evidence_scans WHERE id=?1",[id.to_string()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?,row.get(7)?))).optional())?;
    let (app, plan, revision, inventory_scan_id, start, finish, row_count, raw_coverage) =
        raw.ok_or(StorageError::NotFound("evidence scan"))?;
    let application_id =
        ApplicationId::parse_str(&app).map_err(|_| StorageError::CorruptDatabase)?;
    let plan_id = PlanId::parse_str(&plan).map_err(|_| StorageError::CorruptDatabase)?;
    let revision = PlanRevision::new(revision).map_err(|_| StorageError::CorruptDatabase)?;
    let started_at = TimestampMs::new(start).map_err(|_| StorageError::CorruptDatabase)?;
    let finished_at = TimestampMs::new(finish).map_err(|_| StorageError::CorruptDatabase)?;
    let coverage: Vec<EvidenceCoverage> = decode(&raw_coverage)?;
    if application_id.to_string() != app
        || plan_id.to_string() != plan
        || started_at > finished_at
        || row_count > MAX_EVIDENCE_OBJECTS as u32
        || coverage.len() != 2
        || coverage[0].source == coverage[1].source
        || coverage.iter().any(|entry| {
            entry.validate().is_err()
                || entry.status == rustyclear_domain::EvidenceCoverageStatus::Cancelled
        })
        || coverage
            .iter()
            .map(|entry| u64::from(entry.emitted))
            .sum::<u64>()
            != u64::from(row_count)
    {
        return Err(StorageError::CorruptDatabase);
    }
    for entry in &coverage {
        let actual: u32 = sql(
            "evidence_object_count",
            connection.query_row(
                "SELECT COUNT(*) FROM evidence_objects WHERE scan_id=?1 AND source=?2",
                params![id.to_string(), source_code(entry.source)],
                |row| row.get(0),
            ),
        )?;
        if actual != entry.emitted {
            return Err(StorageError::CorruptDatabase);
        }
    }
    let version = PlanVersion {
        id: plan_id,
        revision,
    };
    let bound = seal::read(connection, version)?;
    if bound.sealed.is_none()
        || bound.plan.application_id() != application_id
        || bound.scan != inventory_scan_id
        || started_at < bound.plan.created_at()
        || finished_at >= bound.plan.expires_at()
    {
        return Err(StorageError::CorruptDatabase);
    }
    let (mode, origin_coverage) = read_origins_header(connection, id, row_count)?;
    if mode.is_some() {
        for entry in &coverage {
            entry
                .validate_origin_rollup(&origin_coverage)
                .map_err(|_| StorageError::CorruptDatabase)?;
        }
    }
    let (file_scope, file_origin_coverage) =
        read_file_origins_header(connection, id, mode, &origin_coverage, &coverage)?;
    rustyclear_domain::validate_file_origin_scope(bound.plan.scope(), &file_origin_coverage)
        .map_err(|_| StorageError::CorruptDatabase)?;
    let mut header = EvidenceScanHeader {
        msi_service_scope: None,
        msi_services: None,
        msi_registry_scope: None,
        msi_registry: None,
        msi_scope: None,
        msi: None,
        id,
        application_id,
        version,
        started_at,
        finished_at,
        row_count,
        coverage,
        mode,
        origin_coverage,
        file_scope,
        file_origin_coverage,
    };
    if let Some(proof) = header
        .origin_coverage
        .iter()
        .find(|entry| entry.origin == EvidenceOrigin::AppPaths)
    {
        let mut stmt=sql("evidence_app_paths_pair",connection.prepare(
            "SELECT ordinal FROM evidence_object_origins WHERE scan_id=?1 AND origin=3 ORDER BY ordinal LIMIT 3"
        ))?;
        let results = sql(
            "evidence_app_paths_ordinals",
            stmt.query_map([id.to_string()], |row| row.get::<_, u32>(0)),
        )?;
        let mut rows = Vec::new();
        for ordinal in results {
            rows.push(read_object(
                connection,
                &header,
                sql("evidence_app_paths_ordinal", ordinal)?,
            )?);
        }
        let refs: Vec<_> = rows.iter().collect();
        rustyclear_domain::validate_app_paths_pair(&refs, proof, Some(bound.plan.scope()))
            .map_err(|_| StorageError::CorruptDatabase)?;
    }
    if let Some(coverage) = header
        .file_origin_coverage
        .iter()
        .find(|entry| entry.origin == EvidenceFileOrigin::DirectShortcut)
    {
        let mut stmt=sql("evidence_shortcut_rows",connection.prepare("SELECT ordinal FROM evidence_file_object_provenance WHERE scan_id=?1 AND origin=4 ORDER BY ordinal LIMIT 9"))?;
        let results = sql(
            "evidence_shortcut_ordinals",
            stmt.query_map([id.to_string()], |row| row.get::<_, u32>(0)),
        )?;
        let mut rows = Vec::new();
        for ordinal in results {
            rows.push(read_object(
                connection,
                &header,
                sql("evidence_shortcut_ordinal", ordinal)?,
            )?);
        }
        let refs: Vec<_> = rows.iter().collect();
        rustyclear_domain::validate_shortcut_observations(
            &refs,
            coverage,
            Some(bound.plan.scope()),
        )
        .map_err(|_| StorageError::CorruptDatabase)?;
        if !refs.is_empty() {
            let first:u32=sql("evidence_shortcut_root_ordinal",connection.query_row(
                "SELECT ordinal FROM evidence_file_object_provenance WHERE scan_id=?1 AND origin<>4 ORDER BY ordinal LIMIT 1",[id.to_string()],|row|row.get(0)
            ))?;
            let root = read_object(connection, &header, first)?;
            if root.kind != EvidenceObjectKind::Directory
                || root.file_origin.is_none()
                || root.file_origin == Some(EvidenceFileOrigin::DirectShortcut)
            {
                return Err(StorageError::CorruptDatabase);
            }
        }
    }
    (header.msi_scope, header.msi) =
        msi::read_report(connection, &header, bound.plan.scope(), &bound.identity)?;
    (header.msi_registry_scope, header.msi_registry) =
        msi_registry::read_report(connection, &header, bound.plan.scope())?;
    (header.msi_service_scope, header.msi_services) =
        msi_service::read_report(connection, &header, bound.plan.scope())?;
    Ok(header)
}
fn origin_code(code: u8) -> Result<EvidenceOrigin, StorageError> {
    EvidenceOrigin::ALL
        .iter()
        .copied()
        .find(|origin| *origin as u8 == code)
        .ok_or(StorageError::CorruptDatabase)
}
fn read_origins_header(
    connection: &Connection,
    id: EvidenceScanId,
    row_count: u32,
) -> Result<(Option<EvidenceScanMode>, Vec<EvidenceOriginCoverage>), StorageError> {
    let scan = id.to_string();
    let raw_mode: Option<u8> = sql(
        "evidence_mode_read",
        connection
            .query_row(
                "SELECT mode FROM evidence_scan_modes WHERE scan_id=?1",
                [&scan],
                |row| row.get(0),
            )
            .optional(),
    )?;
    let mode = match raw_mode {
        Some(0) => None,
        Some(1) => Some(EvidenceScanMode::Quick),
        Some(2) => Some(EvidenceScanMode::ExpandedRegistry),
        _ => return Err(StorageError::CorruptDatabase),
    };
    let mut stmt=sql("evidence_origin_header",connection.prepare("SELECT origin,record FROM evidence_origin_coverage WHERE scan_id=?1 ORDER BY origin LIMIT 14"))?;
    let results = sql(
        "evidence_origin_rows",
        stmt.query_map([&scan], |row| {
            Ok((row.get::<_, u8>(0)?, row.get::<_, Vec<u8>>(1)?))
        }),
    )?;
    let mut coverage = Vec::new();
    for result in results {
        let (code, record) = sql("evidence_origin_row", result)?;
        let origin = origin_code(code)?;
        let entry: EvidenceOriginCoverage = decode(&record)?;
        if entry.origin != origin
            || entry.validate().is_err()
            || matches!(
                entry.reason,
                EvidenceOriginReason::Invalidated | EvidenceOriginReason::Cancelled
            )
            || entry.status == rustyclear_domain::EvidenceCoverageStatus::Cancelled
        {
            return Err(StorageError::CorruptDatabase);
        }
        let actual: u32 = sql(
            "evidence_origin_object_count",
            connection.query_row(
                "SELECT COUNT(*) FROM evidence_object_origins WHERE scan_id=?1 AND origin=?2",
                params![&scan, code],
                |row| row.get(0),
            ),
        )?;
        if actual != entry.emitted {
            return Err(StorageError::CorruptDatabase);
        }
        coverage.push(entry);
    }
    let distinct: u32 = sql(
        "evidence_origin_distinct_rows",
        connection.query_row(
            "SELECT COUNT(DISTINCT ordinal) FROM evidence_object_origins WHERE scan_id=?1",
            [&scan],
            |row| row.get(0),
        ),
    )?;
    if let Some(mode) = mode {
        if distinct != row_count
            || coverage.len() != mode.origins().len()
            || coverage.iter().zip(mode.origins()).any(|(entry, origin)| {
                entry.origin != *origin
                    || entry.origin == EvidenceOrigin::Environment
                        && (entry.status != rustyclear_domain::EvidenceCoverageStatus::NotRun
                            || entry.reason != EvidenceOriginReason::NotRequested)
            })
        {
            return Err(StorageError::CorruptDatabase);
        }
    } else if !coverage.is_empty() || distinct != 0 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok((mode, coverage))
}

fn file_origin_code(code: u8) -> Result<EvidenceFileOrigin, StorageError> {
    EvidenceFileOrigin::ALL
        .iter()
        .copied()
        .find(|origin| *origin as u8 == code)
        .ok_or(StorageError::CorruptDatabase)
}
fn read_file_origins_header(
    connection: &Connection,
    id: EvidenceScanId,
    registry_mode: Option<EvidenceScanMode>,
    origins: &[EvidenceOriginCoverage],
    groups: &[EvidenceCoverage],
) -> Result<(Option<EvidenceFileScope>, Vec<EvidenceFileOriginCoverage>), StorageError> {
    let scan = id.to_string();
    let raw_mode: Option<u8> = sql(
        "evidence_file_mode_read",
        connection
            .query_row(
                "SELECT mode FROM evidence_file_scan_modes WHERE scan_id=?1",
                [&scan],
                |row| row.get(0),
            )
            .optional(),
    )?;
    let mode = match raw_mode {
        Some(0) => None,
        Some(1) => Some(EvidenceFileScope::InstallTreeOnly),
        Some(2) => Some(EvidenceFileScope::ExpandedVerifiedFiles),
        _ => return Err(StorageError::CorruptDatabase),
    };
    let mut statement=sql("evidence_file_origins_header",connection.prepare("SELECT origin,record FROM evidence_file_origin_coverage WHERE scan_id=?1 ORDER BY origin LIMIT 5"))?;
    let results = sql(
        "evidence_file_origin_rows",
        statement.query_map([&scan], |row| {
            Ok((row.get::<_, u8>(0)?, row.get::<_, Vec<u8>>(1)?))
        }),
    )?;
    let mut coverage = Vec::new();
    for result in results {
        let (code, record) = sql("evidence_file_origin_row", result)?;
        let origin = file_origin_code(code)?;
        let entry: EvidenceFileOriginCoverage = decode(&record)?;
        if entry.origin != origin
            || entry.validate().is_err()
            || matches!(
                entry.reason,
                EvidenceOriginReason::Invalidated | EvidenceOriginReason::Cancelled
            )
            || entry.status == rustyclear_domain::EvidenceCoverageStatus::Cancelled
        {
            return Err(StorageError::CorruptDatabase);
        }
        let actual:u32=sql("evidence_file_origin_count",connection.query_row("SELECT COUNT(*) FROM evidence_file_object_provenance WHERE scan_id=?1 AND origin=?2",params![&scan,code],|row|row.get(0)))?;
        if actual != entry.emitted {
            return Err(StorageError::CorruptDatabase);
        }
        coverage.push(entry);
    }
    let actual: u32 = sql(
        "evidence_file_provenance_count",
        connection.query_row(
            "SELECT COUNT(*) FROM evidence_file_object_provenance WHERE scan_id=?1",
            [&scan],
            |row| row.get(0),
        ),
    )?;
    if let Some(mode) = mode {
        let broad = origins
            .iter()
            .find(|entry| entry.origin == EvidenceOrigin::InstallTree)
            .ok_or(StorageError::CorruptDatabase)?;
        let expected = groups
            .iter()
            .find(|group| group.source == EvidenceSourceKind::InstallTree)
            .ok_or(StorageError::CorruptDatabase)?
            .emitted;
        if registry_mode.is_none()
            || actual != expected
            || coverage
                .iter()
                .zip(mode.origins())
                .any(|(entry, origin)| entry.origin != *origin)
        {
            return Err(StorageError::CorruptDatabase);
        }
        rustyclear_domain::validate_file_origin_rollup(mode, &coverage, broad)
            .map_err(|_| StorageError::CorruptDatabase)?;
    } else if actual != 0 || !coverage.is_empty() {
        return Err(StorageError::CorruptDatabase);
    }
    Ok((mode, coverage))
}

fn read_object(
    connection: &Connection,
    header: &EvidenceScanHeader,
    ordinal: u32,
) -> Result<EvidenceGraphRow, StorageError> {
    let scan = header.id.to_string();
    let (object_id,candidate_id,source,record):(String,String,u8,Vec<u8>)=sql("evidence_object",connection.query_row("SELECT object_id,candidate_id,source,record FROM evidence_objects WHERE scan_id=?1 AND ordinal=?2",params![&scan,ordinal],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))))?;
    let stored: StoredObject = decode(&record)?;
    let mut candidate = stored.candidate;
    if candidate.object.id.to_string() != object_id
        || candidate.id.to_string() != candidate_id
        || source != source_code(stored.source)
        || !candidate.evidence.is_empty()
    {
        return Err(StorageError::CorruptDatabase);
    }
    let mut facts=sql("evidence_facts_read",connection.prepare("SELECT fact_index,record FROM evidence_facts WHERE scan_id=?1 AND ordinal=?2 ORDER BY fact_index LIMIT 17"))?;
    let results = sql(
        "evidence_fact_rows",
        facts.query_map(params![&scan, ordinal], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, Vec<u8>>(1)?))
        }),
    )?;
    for result in results {
        let (index, record) = sql("evidence_fact_read", result)?;
        if index as usize != candidate.evidence.len() || index >= 16 {
            return Err(StorageError::CorruptDatabase);
        }
        candidate.evidence.push(decode::<Evidence>(&record)?);
    }
    let mut deps=sql("evidence_dependencies_read",connection.prepare("SELECT application_id,relationship FROM evidence_dependencies WHERE scan_id=?1 AND ordinal=?2 ORDER BY application_id LIMIT 514"))?;
    let results = sql(
        "evidence_dependency_rows",
        deps.query_map(params![&scan, ordinal], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, u8>(1)?))
        }),
    )?;
    let mut owners = Vec::new();
    for result in results {
        let (app, relationship) = sql("evidence_dependency_read", result)?;
        let application_id =
            ApplicationId::parse_str(&app).map_err(|_| StorageError::CorruptDatabase)?;
        if application_id.to_string() != app || owners.len() > MAX_EVIDENCE_COMPETING_ROOTS {
            return Err(StorageError::CorruptDatabase);
        }
        let relationship = match relationship {
            1 => EvidenceRelationship::Declared,
            2 => EvidenceRelationship::Inferred,
            _ => return Err(StorageError::CorruptDatabase),
        };
        owners.push(EvidenceOwnerEdge {
            application_id,
            relationship,
        });
    }
    let mut origin_rows=sql("evidence_object_origins",connection.prepare("SELECT origin,proof,value_read FROM evidence_object_origins WHERE scan_id=?1 AND ordinal=?2 ORDER BY origin LIMIT 14"))?;
    let results = sql(
        "evidence_object_origin_rows",
        origin_rows.query_map(params![&scan, ordinal], |row| {
            Ok((
                row.get::<_, u8>(0)?,
                row.get::<_, Option<u8>>(1)?,
                row.get::<_, Option<u8>>(2)?,
            ))
        }),
    )?;
    let mut origins = Vec::new();
    let mut registry_proof = None;
    let mut value_read = None;
    for result in results {
        let (code, proof, read) = sql("evidence_object_origin_row", result)?;
        let origin = origin_code(code)?;
        let proof = match proof {
            None => None,
            Some(1) => Some(RegistryLinkProof::SelectedRegistration),
            Some(2) => Some(RegistryLinkProof::ExactExecutableReference),
            _ => return Err(StorageError::CorruptDatabase),
        };
        let read = match read {
            None => None,
            Some(1) => Some(EvidenceValueRead::MetadataOnly),
            Some(2) => Some(EvidenceValueRead::RawBytesValidated),
            _ => return Err(StorageError::CorruptDatabase),
        };
        if header
            .mode
            .is_none_or(|mode| !mode.origins().contains(&origin))
            || origins.len() >= EvidenceOrigin::ALL.len()
            || !origins.is_empty() && (registry_proof != proof || value_read != read)
        {
            return Err(StorageError::CorruptDatabase);
        }
        origins.push(origin);
        registry_proof = proof;
        value_read = read;
    }
    if header.mode.is_some() && origins.is_empty() {
        return Err(StorageError::CorruptDatabase);
    }
    let raw_file:Option<(u8,Option<Vec<u8>>)>=sql("evidence_file_proof_read",connection.query_row("SELECT origin,shortcut_proof FROM evidence_file_object_provenance WHERE scan_id=?1 AND ordinal=?2",params![&scan,ordinal],|row|Ok((row.get(0)?,row.get(1)?))).optional())?;
    let (file_origin, shortcut_proof) = match (header.file_scope, stored.source, raw_file) {
        (None, _, None) | (Some(_), EvidenceSourceKind::Registration, None) => (None, None),
        (Some(mode), EvidenceSourceKind::InstallTree, Some((code, proof))) => {
            let origin = file_origin_code(code)?;
            if !mode.origins().contains(&origin) {
                return Err(StorageError::CorruptDatabase);
            }
            (
                Some(origin),
                proof
                    .as_deref()
                    .map(decode::<EvidenceShortcutProof>)
                    .transpose()?,
            )
        }
        _ => return Err(StorageError::CorruptDatabase),
    };
    let row = EvidenceGraphRow {
        candidate,
        kind: stored.kind,
        source: stored.source,
        link_count: stored.link_count,
        owners,
        origins,
        registry_proof,
        value_read,
        file_origin,
        shortcut_proof,
    };
    row.validate(header.application_id)
        .map_err(|_| StorageError::CorruptDatabase)?;
    if row.candidate.object.snapshot.observed_at < header.started_at
        || row.candidate.object.snapshot.observed_at > header.finished_at
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(row)
}
