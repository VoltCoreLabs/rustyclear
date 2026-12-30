//! Historical same-owner catalogue and immutable metadata comparison. No source
//! provider, filesystem/registry location, mutation or new authority is opened.
use super::*;
mod manual;
pub(super) use manual::{
    ManualCaptureBinding, ManualPrepare, manual_owner, persist as persist_manual,
    prepare as prepare_manual,
};
pub use manual::{
    ManualSnapshotPurpose, ManualSnapshotSession, ManualSnapshotSessions, ManualSnapshotState,
    ManualSnapshotTarget,
};
use rustyclear_domain::{
    DiskAnalysis, DiskAnalysisUnavailable, DiskObservation, DiskRowCounts, DomainError, ObjectRef,
    SnapshotCapturedOrigin, SnapshotDiffCounts, SnapshotDiffDisposition, SnapshotDiffEntry,
    SnapshotExportDocument, SnapshotExportEncodingError, SnapshotExportFormat, SnapshotExportSide,
    SnapshotExportWriteResult, SnapshotExportWriteStatus, SnapshotFileComparability,
    SnapshotIncompatibility, SnapshotLocationLabel, SnapshotObservedPrimary, SnapshotOwnerMetadata,
    SnapshotRecordedMeta, SnapshotRecordedRow, SnapshotValueLabel, UserSid,
    encode_snapshot_export_as, snapshot_export_destination_label, snapshot_label_safe,
    snapshot_literal_file_path_valid,
};

const HISTORY_LIMIT: usize = 100;
const WORK_LIMIT: Duration = Duration::from_secs(20);
#[derive(Clone)]
pub struct SnapshotHistoryCursor {
    application_id: ApplicationId,
    owner: UserSid,
    high_water: i64,
    finished_at: TimestampMs,
    id: EvidenceScanId,
}
#[derive(Clone)]
pub struct SnapshotHistoryRequest {
    pub application_id: ApplicationId,
    pub cursor: Option<SnapshotHistoryCursor>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotChoice {
    pub id: EvidenceScanId,
    pub application_id: ApplicationId,
    pub version: PlanVersion,
    pub observed_at: TimestampMs,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
    pub row_count: u32,
    pub primary: SnapshotObservedPrimary,
    pub mode: Option<EvidenceScanMode>,
    pub file_scope: Option<EvidenceFileScope>,
}
pub struct SnapshotHistoryPage {
    pub application_id: ApplicationId,
    pub examined: u16,
    pub entries: Vec<SnapshotChoice>,
    pub next: Option<SnapshotHistoryCursor>,
}
#[derive(Clone, Copy)]
pub struct SnapshotCompareRequest {
    pub application_id: ApplicationId,
    pub a: SnapshotChoice,
    pub b: SnapshotChoice,
}
#[derive(Clone)]
pub struct SnapshotCoverage {
    pub sources: Vec<EvidenceCoverage>,
    pub origins: Vec<EvidenceOriginCoverage>,
    pub file_origins: Vec<EvidenceFileOriginCoverage>,
}
pub struct SnapshotCompareReport {
    pub a: SnapshotChoice,
    pub b: SnapshotChoice,
    pub a_coverage: SnapshotCoverage,
    pub b_coverage: SnapshotCoverage,
    pub file_comparability: SnapshotFileComparability,
    pub entries: Vec<SnapshotDiffEntry>,
    pub counts: SnapshotDiffCounts,
}
/// Explicit single immutable historical choice, not a path or a live scan.
#[derive(Clone, Copy)]
pub struct DiskAnalysisRequest {
    pub application_id: ApplicationId,
    pub choice: SnapshotChoice,
}
pub struct DiskAnalysisReport {
    pub choice: SnapshotChoice,
    pub coverage: SnapshotCoverage,
    pub counts: DiskRowCounts,
    pub analysis: DiskAnalysis,
}
impl DiskAnalysisReport {
    pub fn validate(&self) -> Result<(), DomainError> {
        let mode = self.choice.mode.ok_or(DomainError::InvalidMetadata)?;
        let file_scope = self.choice.file_scope.ok_or(DomainError::InvalidMetadata)?;
        self.analysis.validate(self.counts, self.choice.row_count)?;
        if self.choice.started_at > self.choice.finished_at
            || self.coverage.sources.len() != 2
            || self.coverage.sources[0].source == self.coverage.sources[1].source
            || self.coverage.origins.len() != mode.origins().len()
            || self
                .coverage
                .origins
                .iter()
                .zip(mode.origins())
                .any(|(actual, expected)| {
                    actual.origin != *expected
                        || actual.validate().is_err()
                        || actual.status == rustyclear_domain::EvidenceCoverageStatus::Cancelled
                })
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut emitted = 0u64;
        for entry in &self.coverage.sources {
            entry.validate()?;
            entry.validate_origin_rollup(&self.coverage.origins)?;
            if entry.status == rustyclear_domain::EvidenceCoverageStatus::Cancelled {
                return Err(DomainError::InvalidMetadata);
            }
            let projected = match entry.source {
                EvidenceSourceKind::InstallTree => {
                    u64::from(self.counts.file_rows)
                        + u64::from(self.counts.directory_rows)
                        + u64::from(self.counts.excluded_shortcut)
                }
                EvidenceSourceKind::Registration => u64::from(self.counts.excluded_registry),
            };
            if projected > u64::from(entry.emitted) {
                return Err(DomainError::InvalidMetadata);
            }
            emitted += u64::from(entry.emitted);
        }
        if emitted != u64::from(self.choice.row_count) {
            return Err(DomainError::InvalidMetadata);
        }
        let broad = self
            .coverage
            .origins
            .iter()
            .find(|entry| entry.origin == EvidenceOrigin::InstallTree)
            .ok_or(DomainError::InvalidMetadata)?;
        rustyclear_domain::validate_file_origin_rollup(
            file_scope,
            &self.coverage.file_origins,
            broad,
        )?;
        if let DiskAnalysis::Observed(observed) = &self.analysis
            && !self
                .coverage
                .file_origins
                .iter()
                .any(|entry| entry.origin == observed.origin && entry.emitted > 0)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
/// Binds the acknowledged comparison generation, not a workflow callback or
/// arbitrary payload. The Store rederives this report before preparation.
#[derive(Clone, Copy)]
pub struct SnapshotExportRequest {
    pub comparison: SnapshotCompareRequest,
    pub generation: u64,
    pub format: SnapshotExportFormat,
}
/// One-use, non-Clone local export packet. No native handle, raw historical
/// labels/IDs in the document, or generic filesystem-writing authority.
pub struct PreparedSnapshotExport {
    request: SnapshotExportRequest,
    owner: UserSid,
    document: SnapshotExportDocument,
    bytes: u32,
    expires_at: Instant,
}
impl PreparedSnapshotExport {
    pub fn document(&self) -> &SnapshotExportDocument {
        &self.document
    }
    pub const fn byte_count(&self) -> u32 {
        self.bytes
    }
    pub const fn format(&self) -> SnapshotExportFormat {
        self.request.format
    }
    pub fn is_current(&self) -> bool {
        Instant::now() < self.expires_at
    }
}
fn export_side(
    choice: SnapshotChoice,
    coverage: &SnapshotCoverage,
) -> Result<SnapshotExportSide, StorageError> {
    Ok(SnapshotExportSide {
        observed_at: choice.observed_at,
        started_at: choice.started_at,
        finished_at: choice.finished_at,
        row_count: choice.row_count,
        primary: choice.primary.into(),
        mode: choice.mode.ok_or(StorageError::SnapshotIncompatible(
            SnapshotIncompatibility::LegacyProvenance,
        ))?,
        file_scope: choice.file_scope.ok_or(StorageError::SnapshotIncompatible(
            SnapshotIncompatibility::LegacyProvenance,
        ))?,
        sources: coverage.sources.clone(),
        origins: coverage.origins.clone(),
        file_origins: coverage.file_origins.clone(),
    })
}
/// Pure redacted projection of the acknowledged whole report, independent of
/// the current visual filter. Never serializes the original full UI DTO.
pub fn project_snapshot_export(
    report: &SnapshotCompareReport,
) -> Result<SnapshotExportDocument, StorageError> {
    if report.a.id == report.b.id || report.a.application_id != report.b.application_id {
        return Err(StorageError::SnapshotChanged);
    }
    SnapshotExportDocument::new(
        export_side(report.a, &report.a_coverage)?,
        export_side(report.b, &report.b_coverage)?,
        report.file_comparability,
        report.counts,
        &report.entries,
    )
    .map_err(|_| StorageError::CorruptDatabase)
}
fn export_byte_count(
    doc: &SnapshotExportDocument,
    format: SnapshotExportFormat,
) -> Result<u32, StorageError> {
    let encoded = encode_snapshot_export_as(doc, format).map_err(|error| match error {
        SnapshotExportEncodingError::InvalidDocument => StorageError::CorruptDatabase,
        SnapshotExportEncodingError::Limit => StorageError::SnapshotLimit,
        SnapshotExportEncodingError::Unavailable => {
            StorageError::InvalidRecord("snapshot export encoding")
        }
    })?;
    u32::try_from(encoded.len()).map_err(|_| StorageError::SnapshotLimit)
}
fn same_export_request(a: &SnapshotExportRequest, b: &SnapshotExportRequest) -> bool {
    a.generation == b.generation
        && a.format == b.format
        && a.comparison.application_id == b.comparison.application_id
        && a.comparison.a == b.comparison.a
        && a.comparison.b == b.comparison.b
}
/// Compact private matching material; raw physical IDs and SIDs never reach UI.
pub(super) struct SnapshotRowWitness {
    pub ordinal: u32,
    pub object_id: rustyclear_domain::ObjectId,
    pub location: ObjectLocation,
    pub origin: SnapshotCapturedOrigin,
    pub metadata: SnapshotRecordedMeta,
}
struct Budget<'a> {
    cancel: &'a AtomicBool,
    end: Instant,
}
impl<'a> Budget<'a> {
    fn new(cancel: &'a AtomicBool) -> Result<Self, StorageError> {
        let this = Self {
            cancel,
            end: Instant::now()
                .checked_add(WORK_LIMIT)
                .ok_or(StorageError::SnapshotLimit)?,
        };
        this.check()?;
        Ok(this)
    }
    fn check(&self) -> Result<(), StorageError> {
        if self.cancel.load(AtomicOrdering::Acquire) {
            Err(StorageError::SnapshotCancelled)
        } else if Instant::now() >= self.end {
            Err(StorageError::SnapshotLimit)
        } else {
            Ok(())
        }
    }
}
fn current_owner() -> Result<UserSid, StorageError> {
    // Existing facade is documented as token-only, NOT a provider query.
    rustyclear_windows::uninstall::current_uninstall_owner()
        .ok_or(StorageError::SnapshotOwnerUnavailable)
}
fn selected_own_app(
    connection: &Connection,
    application_id: ApplicationId,
    owner: &UserSid,
) -> Result<(), StorageError> {
    let bounded:bool=sql("snapshot_app_bound",connection.query_row("SELECT EXISTS(SELECT 1 FROM applications a JOIN identities i ON i.application_id=a.id WHERE a.id=?1 AND typeof(a.record)='blob' AND length(a.record)<=?2 AND typeof(i.identity)='blob' AND length(i.identity)<=?2)",params![application_id.to_string(),crate::schema::MAX_RECORD_BYTES as i64],|row|row.get(0)))?;
    if !bounded {
        return Err(StorageError::SnapshotScopeUnavailable);
    }
    let app = crate::application::read_application(connection, application_id)?
        .ok_or(StorageError::SnapshotScopeUnavailable)?;
    if app.scope != ApplicationScope::User(owner.clone()) {
        // Machine history never recorded the observing user's SID.
        return Err(StorageError::SnapshotScopeUnavailable);
    }
    Ok(())
}
fn high_water(connection: &Connection) -> Result<i64, StorageError> {
    let stamp: i64 = sql(
        "snapshot_high_water",
        connection.query_row(
            "SELECT COALESCE(MAX(rowid),0) FROM evidence_scans",
            [],
            |row| row.get(0),
        ),
    )?;
    if stamp < 0 {
        Err(StorageError::CorruptDatabase)
    } else {
        Ok(stamp)
    }
}
fn bounded_seal(connection: &Connection, version: PlanVersion) -> Result<(), StorageError> {
    let bounded:bool=sql("snapshot_seal_bound",connection.query_row("SELECT EXISTS(SELECT 1 FROM plans p JOIN dry_run_reviews r ON r.plan_id=p.id AND r.revision=p.revision JOIN dry_run_review_seals s ON s.plan_id=r.plan_id AND s.revision=r.revision WHERE p.id=?1 AND p.revision=?2 AND typeof(p.record)='blob' AND length(p.record)<=?3 AND typeof(r.observed_identity)='blob' AND length(r.observed_identity)<=?3 AND typeof(r.scan_id)='text' AND length(CAST(r.scan_id AS BLOB))=36 AND typeof(p.application_id)='text' AND length(CAST(p.application_id AS BLOB))=36 AND s.seal_version=1 AND typeof(s.digest)='blob' AND length(s.digest)=32 AND typeof(s.application_digest)='blob' AND length(s.application_digest)=32 AND typeof(s.observation_digest)='blob' AND length(s.observation_digest)=32)",params![version.id.to_string(),version.revision.get(),crate::schema::MAX_RECORD_BYTES as i64],|row|row.get(0)))?;
    if !bounded {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
struct BoundChoice {
    choice: SnapshotChoice,
    identity: Vec<u8>,
}
/// Small history choice projection. Full selected graph/sidecar shape is
/// validated only on explicit Compare, not once for every history list row.
fn read_choice(
    connection: &Connection,
    app: ApplicationId,
    id: EvidenceScanId,
    owner: &UserSid,
) -> Result<Option<BoundChoice>, StorageError> {
    struct Base {
        plan_id: String,
        revision: u32,
        scan_id: String,
        start: i64,
        finish: i64,
        count: u32,
        mode: Option<u8>,
        file_mode: Option<u8>,
    }
    let raw=sql("snapshot_choice",connection.query_row("SELECT e.plan_id,e.revision,e.inventory_scan_id,e.started_at,e.finished_at,e.row_count,m.mode,f.mode FROM evidence_scans e LEFT JOIN evidence_scan_modes m ON m.scan_id=e.id LEFT JOIN evidence_file_scan_modes f ON f.scan_id=e.id WHERE e.id=?1 AND e.application_id=?2 AND typeof(e.plan_id)='text' AND length(CAST(e.plan_id AS BLOB))=36 AND typeof(e.inventory_scan_id)='text' AND length(CAST(e.inventory_scan_id AS BLOB))=36 AND typeof(e.coverage)='blob' AND length(e.coverage)<=?3",params![id.to_string(),app.to_string(),crate::schema::MAX_RECORD_BYTES as i64],|row|Ok(Base{plan_id:row.get(0)?,revision:row.get(1)?,scan_id:row.get(2)?,start:row.get(3)?,finish:row.get(4)?,count:row.get(5)?,mode:row.get(6)?,file_mode:row.get(7)?})).optional())?.ok_or(StorageError::SnapshotChanged)?;
    let plan_id = PlanId::parse_str(&raw.plan_id).map_err(|_| StorageError::CorruptDatabase)?;
    let revision = PlanRevision::new(raw.revision).map_err(|_| StorageError::CorruptDatabase)?;
    let version = PlanVersion {
        id: plan_id,
        revision,
    };
    if plan_id.to_string() != raw.plan_id || raw.count as usize > MAX_EVIDENCE_OBJECTS {
        return Err(StorageError::CorruptDatabase);
    }
    let start = TimestampMs::new(raw.start).map_err(|_| StorageError::CorruptDatabase)?;
    let finish = TimestampMs::new(raw.finish).map_err(|_| StorageError::CorruptDatabase)?;
    bounded_seal(connection, version)?;
    let bound = seal::read(connection, version)?;
    if bound.sealed.is_none()
        || bound.plan.application_id() != app
        || bound.scan != raw.scan_id
        || start > finish
        || start < bound.plan.created_at()
        || finish >= bound.plan.expires_at()
    {
        return Err(StorageError::CorruptDatabase);
    }
    if bound.plan.scope() != &ApplicationScope::User(owner.clone()) {
        return Ok(None);
    }
    let identity: IdentityKey = decode(&bound.identity)?;
    if encode(&identity)? != bound.identity || !identity.matches_scope(bound.plan.scope()) {
        return Err(StorageError::CorruptDatabase);
    }
    let primary = match identity {
        IdentityKey::Arp { .. } => SnapshotObservedPrimary::Arp,
        IdentityKey::Msi { .. } => SnapshotObservedPrimary::Msi,
        _ => return Err(StorageError::CorruptDatabase),
    };
    let mode = match raw.mode {
        Some(0) => None,
        Some(1) => Some(EvidenceScanMode::Quick),
        Some(2) => Some(EvidenceScanMode::ExpandedRegistry),
        _ => return Err(StorageError::CorruptDatabase),
    };
    let file_scope = match raw.file_mode {
        Some(0) => None,
        Some(1) => Some(EvidenceFileScope::InstallTreeOnly),
        Some(2) => Some(EvidenceFileScope::ExpandedVerifiedFiles),
        _ => return Err(StorageError::CorruptDatabase),
    };
    if mode.is_none() && file_scope.is_some() {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(Some(BoundChoice {
        choice: SnapshotChoice {
            id,
            application_id: app,
            version,
            observed_at: bound.observed,
            started_at: start,
            finished_at: finish,
            row_count: raw.count,
            primary,
            mode,
            file_scope,
        },
        identity: bound.identity,
    }))
}
fn history_page(
    connection: &Connection,
    request: &SnapshotHistoryRequest,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<SnapshotHistoryPage, StorageError> {
    budget.check()?;
    selected_own_app(connection, request.application_id, owner)?;
    let stamp = high_water(connection)?;
    let cursor = request.cursor.as_ref();
    if cursor.is_some_and(|c| {
        c.application_id != request.application_id || &c.owner != owner || c.high_water != stamp
    }) {
        return Err(StorageError::SnapshotChanged);
    }
    // Time descending, ID ascending: seek by the actual previous examined
    // boundary, not the last filtered entry; 101st row is only a sentinel.
    let query = if cursor.is_some() {
        "SELECT CASE WHEN typeof(id)='text' AND length(CAST(id AS BLOB))=36 THEN id END,finished_at FROM evidence_scans WHERE application_id=?1 AND finished_at<=?2 AND (finished_at<?2 OR id>?3) ORDER BY finished_at DESC,id ASC LIMIT 101"
    } else {
        "SELECT CASE WHEN typeof(id)='text' AND length(CAST(id AS BLOB))=36 THEN id END,finished_at FROM evidence_scans WHERE application_id=?1 ORDER BY finished_at DESC,id ASC LIMIT 101"
    };
    let mut statement = sql("snapshot_history", connection.prepare(query))?;
    let mut rows = if let Some(c) = cursor {
        sql(
            "snapshot_history_rows",
            statement.query(params![
                request.application_id.to_string(),
                c.finished_at.get(),
                c.id.to_string()
            ]),
        )?
    } else {
        sql(
            "snapshot_history_rows",
            statement.query([request.application_id.to_string()]),
        )?
    };
    let mut entries = Vec::new();
    let mut examined = 0u16;
    let mut last = None;
    let mut more = false;
    while let Some(row) = sql("snapshot_history_next", rows.next())? {
        budget.check()?;
        if usize::from(examined) >= HISTORY_LIMIT {
            more = true;
            break;
        }
        let id: Option<String> = sql("snapshot_history_id", row.get(0))?;
        let id = id.ok_or(StorageError::CorruptDatabase)?;
        let scan_id = EvidenceScanId::parse_str(&id).map_err(|_| StorageError::CorruptDatabase)?;
        if scan_id.to_string() != id {
            return Err(StorageError::CorruptDatabase);
        }
        let time = TimestampMs::new(sql("snapshot_history_time", row.get(1))?)
            .map_err(|_| StorageError::CorruptDatabase)?;
        examined += 1;
        last = Some((time, scan_id));
        if let Some(bound) = read_choice(connection, request.application_id, scan_id, owner)? {
            if bound.choice.finished_at != time {
                return Err(StorageError::CorruptDatabase);
            }
            entries.push(bound.choice);
        }
    }
    budget.check()?;
    let next = if more {
        let (finished_at, id) = last.ok_or(StorageError::CorruptDatabase)?;
        Some(SnapshotHistoryCursor {
            application_id: request.application_id,
            owner: owner.clone(),
            high_water: stamp,
            finished_at,
            id,
        })
    } else {
        None
    };
    Ok(SnapshotHistoryPage {
        application_id: request.application_id,
        examined,
        entries,
        next,
    })
}
// Check bounded local payload sizes before existing historical readers allocate
// BLOBs. The read transaction fixes these checks to the same snapshot.
fn cap_graph(
    connection: &Connection,
    choice: &SnapshotChoice,
    budget: &Budget<'_>,
) -> Result<(), StorageError> {
    budget.check()?;
    let scan = choice.id.to_string();
    let limit = crate::schema::MAX_RECORD_BYTES as i64;
    let (objects,object_bytes,bad_objects):(i64,i64,i64)=sql("snapshot_object_bounds",connection.query_row("SELECT COUNT(*),COALESCE(SUM(length(record)),0),COALESCE(SUM(CASE WHEN typeof(record)!='blob' OR length(record)>?2 OR typeof(object_id)!='text' OR length(CAST(object_id AS BLOB))!=36 OR typeof(candidate_id)!='text' OR length(CAST(candidate_id AS BLOB))!=36 THEN 1 ELSE 0 END),0) FROM evidence_objects WHERE scan_id=?1",params![&scan,limit],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
    let (facts,fact_bytes,bad_facts):(i64,i64,i64)=sql("snapshot_fact_bounds",connection.query_row("SELECT COUNT(*),COALESCE(SUM(length(record)),0),COALESCE(SUM(CASE WHEN typeof(record)!='blob' OR length(record)>?2 THEN 1 ELSE 0 END),0) FROM evidence_facts WHERE scan_id=?1",params![&scan,limit],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
    let (deps, bad_dependencies): (i64, i64) = sql(
        "snapshot_dependency_bounds",
        connection.query_row(
            "SELECT COUNT(*),COALESCE(SUM(CASE WHEN typeof(application_id)!='text' OR length(CAST(application_id AS BLOB))!=36 THEN 1 ELSE 0 END),0) FROM evidence_dependencies WHERE scan_id=?1",
            [&scan],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ),
    )?;
    if objects != i64::from(choice.row_count)
        || facts < 0
        || facts > objects * 16
        || deps < 0
        || bad_dependencies != 0
        || bad_objects != 0
        || bad_facts != 0
        || object_bytes < 0
        || fact_bytes < 0
    {
        return Err(StorageError::CorruptDatabase);
    }
    let total = object_bytes
        .checked_add(fact_bytes)
        .and_then(|v| deps.checked_mul(48).and_then(|d| v.checked_add(d)))
        .ok_or(StorageError::SnapshotLimit)?;
    if total > GRAPH_BYTES as i64 {
        return Err(StorageError::SnapshotLimit);
    }
    let bad:bool=sql("snapshot_coverage_bounds",connection.query_row("SELECT EXISTS(SELECT 1 FROM evidence_origin_coverage WHERE scan_id=?1 AND (typeof(record)!='blob' OR length(record)>?2)) OR EXISTS(SELECT 1 FROM evidence_file_origin_coverage WHERE scan_id=?1 AND (typeof(record)!='blob' OR length(record)>?2))",params![&scan,limit],|row|row.get(0)))?;
    if bad {
        return Err(StorageError::CorruptDatabase);
    }
    // Selected historical sidecars are fully validated by read_header, even
    // though not compared. Bound their serialized TEXT references before that
    // reader retrieves a string (SQLite length(TEXT) is not a byte limit).
    let bad_refs: bool = sql("snapshot_sidecar_reference_bounds", connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM evidence_msi_components WHERE scan_id=?1 AND (typeof(component_id)!='text' OR length(CAST(component_id AS BLOB))!=36 OR (file_object IS NOT NULL AND (typeof(file_object)!='text' OR length(CAST(file_object AS BLOB))!=36))))
         OR EXISTS(SELECT 1 FROM evidence_msi_clients WHERE scan_id=?1 AND (typeof(application_id)!='text' OR length(CAST(application_id AS BLOB))!=36))
         OR EXISTS(SELECT 1 FROM evidence_msi_registry_nodes WHERE scan_id=?1 AND (typeof(node_id)!='text' OR length(CAST(node_id AS BLOB))!=36 OR (existing_object IS NOT NULL AND (typeof(existing_object)!='text' OR length(CAST(existing_object AS BLOB))!=36))))
         OR EXISTS(SELECT 1 FROM evidence_msi_registry_relations WHERE scan_id=?1 AND node_id IS NOT NULL AND (typeof(node_id)!='text' OR length(CAST(node_id AS BLOB))!=36))
         OR EXISTS(SELECT 1 FROM evidence_msi_service_nodes WHERE scan_id=?1 AND (typeof(file_object)!='text' OR length(CAST(file_object AS BLOB))!=36))",
        [&scan], |row| row.get(0),
    ))?;
    if bad_refs {
        return Err(StorageError::CorruptDatabase);
    }
    budget.check()
}
/// The dedicated backup-only reader uses exactly the same owner-bound
/// historical graph bounds before allocating selected graph records.
pub(super) fn bounded_copy_choice(
    connection: &Connection,
    app: ApplicationId,
    id: EvidenceScanId,
    owner: &UserSid,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(SnapshotChoice, Vec<u8>), StorageError> {
    let budget = Budget {
        cancel,
        end: deadline.min(Instant::now() + WORK_LIMIT),
    };
    budget.check()?;
    let bound =
        read_choice(connection, app, id, owner)?.ok_or(StorageError::SnapshotScopeUnavailable)?;
    cap_graph(connection, &bound.choice, &budget)?;
    Ok((bound.choice, bound.identity))
}
#[derive(PartialEq, Eq)]
struct RootWitness {
    path: WindowsText,
    identity: rustyclear_domain::FileIdentity,
    origin: EvidenceFileOrigin,
}
struct Captured {
    coverage: SnapshotCoverage,
    root: Option<RootWitness>,
    ordinary_present: bool,
    rows: Vec<SnapshotRowWitness>,
    excluded_shortcut: u32,
    excluded_unsupported: u32,
}
fn checked_root(
    header: &EvidenceScanHeader,
    row: &EvidenceGraphRow,
    owner: &UserSid,
) -> Option<RootWitness> {
    let origin = row.file_origin?;
    let ObjectLocation::File {
        path,
        identity: Some(id),
        owner_sid: Some(actual),
    } = &row.candidate.object.location
    else {
        return None;
    };
    if row.kind != EvidenceObjectKind::Directory
        || !matches!(
            origin,
            EvidenceFileOrigin::StandardInstallRoot | EvidenceFileOrigin::SelectedLocalLowRoot
        )
        || actual != owner
        || !snapshot_literal_file_path_valid(path)
        || row.owners.len() != 1
        || row.owners[0].application_id != header.application_id
        || row.owners[0].relationship != EvidenceRelationship::Inferred
        || row.candidate.protection == rustyclear_domain::Protection::Protected
        || !header.file_origin_coverage.iter().any(|entry| {
            entry.origin == origin
                && entry.emitted > 0
                && matches!(
                    entry.status,
                    rustyclear_domain::EvidenceCoverageStatus::Complete
                        | rustyclear_domain::EvidenceCoverageStatus::Partial
                        | rustyclear_domain::EvidenceCoverageStatus::Truncated
                )
        })
    {
        return None;
    }
    Some(RootWitness {
        path: path.clone(),
        identity: *id,
        origin,
    })
}
fn path_units(location: &ObjectLocation) -> Result<usize, StorageError> {
    match location {
        ObjectLocation::File { path, .. } => Ok(path.as_wide().len()),
        ObjectLocation::RegistryKey { key, .. } => Ok(key.as_wide().len()),
        ObjectLocation::RegistryValue { key, value, .. } => key
            .as_wide()
            .len()
            .checked_add(match value {
                RegistryValueName::Default => 0,
                RegistryValueName::Named(name) => name.as_wide().len(),
            })
            .ok_or(StorageError::SnapshotLimit),
        ObjectLocation::Native { .. } => Err(StorageError::CorruptDatabase),
    }
}
enum Projection {
    Row(SnapshotRowWitness),
    Shortcut,
    Unsupported,
}
fn project(
    ordinal: u32,
    row: EvidenceGraphRow,
    owner: &UserSid,
) -> Result<Projection, StorageError> {
    // Scope refusal applied even to excluded rows; no foreign paths/metadata
    // escape under a historical selected-own comparison.
    let (owned, registry_type) = match &row.candidate.object.location {
        ObjectLocation::File { owner_sid, .. } => {
            if owner_sid.as_ref().is_some_and(|id| id != owner) {
                return Err(StorageError::CorruptDatabase);
            }
            (
                if owner_sid.is_some() {
                    SnapshotOwnerMetadata::KnownCurrentUser
                } else {
                    SnapshotOwnerMetadata::Unknown
                },
                None,
            )
        }
        ObjectLocation::RegistryKey { hive, view, .. } => {
            if !matches!(hive,RegistryHive::User(sid) if sid==owner)
                || *view != RegistryView::Shared
            {
                return Err(StorageError::CorruptDatabase);
            }
            (SnapshotOwnerMetadata::NotApplicable, None)
        }
        ObjectLocation::RegistryValue {
            hive,
            view,
            value_type,
            ..
        } => {
            if !matches!(hive,RegistryHive::User(sid) if sid==owner)
                || *view != RegistryView::Shared
            {
                return Err(StorageError::CorruptDatabase);
            }
            (SnapshotOwnerMetadata::NotApplicable, Some(*value_type))
        }
        ObjectLocation::Native { .. } => return Err(StorageError::CorruptDatabase),
    };
    let origin = match row.source {
        EvidenceSourceKind::InstallTree => match row.file_origin {
            Some(EvidenceFileOrigin::DirectShortcut) => return Ok(Projection::Shortcut),
            Some(
                origin @ (EvidenceFileOrigin::StandardInstallRoot
                | EvidenceFileOrigin::SelectedLocalLowRoot),
            ) => SnapshotCapturedOrigin::File(origin),
            _ => return Ok(Projection::Unsupported),
        },
        EvidenceSourceKind::Registration => match (row.origins.as_slice(), row.registry_proof) {
            (
                [origin @ EvidenceOrigin::ExactRegistration],
                Some(RegistryLinkProof::SelectedRegistration),
            )
            | (
                [origin @ EvidenceOrigin::AppPaths],
                Some(RegistryLinkProof::ExactExecutableReference),
            ) => SnapshotCapturedOrigin::Registry(*origin),
            _ => return Ok(Projection::Unsupported),
        },
    };
    let ObjectRef {
        id,
        location,
        snapshot,
    } = row.candidate.object;
    Ok(Projection::Row(SnapshotRowWitness {
        ordinal,
        object_id: id,
        location,
        origin,
        metadata: SnapshotRecordedMeta {
            kind: row.kind,
            logical_bytes: snapshot.logical_bytes,
            allocated_bytes: snapshot.allocated_bytes,
            link_count: row.link_count,
            registry_type,
            owner: owned,
            value_read: row.value_read,
        },
    }))
}
fn capture(
    connection: &Connection,
    choice: &SnapshotChoice,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<Captured, StorageError> {
    cap_graph(connection, choice, budget)?;
    let header = read_header(connection, choice.id)?;
    budget.check()?;
    if header.application_id != choice.application_id
        || header.version != choice.version
        || header.started_at != choice.started_at
        || header.finished_at != choice.finished_at
        || header.row_count != choice.row_count
        || header.mode != choice.mode
        || header.file_scope != choice.file_scope
    {
        return Err(StorageError::SnapshotChanged);
    }
    let mut rows = Vec::new();
    let mut root = None;
    let mut ordinary_present = false;
    let mut excluded_shortcut = 0;
    let mut excluded_unsupported = 0;
    let mut units = 0usize;
    for ordinal in 0..header.row_count {
        budget.check()?;
        let row = read_object(connection, &header, ordinal)?;
        units = units
            .checked_add(path_units(&row.candidate.object.location)?)
            .ok_or(StorageError::SnapshotLimit)?;
        if units > MAX_EVIDENCE_PATH_UNITS {
            return Err(StorageError::SnapshotLimit);
        }
        if row.source == EvidenceSourceKind::InstallTree
            && row.file_origin != Some(EvidenceFileOrigin::DirectShortcut)
        {
            if !ordinary_present {
                ordinary_present = true;
                root = checked_root(&header, &row, owner);
            } else if let Some(current) = &root
                && let ObjectLocation::File {
                    path,
                    identity: Some(id),
                    ..
                } = &row.candidate.object.location
            {
                if current.path == *path || current.identity == *id {
                    root = None;
                } else if snapshot_literal_file_path_valid(path) {
                    let raw = path.as_wide();
                    let prefix = current.path.as_wide();
                    if row.file_origin != Some(current.origin)
                        || id.volume_serial != current.identity.volume_serial
                        || raw.get(..prefix.len()) != Some(prefix)
                        || raw.get(prefix.len()) != Some(&92)
                    {
                        root = None;
                    }
                }
            }
        }
        match project(ordinal, row, owner)? {
            Projection::Row(row) => rows.push(row),
            Projection::Shortcut => excluded_shortcut += 1,
            Projection::Unsupported => excluded_unsupported += 1,
        }
    }
    budget.check()?;
    Ok(Captured {
        coverage: SnapshotCoverage {
            sources: header.coverage,
            origins: header.origin_coverage,
            file_origins: header.file_origin_coverage,
        },
        root,
        ordinary_present,
        rows,
        excluded_shortcut,
        excluded_unsupported,
    })
}
fn file_comparability(a: &Captured, b: &Captured) -> SnapshotFileComparability {
    if !a.ordinary_present && !b.ordinary_present {
        return SnapshotFileComparability::NoOrdinaryRows;
    }
    let (Some(a), Some(b)) = (&a.root, &b.root) else {
        return SnapshotFileComparability::RootUnavailable;
    };
    if a.origin != b.origin {
        return SnapshotFileComparability::OriginDifferent;
    }
    if a != b {
        return SnapshotFileComparability::RootDifferent;
    }
    SnapshotFileComparability::SameRecordedRoot
}
fn label_exact(actual: &SnapshotLocationLabel, location: &ObjectLocation) -> bool {
    fn text(label: &Option<String>, raw: &WindowsText) -> bool {
        label
            .as_ref()
            .is_none_or(|value| value.encode_utf16().eq(raw.as_wide().iter().copied()))
    }
    match (actual, location) {
        (SnapshotLocationLabel::File { path }, ObjectLocation::File { path: raw, .. }) => {
            text(path, raw)
        }
        (
            SnapshotLocationLabel::RegistryKey { view, key },
            ObjectLocation::RegistryKey {
                view: observed,
                key: raw,
                ..
            },
        ) => view == observed && text(key, raw),
        (
            SnapshotLocationLabel::RegistryValue { view, key, value },
            ObjectLocation::RegistryValue {
                view: observed,
                key: raw,
                value: name,
                ..
            },
        ) => {
            view == observed
                && text(key, raw)
                && match (value, name) {
                    (SnapshotValueLabel::Default, RegistryValueName::Default) => true,
                    (SnapshotValueLabel::Named(label), RegistryValueName::Named(raw)) => {
                        text(label, raw)
                    }
                    _ => false,
                }
        }
        _ => false,
    }
}
fn checked_ref<'a>(
    row: &SnapshotRecordedRow,
    witnesses: &'a [SnapshotRowWitness],
) -> Result<&'a SnapshotRowWitness, StorageError> {
    let index = witnesses
        .binary_search_by_key(&row.ordinal, |w| w.ordinal)
        .map_err(|_| StorageError::CorruptDatabase)?;
    let witness = &witnesses[index];
    if row.object_id != witness.object_id
        || row.origin != witness.origin
        || row.metadata != witness.metadata
        || !label_exact(&row.label, &witness.location)
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(witness)
}
fn same_registry(a: &ObjectLocation, b: &ObjectLocation) -> Result<bool, StorageError> {
    match (a, b) {
        (
            ObjectLocation::RegistryKey { hive, view, key },
            ObjectLocation::RegistryKey {
                hive: other,
                view: ov,
                key: ok,
            },
        ) => Ok(hive == other && view == ov && compare_text(key, ok)? == Ordering::Equal),
        (
            ObjectLocation::RegistryValue {
                hive,
                view,
                key,
                value,
                ..
            },
            ObjectLocation::RegistryValue {
                hive: other,
                view: ov,
                key: ok,
                value: other_name,
                ..
            },
        ) => {
            if hive != other || view != ov || compare_text(key, ok)? != Ordering::Equal {
                return Ok(false);
            }
            match (value, other_name) {
                (RegistryValueName::Default, RegistryValueName::Default) => Ok(true),
                (RegistryValueName::Named(a), RegistryValueName::Named(b)) => {
                    Ok(compare_text(a, b)? == Ordering::Equal)
                }
                _ => Ok(false),
            }
        }
        _ => Ok(false),
    }
}
fn verify_pairs(
    entries: &[SnapshotDiffEntry],
    a: &Captured,
    b: &Captured,
    files: SnapshotFileComparability,
    budget: &Budget<'_>,
) -> Result<(), StorageError> {
    for entry in entries {
        budget.check()?;
        let left = entry
            .a
            .as_ref()
            .map(|row| checked_ref(row, &a.rows))
            .transpose()?;
        let right = entry
            .b
            .as_ref()
            .map(|row| checked_ref(row, &b.rows))
            .transpose()?;
        if let (Some(left), Some(right)) = (left, right) {
            if left.origin != right.origin {
                return Err(StorageError::CorruptDatabase);
            }
            let identity_diff = match (&left.location, &right.location) {
                (
                    ObjectLocation::File {
                        path,
                        identity: Some(id),
                        ..
                    },
                    ObjectLocation::File {
                        path: other,
                        identity: Some(oid),
                        ..
                    },
                ) => {
                    if files != SnapshotFileComparability::SameRecordedRoot || path != other {
                        return Err(StorageError::CorruptDatabase);
                    }
                    id != oid
                }
                (
                    ObjectLocation::RegistryKey { .. } | ObjectLocation::RegistryValue { .. },
                    ObjectLocation::RegistryKey { .. } | ObjectLocation::RegistryValue { .. },
                ) => {
                    if !same_registry(&left.location, &right.location)? {
                        return Err(StorageError::CorruptDatabase);
                    }
                    false
                }
                _ => return Err(StorageError::CorruptDatabase),
            };
            if identity_diff
                != (entry.disposition
                    == SnapshotDiffDisposition::DifferentPhysicalIdentityAtRecordedPath)
            {
                return Err(StorageError::CorruptDatabase);
            }
        }
    }
    Ok(())
}
fn compare(
    connection: &Connection,
    request: &SnapshotCompareRequest,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<SnapshotCompareReport, StorageError> {
    use SnapshotIncompatibility as I;
    budget.check()?;
    selected_own_app(connection, request.application_id, owner)?;
    if request.a.application_id != request.application_id
        || request.b.application_id != request.application_id
    {
        return Err(StorageError::SnapshotChanged);
    }
    if request.a.id == request.b.id {
        return Err(StorageError::SnapshotIncompatible(I::SameSnapshot));
    }
    let a = read_choice(connection, request.application_id, request.a.id, owner)?
        .ok_or(StorageError::SnapshotScopeUnavailable)?;
    let b = read_choice(connection, request.application_id, request.b.id, owner)?
        .ok_or(StorageError::SnapshotScopeUnavailable)?;
    if a.choice != request.a || b.choice != request.b {
        return Err(StorageError::SnapshotChanged);
    }
    if a.identity != b.identity {
        return Err(StorageError::SnapshotIncompatible(I::PrimaryChanged));
    }
    if a.choice.mode.is_none()
        || b.choice.mode.is_none()
        || a.choice.file_scope.is_none()
        || b.choice.file_scope.is_none()
    {
        return Err(StorageError::SnapshotIncompatible(I::LegacyProvenance));
    }
    if a.choice.mode != b.choice.mode || a.choice.file_scope != b.choice.file_scope {
        return Err(StorageError::SnapshotIncompatible(I::ScopeModeChanged));
    }
    let left = capture(connection, &a.choice, owner, budget)?;
    let right = capture(connection, &b.choice, owner, budget)?;
    let files = file_comparability(&left, &right);
    let entries = super::snapshot_match::match_rows(
        &left.rows,
        &right.rows,
        files,
        budget.end,
        budget.cancel,
    )?;
    verify_pairs(&entries, &left, &right, files, budget)?;
    let counts = SnapshotDiffCounts::from_entries(
        &entries,
        a.choice.row_count,
        b.choice.row_count,
        SnapshotDiffCounts {
            excluded_shortcut_a: left.excluded_shortcut,
            excluded_shortcut_b: right.excluded_shortcut,
            excluded_unsupported_a: left.excluded_unsupported,
            excluded_unsupported_b: right.excluded_unsupported,
            ..SnapshotDiffCounts::default()
        },
    )
    .map_err(|_| StorageError::CorruptDatabase)?;
    budget.check()?;
    Ok(SnapshotCompareReport {
        a: a.choice,
        b: b.choice,
        a_coverage: left.coverage,
        b_coverage: right.coverage,
        file_comparability: files,
        entries,
        counts,
    })
}
/// The concrete branch and file references must independently resolve to the
/// same captured literal root, qualified origin/volume and owner metadata.
fn disk_relative<'a>(row: &'a SnapshotRowWitness, root: &RootWitness) -> Option<&'a [u16]> {
    let ObjectLocation::File {
        path,
        identity: Some(id),
        ..
    } = &row.location
    else {
        return None;
    };
    if row.origin != SnapshotCapturedOrigin::File(root.origin)
        || row.metadata.owner != SnapshotOwnerMetadata::KnownCurrentUser
        || id.volume_serial != root.identity.volume_serial
        || *id == root.identity
        || !snapshot_literal_file_path_valid(path)
    {
        return None;
    }
    let relative = path
        .as_wide()
        .strip_prefix(root.path.as_wide())?
        .strip_prefix(&[92])?;
    (!relative.is_empty()).then_some(relative)
}
fn disk_label_exact(label: &Option<String>, raw: &[u16]) -> bool {
    let expected = if raw.len() <= 4096 {
        String::from_utf16(raw)
            .ok()
            .filter(|value| snapshot_label_safe(value))
    } else {
        None
    };
    *label == expected
}
fn disk_ref(
    rows: &[SnapshotRowWitness],
    ordinal: u32,
    object: rustyclear_domain::ObjectId,
) -> Result<&SnapshotRowWitness, StorageError> {
    let index = rows
        .binary_search_by_key(&ordinal, |row| row.ordinal)
        .map_err(|_| StorageError::CorruptDatabase)?;
    let row = &rows[index];
    if row.object_id != object {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(row)
}
fn verify_disk_refs(
    observed: &DiskObservation,
    captured: &Captured,
    root: &RootWitness,
    budget: &Budget<'_>,
) -> Result<(), StorageError> {
    if observed.origin != root.origin
        || !disk_label_exact(&observed.root_label, root.path.as_wide())
    {
        return Err(StorageError::CorruptDatabase);
    }
    // Independently require uniqueness for every concrete displayed byte
    // contribution/branch and the root itself, even if the private matcher
    // were to misclassify a repeated pathname or physical identity.
    let mut paths = std::collections::HashMap::<&[u16], u32>::new();
    let mut identities = std::collections::HashMap::<rustyclear_domain::FileIdentity, u32>::new();
    for row in &captured.rows {
        budget.check()?;
        if let ObjectLocation::File {
            path,
            identity: Some(id),
            ..
        } = &row.location
        {
            *paths.entry(path.as_wide()).or_default() += 1;
            *identities.entry(*id).or_default() += 1;
        }
    }
    if paths.get(root.path.as_wide()) != Some(&1) || identities.get(&root.identity) != Some(&1) {
        return Err(StorageError::CorruptDatabase);
    }
    let unique = |row: &SnapshotRowWitness| {
        matches!(&row.location, ObjectLocation::File { path, identity: Some(id), .. }
            if paths.get(path.as_wide()) == Some(&1) && identities.get(id) == Some(&1))
    };
    let mut branches = std::collections::HashMap::new();
    for branch in &observed.branches {
        budget.check()?;
        let row = disk_ref(
            &captured.rows,
            branch.directory_ordinal,
            branch.directory_object,
        )?;
        let relative = disk_relative(row, root).ok_or(StorageError::CorruptDatabase)?;
        if !unique(row)
            || row.metadata.kind != EvidenceObjectKind::Directory
            || relative.contains(&92)
            || !disk_label_exact(&branch.label, relative)
            || branches
                .insert(branch.directory_ordinal, relative)
                .is_some()
        {
            return Err(StorageError::CorruptDatabase);
        }
    }
    for file in &observed.files {
        budget.check()?;
        let row = disk_ref(&captured.rows, file.ordinal, file.object)?;
        let relative = disk_relative(row, root).ok_or(StorageError::CorruptDatabase)?;
        if !unique(row)
            || row.metadata.kind != EvidenceObjectKind::File
            || row.metadata.logical_bytes != file.logical_bytes
            || row.metadata.allocated_bytes != file.allocated_bytes
            || row.metadata.link_count != Some(file.link_count)
            || !disk_label_exact(&file.label, relative)
        {
            return Err(StorageError::CorruptDatabase);
        }
        match (
            relative.iter().position(|&unit| unit == 92),
            file.branch_ordinal,
        ) {
            (None, None) => {}
            (Some(end), Some(branch))
                if branches
                    .get(&branch)
                    .is_some_and(|component| *component == &relative[..end]) => {}
            _ => return Err(StorageError::CorruptDatabase),
        }
    }
    budget.check()
}
fn analyze_disk(
    connection: &Connection,
    request: &DiskAnalysisRequest,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<DiskAnalysisReport, StorageError> {
    budget.check()?;
    selected_own_app(connection, request.application_id, owner)?;
    if request.choice.application_id != request.application_id {
        return Err(StorageError::SnapshotChanged);
    }
    let bound = read_choice(connection, request.application_id, request.choice.id, owner)?
        .ok_or(StorageError::SnapshotScopeUnavailable)?;
    if bound.choice != request.choice {
        return Err(StorageError::SnapshotChanged);
    }
    if bound.choice.mode.is_none() || bound.choice.file_scope.is_none() {
        return Err(StorageError::SnapshotIncompatible(
            SnapshotIncompatibility::LegacyProvenance,
        ));
    }
    let captured = capture(connection, &bound.choice, owner, budget)?;
    let mut counts = DiskRowCounts {
        excluded_shortcut: captured.excluded_shortcut,
        excluded_unsupported: captured.excluded_unsupported,
        ..DiskRowCounts::default()
    };
    for row in &captured.rows {
        budget.check()?;
        match row.metadata.kind {
            EvidenceObjectKind::File => counts.file_rows += 1,
            EvidenceObjectKind::Directory => counts.directory_rows += 1,
            EvidenceObjectKind::RegistryKey | EvidenceObjectKind::RegistryValue => {
                counts.excluded_registry += 1
            }
        }
    }
    let analysis = match &captured.root {
        Some(root) => {
            let observed = super::disk_match::analyze_rows(
                &captured.rows,
                &root.path,
                root.identity,
                root.origin,
                budget.end,
                budget.cancel,
            )?;
            verify_disk_refs(&observed, &captured, root, budget)?;
            DiskAnalysis::Observed(Box::new(observed))
        }
        None if !captured.ordinary_present => {
            DiskAnalysis::Unavailable(DiskAnalysisUnavailable::NoOrdinaryRows)
        }
        None => DiskAnalysis::Unavailable(DiskAnalysisUnavailable::RootUnavailable),
    };
    let report = DiskAnalysisReport {
        choice: bound.choice,
        coverage: captured.coverage,
        counts,
        analysis,
    };
    report
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    budget.check()?;
    Ok(report)
}
const EXPORT_WINDOW: Duration = Duration::from_secs(300);
fn prepare_export(
    connection: &Connection,
    request: &SnapshotExportRequest,
    expected: &SnapshotExportDocument,
    owner: &UserSid,
    expires_at: Instant,
    budget: &Budget<'_>,
) -> Result<PreparedSnapshotExport, StorageError> {
    budget.check()?;
    // Same exact F11 immutable read/validation, not a new scan or current
    // existence claim. The typed redacted equality is against what was
    // acknowledged before export, never generic caller-supplied bytes.
    let actual = compare(connection, &request.comparison, owner, budget)?;
    let document = project_snapshot_export(&actual)?;
    if &document != expected || Instant::now() >= expires_at {
        return Err(StorageError::SnapshotChanged);
    }
    budget.check()?;
    let bytes = export_byte_count(&document, request.format)?;
    budget.check()?;
    Ok(PreparedSnapshotExport {
        request: *request,
        owner: owner.clone(),
        document,
        bytes,
        expires_at,
    })
}
fn verify_export_binding(
    connection: &Connection,
    packet: &PreparedSnapshotExport,
    request: &SnapshotExportRequest,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<(), StorageError> {
    budget.check()?;
    if &packet.owner != owner {
        return Err(StorageError::SnapshotOwnerUnavailable);
    }
    if !packet.is_current() || !same_export_request(&packet.request, request) {
        return Err(StorageError::SnapshotChanged);
    }
    let comparison = &request.comparison;
    selected_own_app(connection, comparison.application_id, owner)?;
    if comparison.a.id == comparison.b.id
        || comparison.a.application_id != comparison.application_id
        || comparison.b.application_id != comparison.application_id
    {
        return Err(StorageError::SnapshotChanged);
    }
    // Immutable saved graph already rederived at prepare; no third full graph
    // materialization. Check exact selected persisted choices, seals and scope.
    let a = read_choice(
        connection,
        comparison.application_id,
        comparison.a.id,
        owner,
    )?
    .ok_or(StorageError::SnapshotScopeUnavailable)?;
    budget.check()?;
    let b = read_choice(
        connection,
        comparison.application_id,
        comparison.b.id,
        owner,
    )?
    .ok_or(StorageError::SnapshotScopeUnavailable)?;
    if a.choice != comparison.a
        || b.choice != comparison.b
        || a.identity != b.identity
        || a.choice.mode.is_none()
        || a.choice.file_scope.is_none()
        || a.choice.mode != b.choice.mode
        || a.choice.file_scope != b.choice.file_scope
    {
        return Err(StorageError::SnapshotChanged);
    }
    budget.check()
}
impl Store {
    pub fn snapshot_history(
        &self,
        request: &SnapshotHistoryRequest,
        cancel: &AtomicBool,
    ) -> Result<SnapshotHistoryPage, StorageError> {
        let budget = Budget::new(cancel)?;
        let owner = current_owner()?;
        let txn = sql(
            "snapshot_history_begin",
            self.connection.unchecked_transaction(),
        )?;
        let page = history_page(&txn, request, &owner, &budget)?;
        sql("snapshot_history_end", txn.commit())?;
        if current_owner()? != owner {
            return Err(StorageError::SnapshotOwnerUnavailable);
        }
        budget.check()?;
        Ok(page)
    }
    pub fn compare_snapshots(
        &self,
        request: &SnapshotCompareRequest,
        cancel: &AtomicBool,
    ) -> Result<SnapshotCompareReport, StorageError> {
        let budget = Budget::new(cancel)?;
        let owner = current_owner()?;
        let txn = sql(
            "snapshot_compare_begin",
            self.connection.unchecked_transaction(),
        )?;
        let report = compare(&txn, request, &owner, &budget)?;
        sql("snapshot_compare_end", txn.commit())?;
        if current_owner()? != owner {
            return Err(StorageError::SnapshotOwnerUnavailable);
        }
        budget.check()?;
        Ok(report)
    }
    pub fn analyze_saved_disk(
        &self,
        request: &DiskAnalysisRequest,
        cancel: &AtomicBool,
    ) -> Result<DiskAnalysisReport, StorageError> {
        let budget = Budget::new(cancel)?;
        let owner = current_owner()?;
        let txn = sql("saved_disk_begin", self.connection.unchecked_transaction())?;
        let report = analyze_disk(&txn, request, &owner, &budget)?;
        sql("saved_disk_end", txn.commit())?;
        budget.check()?;
        if current_owner()? != owner {
            return Err(StorageError::SnapshotOwnerUnavailable);
        }
        budget.check()?;
        Ok(report)
    }
    #[cfg(test)]
    pub(crate) fn analyze_saved_disk_for_test(
        &self,
        request: &DiskAnalysisRequest,
        owner: &UserSid,
        cancel: &AtomicBool,
    ) -> Result<DiskAnalysisReport, StorageError> {
        let budget = Budget::new(cancel)?;
        let txn = sql(
            "saved_disk_fixture_begin",
            self.connection.unchecked_transaction(),
        )?;
        let report = analyze_disk(&txn, request, owner, &budget)?;
        sql("saved_disk_fixture_end", txn.commit())?;
        budget.check()?;
        Ok(report)
    }
    pub fn prepare_snapshot_export(
        &self,
        request: &SnapshotExportRequest,
        expected: &SnapshotExportDocument,
        cancel: &AtomicBool,
    ) -> Result<PreparedSnapshotExport, StorageError> {
        let expires_at = Instant::now()
            .checked_add(EXPORT_WINDOW)
            .ok_or(StorageError::SnapshotLimit)?;
        let budget = Budget::new(cancel)?;
        let owner = current_owner()?;
        let txn = sql(
            "snapshot_export_prepare_begin",
            self.connection.unchecked_transaction(),
        )?;
        let packet = prepare_export(&txn, request, expected, &owner, expires_at, &budget)?;
        sql("snapshot_export_prepare_end", txn.commit())?;
        budget.check()?;
        if current_owner()? != owner {
            return Err(StorageError::SnapshotOwnerUnavailable);
        }
        budget.check()?;
        if !packet.is_current() {
            return Err(StorageError::SnapshotChanged);
        }
        Ok(packet)
    }
    /// A separately confirmed exact chosen destination, after preview. Packet
    /// is consumed even when a check fails; there is no replay constructor or
    /// SQLite transaction held across the dedicated native writer.
    pub fn save_snapshot_export(
        &self,
        packet: PreparedSnapshotExport,
        request: &SnapshotExportRequest,
        target: rustyclear_windows::snapshot_export::SnapshotExportTarget,
        expected_destination: &str,
        cancel: &AtomicBool,
    ) -> Result<SnapshotExportWriteResult, StorageError> {
        let budget = Budget::new(cancel)?;
        if !snapshot_label_safe(expected_destination)
            || target.display_path() != expected_destination
            || target.format() != request.format
            || !WindowsText::new(expected_destination.encode_utf16().collect()).is_ok_and(|path| {
                snapshot_export_destination_label(&path, request.format).as_deref()
                    == Some(expected_destination)
            })
            || !packet.is_current()
            || !same_export_request(&packet.request, request)
        {
            return Err(StorageError::SnapshotChanged);
        }
        let owner = current_owner()?;
        let txn = sql(
            "snapshot_export_save_binding_begin",
            self.connection.unchecked_transaction(),
        )?;
        verify_export_binding(&txn, &packet, request, &owner, &budget)?;
        sql("snapshot_export_save_binding_end", txn.commit())?;
        budget.check()?;
        if current_owner()? != owner {
            return Err(StorageError::SnapshotOwnerUnavailable);
        }
        budget.check()?;
        if !packet.is_current() {
            return Err(StorageError::SnapshotChanged);
        }
        let mut result = rustyclear_windows::snapshot_export::write_snapshot_export(
            &packet.document,
            packet.format(),
            target,
            &owner,
            budget.end.min(packet.expires_at),
            cancel,
        );
        // After possible file creation do not transform a late/malformed
        // response into a pre-create refusal or suggest a safe retry.
        if result.validate(packet.bytes).is_err() {
            result = SnapshotExportWriteResult {
                status: SnapshotExportWriteStatus::OutcomeUnknown,
                bytes_written: 0,
            };
        }
        Ok(result)
    }
    #[cfg(test)]
    pub(crate) fn prepare_snapshot_export_for_test(
        &self,
        request: &SnapshotExportRequest,
        expected: &SnapshotExportDocument,
        owner: &UserSid,
        cancel: &AtomicBool,
    ) -> Result<PreparedSnapshotExport, StorageError> {
        let expires_at = Instant::now()
            .checked_add(EXPORT_WINDOW)
            .ok_or(StorageError::SnapshotLimit)?;
        let budget = Budget::new(cancel)?;
        let txn = sql(
            "snapshot_export_fixture_prepare_begin",
            self.connection.unchecked_transaction(),
        )?;
        let packet = prepare_export(&txn, request, expected, owner, expires_at, &budget)?;
        sql("snapshot_export_fixture_prepare_end", txn.commit())?;
        budget.check()?;
        Ok(packet)
    }
    #[cfg(test)]
    pub(crate) fn verify_snapshot_export_for_test(
        &self,
        packet: &PreparedSnapshotExport,
        request: &SnapshotExportRequest,
        owner: &UserSid,
        cancel: &AtomicBool,
    ) -> Result<(), StorageError> {
        let budget = Budget::new(cancel)?;
        let txn = sql(
            "snapshot_export_fixture_binding_begin",
            self.connection.unchecked_transaction(),
        )?;
        verify_export_binding(&txn, packet, request, owner, &budget)?;
        sql("snapshot_export_fixture_binding_end", txn.commit())?;
        budget.check()
    }
    #[cfg(test)]
    pub(crate) fn snapshot_history_for_test(
        &self,
        request: &SnapshotHistoryRequest,
        owner: &UserSid,
        cancel: &AtomicBool,
    ) -> Result<SnapshotHistoryPage, StorageError> {
        let budget = Budget::new(cancel)?;
        let txn = sql(
            "snapshot_fixture_history_begin",
            self.connection.unchecked_transaction(),
        )?;
        let page = history_page(&txn, request, owner, &budget)?;
        sql("snapshot_fixture_history_end", txn.commit())?;
        Ok(page)
    }
    #[cfg(test)]
    pub(crate) fn compare_snapshots_for_test(
        &self,
        request: &SnapshotCompareRequest,
        owner: &UserSid,
        cancel: &AtomicBool,
    ) -> Result<SnapshotCompareReport, StorageError> {
        let budget = Budget::new(cancel)?;
        let txn = sql(
            "snapshot_fixture_compare_begin",
            self.connection.unchecked_transaction(),
        )?;
        let report = compare(&txn, request, owner, &budget)?;
        sql("snapshot_fixture_compare_end", txn.commit())?;
        Ok(report)
    }
}
