//! An evidence scan is an explicit, read-only OS observation with local metadata
//! persistence, not an operation or a privilege authorization.
use super::*;
use rustyclear_domain::{
    Candidate, Evidence, EvidenceCoverage, EvidenceDeclaredRoot, EvidenceGraphRow,
    EvidenceObjectKind, EvidenceOwnerEdge, EvidenceRelationship, EvidenceScanId,
    EvidenceScanResult, EvidenceScanScope, EvidenceSourceKind, MAX_EVIDENCE_COMPETING_ROOTS,
    MAX_EVIDENCE_OBJECTS, MAX_EVIDENCE_PATH_UNITS, ObjectLocation, WindowsText,
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
    time::Duration,
};

const PAGE_LIMIT: u32 = 100;
const GRAPH_BYTES: usize = 40 * 1024 * 1024;

pub struct EvidencePrepareRequest {
    pub review: DryRunRequest,
    pub version: PlanVersion,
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
}
impl EvidenceScanAnchor {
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
    pub id: EvidenceScanId,
    pub application_id: ApplicationId,
    pub version: PlanVersion,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
    pub row_count: u32,
    pub coverage: Vec<EvidenceCoverage>,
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
    let mut application = evidence.application;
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
    let scope = EvidenceScanScope {
        application,
        registrations,
        competing_roots,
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
        ObjectLocation::File { path, .. } => {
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
        ObjectLocation::RegistryKey { hive, view, key }
        | ObjectLocation::RegistryValue {
            hive, view, key, ..
        } => {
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
        self.prepare_evidence_scan_times(request, now, effective)
            .map_err(binding_error)
    }
    fn prepare_evidence_scan_times(
        &self,
        request: &EvidencePrepareRequest,
        now: TimestampMs,
        effective: TimestampMs,
    ) -> Result<EvidenceScanAnchor, StorageError> {
        let prepared_mono = Instant::now();
        let txn = sql("evidence_prepare", self.connection.unchecked_transaction())?;
        let (scope, seal, expires_at) = current_scope(&txn, request, now, effective)?;
        let remaining = expires_at
            .get()
            .checked_sub(effective.get())
            .filter(|value| *value > 0)
            .ok_or(StorageError::EvidenceStale)?;
        let deadline = prepared_mono
            .checked_add(Duration::from_millis(remaining as u64))
            .ok_or(StorageError::EvidenceStale)?;
        if Instant::now() >= deadline {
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
        })
    }
    #[cfg(test)]
    pub(crate) fn prepare_evidence_scan_at(
        &self,
        request: &EvidencePrepareRequest,
        now: TimestampMs,
    ) -> Result<EvidenceScanAnchor, StorageError> {
        self.prepare_evidence_scan_times(request, now, now)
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
        // Validation may take time; recheck cancellation and actual effective
        // clock before the transaction can begin, not just at queue receipt.
        check_save(anchor, cancel)?;
        if refresh_clock {
            (now, effective) = self.review_clock.now().map_err(binding_error)?;
        }
        if result.id != anchor.id
            || result.application_id != anchor.scope.application.id
            || result.cancelled()
            || result.started_at < anchor.prepared_at
            || result.finished_at > now
            || result.finished_at >= anchor.expires_at
        {
            return Err(StorageError::Conflict("evidence scan stale/cancelled"));
        }
        let request = EvidencePrepareRequest {
            review: anchor.request.clone(),
            version: anchor.version,
            declared_install_location: anchor.scope.application.install_location.clone(),
            competing_roots: anchor.declared_roots.clone(),
        };
        check_save(anchor, cancel)?;
        let txn = sql(
            "evidence_commit_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let (scope, seal, expires) = current_scope(&txn, &request, now, effective)?;
        if seal != anchor.seal
            || expires != anchor.expires_at
            || scope.application != anchor.scope.application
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
        if refresh_clock {
            let (last_wall, last_effective) = self.review_clock.now().map_err(binding_error)?;
            if last_wall < now || last_effective >= anchor.expires_at {
                return Err(StorageError::EvidenceStale);
            }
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
    Ok(EvidenceScanHeader {
        id,
        application_id,
        version,
        started_at,
        finished_at,
        row_count,
        coverage,
    })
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
    let row = EvidenceGraphRow {
        candidate,
        kind: stored.kind,
        source: stored.source,
        link_count: stored.link_count,
        owners,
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
