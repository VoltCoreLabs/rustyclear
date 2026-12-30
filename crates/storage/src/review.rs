//! Binding a read-only review to the committed, exact observation. The SQLite
//! record is evidence for display, never live authorization or helper trust.
mod evidence_scan;
mod seal;
pub(crate) use evidence_scan::read_copy_graph;
pub use evidence_scan::{
    DiskAnalysisReport, DiskAnalysisRequest, EvidencePrepareRequest, EvidenceScanAnchor,
    EvidenceScanHeader, EvidenceScanPage, ManualSnapshotPurpose, ManualSnapshotSession,
    ManualSnapshotSessions, ManualSnapshotState, ManualSnapshotTarget, PreparedSnapshotExport,
    QuarantineCopyAnchor, QuarantineCopyConfirmation, QuarantineCopyDraft,
    QuarantineCopyDurableAttempt, QuarantineCopyRequest, QuarantineCopyReviewReport,
    RuleActivationRequest, RuleAuthorRequest, RuleCatalog, RuleChange, RuleChangeKind, RuleDetail,
    RuleDraft, RuleSaveMode, RuleSummary, SnapshotChoice, SnapshotCompareReport,
    SnapshotCompareRequest, SnapshotCoverage, SnapshotExportRequest, SnapshotHistoryCursor,
    SnapshotHistoryPage, SnapshotHistoryRequest, StandardActionConfirmation, StandardAttemptDraft,
    StandardDurableAttempt, StandardUninstallReviewReport, UninstallPreflightAnchor,
    UninstallPreflightReport, UninstallPreflightTarget, UninstallProviderRequest,
    UninstallProviderRequestScope, evidence_app_paths_key, evidence_path_contains,
    evidence_same_declared_path, project_snapshot_export,
};
pub(crate) use evidence_scan::{
    ensure_no_unresolved_standard, read_standard_attempt, reject_standard_operation,
    reject_standard_plan,
};
pub use seal::ReviewSeal;
pub(crate) use seal::checked_plan_read;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use rustyclear_domain::{
    Application, ApplicationId, ApplicationScope, IdentityKey, Plan, PlanAction, PlanId, PlanMode,
    PlanRevision, PlanStep, PlanTarget, Precondition, TimestampMs,
};
use std::{
    collections::HashSet,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    InventoryCoverage, InventoryCoverageStatus, InventoryObservationToken, InventorySource, Store,
    codec::{decode, encode},
    error::{StorageError, sql},
};

pub const DRY_RUN_REVIEW_WINDOW_MS: i64 = 300_000;

fn utc_now() -> Result<TimestampMs, StorageError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .and_then(|raw| TimestampMs::new(raw).ok())
        .ok_or(StorageError::InvalidRecord("review clock"))
}

/// Monotonic elapsed time prevents wall-clock slowdown from extending an
/// observation in this Store session. It is not a trusted OS clock across restarts.
pub(crate) struct ReviewClock {
    anchor: Option<(TimestampMs, Instant)>,
    last_wall: Option<TimestampMs>,
}
impl ReviewClock {
    pub(crate) fn new() -> Self {
        let wall = utc_now().ok();
        Self {
            anchor: wall.map(|value| (value, Instant::now())),
            last_wall: wall,
        }
    }
    pub(crate) fn now(&mut self) -> Result<(TimestampMs, TimestampMs), StorageError> {
        self.observe(utc_now()?, Instant::now())
    }
    fn observe(
        &mut self,
        wall: TimestampMs,
        mono: Instant,
    ) -> Result<(TimestampMs, TimestampMs), StorageError> {
        if self.last_wall.is_some_and(|last| wall < last) {
            return Err(StorageError::Conflict("review clock rollback"));
        }
        let effective = if let Some((anchor, start)) = self.anchor {
            let elapsed = mono
                .checked_duration_since(start)
                .and_then(|duration| i64::try_from(duration.as_millis()).ok())
                .ok_or(StorageError::Conflict("review monotonic clock"))?;
            let projected = anchor
                .get()
                .checked_add(elapsed)
                .and_then(|raw| TimestampMs::new(raw).ok())
                .ok_or(StorageError::InvalidRecord("review clock"))?;
            if wall > projected {
                self.anchor = Some((wall, mono));
                wall
            } else {
                projected
            }
        } else {
            self.anchor = Some((wall, mono));
            wall
        };
        self.last_wall = Some(wall);
        Ok((wall, effective))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanVersion {
    pub id: PlanId,
    pub revision: PlanRevision,
}

/// This carries an observation issued only upon a successful catalogue commit.
/// The store nevertheless verifies every field against its current own rows.
#[derive(Clone)]
pub struct DryRunRequest {
    pub observation: InventoryObservationToken,
    pub application_id: ApplicationId,
    pub expected_identity: IdentityKey,
    pub expected_scope: ApplicationScope,
    pub expected_observed_at: TimestampMs,
    pub previous: Option<PlanVersion>,
}

pub struct StoredDryRun {
    pub plan: Plan,
    pub application: Application,
    pub observed_identity: IdentityKey,
    pub coverage: Vec<InventoryCoverage>,
    pub scan_conflicts: u32,
    pub seal: ReviewSeal,
}
struct CurrentEvidence {
    application: Application,
    coverage: Vec<InventoryCoverage>,
    scan_conflicts: u32,
    scan: String,
    identity: Vec<u8>,
    observed: TimestampMs,
    expires: TimestampMs,
    material: seal::Material,
}

impl Store {
    pub fn create_dry_run_plan(
        &mut self,
        request: &DryRunRequest,
    ) -> Result<StoredDryRun, StorageError> {
        let (now, effective) = self.review_clock.now()?;
        self.create_dry_run_plan_times(request, now, effective)
    }
    #[cfg(test)]
    pub(crate) fn create_dry_run_plan_at(
        &mut self,
        request: &DryRunRequest,
        now: TimestampMs,
    ) -> Result<StoredDryRun, StorageError> {
        self.create_dry_run_plan_times(request, now, now)
    }
    fn create_dry_run_plan_times(
        &mut self,
        request: &DryRunRequest,
        now: TimestampMs,
        effective: TimestampMs,
    ) -> Result<StoredDryRun, StorageError> {
        let txn = sql(
            "review_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        verify_review_high_water(&txn, now)?;
        let evidence = current_evidence(&txn, request, now, effective)?;
        let (plan_id, revision) = match request.previous {
            None => (
                PlanId::new(),
                PlanRevision::new(1).map_err(|_| StorageError::InvalidRecord("review revision"))?,
            ),
            Some(previous) => {
                verify_latest_revision(&txn, previous)?;
                let prior = seal::read(&txn, previous)?;
                // Legacy plan bytes remain readable, but no v7 seal has been
                // invented for them. Re-plan a new family from current facts.
                prior.compare_current(
                    request,
                    &evidence.scan,
                    &evidence.identity,
                    evidence.material,
                    now,
                    effective,
                )?;
                let next = previous
                    .revision
                    .get()
                    .checked_add(1)
                    .and_then(|v| PlanRevision::new(v).ok())
                    .ok_or(StorageError::Limit("review revision"))?;
                (previous.id, next)
            }
        };
        // These are PLANNED future checks, not observed physical proof or
        // authority to change a target. Review and Verify only.
        let plan = Plan::new(
            plan_id,
            revision,
            evidence.application.id,
            evidence.application.scope.clone(),
            PlanMode::DryRun,
            now,
            evidence.expires,
            vec![
                PlanStep {
                    index: 0,
                    action: PlanAction::Review,
                    target: PlanTarget::Application(evidence.application.id),
                    preconditions: vec![
                        Precondition::ScopeVerified,
                        Precondition::IdentityRevalidated,
                    ],
                },
                PlanStep {
                    index: 1,
                    action: PlanAction::Verify,
                    target: PlanTarget::Application(evidence.application.id),
                    preconditions: vec![
                        Precondition::ScopeVerified,
                        Precondition::IdentityRevalidated,
                        Precondition::ProtectionChecked,
                        Precondition::OwnershipExclusive,
                    ],
                },
            ],
        )
        .map_err(|_| StorageError::InvalidRecord("dry-run plan"))?;
        let plan_bytes = encode(&plan)?;
        let sealed = seal::create(
            &plan,
            &plan_bytes,
            &evidence.scan,
            &evidence.identity,
            evidence.observed,
            evidence.material,
        )?;
        sql(
            "review_plan",
            txn.execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,?2,?3,?4)",
                params![
                    plan.id().to_string(),
                    plan.revision().get(),
                    evidence.application.id.to_string(),
                    &plan_bytes
                ],
            ),
        )?;
        sql("review_binding",txn.execute(
            "INSERT INTO dry_run_reviews(plan_id,revision,scan_id,observed_identity,observed_at) VALUES(?1,?2,?3,?4,?5)",
            params![plan.id().to_string(),plan.revision().get(),&evidence.scan,&evidence.identity,evidence.observed.get()],
        ))?;
        seal::insert(
            &txn,
            PlanVersion {
                id: plan.id(),
                revision: plan.revision(),
            },
            sealed,
        )?;
        sql("review_commit", txn.commit())?;
        Ok(StoredDryRun {
            plan,
            application: evidence.application,
            observed_identity: request.expected_identity.clone(),
            coverage: evidence.coverage,
            scan_conflicts: evidence.scan_conflicts,
            seal: sealed.seal,
        })
    }
    /// Read-only comparison against the exact immutable bytes, current
    /// committed observation and wall/monotonic review window. No receipt or
    /// authorization, no operation, no external action.
    pub fn verify_dry_run_seal(
        &mut self,
        request: &DryRunRequest,
        version: PlanVersion,
        expected: ReviewSeal,
    ) -> Result<(), StorageError> {
        let (now, effective) = self.review_clock.now()?;
        self.verify_dry_run_seal_times(request, version, expected, now, effective)
    }
    #[cfg(test)]
    pub(crate) fn verify_dry_run_seal_at(
        &self,
        request: &DryRunRequest,
        version: PlanVersion,
        expected: ReviewSeal,
        now: TimestampMs,
    ) -> Result<(), StorageError> {
        self.verify_dry_run_seal_times(request, version, expected, now, now)
    }
    fn verify_dry_run_seal_times(
        &self,
        request: &DryRunRequest,
        version: PlanVersion,
        expected: ReviewSeal,
        now: TimestampMs,
        effective: TimestampMs,
    ) -> Result<(), StorageError> {
        let txn = sql(
            "review_compare_begin",
            self.connection.unchecked_transaction(),
        )?;
        verify_review_high_water(&txn, now)?;
        verify_latest_revision(&txn, version)?;
        let evidence = current_evidence(&txn, request, now, effective)?;
        let bound = seal::read(&txn, version)?;
        let actual = bound.compare_current(
            request,
            &evidence.scan,
            &evidence.identity,
            evidence.material,
            now,
            effective,
        )?;
        if actual != expected {
            return Err(StorageError::Conflict("review comparison mismatch"));
        }
        sql("review_compare_end", txn.commit())
    }
}
fn current_evidence(
    connection: &Connection,
    request: &DryRunRequest,
    now: TimestampMs,
    effective: TimestampMs,
) -> Result<CurrentEvidence, StorageError> {
    request
        .expected_identity
        .validate()
        .map_err(|_| StorageError::InvalidRecord("review identity"))?;
    if !matches!(
        request.expected_scope,
        ApplicationScope::Machine | ApplicationScope::User(_)
    ) || !request
        .expected_identity
        .matches_scope(&request.expected_scope)
    {
        return Err(StorageError::Conflict("review scope"));
    }
    let observed = request.expected_observed_at;
    let expires = observed
        .get()
        .checked_add(DRY_RUN_REVIEW_WINDOW_MS)
        .and_then(|r| TimestampMs::new(r).ok())
        .ok_or(StorageError::InvalidRecord("review expiry"))?;
    if now < observed || effective < now || effective >= expires {
        return Err(StorageError::Conflict("review observation expired/clock"));
    }
    let scan = request.observation.0.to_string();
    let identity = encode(&request.expected_identity)?;
    let owner = request.application_id.to_string();
    let latest: Option<(String, i64, Vec<u8>, u32)> = sql(
        "review_scan",
        connection
            .query_row(
                "SELECT id,observed_at,coverage,conflicts FROM scans ORDER BY rowid DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional(),
    )?;
    let (latest_id, committed, raw_coverage, scan_conflicts) =
        latest.ok_or(StorageError::NotFound("committed inventory scan"))?;
    let committed = TimestampMs::new(committed).map_err(|_| StorageError::CorruptDatabase)?;
    if latest_id != scan || committed < observed || committed > now {
        return Err(StorageError::Conflict("review scan stale/clock"));
    }
    let coverage: Vec<InventoryCoverage> = decode(&raw_coverage)?;
    validate_coverage(&coverage)?;
    let (application, raw_app, primary) =
        verified_application(connection, request, &identity, &owner)?;
    let mut statement=sql("review_sources",connection.prepare("SELECT source,msi_registration FROM sources WHERE identity=?1 AND application_id=?2 AND last_scan=?3 AND observed_at=?4 ORDER BY source"))?;
    let rows = sql(
        "review_source_rows",
        statement.query_map(params![&identity, &owner, &scan, observed.get()], |row| {
            Ok((row.get::<_, u8>(0)?, row.get::<_, u8>(1)?))
        }),
    )?;
    let mut source_material = Vec::new();
    for row in rows {
        let (source, registration) = sql("review_source_row", row)?;
        if registration > 1
            || !coverage.iter().any(|entry| {
                entry.source as u8 == source
                    && entry.status.usable()
                    && entry.source.matches(&request.expected_identity)
            })
        {
            return Err(StorageError::CorruptDatabase);
        }
        source_material.extend([source, registration]);
    }
    if source_material.is_empty() {
        return Err(StorageError::Conflict("review observation not current"));
    }
    if source_material.len() > 14 {
        return Err(StorageError::CorruptDatabase);
    }
    let material = seal::material(
        &raw_app,
        &primary,
        &scan,
        committed,
        &raw_coverage,
        scan_conflicts,
        &source_material,
    )?;
    Ok(CurrentEvidence {
        application,
        coverage,
        scan_conflicts,
        scan,
        identity,
        observed,
        expires,
        material,
    })
}
fn verify_review_high_water(connection: &Connection, now: TimestampMs) -> Result<(), StorageError> {
    let latest: Option<(String, u32)> = sql(
        "review_high_water",
        connection
            .query_row(
                "SELECT plan_id,revision FROM dry_run_reviews ORDER BY rowid DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional(),
    )?;
    if let Some((id, revision)) = latest {
        let plan_id = PlanId::parse_str(&id).map_err(|_| StorageError::CorruptDatabase)?;
        if plan_id.to_string() != id {
            return Err(StorageError::CorruptDatabase);
        }
        let revision = PlanRevision::new(revision).map_err(|_| StorageError::CorruptDatabase)?;
        // Validate the immutable stored bytes; a legitimate newer scan need
        // not match the previous review's historical observation.
        let bound = seal::read(
            connection,
            PlanVersion {
                id: plan_id,
                revision,
            },
        )?;
        if now < bound.plan.created_at() {
            return Err(StorageError::Conflict("persisted review clock rollback"));
        }
    }
    Ok(())
}
fn verify_latest_revision(
    connection: &Connection,
    version: PlanVersion,
) -> Result<(), StorageError> {
    let latest: Option<u32> = sql(
        "review_latest_revision",
        connection
            .query_row(
                "SELECT revision FROM plans WHERE id=?1 ORDER BY revision DESC LIMIT 1",
                [version.id.to_string()],
                |row| row.get(0),
            )
            .optional(),
    )?;
    if latest != Some(version.revision.get()) {
        return Err(StorageError::Conflict("review revision stale"));
    }
    Ok(())
}

fn validate_coverage(coverage: &[InventoryCoverage]) -> Result<(), StorageError> {
    if coverage.is_empty() || coverage.len() > 7 {
        return Err(StorageError::CorruptDatabase);
    }
    let mut sources = HashSet::new();
    if coverage.iter().any(|entry| {
        entry.source == InventorySource::ArpExplicitLoadedUser
            || !sources.insert(entry.source)
            || entry.status == InventoryCoverageStatus::Cancelled
            || entry.emitted > entry.observed
            || entry.skipped > entry.observed
    }) || !coverage.iter().any(|entry| entry.status.usable())
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}

fn verified_application(
    connection: &Connection,
    request: &DryRunRequest,
    identity: &[u8],
    owner: &str,
) -> Result<(Application, Vec<u8>, Vec<u8>), StorageError> {
    // Check exactly supplied observed alias or primary, no name matching and
    // no assumption that observed MSI identity equals historical ARP primary.
    let mut statement=sql("review_identity",connection.prepare(
        "SELECT application_id FROM identities WHERE identity=?1 UNION ALL SELECT application_id FROM identity_aliases WHERE identity=?1",
    ))?;
    let mut rows = sql("review_identity_rows", statement.query([identity]))?;
    let mapped = sql("review_identity_row", rows.next())?
        .map(|row| row.get::<_, String>(0))
        .transpose()
        .map_err(|_| StorageError::CorruptDatabase)?;
    if mapped.as_deref() != Some(owner) || sql("review_identity_duplicate", rows.next())?.is_some()
    {
        return Err(StorageError::Conflict("review identity owner"));
    }
    let current:Option<(Vec<u8>,Vec<u8>)>=sql("review_application",connection.query_row(
        "SELECT a.record,i.identity FROM applications a JOIN identities i ON i.application_id=a.id WHERE a.id=?1",[owner],|row|Ok((row.get(0)?,row.get(1)?)),
    ).optional())?;
    let (raw, canonical) = current.ok_or(StorageError::NotFound("review application"))?;
    let app: Application = decode(&raw)?;
    app.validate().map_err(|_| StorageError::CorruptDatabase)?;
    if app.id != request.application_id
        || app.scope != request.expected_scope
        || app.observed_at != request.expected_observed_at
        || encode(&app.identity)? != canonical
    {
        return Err(StorageError::Conflict("review application changed"));
    }
    Ok((app, raw, canonical))
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn monotonic_projection_never_extends_expiry_and_raw_rollback_is_rejected() {
        let start = Instant::now();
        let initial = TimestampMs::new(1_000).expect("fixture time");
        let mut clock = ReviewClock {
            anchor: Some((initial, start)),
            last_wall: Some(initial),
        };
        let (wall, effective) = clock
            .observe(
                TimestampMs::new(1_010).expect("time"),
                start + Duration::from_secs(2),
            )
            .expect("monotonic");
        assert_eq!(wall.get(), 1_010);
        assert_eq!(effective.get(), 3_000);
        assert!(
            clock
                .observe(
                    TimestampMs::new(1_009).expect("time"),
                    start + Duration::from_secs(3)
                )
                .is_err()
        );
    }
}
