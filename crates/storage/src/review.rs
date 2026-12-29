//! Binding a read-only review to the committed, exact observation. The SQLite
//! record is evidence for display, never live authorization or helper trust.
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
    InventoryCoverage, InventoryCoverageStatus, InventoryObservationToken, Store,
    application::read_plan,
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
    fn now(&mut self) -> Result<(TimestampMs, TimestampMs), StorageError> {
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
            .and_then(|raw| TimestampMs::new(raw).ok())
            .ok_or(StorageError::InvalidRecord("review expiry"))?;
        if now < observed || effective < now || effective >= expires {
            return Err(StorageError::Conflict("review observation expired/clock"));
        }
        let scan = request.observation.0.to_string();
        let identity = encode(&request.expected_identity)?;
        let owner = request.application_id.to_string();
        let txn = sql(
            "review_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;

        verify_review_high_water(&txn, now)?;
        // The global latest committed scan, not wall-clock ordering or a UI
        // generation integer, establishes this observation's local freshness.
        let latest: Option<(String, i64, Vec<u8>, u32)> = sql(
            "review_scan",
            txn.query_row(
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

        let app = verified_application(&txn, request, &identity, &owner)?;
        let mut source_statement=sql("review_sources",txn.prepare(
            "SELECT source FROM sources WHERE identity=?1 AND application_id=?2 AND last_scan=?3 AND observed_at=?4",
        ))?;
        let rows = sql(
            "review_source_rows",
            source_statement.query_map(params![&identity, &owner, &scan, observed.get()], |row| {
                row.get::<_, u8>(0)
            }),
        )?;
        let mut found = false;
        for row in rows {
            let source = sql("review_source_row", row)?;
            if !coverage.iter().any(|entry| {
                entry.source as u8 == source
                    && entry.status.usable()
                    && entry.source.matches(&request.expected_identity)
            }) {
                return Err(StorageError::CorruptDatabase);
            }
            found = true;
        }
        drop(source_statement);
        if !found {
            return Err(StorageError::Conflict("review observation not current"));
        }

        let (plan_id, revision) = match request.previous {
            None => (
                PlanId::new(),
                PlanRevision::new(1).map_err(|_| StorageError::InvalidRecord("review revision"))?,
            ),
            Some(previous) => next_revision(&txn, previous, request, &scan, &identity, now)?,
        };
        // These are PLANNED mandatory future checks, not observed proof.
        // No object was selected/scanned and no action changes a target.
        let plan = Plan::new(
            plan_id,
            revision,
            app.id,
            app.scope.clone(),
            PlanMode::DryRun,
            now,
            expires,
            vec![
                PlanStep {
                    index: 0,
                    action: PlanAction::Review,
                    target: PlanTarget::Application(app.id),
                    preconditions: vec![
                        Precondition::ScopeVerified,
                        Precondition::IdentityRevalidated,
                    ],
                },
                PlanStep {
                    index: 1,
                    action: PlanAction::Verify,
                    target: PlanTarget::Application(app.id),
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
        sql(
            "review_plan",
            txn.execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,?2,?3,?4)",
                params![
                    plan.id().to_string(),
                    plan.revision().get(),
                    &owner,
                    encode(&plan)?
                ],
            ),
        )?;
        sql("review_binding",txn.execute(
            "INSERT INTO dry_run_reviews(plan_id,revision,scan_id,observed_identity,observed_at) VALUES(?1,?2,?3,?4,?5)",
            params![plan.id().to_string(),plan.revision().get(),scan,identity,observed.get()],
        ))?;
        sql("review_commit", txn.commit())?;
        Ok(StoredDryRun {
            plan,
            application: app,
            observed_identity: request.expected_identity.clone(),
            coverage,
            scan_conflicts,
        })
    }
}

fn verify_review_high_water(connection: &Connection, now: TimestampMs) -> Result<(), StorageError> {
    let latest:Option<(String,u32,Vec<u8>)>=sql("review_high_water",connection.query_row(
        "SELECT r.plan_id,r.revision,p.record FROM dry_run_reviews r JOIN plans p ON p.id=r.plan_id AND p.revision=r.revision ORDER BY r.rowid DESC LIMIT 1",[],
        |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))
    ).optional())?;
    if let Some((id, revision, raw)) = latest {
        let plan: Plan = decode(&raw)?;
        plan.validate().map_err(|_| StorageError::CorruptDatabase)?;
        if plan.id().to_string() != id
            || plan.revision().get() != revision
            || plan.mode() != PlanMode::DryRun
        {
            return Err(StorageError::CorruptDatabase);
        }
        if now < plan.created_at() {
            return Err(StorageError::Conflict("persisted review clock rollback"));
        }
    }
    Ok(())
}

fn validate_coverage(coverage: &[InventoryCoverage]) -> Result<(), StorageError> {
    if coverage.is_empty() || coverage.len() > 7 {
        return Err(StorageError::CorruptDatabase);
    }
    let mut sources = HashSet::new();
    if coverage.iter().any(|entry| {
        !sources.insert(entry.source)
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
) -> Result<Application, StorageError> {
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
    Ok(app)
}

fn next_revision(
    connection: &Connection,
    previous: PlanVersion,
    request: &DryRunRequest,
    scan: &str,
    identity: &[u8],
    now: TimestampMs,
) -> Result<(PlanId, PlanRevision), StorageError> {
    let latest: Option<u32> = sql(
        "review_latest_revision",
        connection
            .query_row(
                "SELECT revision FROM plans WHERE id=?1 ORDER BY revision DESC LIMIT 1",
                [previous.id.to_string()],
                |row| row.get(0),
            )
            .optional(),
    )?;
    if latest != Some(previous.revision.get()) {
        return Err(StorageError::Conflict("review revision stale"));
    }
    let plan = read_plan(connection, previous.id, previous.revision)?
        .ok_or(StorageError::NotFound("previous review"))?;
    if plan.application_id() != request.application_id
        || plan.scope() != &request.expected_scope
        || plan.mode() != PlanMode::DryRun
        || now < plan.created_at()
    {
        return Err(StorageError::Conflict("review revision changed/clock"));
    }
    let binding:Option<(String,Vec<u8>,i64)>=sql("review_previous_binding",connection.query_row(
        "SELECT scan_id,observed_identity,observed_at FROM dry_run_reviews WHERE plan_id=?1 AND revision=?2",
        params![previous.id.to_string(),previous.revision.get()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
    ).optional())?;
    let (old_scan, old_identity, old_time) =
        binding.ok_or(StorageError::NotFound("previous review binding"))?;
    if old_scan != scan
        || old_identity != identity
        || old_time != request.expected_observed_at.get()
    {
        return Err(StorageError::Conflict("review observation changed"));
    }
    let next = previous
        .revision
        .get()
        .checked_add(1)
        .and_then(|value| PlanRevision::new(value).ok())
        .ok_or(StorageError::Limit("review revision"))?;
    Ok((previous.id, next))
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
