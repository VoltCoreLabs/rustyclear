//! Dedicated one-shot BackupOnly transaction. Existing manifest, receipt and
//! v17 immutable file-source observations are recorded with actual common
//! intent/outcome, never inferred from an orphan destination.
use super::*;
use crate::{
    PlanVersion,
    journal::{
        begin_operation_in, record_intent_in, record_outcome_in,
        transition_operation_with_failure_in,
    },
};
use rustyclear_domain::{
    KnownChange, PlanStep, Precondition, QuarantineCopyAttemptOrigin, QuarantineCopyAttemptRecord,
    QuarantineCopyDisposition, QuarantineCopyNative, QuarantineCopyObservation,
    QuarantineFileCopyBinding, QuarantinePayloadKind, StepDisposition,
};
use serde::Serialize;
use std::{
    num::NonZeroU32,
    time::{Duration, Instant},
};
use uuid::Uuid;

const RECORD_BOUND: usize = 4096;
fn invalid() -> StorageError {
    StorageError::CorruptDatabase
}
fn small<T: Serialize>(v: &T) -> Result<Vec<u8>, StorageError> {
    let bytes = encode(v)?;
    if bytes.len() > RECORD_BOUND {
        return Err(StorageError::Limit("backup attempt record"));
    }
    Ok(bytes)
}
fn canonical<T: Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, StorageError> {
    if bytes.is_empty() || bytes.len() > RECORD_BOUND {
        return Err(invalid());
    }
    let v = decode(bytes)?;
    if small(&v)? != bytes {
        return Err(invalid());
    }
    Ok(v)
}
pub(crate) fn copy_context(
    connection: &Connection,
) -> Result<(QuarantineSettings, QuarantineAccounting), StorageError> {
    let (settings, _) = read_settings(connection)?;
    Ok((settings, accounting(connection)?))
}
fn append_event(
    connection: &Connection,
    id: QuarantineId,
    revision: u32,
    at: TimestampMs,
    kind: QuarantineEventKind,
) -> Result<(), StorageError> {
    let code = match kind {
        QuarantineEventKind::IntentRecorded => 1,
        QuarantineEventKind::ReceiptRecorded => 2,
        QuarantineEventKind::NeedsReconciliation => 3,
    };
    sql(
        "backup_copy_event",
        connection.execute(
            "INSERT INTO quarantine_events(item_id,revision,at,kind) VALUES(?1,?2,?3,?4)",
            params![id.to_string(), revision, at.get(), code],
        ),
    )?;
    Ok(())
}
fn copy_step(object: rustyclear_domain::ObjectRef) -> PlanStep {
    PlanStep {
        index: 0,
        action: PlanAction::BackUp,
        target: PlanTarget::Object(object),
        preconditions: vec![
            Precondition::ScopeVerified,
            Precondition::IdentityRevalidated,
            Precondition::ProtectionChecked,
            Precondition::ConfirmationBoundToRevision,
        ],
    }
}
pub(crate) fn begin_in(
    txn: &rusqlite::Transaction<'_>,
    binding: &QuarantineFileCopyBinding,
    version: PlanVersion,
    settings: QuarantineSettings,
    reserved_before: u64,
    proof_at: TimestampMs,
    times: (TimestampMs, TimestampMs),
) -> Result<(QuarantineCopyAttemptOrigin, QuarantineManifest), StorageError> {
    let (at, expires) = times;
    binding
        .validate()
        .map_err(|_| StorageError::QuarantineCopyIneligible)?;
    let expected = binding.source.snapshot.logical_bytes.ok_or(invalid())?;
    if version.revision.get() != 1 || proof_at > at || at >= expires {
        return Err(StorageError::QuarantineCopyStale);
    }
    crate::review::ensure_no_unresolved_standard(txn)?;
    let (actual, watermark) = read_settings(txn)?;
    let totals = accounting(txn)?;
    if actual != settings
        || totals.reserved_bytes != reserved_before
        || totals.items >= MAX_QUARANTINE_ITEMS
        || reserved_before
            .checked_add(expected)
            .is_none_or(|n| n > settings.quota.bytes())
    {
        return Err(StorageError::Conflict("backup reservation changed"));
    }
    let prior:bool=sql("backup_copy_once",txn.query_row(
        "SELECT EXISTS(SELECT 1 FROM quarantine_copy_attempts WHERE review_plan_id=?1 AND review_revision=?2 AND graph_id=?3 AND selected_object=?4)",
        params![binding.target.review_plan_id.to_string(),binding.target.review_revision.get(),binding.target.graph_id.to_string(),binding.target.object_id.to_string()],
        |r|r.get(0)))?;
    if prior {
        return Err(StorageError::Conflict(
            "backup confirmation already consumed",
        ));
    }
    let plan = Plan::new(
        version.id,
        version.revision,
        binding.target.application_id,
        ApplicationScope::User(binding.owner.clone()),
        PlanMode::BackupOnly,
        at,
        expires,
        vec![copy_step(binding.source.clone())],
    )
    .map_err(|_| StorageError::InvalidRecord("backup plan"))?;
    sql(
        "backup_plan_insert",
        txn.execute(
            "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,?2,?3,?4)",
            params![
                plan.id().to_string(),
                plan.revision().get(),
                plan.application_id().to_string(),
                encode(&plan)?
            ],
        ),
    )?;
    let header = OperationHeader::new(OperationId::new(), &plan, at)
        .map_err(|_| StorageError::InvalidRecord("backup operation"))?;
    begin_operation_in(txn, &header)?;
    for phase in [
        OperationStatus::Preparing,
        OperationStatus::AwaitingConfirmation,
        OperationStatus::BackingUp,
    ] {
        transition_operation_with_failure_in(txn, header.id(), phase, at, None)?;
    }
    let key = StepKey {
        operation_id: header.id(),
        step_index: 0,
        attempt: NonZeroU32::MIN,
    };
    record_intent_in(
        txn,
        &StepIntent {
            key,
            recorded_at: at,
        },
    )?;
    let manifest = QuarantineManifest {
        id: QuarantineId::new(),
        backup_ref: Uuid::new_v4(),
        step: key,
        plan_id: plan.id(),
        plan_revision: plan.revision(),
        application_id: plan.application_id(),
        scope: plan.scope().clone(),
        original: binding.source.clone(),
        kind: QuarantinePayloadKind::File,
        expected_bytes: expected,
        intent_at: at,
        created_at: at,
        retention: settings.retention,
    };
    manifest
        .validate()
        .map_err(|_| StorageError::InvalidRecord("backup manifest"))?;
    let raw = encode(&manifest)?;
    if raw.len() > MAX_MANIFEST_RECORD {
        return Err(StorageError::Limit("backup manifest"));
    }
    sql("backup_manifest_insert",txn.execute(
        "INSERT INTO quarantine_manifests(id,backup_ref,operation_id,step_index,plan_id,plan_revision,created_at,expected_bytes,record) VALUES(?1,?2,?3,0,?4,?5,?6,?7,?8)",
        params![manifest.id.to_string(),manifest.backup_ref.to_string(),header.id().to_string(),plan.id().to_string(),plan.revision().get(),
            at.get(),i64::try_from(expected).map_err(|_|StorageError::InvalidRecord("backup bytes"))?,raw]))?;
    append_event(txn, manifest.id, 1, at, QuarantineEventKind::IntentRecorded)?;
    let origin = QuarantineCopyAttemptOrigin {
        key,
        plan_id: plan.id(),
        plan_revision: plan.revision(),
        manifest_id: manifest.id,
        target: binding.target,
        root_object: binding.root.id,
        proof_at,
        confirmed_at: at,
        settings,
        reserved_before,
        expected_bytes: expected,
        content_copy_consent: true,
    };
    origin
        .validate()
        .map_err(|_| StorageError::InvalidRecord("backup origin"))?;
    sql("backup_origin_insert",txn.execute(
        "INSERT INTO quarantine_copy_attempts(operation_id,step_index,manifest_id,review_plan_id,review_revision,graph_id,root_object,selected_object,origin) VALUES(?1,0,?2,?3,?4,?5,?6,?7,?8)",
        params![header.id().to_string(),manifest.id.to_string(),origin.target.review_plan_id.to_string(),origin.target.review_revision.get(),
            origin.target.graph_id.to_string(),origin.root_object.to_string(),origin.target.object_id.to_string(),small(&origin)?]))?;
    // Check actual common intent and manifest within the same transaction;
    // no filesystem or native caller can see the permit before COMMIT.
    let (record, _, unresolved) = read_record(txn, manifest.id, watermark)?;
    if record.manifest != manifest || record.revision != 1 || !unresolved {
        return Err(invalid());
    }
    Ok((origin, manifest))
}

pub(crate) fn finish_in(
    txn: &rusqlite::Transaction<'_>,
    origin: &QuarantineCopyAttemptOrigin,
    manifest: &QuarantineManifest,
    native: QuarantineCopyNative,
    now: TimestampMs,
) -> Result<QuarantineCopyAttemptRecord, StorageError> {
    native
        .validate_manifest(manifest)
        .map_err(|_| StorageError::InvalidRecord("backup observation"))?;
    let observed = native.observation;
    let (Some(started), Some(finished)) = (observed.started_at, observed.finished_at) else {
        return Err(StorageError::InvalidRecord("backup observation clock"));
    };
    if started < origin.confirmed_at || finished > now {
        return Err(StorageError::InvalidRecord("backup observation chronology"));
    }
    let old = read_inner(txn, origin.key.operation_id, true)?.ok_or(invalid())?;
    if &old.origin != origin || old.observation.is_some() || !old.reconciliation_required {
        return Err(StorageError::Conflict("backup already recorded"));
    }
    let (_, watermark) = read_settings(txn)?;
    let (record, _, unresolved) = read_record(txn, manifest.id, watermark)?;
    if &record.manifest != manifest || record.revision != 1 || !unresolved {
        return Err(invalid());
    }
    let disposition = observed
        .journal_disposition(manifest.expected_bytes)
        .map_err(|_| StorageError::InvalidRecord("backup outcome"))?;
    let status = observed
        .final_status(manifest.expected_bytes)
        .map_err(|_| StorageError::InvalidRecord("backup outcome"))?;
    if let Some(receipt) = &native.receipt {
        let stored = i64::try_from(receipt.bytes)
            .map_err(|_| StorageError::InvalidRecord("backup receipt length"))?;
        sql(
            "backup_receipt_insert",
            txn.execute(
                "INSERT INTO quarantine_receipts(item_id,stored_bytes,record) VALUES(?1,?2,?3)",
                params![manifest.id.to_string(), stored, encode(receipt)?],
            ),
        )?;
        append_event(
            txn,
            manifest.id,
            2,
            receipt.verified_at,
            QuarantineEventKind::ReceiptRecorded,
        )?;
    }
    record_outcome_in(
        txn,
        &StepOutcome {
            key: origin.key,
            recorded_at: now,
            disposition,
        },
    )?;
    if let Some(source) = &native.source {
        file_lifecycle::record_backup_copy_source_in(txn, manifest.id, source, now)?;
    }
    if disposition.requires_reconciliation() {
        append_event(
            txn,
            manifest.id,
            2,
            now,
            QuarantineEventKind::NeedsReconciliation,
        )?;
    }
    if sql("backup_observation_insert",txn.execute("UPDATE quarantine_copy_attempts SET observation=?2 WHERE operation_id=?1 AND observation IS NULL",
        params![origin.key.operation_id.to_string(),small(&observed)?]))?!=1{
        return Err(StorageError::Conflict("backup outcome"));
    }
    if status != OperationStatus::BackingUp {
        transition_operation_with_failure_in(txn, origin.key.operation_id, status, now, None)?;
    }
    read_inner(txn, origin.key.operation_id, true)?.ok_or(invalid())
}

pub(crate) fn reject_copy_plan(connection: &Connection, id: PlanId) -> Result<(), StorageError> {
    let exists:bool=sql("backup_plan_guard",connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM quarantine_copy_attempts a JOIN operations o ON o.id=a.operation_id WHERE o.plan_id=?1) OR EXISTS(SELECT 1 FROM plans WHERE id=?1 AND json_extract(CAST(record AS TEXT),'$.mode')='backup_only')",[id.to_string()],|r|r.get(0)))?;
    if exists {
        Err(StorageError::Conflict("dedicated backup plan"))
    } else {
        Ok(())
    }
}
pub(crate) fn reject_copy_operation(
    connection: &Connection,
    id: OperationId,
) -> Result<(), StorageError> {
    let exists: bool = sql(
        "backup_operation_guard",
        connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM quarantine_copy_attempts WHERE operation_id=?1) OR EXISTS(SELECT 1 FROM operations o JOIN plans p ON p.id=o.plan_id AND p.revision=o.plan_revision WHERE o.id=?1 AND json_extract(CAST(p.record AS TEXT),'$.mode')='backup_only')",
            [id.to_string()],
            |r| r.get(0),
        ),
    )?;
    if exists {
        Err(StorageError::Conflict("dedicated backup attempt"))
    } else {
        Ok(())
    }
}
pub(crate) fn ensure_no_unresolved_copy(connection: &Connection) -> Result<(), StorageError> {
    let count: u32 = sql(
        "backup_attempt_count",
        connection.query_row("SELECT COUNT(*) FROM quarantine_copy_attempts", [], |r| {
            r.get(0)
        }),
    )?;
    if count > MAX_QUARANTINE_ITEMS {
        return Err(invalid());
    }
    let unresolved:bool=sql("backup_unresolved_guard",connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM quarantine_copy_attempts a LEFT JOIN steps s ON s.operation_id=a.operation_id AND s.step_index=a.step_index WHERE a.observation IS NULL OR s.outcome IS NULL OR s.reconciliation<>0) OR EXISTS(SELECT 1 FROM operations o JOIN plans p ON p.id=o.plan_id AND p.revision=o.plan_revision WHERE NOT EXISTS(SELECT 1 FROM quarantine_copy_attempts a WHERE a.operation_id=o.id) AND json_extract(CAST(p.record AS TEXT),'$.mode')='backup_only')",[],|r|r.get(0)))?;
    if unresolved {
        return Err(StorageError::Conflict(
            "backup attempt requires reconciliation",
        ));
    }
    let latest: Option<String> = sql(
        "backup_latest_attempt",
        connection
            .query_row(
                "SELECT operation_id FROM quarantine_copy_attempts ORDER BY rowid DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional(),
    )?;
    if let Some(raw) = latest {
        let id = OperationId::parse_str(&raw).map_err(|_| invalid())?;
        if id.to_string() != raw
            || read_inner(connection, id, true)?
                .is_none_or(|r| r.reconciliation_required || r.observation.is_none())
        {
            return Err(invalid());
        }
    }
    Ok(())
}
type CopyRow = (
    u32,
    String,
    String,
    u32,
    String,
    String,
    String,
    Vec<u8>,
    Option<Vec<u8>>,
);
pub(crate) fn read_copy_attempt(
    connection: &Connection,
    id: OperationId,
) -> Result<Option<QuarantineCopyAttemptRecord>, StorageError> {
    read_inner(connection, id, true)
}
pub(super) fn copy_list_disposition(
    connection: &Connection,
    manifest: &QuarantineManifest,
) -> Result<Option<QuarantineCopyDisposition>, StorageError> {
    let record = read_inner(connection, manifest.step.operation_id, false)?;
    if record
        .as_ref()
        .is_some_and(|r| r.origin.manifest_id != manifest.id)
    {
        return Err(invalid());
    }
    Ok(record.and_then(|r| r.observation.map(|o| o.disposition)))
}
fn read_inner(
    connection: &Connection,
    id: OperationId,
    full: bool,
) -> Result<Option<QuarantineCopyAttemptRecord>, StorageError> {
    let row:Option<CopyRow>=sql("backup_attempt_read",connection.query_row(
        "SELECT step_index,manifest_id,review_plan_id,review_revision,graph_id,root_object,selected_object,origin,observation FROM quarantine_copy_attempts WHERE operation_id=?1",
        [id.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).optional())?;
    let Some((index, item, parent, revision, graph, root, object, raw, observation)) = row else {
        let (header, _) = operation(connection, id)?;
        let plan =
            read_plan(connection, header.plan_id(), header.plan_revision())?.ok_or(invalid())?;
        if plan.mode() == PlanMode::BackupOnly {
            return Err(invalid());
        }
        return Ok(None);
    };
    let origin: QuarantineCopyAttemptOrigin = canonical(&raw)?;
    origin.validate().map_err(|_| invalid())?;
    if origin.key.operation_id != id
        || origin.key.step_index != index
        || origin.manifest_id.to_string() != item
        || origin.target.review_plan_id.to_string() != parent
        || origin.target.review_revision.get() != revision
        || origin.target.graph_id.to_string() != graph
        || origin.root_object.to_string() != root
        || origin.target.object_id.to_string() != object
    {
        return Err(invalid());
    }
    let (_, watermark) = read_settings(connection)?;
    let (record, _, unresolved) = read_record(connection, origin.manifest_id, watermark)?;
    let manifest = &record.manifest;
    let bound = manifest_binding(connection, manifest, watermark)?;
    let (_, effective) = operation(connection, id)?;
    let ApplicationScope::User(owner) = &manifest.scope else {
        return Err(invalid());
    };
    if manifest.step != origin.key
        || manifest.plan_id != origin.plan_id
        || manifest.plan_revision != origin.plan_revision
        || manifest.application_id != origin.target.application_id
        || manifest.original.id != origin.target.object_id
        || manifest.kind != QuarantinePayloadKind::File
        || manifest.expected_bytes != origin.expected_bytes
        || manifest.retention != origin.settings.retention
        || manifest.intent_at != origin.confirmed_at
        || manifest.created_at != origin.confirmed_at
        || bound.op.created_at() != origin.confirmed_at
        || bound.plan.created_at() != origin.confirmed_at
        || bound.plan.mode() != PlanMode::BackupOnly
        || bound.plan.steps() != [copy_step(manifest.original.clone())]
    {
        return Err(invalid());
    }
    if full {
        let cancel = AtomicBool::new(false);
        let (root, source, choice, _) = crate::review::read_copy_graph(
            connection,
            origin.target,
            owner,
            Instant::now() + Duration::from_secs(20),
            &cancel,
        )?;
        let parent = read_plan(
            connection,
            origin.target.review_plan_id,
            origin.target.review_revision,
        )?
        .ok_or(invalid())?;
        if root.id != origin.root_object
            || source != manifest.original
            || choice.finished_at > origin.proof_at
            || parent.expires_at() != bound.plan.expires_at()
            || parent.scope() != &manifest.scope
        {
            return Err(invalid());
        }
    }
    let observed = observation
        .as_deref()
        .map(canonical::<QuarantineCopyObservation>)
        .transpose()?;
    let lifecycle = file_lifecycle::read(connection, &record, watermark)?;
    if registry_lifecycle::read(connection, &record, watermark)?.is_some() {
        return Err(invalid());
    }
    match (observed, bound.actual_outcome) {
        (None, None)
            if unresolved
                && bound.op.status() == OperationStatus::BackingUp
                && record.status == QuarantineStatus::PendingVerification
                && record.receipt.is_none()
                && lifecycle.is_none() => {}
        (Some(observed), Some(outcome)) => {
            let (Some(started), Some(finished)) = (observed.started_at, observed.finished_at)
            else {
                return Err(invalid());
            };
            if started < origin.confirmed_at
                || finished > outcome.recorded_at
                || outcome.recorded_at != effective
                || observed
                    .journal_disposition(origin.expected_bytes)
                    .map_err(|_| invalid())?
                    != outcome.disposition
                || observed
                    .final_status(origin.expected_bytes)
                    .map_err(|_| invalid())?
                    != bound.op.status()
                || unresolved != outcome.disposition.requires_reconciliation()
            {
                return Err(invalid());
            }
            if observed.disposition == QuarantineCopyDisposition::Verified {
                let Some(life) = lifecycle else {
                    return Err(invalid());
                };
                let Some(receipt) = record.receipt.clone() else {
                    return Err(invalid());
                };
                if record.status != QuarantineStatus::Verified
                    || life.source_recorded_at != outcome.recorded_at
                    || life.restore_intent.is_some()
                    || life.restore_outcome.is_some()
                    || outcome.disposition
                        != (StepDisposition::Completed {
                            change: KnownChange::Changed,
                        })
                {
                    return Err(invalid());
                }
                QuarantineCopyNative {
                    observation: observed,
                    receipt: Some(receipt),
                    source: Some(life.source),
                }
                .validate_manifest(manifest)
                .map_err(|_| invalid())?;
            } else if lifecycle.is_some()
                || record.receipt.is_some()
                || record.status
                    != if unresolved {
                        QuarantineStatus::NeedsReconciliation
                    } else {
                        QuarantineStatus::PendingVerification
                    }
            {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    }
    verify_copy_audit(
        connection,
        origin.key,
        origin.confirmed_at,
        observed.and_then(|o| o.finished_at),
        bound.op.status(),
        effective,
    )?;
    Ok(Some(QuarantineCopyAttemptRecord {
        origin,
        observation: observed,
        reconciliation_required: unresolved,
    }))
}
// Exact new post-v6 phase/intent/outcome chronology. Dedicated BackupOnly
// never fabricates Uninstalling or a terminal state while unresolved.
fn verify_copy_audit(
    connection: &Connection,
    key: StepKey,
    confirmed: TimestampMs,
    finished: Option<TimestampMs>,
    status: OperationStatus,
    effective: TimestampMs,
) -> Result<(), StorageError> {
    let terminal = status != OperationStatus::BackingUp;
    let expected = 5 + usize::from(finished.is_some()) + usize::from(terminal);
    let mut statement=sql("backup_audit_rows",connection.prepare(
        "SELECT a.event,a.step_index,a.recorded_at,p.record,a.sequence,(SELECT legacy_audit_through FROM history_version WHERE singleton=1) FROM audit a LEFT JOIN audit_phase_transitions p ON p.audit_sequence=a.sequence WHERE a.operation_id=?1 ORDER BY a.sequence LIMIT 8"))?;
    let rows = sql(
        "backup_audit_query",
        statement.query_map([key.operation_id.to_string()], |r| {
            Ok((
                r.get::<_, u8>(0)?,
                r.get::<_, Option<u32>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        }),
    )?;
    let mut count = 0usize;
    for row in rows {
        let (event, index, at, phase, seq, watermark) = sql("backup_audit_row", row)?;
        if count >= expected || seq <= watermark || watermark < 0 {
            return Err(invalid());
        }
        let at = timestamp(at)?;
        match count {
            0 if event == 1 && index.is_none() && phase.is_none() && at == confirmed => {}
            1..=3 if event == 4 && index.is_none() && at == confirmed => {
                let (from, to) = match count {
                    1 => (OperationStatus::Pending, OperationStatus::Preparing),
                    2 => (
                        OperationStatus::Preparing,
                        OperationStatus::AwaitingConfirmation,
                    ),
                    _ => (
                        OperationStatus::AwaitingConfirmation,
                        OperationStatus::BackingUp,
                    ),
                };
                let actual: OperationPhaseTransition = decode(phase.as_deref().ok_or(invalid())?)?;
                let expected =
                    OperationPhaseTransition::new(from, to, at, None).map_err(|_| invalid())?;
                if actual != expected {
                    return Err(invalid());
                }
            }
            4 if event == 2 && index == Some(0) && phase.is_none() && at == confirmed => {}
            5 if event == 3
                && index == Some(0)
                && phase.is_none()
                && at == effective
                && finished.is_some_and(|f| f <= at) => {}
            6 if terminal && event == 4 && index.is_none() && at == effective => {
                let actual: OperationPhaseTransition = decode(phase.as_deref().ok_or(invalid())?)?;
                let expected =
                    OperationPhaseTransition::new(OperationStatus::BackingUp, status, at, None)
                        .map_err(|_| invalid())?;
                if actual != expected {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
        count += 1;
    }
    if count != expected {
        return Err(invalid());
    }
    Ok(())
}
