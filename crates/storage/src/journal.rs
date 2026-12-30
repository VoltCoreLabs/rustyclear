use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use rustyclear_domain::{
    ActualChange, AuditSequence, KnownChange, OperationFailure, OperationHeader, OperationId,
    OperationPhaseTransition, OperationStatus, PlanAction, PlanMode, StepDisposition, StepIntent,
    StepOutcome, TimestampMs,
};

use crate::{
    Store,
    application::{read_application, read_plan},
    codec::{decode, encode},
    error::{StorageError, sql},
};

impl Store {
    /// Record the initial state against an exact, previously persisted plan.
    /// This does not start a system operation or authorize any later effect.
    pub fn begin_operation(&mut self, header: &OperationHeader) -> Result<(), StorageError> {
        let txn = sql(
            "operation_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        crate::review::reject_standard_plan(&txn, header.plan_id())?;
        let plan = read_plan(&txn, header.plan_id(), header.plan_revision())?
            .ok_or(StorageError::NotFound("plan"))?;
        if plan.mode() == PlanMode::BackupOnly {
            return Err(StorageError::Conflict("reserved backup-only operation"));
        }
        begin_operation_in(&txn, header)?;
        sql("operation_commit", txn.commit())
    }

    /// Commit a durable step intent before any future external effect.
    /// The caller still needs a separate real security/confirmation engine.
    pub fn record_intent(&mut self, intent: &StepIntent) -> Result<(), StorageError> {
        let txn = sql(
            "intent_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        crate::review::reject_standard_operation(&txn, intent.key.operation_id)?;
        record_intent_in(&txn, intent)?;
        sql("intent_commit", txn.commit())
    }

    /// Record an outcome exactly once. Unknown changes remain visible as
    /// reconciliation-required; this store never retries or replays them.
    pub fn record_outcome(&mut self, outcome: &StepOutcome) -> Result<(), StorageError> {
        let txn = sql(
            "outcome_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        crate::review::reject_standard_operation(&txn, outcome.key.operation_id)?;
        record_outcome_in(&txn, outcome)?;
        sql("outcome_commit", txn.commit())
    }

    /// Append a legal phase transition. A missing or ambiguous outcome blocks
    /// progression, except a recorded reboot-required state remains suspended.
    pub fn transition_operation(
        &mut self,
        id: OperationId,
        next: OperationStatus,
        at: TimestampMs,
    ) -> Result<(), StorageError> {
        self.transition_operation_with_failure(id, next, at, None)
    }

    /// The caller records an actual typed operation-level error only when
    /// available. Existing calls do not invent a failure code or cause.
    pub fn transition_operation_with_failure(
        &mut self,
        id: OperationId,
        next: OperationStatus,
        at: TimestampMs,
        failure: Option<OperationFailure>,
    ) -> Result<(), StorageError> {
        let txn = sql(
            "transition_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        crate::review::reject_standard_operation(&txn, id)?;
        transition_operation_with_failure_in(&txn, id, next, at, failure)?;
        sql("transition_commit", txn.commit())
    }
}

pub(crate) fn begin_operation_in(
    txn: &rusqlite::Transaction<'_>,
    header: &OperationHeader,
) -> Result<(), StorageError> {
    header
        .validate()
        .map_err(|_| StorageError::InvalidRecord("operation"))?;
    if header.status() != OperationStatus::Pending {
        return Err(StorageError::InvalidRecord("initial status"));
    }

    let review_only: bool = sql(
        "operation_review_only",
        txn.query_row(
            "SELECT EXISTS(SELECT 1 FROM dry_run_reviews WHERE plan_id=?1)",
            [header.plan_id().to_string()],
            |row| row.get(0),
        ),
    )?;
    if review_only {
        return Err(StorageError::Conflict("preview is review only"));
    }
    let plan = read_plan(txn, header.plan_id(), header.plan_revision())?
        .ok_or(StorageError::NotFound("plan"))?;
    if plan.mode() != PlanMode::DryRun {
        crate::review::ensure_no_unresolved_standard(txn)?;
    }
    if OperationHeader::new(header.id(), &plan, header.created_at())
        .map_err(|_| StorageError::InvalidRecord("operation plan"))?
        != *header
    {
        return Err(StorageError::Conflict("operation plan"));
    }
    let id = header.id().to_string();
    let duplicate: bool = sql("operation_unique", txn.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations WHERE id=?1 OR (plan_id=?2 AND plan_revision=?3))",
            params![&id, header.plan_id().to_string(), header.plan_revision().get()], |row| row.get(0),
        ))?;
    if duplicate {
        return Err(StorageError::Conflict("operation/revision"));
    }
    sql("operation_insert", txn.execute(
            "INSERT INTO operations(id,plan_id,plan_revision,application_id,created_at,updated_at,record) VALUES(?1,?2,?3,?4,?5,?5,?6)",
            params![&id, header.plan_id().to_string(), header.plan_revision().get(), header.application_id().to_string(), header.created_at().get(), encode(header)?],
        ))?;
    let application =
        read_application(txn, header.application_id())?.ok_or(StorageError::CorruptDatabase)?;
    if application.scope != *plan.scope() {
        return Err(StorageError::Conflict("operation application scope"));
    }
    sql(
        "operation_history_context",
        txn.execute(
            "INSERT INTO operation_history_context(operation_id,application_name) VALUES(?1,?2)",
            params![&id, application.name],
        ),
    )?;
    audit(txn, &id, None, 1, header.created_at())?;
    Ok(())
}

pub(crate) fn record_intent_in(
    txn: &rusqlite::Transaction<'_>,
    intent: &StepIntent,
) -> Result<(), StorageError> {
    intent
        .validate()
        .map_err(|_| StorageError::InvalidRecord("intent"))?;

    let (header, effective_time) = operation(txn, intent.key.operation_id)?;
    let plan = read_plan(txn, header.plan_id(), header.plan_revision())?
        .ok_or(StorageError::CorruptDatabase)?;
    let step = plan
        .steps()
        .get(intent.key.step_index as usize)
        .ok_or(StorageError::InvalidRecord("step index"))?;
    if step.index != intent.key.step_index
        || !phase_allows(header.status(), step.action)
        || intent.recorded_at < effective_time
        || intent.recorded_at >= plan.expires_at()
    {
        return Err(StorageError::Conflict("intent precondition"));
    }
    let id = header.id().to_string();
    let (count, unresolved): (u32, u32) = sql("intent_order", txn.query_row(
            "SELECT COUNT(*),COUNT(CASE WHEN outcome IS NULL OR reconciliation=1 THEN 1 END) FROM steps WHERE operation_id=?1",
            params![&id], |row| Ok((row.get(0)?, row.get(1)?)),
        ))?;
    if count != intent.key.step_index || unresolved != 0 {
        return Err(StorageError::Conflict("step order/reconciliation"));
    }
    sql(
        "intent_insert",
        txn.execute(
            "INSERT INTO steps(operation_id,step_index,intent,reconciliation) VALUES(?1,?2,?3,1)",
            params![&id, intent.key.step_index, encode(intent)?],
        ),
    )?;
    mark_time(txn, &id, intent.recorded_at)?;
    audit(txn, &id, Some(intent.key.step_index), 2, intent.recorded_at)?;
    Ok(())
}

pub(crate) fn record_outcome_in(
    txn: &rusqlite::Transaction<'_>,
    outcome: &StepOutcome,
) -> Result<(), StorageError> {
    let (header, effective_time) = operation(txn, outcome.key.operation_id)?;
    if header.status().is_terminal()
        || header.status() == OperationStatus::Pending
        || outcome.recorded_at < effective_time
    {
        return Err(StorageError::Conflict("outcome status/time"));
    }
    let id = header.id().to_string();
    let row: Option<(Vec<u8>, Option<Vec<u8>>)> = sql(
        "intent_lookup",
        txn.query_row(
            "SELECT intent,outcome FROM steps WHERE operation_id=?1 AND step_index=?2",
            params![&id, outcome.key.step_index],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional(),
    )?;
    let (raw_intent, prior) = row.ok_or(StorageError::NotFound("intent"))?;
    if prior.is_some() {
        return Err(StorageError::Conflict("outcome already recorded"));
    }
    let intent: StepIntent = decode(&raw_intent)?;
    outcome
        .validate_against(&intent)
        .map_err(|_| StorageError::InvalidRecord("outcome"))?;
    let plan = read_plan(txn, header.plan_id(), header.plan_revision())?
        .ok_or(StorageError::CorruptDatabase)?;
    let step = plan
        .steps()
        .get(outcome.key.step_index as usize)
        .ok_or(StorageError::CorruptDatabase)?;
    if let Some(failure) = outcome.disposition.failure() {
        failure
            .validate_for_stage(header.status())
            .map_err(|_| StorageError::InvalidRecord("outcome failure"))?;
    }
    if !phase_allows(header.status(), step.action) {
        return Err(StorageError::Conflict("outcome phase"));
    }
    let read_only = plan.mode() == PlanMode::DryRun
        || matches!(step.action, PlanAction::Review | PlanAction::Verify);
    if read_only
        && matches!(
            outcome.disposition,
            StepDisposition::Completed {
                change: KnownChange::Changed
            } | StepDisposition::Failed {
                change: ActualChange::Changed,
                ..
            } | StepDisposition::Cancelled {
                change: ActualChange::Changed
            } | StepDisposition::RebootRequired { .. }
        )
    {
        return Err(StorageError::Conflict("read-only outcome"));
    }
    let count = sql("outcome_record", txn.execute(
            "UPDATE steps SET outcome=?3,reconciliation=?4 WHERE operation_id=?1 AND step_index=?2 AND outcome IS NULL",
            params![&id, outcome.key.step_index, encode(outcome)?, outcome.disposition.requires_reconciliation()],
        ))?;
    if count != 1 {
        return Err(StorageError::Conflict("outcome"));
    }
    mark_time(txn, &id, outcome.recorded_at)?;
    audit(
        txn,
        &id,
        Some(outcome.key.step_index),
        3,
        outcome.recorded_at,
    )?;
    Ok(())
}

pub(crate) fn transition_operation_with_failure_in(
    txn: &rusqlite::Transaction<'_>,
    id: OperationId,
    next: OperationStatus,
    at: TimestampMs,
    failure: Option<OperationFailure>,
) -> Result<(), StorageError> {
    let (mut header, effective_time) = operation(txn, id)?;
    let transition = OperationPhaseTransition::new(header.status(), next, at, failure)
        .map_err(|_| StorageError::Conflict("invalid transition detail"))?;
    if at < effective_time {
        return Err(StorageError::Conflict("transition time"));
    }
    let plan = read_plan(txn, header.plan_id(), header.plan_revision())?
        .ok_or(StorageError::CorruptDatabase)?;
    if plan.mode() == PlanMode::DryRun
        && matches!(
            next,
            OperationStatus::BackingUp
                | OperationStatus::Uninstalling
                | OperationStatus::Cleaning
                | OperationStatus::RebootRequired
        )
    {
        return Err(StorageError::Conflict("dry-run phase"));
    }
    let (count, missing, unresolved): (u32, u32, u32) = sql("transition_steps", txn.query_row(
            "SELECT COUNT(*),COUNT(CASE WHEN outcome IS NULL THEN 1 END),COUNT(CASE WHEN outcome IS NULL OR reconciliation=1 THEN 1 END) FROM steps WHERE operation_id=?1",
            params![id.to_string()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ))?;
    if missing != 0 {
        return Err(StorageError::Conflict("unresolved intent"));
    }
    if unresolved != 0 || next == OperationStatus::RebootRequired {
        if next != OperationStatus::RebootRequired || unresolved != 1 || count == 0 {
            return Err(StorageError::Conflict("reconciliation required"));
        }
        let (intent, outcome): (Vec<u8>, Vec<u8>) = sql("reboot_outcome", txn.query_row(
                "SELECT intent,outcome FROM steps WHERE operation_id=?1 AND step_index=?2 AND reconciliation=1",
                params![id.to_string(), count-1], |row| Ok((row.get(0)?,row.get(1)?)),
            ))?;
        let intent: StepIntent = decode(&intent)?;
        let outcome: StepOutcome = decode(&outcome)?;
        outcome
            .validate_against(&intent)
            .map_err(|_| StorageError::CorruptDatabase)?;
        if intent.key.operation_id != id
            || intent.key.step_index != count - 1
            || plan.steps().get((count - 1) as usize).is_none()
            || !matches!(outcome.disposition, StepDisposition::RebootRequired { .. })
        {
            return Err(StorageError::Conflict("reboot not recorded"));
        }
    }
    if next == OperationStatus::Completed {
        if count as usize != plan.steps().len() {
            return Err(StorageError::Conflict("incomplete plan"));
        }
        // Only completed outcomes can support the Completed claim. Do not
        // reinterpret a failed or skipped item as success.
        let mut statement = sql(
                "completion_steps",
                txn.prepare(
                    "SELECT step_index,intent,outcome FROM steps WHERE operation_id=?1 ORDER BY step_index",
                ),
            )?;
        let rows = sql(
            "completion_query",
            statement.query_map(params![id.to_string()], |row| {
                Ok((
                    row.get::<_, u32>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            }),
        )?;
        for (ordinal, row) in rows.enumerate() {
            let (index, intent, outcome) = sql("completion_row", row)?;
            let intent: StepIntent = decode(&intent)?;
            let outcome: StepOutcome = decode(&outcome)?;
            if index as usize != ordinal
                || intent.key.operation_id != id
                || intent.key.step_index != index
                || plan
                    .steps()
                    .get(ordinal)
                    .is_none_or(|step| step.index != index)
            {
                return Err(StorageError::CorruptDatabase);
            }
            outcome
                .validate_against(&intent)
                .map_err(|_| StorageError::CorruptDatabase)?;
            if !matches!(outcome.disposition, StepDisposition::Completed { .. }) {
                return Err(StorageError::Conflict("non-successful step"));
            }
        }
    }
    header
        .transition(next, at)
        .map_err(|_| StorageError::Conflict("invalid transition"))?;
    let changed = sql(
        "transition_record",
        txn.execute(
            "UPDATE operations SET updated_at=?2,record=?3 WHERE id=?1",
            params![id.to_string(), at.get(), encode(&header)?],
        ),
    )?;
    if changed != 1 {
        return Err(StorageError::CorruptDatabase);
    }
    let sequence = audit(txn, &id.to_string(), None, 4, at)?;
    sql(
        "transition_audit_detail",
        txn.execute(
            "INSERT INTO audit_phase_transitions(audit_sequence,record) VALUES(?1,?2)",
            params![sequence.get(), encode(&transition)?],
        ),
    )?;
    Ok(())
}

pub(crate) fn phase_allows(status: OperationStatus, action: PlanAction) -> bool {
    use OperationStatus as S;
    use PlanAction as A;
    matches!(
        (status, action),
        (
            S::Preparing | S::Scanning | S::AwaitingConfirmation,
            A::Review
        ) | (S::BackingUp, A::BackUp)
            | (S::Uninstalling, A::CloseProcesses | A::Uninstall)
            | (S::Cleaning, A::Clean)
            | (S::Verifying, A::Verify)
    )
}

pub(crate) fn operation(
    connection: &rusqlite::Connection,
    id: OperationId,
) -> Result<(OperationHeader, TimestampMs), StorageError> {
    let row: Option<(String, u32, String, i64, i64, Vec<u8>)> = sql("operation_load",
        connection.query_row(
            "SELECT plan_id,plan_revision,application_id,created_at,updated_at,record FROM operations WHERE id=?1",
            params![id.to_string()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
        ).optional())?;
    let (plan, revision, owner, created, updated, bytes) =
        row.ok_or(StorageError::NotFound("operation"))?;
    let header: OperationHeader = decode(&bytes)?;
    header
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    let updated = TimestampMs::new(updated).map_err(|_| StorageError::CorruptDatabase)?;
    if header.id() != id
        || header.plan_id().to_string() != plan
        || header.plan_revision().get() != revision
        || header.application_id().to_string() != owner
        || header.created_at().get() != created
        || header.updated_at() > updated
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok((header, updated))
}

fn mark_time(
    txn: &rusqlite::Transaction<'_>,
    id: &str,
    at: TimestampMs,
) -> Result<(), StorageError> {
    let count = sql(
        "operation_time",
        txn.execute(
            "UPDATE operations SET updated_at=?2 WHERE id=?1",
            params![id, at.get()],
        ),
    )?;
    if count != 1 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}

fn audit(
    txn: &rusqlite::Transaction<'_>,
    id: &str,
    index: Option<u32>,
    event: u8,
    at: TimestampMs,
) -> Result<AuditSequence, StorageError> {
    let changed = sql(
        "audit_append",
        txn.execute(
            "INSERT INTO audit(operation_id,step_index,event,recorded_at) VALUES(?1,?2,?3,?4)",
            params![id, index, event, at.get()],
        ),
    )?;
    if changed != 1 {
        return Err(StorageError::CorruptDatabase);
    }
    let sequence =
        AuditSequence::new(txn.last_insert_rowid()).map_err(|_| StorageError::CorruptDatabase)?;
    let legacy: i64 = sql(
        "audit_append_watermark",
        txn.query_row(
            "SELECT legacy_audit_through FROM history_version WHERE singleton=1",
            [],
            |row| row.get(0),
        ),
    )?;
    if legacy < 0 || sequence.get() <= legacy {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(sequence)
}

// Exact post-v6 phase/intent/outcome chronology, including the missing-outcome
// interruption. No legacy phase or synthetic terminal state is reconstructed.
pub(crate) fn verify_provider_attempt_audit(
    connection: &Connection,
    key: rustyclear_domain::StepKey,
    confirmed_at: TimestampMs,
    observed_finished: Option<TimestampMs>,
    status: OperationStatus,
    effective: TimestampMs,
) -> Result<(), StorageError> {
    let terminal = status != OperationStatus::Uninstalling;
    let expected = 5 + usize::from(observed_finished.is_some()) + usize::from(terminal);
    let mut statement = sql("standard_audit_rows",connection.prepare(
        "SELECT a.event,a.step_index,a.recorded_at,p.record,a.sequence,(SELECT legacy_audit_through FROM history_version WHERE singleton=1) FROM audit a LEFT JOIN audit_phase_transitions p ON p.audit_sequence=a.sequence WHERE a.operation_id=?1 ORDER BY a.sequence LIMIT 8"))?;
    let rows = sql(
        "standard_audit_query",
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
        let (event, index, at, phase, seq, watermark) = sql("standard_audit_row", row)?;
        if count >= expected || seq <= watermark || watermark < 0 {
            return Err(StorageError::CorruptDatabase);
        }
        let at = TimestampMs::new(at).map_err(|_| StorageError::CorruptDatabase)?;
        match count {
            0 if event == 1 && index.is_none() && phase.is_none() && at == confirmed_at => {}
            1..=3 if event == 4 && index.is_none() && at == confirmed_at => {
                let (from, to) = match count {
                    1 => (OperationStatus::Pending, OperationStatus::Preparing),
                    2 => (
                        OperationStatus::Preparing,
                        OperationStatus::AwaitingConfirmation,
                    ),
                    _ => (
                        OperationStatus::AwaitingConfirmation,
                        OperationStatus::Uninstalling,
                    ),
                };
                let actual: OperationPhaseTransition =
                    decode(phase.as_deref().ok_or(StorageError::CorruptDatabase)?)?;
                let expected = OperationPhaseTransition::new(from, to, at, None)
                    .map_err(|_| StorageError::CorruptDatabase)?;
                if actual != expected {
                    return Err(StorageError::CorruptDatabase);
                }
            }
            4 if event == 2 && index == Some(0) && phase.is_none() && at == confirmed_at => {}
            5 if event == 3
                && index == Some(0)
                && phase.is_none()
                && at == effective
                && observed_finished.is_some_and(|finished| finished <= at) => {}
            6 if terminal && event == 4 && index.is_none() && at == effective => {
                let actual: OperationPhaseTransition =
                    decode(phase.as_deref().ok_or(StorageError::CorruptDatabase)?)?;
                let expected =
                    OperationPhaseTransition::new(OperationStatus::Uninstalling, status, at, None)
                        .map_err(|_| StorageError::CorruptDatabase)?;
                if actual != expected {
                    return Err(StorageError::CorruptDatabase);
                }
            }
            _ => return Err(StorageError::CorruptDatabase),
        }
        count += 1;
    }
    if count != expected {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
