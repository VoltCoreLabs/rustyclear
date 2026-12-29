//! Read actual immutable records in one SQLite read transaction per projection.
use super::*;
use crate::{
    application::{read_application, read_plan},
    journal::{operation, phase_allows},
};
use rusqlite::{Connection, OptionalExtension, params};
use rustyclear_domain::{
    ApplicationScope, OperationAuditEvent, OperationHeader, OperationPhaseTransition, Plan,
};

pub(super) struct Context {
    pub entry: HistoryEntry,
    pub plan: Plan,
    pub stamp: HistoryReadStamp,
    pub recorded_steps: u32,
    pub audit_events: u32,
    pub legacy_phase_events: u32,
    watermark: i64,
    new_operation: bool,
    header: OperationHeader,
}
fn timestamp(raw: i64) -> Result<TimestampMs, StorageError> {
    TimestampMs::new(raw).map_err(|_| StorageError::CorruptDatabase)
}
fn sequence(raw: i64) -> Result<AuditSequence, StorageError> {
    AuditSequence::new(raw).map_err(|_| StorageError::CorruptDatabase)
}
fn watermark(connection: &Connection) -> Result<i64, StorageError> {
    let value: i64 = sql(
        "history_watermark_read",
        connection.query_row(
            "SELECT legacy_audit_through FROM history_version WHERE singleton=1",
            [],
            |row| row.get(0),
        ),
    )?;
    let max: i64 = sql(
        "history_watermark_range",
        connection.query_row("SELECT COALESCE(MAX(sequence),0) FROM audit", [], |row| {
            row.get(0)
        }),
    )?;
    if value < 0 || value > max {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(value)
}
pub(super) fn list(
    connection: &Connection,
    cursor: Option<HistoryCursor>,
    limit: u32,
) -> Result<HistoryPage, StorageError> {
    let mut statement=sql("history_prepare",connection.prepare(
        "SELECT id,updated_at FROM operations WHERE (?1 IS NULL OR updated_at<?1 OR (updated_at=?1 AND id>?2)) ORDER BY updated_at DESC,id LIMIT ?3"
    ))?;
    let ids = sql(
        "history_query",
        statement.query_map(
            params![
                cursor.map(|v| v.updated_at.get()),
                cursor.map(|v| v.operation_id.to_string()),
                limit + 1
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        ),
    )?;
    let mut rows = Vec::new();
    let mut more = false;
    for row in ids {
        let (raw_id, time) = sql("history_row", row)?;
        if rows.len() == limit as usize {
            more = true;
            break;
        }
        let id = OperationId::parse_str(&raw_id).map_err(|_| StorageError::CorruptDatabase)?;
        let context = context(connection, id)?;
        if context.entry.updated_at.get() != time {
            return Err(StorageError::CorruptDatabase);
        }
        rows.push(context.entry);
    }
    let next = if more {
        rows.last().map(|row| HistoryCursor {
            updated_at: row.updated_at,
            operation_id: row.operation_id,
        })
    } else {
        None
    };
    Ok(HistoryPage { rows, next })
}
pub(super) fn context(connection: &Connection, id: OperationId) -> Result<Context, StorageError> {
    let (header, effective) = operation(connection, id)?;
    let plan = read_plan(connection, header.plan_id(), header.plan_revision())?
        .ok_or(StorageError::CorruptDatabase)?;
    if plan.application_id() != header.application_id() {
        return Err(StorageError::CorruptDatabase);
    }
    let review_only: bool = sql(
        "history_preview_guard",
        connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM dry_run_reviews WHERE plan_id=?1)",
            [header.plan_id().to_string()],
            |r| r.get(0),
        ),
    )?;
    if review_only {
        return Err(StorageError::CorruptDatabase);
    }
    let wm = watermark(connection)?;
    let id_text = id.to_string();
    let (audit_events,high,starts,start_seq,legacy_phase_events): (u32,Option<i64>,u32,Option<i64>,u32)=sql("history_audit_counts",connection.query_row(
        "SELECT COUNT(*),MAX(a.sequence),COUNT(CASE WHEN a.event=1 THEN 1 END),MIN(CASE WHEN a.event=1 THEN a.sequence END),COUNT(CASE WHEN a.event=4 AND p.audit_sequence IS NULL AND a.sequence<=?2 THEN 1 END) FROM audit a LEFT JOIN audit_phase_transitions p ON p.audit_sequence=a.sequence WHERE a.operation_id=?1",
        params![&id_text,wm],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)),
    ))?;
    if starts > 1 {
        return Err(StorageError::CorruptDatabase);
    }
    let malformed:bool=sql("history_audit_payload_integrity",connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM audit a LEFT JOIN audit_phase_transitions p ON p.audit_sequence=a.sequence WHERE a.operation_id=?1 AND ((a.event=4 AND (a.step_index IS NOT NULL OR (a.sequence>?2 AND p.audit_sequence IS NULL))) OR (p.audit_sequence IS NOT NULL AND (a.event<>4 OR a.sequence<=?2))))",
        params![&id_text,wm],|r|r.get(0),
    ))?;
    if malformed {
        return Err(StorageError::CorruptDatabase);
    }
    let name: Option<String> = sql(
        "history_recorded_name",
        connection
            .query_row(
                "SELECT application_name FROM operation_history_context WHERE operation_id=?1",
                [&id_text],
                |r| r.get(0),
            )
            .optional(),
    )?;
    let new_operation = start_seq.is_some_and(|seq| seq > wm);
    if name.is_some() != new_operation {
        return Err(StorageError::CorruptDatabase);
    }
    if new_operation {
        let start = start_seq.ok_or(StorageError::CorruptDatabase)?;
        let (first,index,at):(i64,Option<u32>,i64)=sql("history_start_row",connection.query_row("SELECT (SELECT MIN(sequence) FROM audit WHERE operation_id=?1),step_index,recorded_at FROM audit WHERE operation_id=?1 AND sequence=?2 AND event=1",params![&id_text,start],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
        if start != first || index.is_some() || timestamp(at)? != header.created_at() {
            return Err(StorageError::CorruptDatabase);
        }
    }
    let application_name = if let Some(name) = name {
        if name.trim().is_empty() || name.len() > 16_384 || name.contains('\0') {
            return Err(StorageError::CorruptDatabase);
        }
        HistoryApplicationName::RecordedAtStart(name)
    } else {
        match read_application(connection, header.application_id())? {
            Some(application) => HistoryApplicationName::CurrentRegistration(application.name),
            None => HistoryApplicationName::Unavailable,
        }
    };
    let (recorded_steps,unresolved_steps):(u32,u32)=sql("history_step_counts",connection.query_row("SELECT COUNT(*),COUNT(CASE WHEN outcome IS NULL OR reconciliation=1 THEN 1 END) FROM steps WHERE operation_id=?1",[&id_text],|r|Ok((r.get(0)?,r.get(1)?))))?;
    if recorded_steps as usize > plan.steps().len() {
        return Err(StorageError::CorruptDatabase);
    }
    let stamp = HistoryReadStamp {
        updated_at: effective,
        audit_high_water: high.map(sequence).transpose()?,
    };
    let scope = match plan.scope() {
        ApplicationScope::Machine => HistoryScope::Machine,
        ApplicationScope::User(_) => HistoryScope::User,
        ApplicationScope::Provisioned => HistoryScope::Provisioned,
        ApplicationScope::Unknown => HistoryScope::Unknown,
    };
    let entry = HistoryEntry {
        operation_id: id,
        application_id: header.application_id(),
        application_name,
        plan_id: header.plan_id(),
        revision: header.plan_revision(),
        plan_mode: plan.mode(),
        scope,
        status: header.status(),
        failure: None,
        created_at: header.created_at(),
        updated_at: effective,
        unresolved_steps,
    };
    let mut result = Context {
        entry,
        plan,
        stamp,
        recorded_steps,
        audit_events,
        legacy_phase_events,
        watermark: wm,
        new_operation,
        header,
    };
    let latest = last_phase(connection, id, None)?;
    if let Some((seq, at, record)) = latest {
        if let Some(transition) = decode_phase(&result, seq, at, record)? {
            if transition.next != result.header.status()
                || transition.recorded_at != result.header.updated_at()
            {
                return Err(StorageError::CorruptDatabase);
            }
            verify_phase_chain(connection, &result, seq, transition)?;
            result.entry.failure = transition.failure;
        }
    } else if new_operation && result.header.status() != OperationStatus::Pending {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(result)
}
type PhaseRow = (i64, i64, Option<Vec<u8>>);
fn last_phase(
    connection: &Connection,
    id: OperationId,
    before: Option<i64>,
) -> Result<Option<PhaseRow>, StorageError> {
    sql("history_previous_phase",connection.query_row(
        "SELECT a.sequence,a.recorded_at,p.record FROM audit a LEFT JOIN audit_phase_transitions p ON p.audit_sequence=a.sequence WHERE a.operation_id=?1 AND a.event=4 AND (?2 IS NULL OR a.sequence<?2) ORDER BY a.sequence DESC LIMIT 1",
        params![id.to_string(),before],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)),
    ).optional())
}
fn decode_phase(
    context: &Context,
    seq: i64,
    at: i64,
    record: Option<Vec<u8>>,
) -> Result<Option<OperationPhaseTransition>, StorageError> {
    let at = timestamp(at)?;
    if seq <= 0 || at < context.entry.created_at || at > context.stamp.updated_at {
        return Err(StorageError::CorruptDatabase);
    }
    match record {
        None if seq <= context.watermark => Ok(None),
        Some(record) if seq > context.watermark => {
            let transition: OperationPhaseTransition = decode(&record)?;
            transition
                .validate()
                .map_err(|_| StorageError::CorruptDatabase)?;
            if transition.recorded_at != at {
                return Err(StorageError::CorruptDatabase);
            }
            Ok(Some(transition))
        }
        _ => Err(StorageError::CorruptDatabase),
    }
}
fn verify_phase_chain(
    connection: &Connection,
    context: &Context,
    seq: i64,
    transition: OperationPhaseTransition,
) -> Result<(), StorageError> {
    match last_phase(connection, context.entry.operation_id, Some(seq))? {
        Some((prior, prior_at, record)) => {
            if timestamp(prior_at)? > transition.recorded_at {
                return Err(StorageError::CorruptDatabase);
            }
            if decode_phase(context, prior, prior_at, record)?
                .is_some_and(|previous| previous.next != transition.previous)
            {
                return Err(StorageError::CorruptDatabase);
            }
        }
        None if context.new_operation && transition.previous != OperationStatus::Pending => {
            return Err(StorageError::CorruptDatabase);
        }
        None => {}
    }
    Ok(())
}
fn decode_step(
    connection: &Connection,
    context: &Context,
    index: u32,
    intent: Vec<u8>,
    outcome: Option<Vec<u8>>,
    reconciliation: u8,
) -> Result<HistoryStep, StorageError> {
    if reconciliation > 1 {
        return Err(StorageError::CorruptDatabase);
    }
    let plan_step = context
        .plan
        .steps()
        .get(index as usize)
        .ok_or(StorageError::CorruptDatabase)?;
    let intent: StepIntent = decode(&intent)?;
    intent
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    if plan_step.index != index
        || intent.key.operation_id != context.entry.operation_id
        || intent.key.step_index != index
        || intent.recorded_at < context.entry.created_at
        || intent.recorded_at > context.stamp.updated_at
    {
        return Err(StorageError::CorruptDatabase);
    }
    let outcome = outcome.map(|raw| decode::<StepOutcome>(&raw)).transpose()?;
    if let Some(outcome) = &outcome {
        outcome
            .validate_against(&intent)
            .map_err(|_| StorageError::CorruptDatabase)?;
        if outcome.recorded_at > context.stamp.updated_at
            || outcome.disposition.requires_reconciliation() != (reconciliation != 0)
        {
            return Err(StorageError::CorruptDatabase);
        }
    } else if context.new_operation && reconciliation == 0 {
        return Err(StorageError::CorruptDatabase);
    }
    verify_step_audit(
        connection,
        context,
        plan_step.action,
        &intent,
        outcome.as_ref(),
    )?;
    Ok(HistoryStep {
        action: plan_step.action,
        intent,
        requires_reconciliation: outcome.is_none() || reconciliation != 0,
        outcome,
    })
}
/// Revalidate actual step audit links, without inventing phase detail across
/// the migration boundary. New-operation rows must have their actual events.
fn verify_step_audit(
    connection: &Connection,
    context: &Context,
    action: PlanAction,
    intent: &StepIntent,
    outcome: Option<&StepOutcome>,
) -> Result<(), StorageError> {
    let mut statement=sql("history_step_audit_links",connection.prepare("SELECT sequence,event,recorded_at FROM audit WHERE operation_id=?1 AND step_index=?2 AND event IN (2,3) ORDER BY sequence LIMIT 3"))?;
    let rows = sql(
        "history_step_audit_query",
        statement.query_map(
            params![
                context.entry.operation_id.to_string(),
                intent.key.step_index
            ],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, u8>(1)?, r.get::<_, i64>(2)?)),
        ),
    )?;
    let (mut intent_seq, mut outcome_seq) = (None, None);
    for row in rows {
        let (seq, event, at) = sql("history_step_audit_row", row)?;
        let sequence = sequence(seq)?;
        let when = timestamp(at)?;
        if context.new_operation && seq <= context.watermark {
            return Err(StorageError::CorruptDatabase);
        }
        match event {
            2 if intent_seq.is_none() && when == intent.recorded_at => intent_seq = Some(sequence),
            3 if outcome_seq.is_none()
                && outcome.is_some_and(|value| value.recorded_at == when) =>
            {
                outcome_seq = Some(sequence)
            }
            3 if outcome_seq.is_none() && outcome.is_none() && seq <= context.watermark => {
                outcome_seq = Some(sequence)
            }
            _ => return Err(StorageError::CorruptDatabase),
        }
    }
    if context.new_operation && intent_seq.is_none()
        || context.new_operation && outcome.is_some() != outcome_seq.is_some()
        || intent_seq.is_some_and(|seq| seq.get() > context.watermark)
            && outcome.is_some()
            && outcome_seq.is_none()
        || matches!((intent_seq,outcome_seq),(Some(i),Some(o)) if i>=o)
    {
        return Err(StorageError::CorruptDatabase);
    }
    // A new event has an actual captured preceding phase unless the operation
    // crosses a historical gap. Never use a later header to guess that phase.
    for (sequence, failure) in [
        (intent_seq, None),
        (outcome_seq, outcome.and_then(|o| o.disposition.failure())),
    ] {
        let Some(seq) = sequence.filter(|seq| seq.get() > context.watermark) else {
            continue;
        };
        if failure
            .and_then(|f| f.code)
            .is_some_and(|code| !code.indicates_failure())
        {
            return Err(StorageError::CorruptDatabase);
        }
        let prior = last_phase(connection, context.entry.operation_id, Some(seq.get()))?;
        let known = match prior {
            Some((prior, at, payload)) => decode_phase(context, prior, at, payload)?,
            None => None,
        };
        if let Some(known) = known {
            if !phase_allows(known.next, action)
                || failure.is_some_and(|f| f.validate_for_stage(known.next).is_err())
            {
                return Err(StorageError::CorruptDatabase);
            }
        } else if context.new_operation {
            return Err(StorageError::CorruptDatabase);
        }
    }
    Ok(())
}
pub(super) fn steps(
    connection: &Connection,
    context: &Context,
    after: Option<u32>,
    limit: u32,
) -> Result<HistoryStepPage, StorageError> {
    let mut statement=sql("history_steps_prepare",connection.prepare("SELECT step_index,intent,outcome,reconciliation FROM steps WHERE operation_id=?1 AND step_index>?2 ORDER BY step_index LIMIT ?3"))?;
    let entries = sql(
        "history_steps_query",
        statement.query_map(
            params![
                context.entry.operation_id.to_string(),
                after.map_or(-1, i64::from),
                limit + 1
            ],
            |r| {
                Ok((
                    r.get::<_, u32>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, u8>(3)?,
                ))
            },
        ),
    )?;
    let mut rows = Vec::new();
    let mut more = false;
    for entry in entries {
        let (index, intent, outcome, reconciliation) = sql("history_step_row", entry)?;
        if rows.len() == limit as usize {
            more = true;
            break;
        }
        rows.push(decode_step(
            connection,
            context,
            index,
            intent,
            outcome,
            reconciliation,
        )?);
    }
    let next = if more {
        rows.last().map(|row| row.intent.key.step_index)
    } else {
        None
    };
    Ok(HistoryStepPage {
        rows,
        next,
        stamp: context.stamp,
    })
}
fn audit_step(
    connection: &Connection,
    context: &Context,
    index: u32,
) -> Result<HistoryStep, StorageError> {
    let row:Option<(Vec<u8>,Option<Vec<u8>>,u8)>=sql("history_audit_step",connection.query_row("SELECT intent,outcome,reconciliation FROM steps WHERE operation_id=?1 AND step_index=?2",params![context.entry.operation_id.to_string(),index],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional())?;
    let (intent, outcome, reconciliation) = row.ok_or(StorageError::CorruptDatabase)?;
    decode_step(connection, context, index, intent, outcome, reconciliation)
}
pub(super) fn audit(
    connection: &Connection,
    context: &Context,
    after: Option<AuditSequence>,
    limit: u32,
) -> Result<HistoryAuditPage, StorageError> {
    let mut previous_time = if let Some(cursor) = after {
        let value: Option<i64> = sql(
            "history_audit_cursor",
            connection
                .query_row(
                    "SELECT recorded_at FROM audit WHERE operation_id=?1 AND sequence=?2",
                    params![context.entry.operation_id.to_string(), cursor.get()],
                    |r| r.get(0),
                )
                .optional(),
        )?;
        Some(timestamp(
            value.ok_or(StorageError::InvalidRecord("history cursor"))?,
        )?)
    } else {
        None
    };
    let mut statement=sql("history_audit_prepare",connection.prepare("SELECT a.sequence,a.step_index,a.event,a.recorded_at,p.record FROM audit a LEFT JOIN audit_phase_transitions p ON p.audit_sequence=a.sequence WHERE a.operation_id=?1 AND a.sequence>?2 ORDER BY a.sequence LIMIT ?3"))?;
    let entries = sql(
        "history_audit_query",
        statement.query_map(
            params![
                context.entry.operation_id.to_string(),
                after.map_or(0, AuditSequence::get),
                limit + 1
            ],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<u32>>(1)?,
                    r.get::<_, u8>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                ))
            },
        ),
    )?;
    let mut rows = Vec::new();
    let mut more = false;
    for row in entries {
        let (seq, index, event, at, phase) = sql("history_audit_row", row)?;
        if rows.len() == limit as usize {
            more = true;
            break;
        }
        let when = timestamp(at)?;
        if when < context.entry.created_at
            || when > context.stamp.updated_at
            || previous_time.is_some_and(|prior| prior > when)
        {
            return Err(StorageError::CorruptDatabase);
        }
        previous_time = Some(when);
        let event = match (event, index) {
            (1, None) if phase.is_none() && when == context.entry.created_at => {
                OperationAuditEvent::OperationStarted
            }
            (2, Some(index)) if phase.is_none() => OperationAuditEvent::StepIntentRecorded(
                audit_step(connection, context, index)?.intent,
            ),
            (3, Some(index)) if phase.is_none() => {
                match audit_step(connection, context, index)?.outcome {
                    Some(outcome) => OperationAuditEvent::StepOutcomeRecorded(outcome),
                    None if seq <= context.watermark => {
                        OperationAuditEvent::LegacyStepOutcomeMissing { step_index: index }
                    }
                    None => return Err(StorageError::CorruptDatabase),
                }
            }
            (4, None) => match decode_phase(context, seq, at, phase)? {
                Some(transition) => {
                    verify_phase_chain(connection, context, seq, transition)?;
                    OperationAuditEvent::PhaseTransition(transition)
                }
                None => OperationAuditEvent::LegacyPhaseTransition,
            },
            _ => return Err(StorageError::CorruptDatabase),
        };
        rows.push(
            OperationAuditEntry::new(sequence(seq)?, context.entry.operation_id, when, event)
                .map_err(|_| StorageError::CorruptDatabase)?,
        );
    }
    let next = if more {
        rows.last().map(|row| row.sequence)
    } else {
        None
    };
    Ok(HistoryAuditPage {
        rows,
        next,
        stamp: context.stamp,
    })
}
