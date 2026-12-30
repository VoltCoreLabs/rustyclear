//! Durable quarantine catalogue and read-only recovery analysis. No source or
//! payload mutation, replay, purge, adoption or action authority in v16.
use crate::{
    Store,
    application::read_plan,
    codec::{decode, encode},
    error::{StorageError, sql},
    history::HistoryApplicationName,
    journal::operation,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use rustyclear_domain::{
    ApplicationId, ApplicationScope, MAX_QUARANTINE_ITEMS, MAX_QUARANTINE_PAYLOAD_BYTES,
    OperationHeader, OperationId, OperationPhaseTransition, OperationStatus, Plan, PlanAction,
    PlanId, PlanMode, PlanRevision, PlanTarget, QuarantineEvent, QuarantineEventKind,
    QuarantineFileLifecycle, QuarantineId, QuarantineManifest, QuarantinePayloadReceipt,
    QuarantineQuota, QuarantineRecord, QuarantineRegistryLifecycle, QuarantineRetention,
    QuarantineSettings, QuarantineSourceDisposition, QuarantineStatus, RestoreResult, StepIntent,
    StepKey, StepOutcome, TimestampMs, UserSid,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) mod copy_attempt;
mod file_lifecycle;
mod recovery_worklist;
mod registry_lifecycle;
pub use recovery_worklist::*;

const PAGE_MAX: u32 = 100;
const MAX_MANIFEST_RECORD: usize = 524_288;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineCursor {
    pub created_at: TimestampMs,
    pub id: QuarantineId,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineExpiryStatus {
    NotScheduled,
    NotDue,
    Due,
    BlockedUnresolved,
    UnknownClock,
}
pub struct QuarantineListEntry {
    pub record: QuarantineRecord,
    pub application_name: HistoryApplicationName,
    pub expires_at: Option<TimestampMs>,
    pub expiry: QuarantineExpiryStatus,
    pub journal_unresolved: bool,
    pub restore_unresolved: bool,
    pub copy_disposition: Option<rustyclear_domain::QuarantineCopyDisposition>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineAccounting {
    pub items: u32,
    pub pending: u32,
    pub verified: u32,
    pub needs_reconciliation: u32,
    pub reserved_bytes: u64,
    pub recorded_backup_bytes: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineGap {
    pub step: StepKey,
    pub plan_id: PlanId,
    pub plan_revision: PlanRevision,
    pub application_id: ApplicationId,
    pub recorded_at: TimestampMs,
    pub legacy: bool,
}
pub struct QuarantineGapSummary {
    pub rows: Vec<QuarantineGap>,
    pub examined: u32,
    pub truncated: bool,
}
pub struct QuarantineCatalogPage {
    pub settings: QuarantineSettings,
    pub accounting: QuarantineAccounting,
    pub rows: Vec<QuarantineListEntry>,
    pub next: Option<QuarantineCursor>,
    pub gaps: QuarantineGapSummary,
}
pub struct QuarantineDetail {
    pub entry: QuarantineListEntry,
    pub events: Vec<QuarantineEvent>,
    pub file_lifecycle: Option<QuarantineFileLifecycle>,
    pub registry_lifecycle: Option<QuarantineRegistryLifecycle>,
    pub copy_attempt: Option<rustyclear_domain::QuarantineCopyAttemptRecord>,
}
/// Private-construction inspection packet from the exact selected record;
/// native code must independently compare the actual current owner before
/// any vault/payload access. Not a permission to inspect the original.
#[derive(Clone, PartialEq, Eq)]
pub struct QuarantineInspectionMaterial {
    id: QuarantineId,
    revision: u32,
    owner: UserSid,
    receipt: QuarantinePayloadReceipt,
}
impl QuarantineInspectionMaterial {
    pub fn receipt(&self) -> &QuarantinePayloadReceipt {
        &self.receipt
    }
    pub fn owner(&self) -> &UserSid {
        &self.owner
    }
    pub fn matches_record(&self, record: &QuarantineRecord) -> bool {
        self.id == record.manifest.id
            && self.revision == record.revision
            && matches!(&record.manifest.scope, ApplicationScope::User(owner) if owner == &self.owner)
            && record.receipt.as_ref() == Some(&self.receipt)
    }
}
fn cancelled(cancel: &AtomicBool) -> Result<(), StorageError> {
    if cancel.load(Ordering::Acquire) {
        return Err(StorageError::QuarantineCancelled);
    }
    Ok(())
}
fn wall_now() -> Option<TimestampMs> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_millis()).ok())
        .and_then(|value| TimestampMs::new(value).ok())
}
fn timestamp(value: i64) -> Result<TimestampMs, StorageError> {
    TimestampMs::new(value).map_err(|_| StorageError::CorruptDatabase)
}
fn retention_code(value: QuarantineRetention) -> u8 {
    match value {
        QuarantineRetention::Days7 => 1,
        QuarantineRetention::Days14 => 2,
        QuarantineRetention::Days30 => 3,
        QuarantineRetention::Days90 => 4,
        QuarantineRetention::Forever => 5,
    }
}
fn quota_code(value: QuarantineQuota) -> u8 {
    match value {
        QuarantineQuota::MiB512 => 1,
        QuarantineQuota::GiB1 => 2,
        QuarantineQuota::GiB2 => 3,
        QuarantineQuota::GiB5 => 4,
        QuarantineQuota::GiB10 => 5,
    }
}
fn read_settings(connection: &Connection) -> Result<(QuarantineSettings, i64), StorageError> {
    let (revision,retention,quota,watermark):(u32,u8,u8,i64)=sql("quarantine_settings",connection.query_row("SELECT revision,retention,quota,legacy_audit_through FROM quarantine_preferences WHERE singleton=1",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))))?;
    let retention = match retention {
        1 => QuarantineRetention::Days7,
        2 => QuarantineRetention::Days14,
        3 => QuarantineRetention::Days30,
        4 => QuarantineRetention::Days90,
        5 => QuarantineRetention::Forever,
        _ => return Err(StorageError::CorruptDatabase),
    };
    let quota = match quota {
        1 => QuarantineQuota::MiB512,
        2 => QuarantineQuota::GiB1,
        3 => QuarantineQuota::GiB2,
        4 => QuarantineQuota::GiB5,
        5 => QuarantineQuota::GiB10,
        _ => return Err(StorageError::CorruptDatabase),
    };
    let high: i64 = sql(
        "quarantine_audit_high",
        connection.query_row("SELECT COALESCE(MAX(sequence),0) FROM audit", [], |row| {
            row.get(0)
        }),
    )?;
    if revision == 0 || watermark < 0 || watermark > high {
        return Err(StorageError::CorruptDatabase);
    }
    Ok((
        QuarantineSettings {
            revision,
            retention,
            quota,
        },
        watermark,
    ))
}
fn parse_id(raw: &str) -> Result<QuarantineId, StorageError> {
    let id = QuarantineId::parse_str(raw).map_err(|_| StorageError::CorruptDatabase)?;
    if id.to_string() != raw {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(id)
}
fn backup_context(
    connection: &Connection,
    key: StepKey,
) -> Result<(OperationHeader, Plan, TimestampMs), StorageError> {
    key.validate().map_err(|_| StorageError::CorruptDatabase)?;
    let (op, effective) = operation(connection, key.operation_id)?;
    let plan = read_plan(connection, op.plan_id(), op.plan_revision())?
        .ok_or(StorageError::CorruptDatabase)?;
    let preview: bool = sql(
        "quarantine_preview_guard",
        connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM dry_run_reviews WHERE plan_id=?1)",
            [op.plan_id().to_string()],
            |row| row.get(0),
        ),
    )?;
    if preview || plan.mode() == PlanMode::DryRun || plan.application_id() != op.application_id() {
        return Err(StorageError::CorruptDatabase);
    }
    Ok((op, plan, effective))
}
struct BoundIntent {
    op: OperationHeader,
    plan: Plan,
    intent: StepIntent,
    actual_outcome: Option<StepOutcome>,
    reconciliation: bool,
    audit: Option<i64>,
}
fn bound_intent(connection: &Connection, key: StepKey) -> Result<BoundIntent, StorageError> {
    let (op, plan, effective) = backup_context(connection, key)?;
    let (raw,outcome,reconcile):(Vec<u8>,Option<Vec<u8>>,u8)=sql("quarantine_intent",connection.query_row("SELECT intent,outcome,reconciliation FROM steps WHERE operation_id=?1 AND step_index=?2",params![key.operation_id.to_string(),key.step_index],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
    let intent: StepIntent = decode(&raw)?;
    intent
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    let (count,min,max):(u32,Option<i64>,Option<i64>)=sql("quarantine_intent_audit",connection.query_row("SELECT COUNT(*),MIN(sequence),MAX(recorded_at) FROM audit WHERE operation_id=?1 AND step_index=?2 AND event=2",params![key.operation_id.to_string(),key.step_index],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
    let newer_context: bool = sql(
        "quarantine_operation_snapshot",
        connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM operation_history_context WHERE operation_id=?1)",
            [key.operation_id.to_string()],
            |row| row.get(0),
        ),
    )?;
    if intent.key != key
        || intent.recorded_at < op.created_at()
        || intent.recorded_at >= plan.expires_at()
        || intent.recorded_at > effective
        || reconcile > 1
        || count > 1
        || (count == 0 && newer_context)
        || (count == 1 && (min.is_none_or(|seq| seq <= 0) || max != Some(intent.recorded_at.get())))
    {
        return Err(StorageError::CorruptDatabase);
    }
    let actual_outcome: Option<StepOutcome> = outcome.as_deref().map(decode).transpose()?;
    if let Some(outcome) = &actual_outcome {
        outcome
            .validate_against(&intent)
            .map_err(|_| StorageError::CorruptDatabase)?;
        if outcome.recorded_at > effective
            || outcome.disposition.requires_reconciliation() != (reconcile == 1)
        {
            return Err(StorageError::CorruptDatabase);
        }
    } else if reconcile != 1 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(BoundIntent {
        op,
        plan,
        intent,
        actual_outcome,
        reconciliation: reconcile == 1,
        audit: min,
    })
}
fn backing_phase(
    connection: &Connection,
    operation: OperationId,
    before: i64,
    at: TimestampMs,
    watermark: i64,
) -> Result<(), StorageError> {
    type PhaseRow = (i64, Option<u32>, i64, Option<Vec<u8>>);
    let raw:Option<PhaseRow>=sql("quarantine_backing_phase",connection.query_row("SELECT a.sequence,a.step_index,a.recorded_at,p.record FROM audit a LEFT JOIN audit_phase_transitions p ON p.audit_sequence=a.sequence WHERE a.operation_id=?1 AND a.event=4 AND a.sequence<?2 ORDER BY a.sequence DESC LIMIT 1",params![operation.to_string(),before],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).optional())?;
    let (seq, step, recorded, raw) = raw.ok_or(StorageError::CorruptDatabase)?;
    let raw = raw.ok_or(StorageError::CorruptDatabase)?;
    let phase: OperationPhaseTransition = decode(&raw)?;
    phase
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    if seq <= watermark
        || step.is_some()
        || phase.recorded_at.get() != recorded
        || phase.recorded_at > at
        || phase.next != OperationStatus::BackingUp
        || encode(&phase)? != raw
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
fn manifest_binding(
    connection: &Connection,
    manifest: &QuarantineManifest,
    watermark: i64,
) -> Result<BoundIntent, StorageError> {
    manifest
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    let bound = bound_intent(connection, manifest.step)?;
    let step = bound
        .plan
        .steps()
        .get(manifest.step.step_index as usize)
        .ok_or(StorageError::CorruptDatabase)?;
    if bound.audit.is_none_or(|seq| seq <= watermark)
        || step.index != manifest.step.step_index
        || step.action != PlanAction::BackUp
        || !matches!(&step.target,PlanTarget::Object(object) if object==&manifest.original)
        || bound.op.plan_id() != manifest.plan_id
        || bound.op.plan_revision() != manifest.plan_revision
        || bound.op.application_id() != manifest.application_id
        || bound.plan.scope() != &manifest.scope
        || manifest.intent_at != bound.intent.recorded_at
        || manifest.created_at >= bound.plan.expires_at()
        || bound
            .actual_outcome
            .as_ref()
            .is_some_and(|outcome| outcome.recorded_at < manifest.created_at)
    {
        return Err(StorageError::CorruptDatabase);
    }
    validate_post_v16_backup_journal(connection, &bound, watermark)?;
    Ok(bound)
}
/// Actual post-v16 BackUp phase/audit binding, shared by manifests and
/// recovery rows with no manifest. Legacy rows never infer a phase.
fn validate_post_v16_backup_journal(
    connection: &Connection,
    bound: &BoundIntent,
    watermark: i64,
) -> Result<(), StorageError> {
    let intent_seq = bound.audit.ok_or(StorageError::CorruptDatabase)?;
    backing_phase(
        connection,
        bound.intent.key.operation_id,
        intent_seq,
        bound.intent.recorded_at,
        watermark,
    )?;
    let (count,seq,at):(u32,Option<i64>,Option<i64>)=sql("quarantine_outcome_audit",connection.query_row("SELECT COUNT(*),MIN(sequence),MAX(recorded_at) FROM audit WHERE operation_id=?1 AND step_index=?2 AND event=3",params![bound.intent.key.operation_id.to_string(),bound.intent.key.step_index],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
    if let Some(outcome) = &bound.actual_outcome {
        let seq = seq.ok_or(StorageError::CorruptDatabase)?;
        if count != 1 || seq <= intent_seq || at != Some(outcome.recorded_at.get()) {
            return Err(StorageError::CorruptDatabase);
        }
        backing_phase(
            connection,
            bound.intent.key.operation_id,
            seq,
            outcome.recorded_at,
            watermark,
        )?;
        if let Some(failure) = outcome.disposition.failure() {
            failure
                .validate_for_stage(OperationStatus::BackingUp)
                .map_err(|_| StorageError::CorruptDatabase)?;
        }
    } else if count != 0 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
type ManifestRow = (String, String, String, u32, String, u32, i64, i64, Vec<u8>);
fn read_manifest(
    connection: &Connection,
    id: QuarantineId,
) -> Result<QuarantineManifest, StorageError> {
    let row:Option<ManifestRow>=sql("quarantine_manifest",connection.query_row("SELECT id,backup_ref,operation_id,step_index,plan_id,plan_revision,created_at,expected_bytes,record FROM quarantine_manifests WHERE id=?1",[id.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).optional())?;
    let (item, backup, operation, step, plan, revision, created, bytes, raw) =
        row.ok_or(StorageError::NotFound("quarantine item"))?;
    let bytes = u64::try_from(bytes).map_err(|_| StorageError::CorruptDatabase)?;
    if raw.len() > MAX_MANIFEST_RECORD {
        return Err(StorageError::CorruptDatabase);
    }
    let manifest: QuarantineManifest = decode(&raw)?;
    if manifest.id != id
        || manifest.id.to_string() != item
        || manifest.backup_ref.to_string() != backup
        || manifest.step.operation_id.to_string() != operation
        || manifest.step.step_index != step
        || manifest.plan_id.to_string() != plan
        || manifest.plan_revision.get() != revision
        || manifest.created_at.get() != created
        || manifest.expected_bytes != bytes
        || encode(&manifest)? != raw
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(manifest)
}
fn events(connection: &Connection, id: QuarantineId) -> Result<Vec<QuarantineEvent>, StorageError> {
    let mut stmt=sql("quarantine_events",connection.prepare("SELECT revision,at,kind FROM quarantine_events WHERE item_id=?1 ORDER BY revision LIMIT 4"))?;
    let rows = sql(
        "quarantine_event_rows",
        stmt.query_map([id.to_string()], |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, u8>(2)?,
            ))
        }),
    )?;
    let mut result = Vec::new();
    for row in rows {
        let (rev, at, code) = sql("quarantine_event_row", row)?;
        if result.len() >= 3 || rev as usize != result.len() + 1 {
            return Err(StorageError::CorruptDatabase);
        }
        let kind = match code {
            1 => QuarantineEventKind::IntentRecorded,
            2 => QuarantineEventKind::ReceiptRecorded,
            3 => QuarantineEventKind::NeedsReconciliation,
            _ => return Err(StorageError::CorruptDatabase),
        };
        let at = timestamp(at)?;
        if result
            .last()
            .is_some_and(|prior: &QuarantineEvent| prior.at > at)
        {
            return Err(StorageError::CorruptDatabase);
        }
        result.push(QuarantineEvent {
            revision: rev,
            at,
            kind,
        });
    }
    Ok(result)
}
fn read_record(
    connection: &Connection,
    id: QuarantineId,
    watermark: i64,
) -> Result<(QuarantineRecord, Vec<QuarantineEvent>, bool), StorageError> {
    let manifest = read_manifest(connection, id)?;
    let bound = manifest_binding(connection, &manifest, watermark)?;
    let receipt: Option<(i64, Vec<u8>)> = sql(
        "quarantine_receipt",
        connection
            .query_row(
                "SELECT stored_bytes,record FROM quarantine_receipts WHERE item_id=?1",
                [id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional(),
    )?;
    let receipt = receipt
        .map(|(bytes, raw)| {
            let bytes = u64::try_from(bytes).map_err(|_| StorageError::CorruptDatabase)?;
            let receipt: QuarantinePayloadReceipt = decode(&raw)?;
            if receipt.bytes != bytes || encode(&receipt)? != raw {
                return Err(StorageError::CorruptDatabase);
            }
            Ok(receipt)
        })
        .transpose()?;
    let events = events(connection, id)?;
    let Some(initial) = events.first() else {
        return Err(StorageError::CorruptDatabase);
    };
    if initial.kind != QuarantineEventKind::IntentRecorded || initial.at != manifest.created_at {
        return Err(StorageError::CorruptDatabase);
    }
    let second = events.get(1);
    let last = events.last().ok_or(StorageError::CorruptDatabase)?;
    if let Some(receipt) = &receipt {
        if second.is_none_or(|event| {
            event.kind != QuarantineEventKind::ReceiptRecorded || event.at != receipt.verified_at
        }) || bound
            .actual_outcome
            .as_ref()
            .is_some_and(|outcome| outcome.recorded_at < receipt.verified_at)
        {
            return Err(StorageError::CorruptDatabase);
        }
    } else if second.is_some_and(|event| event.kind != QuarantineEventKind::NeedsReconciliation) {
        return Err(StorageError::CorruptDatabase);
    }
    if events.len() == 3 && last.kind != QuarantineEventKind::NeedsReconciliation {
        return Err(StorageError::CorruptDatabase);
    }
    let status = match last.kind {
        QuarantineEventKind::IntentRecorded => QuarantineStatus::PendingVerification,
        QuarantineEventKind::ReceiptRecorded => QuarantineStatus::Verified,
        QuarantineEventKind::NeedsReconciliation => QuarantineStatus::NeedsReconciliation,
    };
    if status == QuarantineStatus::NeedsReconciliation
        && bound.actual_outcome.as_ref().is_none_or(|outcome| {
            !outcome.disposition.requires_reconciliation() || outcome.recorded_at > last.at
        })
    {
        return Err(StorageError::CorruptDatabase);
    }
    let record = QuarantineRecord {
        manifest,
        revision: last.revision,
        status,
        receipt,
        source: if status == QuarantineStatus::NeedsReconciliation {
            QuarantineSourceDisposition::Unknown
        } else {
            QuarantineSourceDisposition::NotAttempted
        },
        restore_result: RestoreResult::NotAttempted,
        updated_at: last.at,
    };
    record
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    Ok((record, events, bound.reconciliation))
}
fn list_entry(
    connection: &Connection,
    record: QuarantineRecord,
    now: Option<TimestampMs>,
    journal_unresolved: bool,
    file_lifecycle: Option<&QuarantineFileLifecycle>,
    registry_lifecycle: Option<&QuarantineRegistryLifecycle>,
) -> Result<QuarantineListEntry, StorageError> {
    if file_lifecycle.is_some() && registry_lifecycle.is_some() {
        return Err(StorageError::CorruptDatabase);
    }
    let restore_unresolved = file_lifecycle
        .is_some_and(QuarantineFileLifecycle::restore_unresolved)
        || registry_lifecycle.is_some_and(QuarantineRegistryLifecycle::restore_unresolved);
    let latest_recorded = file_lifecycle.map_or(record.updated_at, |life| {
        record.updated_at.max(life.latest_recorded_at())
    });
    let latest_recorded = registry_lifecycle.map_or(latest_recorded, |life| {
        latest_recorded.max(life.latest_recorded_at())
    });
    let name: String = sql(
        "quarantine_recorded_name",
        connection.query_row(
            "SELECT application_name FROM operation_history_context WHERE operation_id=?1",
            [record.manifest.step.operation_id.to_string()],
            |row| row.get(0),
        ),
    )?;
    if name.trim().is_empty() || name.len() > 16384 || name.contains('\0') {
        return Err(StorageError::CorruptDatabase);
    }
    let expires_at = record
        .expires_at()
        .map_err(|_| StorageError::CorruptDatabase)?;
    let expiry = if record.status != QuarantineStatus::Verified
        || journal_unresolved
        || restore_unresolved
    {
        QuarantineExpiryStatus::BlockedUnresolved
    } else if let Some(expires) = expires_at {
        match now {
            Some(now) if now >= latest_recorded => {
                if now >= expires {
                    QuarantineExpiryStatus::Due
                } else {
                    QuarantineExpiryStatus::NotDue
                }
            }
            _ => QuarantineExpiryStatus::UnknownClock,
        }
    } else {
        QuarantineExpiryStatus::NotScheduled
    };
    let copy_disposition = copy_attempt::copy_list_disposition(connection, &record.manifest)?;
    Ok(QuarantineListEntry {
        copy_disposition,
        record,
        application_name: HistoryApplicationName::RecordedAtStart(name),
        expires_at,
        expiry,
        journal_unresolved,
        restore_unresolved,
    })
}
fn accounting(connection: &Connection) -> Result<QuarantineAccounting, StorageError> {
    let total: u32 = sql(
        "quarantine_item_count",
        connection.query_row("SELECT COUNT(*) FROM quarantine_manifests", [], |row| {
            row.get(0)
        }),
    )?;
    if total > MAX_QUARANTINE_ITEMS {
        return Err(StorageError::CorruptDatabase);
    }
    type Totals = (u32, u32, u32, u32, i64, i64, u32);
    let (items,pending,verified,needs_reconciliation,reserved_bytes,recorded_backup_bytes,invalid):Totals=sql("quarantine_accounting",connection.query_row(
        "SELECT COUNT(*),COALESCE(SUM(e.kind=1),0),COALESCE(SUM(e.kind=2),0),COALESCE(SUM(e.kind=3),0),COALESCE(SUM(m.expected_bytes),0),COALESCE(SUM(r.stored_bytes),0),COALESCE(SUM(CASE WHEN (r.stored_bytes IS NOT NULL AND r.stored_bytes<>m.expected_bytes) OR (e.kind=1 AND (e.revision<>1 OR r.item_id IS NOT NULL)) OR (e.kind=2 AND (e.revision<>2 OR r.item_id IS NULL)) OR (e.kind=3 AND e.revision<>2+(r.item_id IS NOT NULL)) THEN 1 ELSE 0 END),0) FROM quarantine_manifests m JOIN quarantine_events e ON e.item_id=m.id AND e.revision=(SELECT MAX(l.revision) FROM quarantine_events l WHERE l.item_id=m.id) LEFT JOIN quarantine_receipts r ON r.item_id=m.id",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))))?;
    let reserved_bytes =
        u64::try_from(reserved_bytes).map_err(|_| StorageError::CorruptDatabase)?;
    let recorded_backup_bytes =
        u64::try_from(recorded_backup_bytes).map_err(|_| StorageError::CorruptDatabase)?;
    if items != total
        || pending + verified + needs_reconciliation != items
        || invalid != 0
        || recorded_backup_bytes > reserved_bytes
        || reserved_bytes > u64::from(total) * MAX_QUARANTINE_PAYLOAD_BYTES
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(QuarantineAccounting {
        items,
        pending,
        verified,
        needs_reconciliation,
        reserved_bytes,
        recorded_backup_bytes,
    })
}
fn gaps(connection: &Connection, watermark: i64) -> Result<QuarantineGapSummary, StorageError> {
    let mut stmt=sql("quarantine_gap_page",connection.prepare("SELECT s.operation_id,s.step_index,s.intent FROM steps s LEFT JOIN quarantine_manifests m ON m.operation_id=s.operation_id AND m.step_index=s.step_index WHERE m.id IS NULL AND (s.outcome IS NULL OR s.reconciliation=1) ORDER BY s.operation_id,s.step_index LIMIT 101"))?;
    let rows = sql(
        "quarantine_gap_rows",
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        }),
    )?;
    let mut result = Vec::new();
    let mut examined = 0;
    let mut truncated = false;
    for row in rows {
        if examined >= PAGE_MAX {
            truncated = true;
            break;
        }
        examined += 1;
        let (op, index, raw) = sql("quarantine_gap_row", row)?;
        let intent: StepIntent = decode(&raw)?;
        intent
            .validate()
            .map_err(|_| StorageError::CorruptDatabase)?;
        if intent.key.operation_id.to_string() != op || intent.key.step_index != index {
            return Err(StorageError::CorruptDatabase);
        }
        // Old review-only diagnostic steps may be unresolved but cannot be
        // BackUp targets. Inspect their immutable action before binding.
        let (header, _) = operation(connection, intent.key.operation_id)?;
        let plan = read_plan(connection, header.plan_id(), header.plan_revision())?
            .ok_or(StorageError::CorruptDatabase)?;
        let step = plan
            .steps()
            .get(index as usize)
            .ok_or(StorageError::CorruptDatabase)?;
        if step.action != PlanAction::BackUp {
            continue;
        }
        let bound = bound_intent(connection, intent.key)?;
        if !bound.reconciliation {
            return Err(StorageError::CorruptDatabase);
        }
        result.push(QuarantineGap {
            step: intent.key,
            plan_id: bound.op.plan_id(),
            plan_revision: bound.op.plan_revision(),
            application_id: bound.op.application_id(),
            recorded_at: intent.recorded_at,
            legacy: bound.audit.is_none_or(|seq| seq <= watermark),
        });
    }
    Ok(QuarantineGapSummary {
        rows: result,
        examined,
        truncated,
    })
}
impl Store {
    pub fn quarantine_settings(&self) -> Result<QuarantineSettings, StorageError> {
        Ok(read_settings(&self.connection)?.0)
    }
    pub fn save_quarantine_settings(
        &mut self,
        expected_revision: u32,
        retention: QuarantineRetention,
        quota: QuarantineQuota,
        cancel: &AtomicBool,
    ) -> Result<QuarantineSettings, StorageError> {
        cancelled(cancel)?;
        let txn = sql(
            "quarantine_settings_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let (old, _) = read_settings(&txn)?;
        if old.revision != expected_revision {
            return Err(StorageError::Conflict("quarantine settings revision"));
        }
        let revision = old
            .revision
            .checked_add(1)
            .ok_or(StorageError::Limit("quarantine settings revision"))?;
        let count=sql("quarantine_settings_save",txn.execute("UPDATE quarantine_preferences SET revision=?1,retention=?2,quota=?3 WHERE singleton=1 AND revision=?4",params![revision,retention_code(retention),quota_code(quota),expected_revision]))?;
        if count != 1 {
            return Err(StorageError::Conflict("quarantine settings revision"));
        }
        cancelled(cancel)?;
        sql("quarantine_settings_commit", txn.commit())?;
        Ok(QuarantineSettings {
            revision,
            retention,
            quota,
        })
    }
    pub fn quarantine_catalogue(
        &self,
        after: Option<QuarantineCursor>,
        limit: u32,
    ) -> Result<QuarantineCatalogPage, StorageError> {
        if limit == 0 || limit > PAGE_MAX {
            return Err(StorageError::Limit("quarantine page"));
        }
        let txn = sql(
            "quarantine_catalogue_begin",
            self.connection.unchecked_transaction(),
        )?;
        let (settings, watermark) = read_settings(&txn)?;
        let accounting = accounting(&txn)?;
        let now = wall_now();
        let mut ids = Vec::new();
        {
            let (time, id) = after.map_or((None, None), |cursor| {
                (Some(cursor.created_at.get()), Some(cursor.id.to_string()))
            });
            let mut stmt=sql("quarantine_page",txn.prepare("SELECT id FROM quarantine_manifests WHERE (?1 IS NULL OR created_at<?1 OR (created_at=?1 AND id>?2)) ORDER BY created_at DESC,id LIMIT ?3"))?;
            let rows = sql(
                "quarantine_page_rows",
                stmt.query_map(params![time, id, limit + 1], |row| row.get::<_, String>(0)),
            )?;
            for row in rows {
                ids.push(parse_id(&sql("quarantine_page_id", row)?)?)
            }
        }
        let more = ids.len() > limit as usize;
        ids.truncate(limit as usize);
        let mut rows = Vec::new();
        for id in ids {
            let (record, _, unresolved) = read_record(&txn, id, watermark)?;
            let file_lifecycle = file_lifecycle::read(&txn, &record, watermark)?;
            let registry_lifecycle = registry_lifecycle::read(&txn, &record, watermark)?;
            rows.push(list_entry(
                &txn,
                record,
                now,
                unresolved,
                file_lifecycle.as_ref(),
                registry_lifecycle.as_ref(),
            )?);
        }
        let next = if more {
            rows.last().map(|row| QuarantineCursor {
                created_at: row.record.manifest.created_at,
                id: row.record.manifest.id,
            })
        } else {
            None
        };
        let gaps = gaps(&txn, watermark)?;
        sql("quarantine_catalogue_end", txn.commit())?;
        Ok(QuarantineCatalogPage {
            settings,
            accounting,
            rows,
            next,
            gaps,
        })
    }
    pub fn quarantine_detail(&self, id: QuarantineId) -> Result<QuarantineDetail, StorageError> {
        let txn = sql(
            "quarantine_detail_begin",
            self.connection.unchecked_transaction(),
        )?;
        let (_, watermark) = read_settings(&txn)?;
        let (record, events, unresolved) = read_record(&txn, id, watermark)?;
        let file_lifecycle = file_lifecycle::read(&txn, &record, watermark)?;
        let registry_lifecycle = registry_lifecycle::read(&txn, &record, watermark)?;
        let entry = list_entry(
            &txn,
            record,
            wall_now(),
            unresolved,
            file_lifecycle.as_ref(),
            registry_lifecycle.as_ref(),
        )?;
        let copy_attempt =
            copy_attempt::read_copy_attempt(&txn, entry.record.manifest.step.operation_id)?;
        if copy_attempt
            .as_ref()
            .is_some_and(|r| r.origin.manifest_id != entry.record.manifest.id)
        {
            return Err(StorageError::CorruptDatabase);
        }
        sql("quarantine_detail_end", txn.commit())?;
        Ok(QuarantineDetail {
            copy_attempt,
            entry,
            events,
            file_lifecycle,
            registry_lifecycle,
        })
    }
    /// A native read-only check can receive only the actually stored receipt
    /// for the selected unchanged entry, not a UI-reconstructed path/digest.
    pub fn quarantine_inspection_receipt(
        &self,
        id: QuarantineId,
        expected_revision: u32,
    ) -> Result<Option<QuarantineInspectionMaterial>, StorageError> {
        let txn = sql(
            "quarantine_inspection_begin",
            self.connection.unchecked_transaction(),
        )?;
        let (_, watermark) = read_settings(&txn)?;
        let (record, _, _) = read_record(&txn, id, watermark)?;
        if record.revision != expected_revision {
            return Err(StorageError::Conflict("quarantine item revision"));
        }
        let copy_attempt =
            copy_attempt::read_copy_attempt(&txn, record.manifest.step.operation_id)?;
        if copy_attempt
            .as_ref()
            .is_some_and(|attempt| attempt.origin.manifest_id != record.manifest.id)
        {
            return Err(StorageError::CorruptDatabase);
        }
        let ApplicationScope::User(owner) = record.manifest.scope else {
            return Err(StorageError::CorruptDatabase);
        };
        let material = record.receipt.map(|receipt| QuarantineInspectionMaterial {
            id,
            revision: expected_revision,
            owner,
            receipt,
        });
        sql("quarantine_inspection_end", txn.commit())?;
        Ok(material)
    }
}
#[cfg(test)]
mod fixture;
