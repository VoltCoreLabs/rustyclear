//! Private synthetic durable state fixture writers. Never compiled into a
//! production binary and never opens a source or vault file. The actual
//! native effect/receipt adapter is a separately qualified future slice.
use super::*;
use rustyclear_domain::{ObjectLocation, QuarantinePayloadKind};
use uuid::Uuid;

fn current_backup(
    connection: &Connection,
    key: StepKey,
    at: TimestampMs,
    watermark: i64,
) -> Result<BoundIntent, StorageError> {
    let bound = bound_intent(connection, key)?;
    let (_, effective) = operation(connection, key.operation_id)?;
    if bound.audit.is_none_or(|seq| seq <= watermark)
        || bound.op.status() != OperationStatus::BackingUp
        || !bound.reconciliation
        || bound.actual_outcome.is_some()
        || at < effective
        || at >= bound.plan.expires_at()
    {
        return Err(StorageError::Conflict("quarantine fixture backup intent"));
    }
    Ok(bound)
}
fn append(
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
        "fixture_quarantine_event",
        connection.execute(
            "INSERT INTO quarantine_events(item_id,revision,at,kind) VALUES(?1,?2,?3,?4)",
            params![id.to_string(), revision, at.get(), code],
        ),
    )?;
    Ok(())
}
impl Store {
    pub(crate) fn fixture_quarantine_manifest(
        &mut self,
        key: StepKey,
        at: TimestampMs,
    ) -> Result<QuarantineRecord, StorageError> {
        let txn = sql(
            "fixture_quarantine_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let (settings, watermark) = read_settings(&txn)?;
        let bound = current_backup(&txn, key, at, watermark)?;
        let step = bound
            .plan
            .steps()
            .get(key.step_index as usize)
            .ok_or(StorageError::CorruptDatabase)?;
        let PlanTarget::Object(original) = &step.target else {
            return Err(StorageError::Conflict("quarantine fixture object"));
        };
        if step.action != PlanAction::BackUp {
            return Err(StorageError::Conflict("quarantine fixture step"));
        }
        let kind = match &original.location {
            ObjectLocation::File { .. } => QuarantinePayloadKind::File,
            ObjectLocation::RegistryValue { .. } => QuarantinePayloadKind::RegistryValue,
            _ => return Err(StorageError::Conflict("quarantine fixture kind")),
        };
        let expected_bytes = original
            .snapshot
            .logical_bytes
            .ok_or(StorageError::InvalidRecord("quarantine expected bytes"))?;
        let totals = accounting(&txn)?;
        if totals.items >= MAX_QUARANTINE_ITEMS
            || totals
                .reserved_bytes
                .checked_add(expected_bytes)
                .is_none_or(|total| total > settings.quota.bytes())
        {
            return Err(StorageError::Limit("quarantine quota"));
        }
        let exists:bool=sql("fixture_quarantine_duplicate",txn.query_row("SELECT EXISTS(SELECT 1 FROM quarantine_manifests WHERE operation_id=?1 AND step_index=?2)",params![key.operation_id.to_string(),key.step_index],|row|row.get(0)))?;
        if exists {
            return Err(StorageError::Conflict("quarantine manifest exists"));
        }
        let manifest = QuarantineManifest {
            id: QuarantineId::new(),
            backup_ref: Uuid::new_v4(),
            step: key,
            plan_id: bound.plan.id(),
            plan_revision: bound.plan.revision(),
            application_id: bound.plan.application_id(),
            scope: bound.plan.scope().clone(),
            original: original.clone(),
            kind,
            expected_bytes,
            intent_at: bound.intent.recorded_at,
            created_at: at,
            retention: settings.retention,
        };
        manifest
            .validate()
            .map_err(|_| StorageError::InvalidRecord("quarantine manifest"))?;
        let raw = encode(&manifest)?;
        if raw.len() > MAX_MANIFEST_RECORD {
            return Err(StorageError::Limit("quarantine manifest"));
        }
        let sql_bytes = i64::try_from(expected_bytes)
            .map_err(|_| StorageError::InvalidRecord("quarantine expected bytes"))?;
        sql("fixture_quarantine_manifest",txn.execute("INSERT INTO quarantine_manifests(id,backup_ref,operation_id,step_index,plan_id,plan_revision,created_at,expected_bytes,record) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![manifest.id.to_string(),manifest.backup_ref.to_string(),key.operation_id.to_string(),key.step_index,manifest.plan_id.to_string(),manifest.plan_revision.get(),at.get(),sql_bytes,raw]))?;
        append(
            &txn,
            manifest.id,
            1,
            at,
            QuarantineEventKind::IntentRecorded,
        )?;
        let (record, _, _) = read_record(&txn, manifest.id, watermark)?;
        sql("fixture_quarantine_commit", txn.commit())?;
        Ok(record)
    }
    pub(crate) fn fixture_quarantine_receipt(
        &mut self,
        id: QuarantineId,
        expected_revision: u32,
        receipt: &QuarantinePayloadReceipt,
    ) -> Result<QuarantineRecord, StorageError> {
        let txn = sql(
            "fixture_receipt_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let (_, watermark) = read_settings(&txn)?;
        let (record, _, _) = read_record(&txn, id, watermark)?;
        if record.revision != expected_revision
            || record.status != QuarantineStatus::PendingVerification
        {
            return Err(StorageError::Conflict("quarantine receipt revision"));
        }
        receipt
            .validate_manifest(&record.manifest)
            .map_err(|_| StorageError::InvalidRecord("quarantine receipt"))?;
        current_backup(&txn, record.manifest.step, receipt.verified_at, watermark)?;
        let sql_bytes = i64::try_from(receipt.bytes)
            .map_err(|_| StorageError::InvalidRecord("quarantine receipt bytes"))?;
        sql(
            "fixture_receipt",
            txn.execute(
                "INSERT INTO quarantine_receipts(item_id,stored_bytes,record) VALUES(?1,?2,?3)",
                params![id.to_string(), sql_bytes, encode(receipt)?],
            ),
        )?;
        append(
            &txn,
            id,
            2,
            receipt.verified_at,
            QuarantineEventKind::ReceiptRecorded,
        )?;
        let (record, _, _) = read_record(&txn, id, watermark)?;
        sql("fixture_receipt_commit", txn.commit())?;
        Ok(record)
    }
    pub(crate) fn fixture_quarantine_uncertainty(
        &mut self,
        id: QuarantineId,
        expected_revision: u32,
        at: TimestampMs,
    ) -> Result<QuarantineRecord, StorageError> {
        let txn = sql(
            "fixture_uncertainty_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let (_, watermark) = read_settings(&txn)?;
        let (record, _, _) = read_record(&txn, id, watermark)?;
        let bound = manifest_binding(&txn, &record.manifest, watermark)?;
        if record.revision != expected_revision
            || record.status == QuarantineStatus::NeedsReconciliation
            || at < record.updated_at
            || bound.actual_outcome.as_ref().is_none_or(|outcome| {
                !outcome.disposition.requires_reconciliation() || outcome.recorded_at > at
            })
        {
            return Err(StorageError::Conflict("quarantine fixture uncertainty"));
        }
        append(
            &txn,
            id,
            expected_revision + 1,
            at,
            QuarantineEventKind::NeedsReconciliation,
        )?;
        let (record, _, _) = read_record(&txn, id, watermark)?;
        sql("fixture_uncertainty_commit", txn.commit())?;
        Ok(record)
    }
}
