//! Read-only canonical v17 file copy lifecycle. Writers exist only for the
//! separate synthetic Store fixture, not the native fixture or desktop.
use super::*;
use rustyclear_domain::{
    KnownChange, QuarantineFileLifecycle, QuarantineFileSourceSample, QuarantineRestoreCopyIntent,
    QuarantineRestoreCopyOutcome, StepDisposition,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum FileEvent {
    SourceSample(QuarantineFileSourceSample),
    RestoreIntent(QuarantineRestoreCopyIntent),
    RestoreOutcome(QuarantineRestoreCopyOutcome),
}

pub(super) fn read(
    connection: &Connection,
    record: &QuarantineRecord,
    watermark: i64,
) -> Result<Option<QuarantineFileLifecycle>, StorageError> {
    let mut statement = sql(
        "quarantine_file_events",
        connection.prepare("SELECT sequence,at,record FROM quarantine_file_events WHERE item_id=?1 ORDER BY sequence LIMIT 4"),
    )?;
    let rows = sql(
        "quarantine_file_event_rows",
        statement.query_map([record.manifest.id.to_string()], |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        }),
    )?;
    let mut lifecycle: Option<QuarantineFileLifecycle> = None;
    let mut previous_at = record.updated_at;
    for (index, row) in rows.enumerate() {
        let (sequence, at, raw) = sql("quarantine_file_event_row", row)?;
        let at = timestamp(at)?;
        if sequence as usize != index + 1 || at < previous_at || raw.len() > 4096 {
            return Err(StorageError::CorruptDatabase);
        }
        let event: FileEvent = decode(&raw)?;
        if encode(&event)? != raw {
            return Err(StorageError::CorruptDatabase);
        }
        match (sequence, event, lifecycle.as_mut()) {
            (1, FileEvent::SourceSample(source), None) => {
                lifecycle = Some(QuarantineFileLifecycle {
                    source,
                    source_recorded_at: at,
                    restore_intent: None,
                    restore_outcome: None,
                });
            }
            (2, FileEvent::RestoreIntent(intent), Some(life)) if intent.recorded_at == at => {
                life.restore_intent = Some(intent);
            }
            (3, FileEvent::RestoreOutcome(outcome), Some(life)) if outcome.recorded_at == at => {
                life.restore_outcome = Some(outcome);
            }
            _ => return Err(StorageError::CorruptDatabase),
        }
        previous_at = at;
    }
    if let Some(life) = &lifecycle {
        life.validate_against(record)
            .map_err(|_| StorageError::CorruptDatabase)?;
        // A stored receipt alone never proves that the copy step completed;
        // this must be the actual durable, post-v16 typed BackUp outcome.
        let bound = manifest_binding(connection, &record.manifest, watermark)?;
        let outcome = bound.actual_outcome.ok_or(StorageError::CorruptDatabase)?;
        if bound.reconciliation
            || outcome.disposition
                != (StepDisposition::Completed {
                    change: KnownChange::Changed,
                })
            || life.source.observed_at > outcome.recorded_at
            || outcome.recorded_at > life.source_recorded_at
        {
            return Err(StorageError::CorruptDatabase);
        }
    }
    Ok(lifecycle)
}

/// Dedicated backup-only copy uses the same canonical source-sample event
/// inside its already validated actual receipt/outcome transaction.
pub(super) fn record_backup_copy_source_in(
    connection: &Connection,
    id: QuarantineId,
    source: &QuarantineFileSourceSample,
    at: TimestampMs,
) -> Result<(), StorageError> {
    let event = FileEvent::SourceSample(source.clone());
    sql(
        "backup_file_source_event",
        connection.execute(
            "INSERT INTO quarantine_file_events(item_id,sequence,at,record) VALUES(?1,1,?2,?3)",
            params![id.to_string(), at.get(), encode(&event)?],
        ),
    )?;
    Ok(())
}

#[cfg(test)]
mod fixture {
    use super::*;
    use rustyclear_domain::QuarantineRestoreCopyDestination;
    use uuid::Uuid;

    fn append(
        connection: &Connection,
        id: QuarantineId,
        sequence: u32,
        at: TimestampMs,
        event: &FileEvent,
    ) -> Result<(), StorageError> {
        sql("fixture_file_copy_event", connection.execute(
            "INSERT INTO quarantine_file_events(item_id,sequence,at,record) VALUES(?1,?2,?3,?4)",
            params![id.to_string(),sequence,at.get(),encode(event)?],
        ))?;
        Ok(())
    }
    fn current(
        connection: &Connection,
        id: QuarantineId,
        expected_revision: u32,
        watermark: i64,
    ) -> Result<(QuarantineRecord, Option<QuarantineFileLifecycle>), StorageError> {
        let (record, _, unresolved) = read_record(connection, id, watermark)?;
        if record.revision != expected_revision
            || record.status != QuarantineStatus::Verified
            || unresolved
        {
            return Err(StorageError::Conflict("fixture verified copy revision"));
        }
        let life = read(connection, &record, watermark)?;
        Ok((record, life))
    }
    impl Store {
        pub(crate) fn fixture_file_source_sample(
            &mut self,
            id: QuarantineId,
            expected_revision: u32,
            sample: &QuarantineFileSourceSample,
            at: TimestampMs,
        ) -> Result<QuarantineFileLifecycle, StorageError> {
            let txn = sql(
                "fixture_file_source_begin",
                self.connection
                    .transaction_with_behavior(TransactionBehavior::Immediate),
            )?;
            let (_, watermark) = read_settings(&txn)?;
            let (record, life) = current(&txn, id, expected_revision, watermark)?;
            if life.is_some() {
                return Err(StorageError::Conflict("fixture source sample exists"));
            }
            append(&txn, id, 1, at, &FileEvent::SourceSample(sample.clone()))?;
            let result = read(&txn, &record, watermark)?.ok_or(StorageError::CorruptDatabase)?;
            sql("fixture_file_source_commit", txn.commit())?;
            Ok(result)
        }
        pub(crate) fn fixture_restore_copy_intent(
            &mut self,
            id: QuarantineId,
            expected_revision: u32,
            at: TimestampMs,
        ) -> Result<QuarantineFileLifecycle, StorageError> {
            let txn = sql(
                "fixture_restore_copy_intent_begin",
                self.connection
                    .transaction_with_behavior(TransactionBehavior::Immediate),
            )?;
            let (_, watermark) = read_settings(&txn)?;
            let (record, life) = current(&txn, id, expected_revision, watermark)?;
            let life = life.ok_or(StorageError::Conflict("fixture source sample missing"))?;
            if life.restore_intent.is_some() {
                return Err(StorageError::Conflict("fixture restore copy intent exists"));
            }
            let intent = QuarantineRestoreCopyIntent {
                id: Uuid::new_v4(),
                backup_ref: record.manifest.backup_ref,
                destination: QuarantineRestoreCopyDestination::SeparateFixtureLeaf,
                recorded_at: at,
            };
            append(&txn, id, 2, at, &FileEvent::RestoreIntent(intent))?;
            let result = read(&txn, &record, watermark)?.ok_or(StorageError::CorruptDatabase)?;
            sql("fixture_restore_copy_intent_commit", txn.commit())?;
            Ok(result)
        }
        pub(crate) fn fixture_restore_copy_outcome(
            &mut self,
            id: QuarantineId,
            expected_revision: u32,
            outcome: &QuarantineRestoreCopyOutcome,
        ) -> Result<QuarantineFileLifecycle, StorageError> {
            let txn = sql(
                "fixture_restore_copy_outcome_begin",
                self.connection
                    .transaction_with_behavior(TransactionBehavior::Immediate),
            )?;
            let (_, watermark) = read_settings(&txn)?;
            let (record, life) = current(&txn, id, expected_revision, watermark)?;
            let life = life.ok_or(StorageError::Conflict("fixture source sample missing"))?;
            if life.restore_intent.is_none() || life.restore_outcome.is_some() {
                return Err(StorageError::Conflict("fixture restore copy outcome state"));
            }
            append(
                &txn,
                id,
                3,
                outcome.recorded_at,
                &FileEvent::RestoreOutcome(outcome.clone()),
            )?;
            let result = read(&txn, &record, watermark)?.ok_or(StorageError::CorruptDatabase)?;
            sql("fixture_restore_copy_outcome_commit", txn.commit())?;
            Ok(result)
        }
    }
}
