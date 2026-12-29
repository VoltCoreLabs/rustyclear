//! Read-only canonical v18 registry value copy lifecycle. Writers exist only for the
//! separate synthetic Store fixture, not the native fixture or desktop.
use super::*;
use rustyclear_domain::{
    KnownChange, QuarantineRegistryLifecycle, QuarantineRegistrySourceSample,
    QuarantineRestoreRegistryIntent, QuarantineRestoreRegistryOutcome, StepDisposition,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum RegistryEvent {
    SourceSample(QuarantineRegistrySourceSample),
    RestoreIntent(QuarantineRestoreRegistryIntent),
    RestoreOutcome(QuarantineRestoreRegistryOutcome),
}

pub(super) fn read(
    connection: &Connection,
    record: &QuarantineRecord,
    watermark: i64,
) -> Result<Option<QuarantineRegistryLifecycle>, StorageError> {
    let mut statement = sql(
        "quarantine_registry_events",
        connection.prepare("SELECT sequence,at,CASE WHEN typeof(record)='blob' AND length(record) BETWEEN 1 AND 16384 THEN record END FROM quarantine_registry_events WHERE item_id=?1 ORDER BY sequence LIMIT 4"),
    )?;
    let rows = sql(
        "quarantine_registry_event_rows",
        statement.query_map([record.manifest.id.to_string()], |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
            ))
        }),
    )?;
    let mut lifecycle: Option<QuarantineRegistryLifecycle> = None;
    let mut previous_at = record.updated_at;
    for (index, row) in rows.enumerate() {
        let (sequence, at, raw) = sql("quarantine_registry_event_row", row)?;
        let raw = raw.ok_or(StorageError::CorruptDatabase)?;
        let at = timestamp(at)?;
        if sequence as usize != index + 1 || at < previous_at || raw.len() > 16384 {
            return Err(StorageError::CorruptDatabase);
        }
        let event: RegistryEvent = decode(&raw)?;
        if encode(&event)? != raw {
            return Err(StorageError::CorruptDatabase);
        }
        match (sequence, event, lifecycle.as_mut()) {
            (1, RegistryEvent::SourceSample(source), None) => {
                lifecycle = Some(QuarantineRegistryLifecycle {
                    source,
                    source_recorded_at: at,
                    restore_intent: None,
                    restore_outcome: None,
                });
            }
            (2, RegistryEvent::RestoreIntent(intent), Some(life)) if intent.recorded_at == at => {
                life.restore_intent = Some(intent);
            }
            (3, RegistryEvent::RestoreOutcome(outcome), Some(life))
                if outcome.recorded_at == at =>
            {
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

#[cfg(test)]
mod fixture {
    use super::*;
    use rustyclear_domain::QuarantineRestoreRegistryDestination;
    use uuid::Uuid;

    fn append(
        connection: &Connection,
        id: QuarantineId,
        sequence: u32,
        at: TimestampMs,
        event: &RegistryEvent,
    ) -> Result<(), StorageError> {
        sql("fixture_registry_copy_event", connection.execute(
            "INSERT INTO quarantine_registry_events(item_id,sequence,at,record) VALUES(?1,?2,?3,?4)",
            params![id.to_string(),sequence,at.get(),encode(event)?],
        ))?;
        Ok(())
    }
    fn current(
        connection: &Connection,
        id: QuarantineId,
        expected_revision: u32,
        watermark: i64,
    ) -> Result<(QuarantineRecord, Option<QuarantineRegistryLifecycle>), StorageError> {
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
        pub(crate) fn fixture_registry_source_sample(
            &mut self,
            id: QuarantineId,
            expected_revision: u32,
            sample: &QuarantineRegistrySourceSample,
            at: TimestampMs,
        ) -> Result<QuarantineRegistryLifecycle, StorageError> {
            let txn = sql(
                "fixture_registry_source_begin",
                self.connection
                    .transaction_with_behavior(TransactionBehavior::Immediate),
            )?;
            let (_, watermark) = read_settings(&txn)?;
            let (record, life) = current(&txn, id, expected_revision, watermark)?;
            if life.is_some() {
                return Err(StorageError::Conflict(
                    "fixture registry source sample exists",
                ));
            }
            append(
                &txn,
                id,
                1,
                at,
                &RegistryEvent::SourceSample(sample.clone()),
            )?;
            let result = read(&txn, &record, watermark)?.ok_or(StorageError::CorruptDatabase)?;
            sql("fixture_registry_source_commit", txn.commit())?;
            Ok(result)
        }
        pub(crate) fn fixture_restore_registry_intent(
            &mut self,
            id: QuarantineId,
            expected_revision: u32,
            at: TimestampMs,
        ) -> Result<QuarantineRegistryLifecycle, StorageError> {
            let txn = sql(
                "fixture_restore_registry_intent_begin",
                self.connection
                    .transaction_with_behavior(TransactionBehavior::Immediate),
            )?;
            let (_, watermark) = read_settings(&txn)?;
            let (record, life) = current(&txn, id, expected_revision, watermark)?;
            let life = life.ok_or(StorageError::Conflict(
                "fixture registry source sample missing",
            ))?;
            if life.restore_intent.is_some() {
                return Err(StorageError::Conflict(
                    "fixture registry restore copy intent exists",
                ));
            }
            let intent = QuarantineRestoreRegistryIntent {
                id: Uuid::new_v4(),
                backup_ref: record.manifest.backup_ref,
                destination: QuarantineRestoreRegistryDestination::SeparateFixtureSubkey,
                recorded_at: at,
            };
            append(&txn, id, 2, at, &RegistryEvent::RestoreIntent(intent))?;
            let result = read(&txn, &record, watermark)?.ok_or(StorageError::CorruptDatabase)?;
            sql("fixture_restore_registry_intent_commit", txn.commit())?;
            Ok(result)
        }
        pub(crate) fn fixture_restore_registry_outcome(
            &mut self,
            id: QuarantineId,
            expected_revision: u32,
            outcome: &QuarantineRestoreRegistryOutcome,
        ) -> Result<QuarantineRegistryLifecycle, StorageError> {
            let txn = sql(
                "fixture_restore_registry_outcome_begin",
                self.connection
                    .transaction_with_behavior(TransactionBehavior::Immediate),
            )?;
            let (_, watermark) = read_settings(&txn)?;
            let (record, life) = current(&txn, id, expected_revision, watermark)?;
            let life = life.ok_or(StorageError::Conflict(
                "fixture registry source sample missing",
            ))?;
            if life.restore_intent.is_none() || life.restore_outcome.is_some() {
                return Err(StorageError::Conflict(
                    "fixture registry restore copy outcome state",
                ));
            }
            append(
                &txn,
                id,
                3,
                outcome.recorded_at,
                &RegistryEvent::RestoreOutcome(outcome.clone()),
            )?;
            let result = read(&txn, &record, watermark)?.ok_or(StorageError::CorruptDatabase)?;
            sql("fixture_restore_registry_outcome_commit", txn.commit())?;
            Ok(result)
        }
    }
}
