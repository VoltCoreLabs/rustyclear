//! Bounded read-only worklist over actual durable step records. No synthetic
//! manifests, original inspection, recovery writes or effect authority.
use super::*;
use rustyclear_domain::{ActualChange, KnownChange, StepDisposition};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryWorklistStamp {
    audit_high_water: i64,
    manifests: u32,
    receipts: u32,
    events: u32,
    file_events: u32,
    registry_events: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryWorklistCursor {
    pub operation_id: OperationId,
    pub step_index: u32,
    pub stamp: RecoveryWorklistStamp,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryManifestEvidence {
    pub id: QuarantineId,
    pub revision: u32,
    pub status: QuarantineStatus,
    pub receipt_recorded: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryRestoreEvidence {
    NotRecorded,
    IntentWithoutOutcome,
    VerifiedSeparateFile,
    VerifiedSeparateRegistry,
    SkippedConflict,
    Uncertain,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryArtifactEvidence {
    NotChecked,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverySourceEvidence {
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryReviewReason {
    LegacyJournal,
    BackupOutcomeMissing,
    BackupOutcomeRequiresReconciliation,
    MissingManifestForPossibleCopy,
    ManifestReceiptMissing,
    RecordedReconciliation,
    RestoreOutcomeMissing,
    RestoreOutcomeUncertain,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryWorklistRow {
    pub intent: StepIntent,
    pub outcome: Option<StepOutcome>,
    pub legacy: bool,
    pub application_name: HistoryApplicationName,
    pub application_id: ApplicationId,
    pub plan_id: PlanId,
    pub plan_revision: PlanRevision,
    pub manifest: Option<RecoveryManifestEvidence>,
    pub restore: RecoveryRestoreEvidence,
    pub reasons: Vec<RecoveryReviewReason>,
    pub artifact: RecoveryArtifactEvidence,
    pub source: RecoverySourceEvidence,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryWorklistPage {
    pub rows: Vec<RecoveryWorklistRow>,
    pub examined: u32,
    pub next: Option<RecoveryWorklistCursor>,
    pub stamp: RecoveryWorklistStamp,
}
fn stamp(connection: &Connection) -> Result<RecoveryWorklistStamp, StorageError> {
    let value = sql("quarantine_recovery_stamp", connection.query_row(
        "SELECT (SELECT COALESCE(MAX(sequence),0) FROM audit),(SELECT COUNT(*) FROM quarantine_manifests),(SELECT COUNT(*) FROM quarantine_receipts),(SELECT COUNT(*) FROM quarantine_events),(SELECT COUNT(*) FROM quarantine_file_events),(SELECT COUNT(*) FROM quarantine_registry_events)", [], |row| Ok(RecoveryWorklistStamp {
            audit_high_water:row.get(0)?, manifests:row.get(1)?, receipts:row.get(2)?, events:row.get(3)?, file_events:row.get(4)?, registry_events:row.get(5)?,
        })
    ))?;
    if value.audit_high_water < 0
        || value.manifests > MAX_QUARANTINE_ITEMS
        || value.receipts > value.manifests
        || value.events > value.manifests * 3
        || value.file_events > value.manifests * 3
        || value.registry_events > value.manifests * 3
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(value)
}
fn application_name(
    connection: &Connection,
    id: OperationId,
) -> Result<HistoryApplicationName, StorageError> {
    let name: Option<String> = sql(
        "quarantine_recovery_name",
        connection
            .query_row(
                "SELECT application_name FROM operation_history_context WHERE operation_id=?1",
                [id.to_string()],
                |r| r.get(0),
            )
            .optional(),
    )?;
    match name {
        None => Ok(HistoryApplicationName::Unavailable),
        Some(name) if !name.trim().is_empty() && name.len() <= 16384 && !name.contains('\0') => {
            Ok(HistoryApplicationName::RecordedAtStart(name))
        }
        _ => Err(StorageError::CorruptDatabase),
    }
}
fn restore_evidence(
    file: Option<&QuarantineFileLifecycle>,
    registry: Option<&QuarantineRegistryLifecycle>,
) -> Result<RecoveryRestoreEvidence, StorageError> {
    use RecoveryRestoreEvidence as E;
    use rustyclear_domain::{
        QuarantineRestoreCopyDisposition as F, QuarantineRestoreRegistryDisposition as R,
    };
    if file.is_some() && registry.is_some() {
        return Err(StorageError::CorruptDatabase);
    }
    if let Some(life) = file {
        return Ok(match (&life.restore_intent, &life.restore_outcome) {
            (None, None) => E::NotRecorded,
            (Some(_), None) => E::IntentWithoutOutcome,
            (Some(_), Some(outcome)) => match outcome.disposition {
                F::VerifiedNewCopy { .. } => E::VerifiedSeparateFile,
                F::SkippedConflict => E::SkippedConflict,
                F::Uncertain => E::Uncertain,
            },
            _ => return Err(StorageError::CorruptDatabase),
        });
    }
    if let Some(life) = registry {
        return Ok(match (&life.restore_intent, &life.restore_outcome) {
            (None, None) => E::NotRecorded,
            (Some(_), None) => E::IntentWithoutOutcome,
            (Some(_), Some(outcome)) => match outcome.disposition {
                R::VerifiedNewValue { .. } => E::VerifiedSeparateRegistry,
                R::SkippedConflict => E::SkippedConflict,
                R::Uncertain => E::Uncertain,
            },
            _ => return Err(StorageError::CorruptDatabase),
        });
    }
    Ok(E::NotRecorded)
}
fn reasons(
    legacy: bool,
    outcome: Option<&StepOutcome>,
    manifest: Option<RecoveryManifestEvidence>,
    restore: RecoveryRestoreEvidence,
) -> Vec<RecoveryReviewReason> {
    use RecoveryReviewReason as R;
    let mut result = Vec::new();
    if legacy {
        result.push(R::LegacyJournal);
    }
    let possible_copy = match outcome.map(|record| record.disposition) {
        None => {
            result.push(R::BackupOutcomeMissing);
            true
        }
        Some(disposition) if disposition.requires_reconciliation() => {
            result.push(R::BackupOutcomeRequiresReconciliation);
            true
        }
        Some(
            StepDisposition::Completed {
                change: KnownChange::Changed,
            }
            | StepDisposition::Failed {
                change: ActualChange::Changed,
                ..
            }
            | StepDisposition::Cancelled {
                change: ActualChange::Changed,
            },
        ) => true,
        Some(_) => false,
    };
    match manifest {
        None if possible_copy => result.push(R::MissingManifestForPossibleCopy),
        Some(manifest) => {
            if !manifest.receipt_recorded {
                result.push(R::ManifestReceiptMissing);
            }
            if manifest.status == QuarantineStatus::NeedsReconciliation {
                result.push(R::RecordedReconciliation);
            }
        }
        _ => {}
    }
    match restore {
        RecoveryRestoreEvidence::IntentWithoutOutcome => result.push(R::RestoreOutcomeMissing),
        RecoveryRestoreEvidence::Uncertain => result.push(R::RestoreOutcomeUncertain),
        _ => {}
    }
    result
}
fn row(
    connection: &Connection,
    operation_id: OperationId,
    step_index: u32,
    watermark: i64,
) -> Result<Option<RecoveryWorklistRow>, StorageError> {
    let raw: Vec<u8> = sql(
        "quarantine_recovery_intent",
        connection.query_row(
            "SELECT intent FROM steps WHERE operation_id=?1 AND step_index=?2",
            params![operation_id.to_string(), step_index],
            |r| r.get(0),
        ),
    )?;
    let intent: StepIntent = decode(&raw)?;
    intent
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    if intent.key.operation_id != operation_id || intent.key.step_index != step_index {
        return Err(StorageError::CorruptDatabase);
    }
    let (header, _) = operation(connection, operation_id)?;
    let plan = read_plan(connection, header.plan_id(), header.plan_revision())?
        .ok_or(StorageError::CorruptDatabase)?;
    let step = plan
        .steps()
        .get(step_index as usize)
        .ok_or(StorageError::CorruptDatabase)?;
    if plan.application_id() != header.application_id() || step.index != step_index {
        return Err(StorageError::CorruptDatabase);
    }
    if step.action != PlanAction::BackUp {
        return Ok(None);
    }
    let bound = bound_intent(connection, intent.key)?;
    let legacy = bound.audit.is_none_or(|seq| seq <= watermark);
    if !legacy {
        validate_post_v16_backup_journal(connection, &bound, watermark)?;
    }
    let manifest_id: Option<String> = sql(
        "quarantine_recovery_manifest",
        connection
            .query_row(
                "SELECT id FROM quarantine_manifests WHERE operation_id=?1 AND step_index=?2",
                params![operation_id.to_string(), step_index],
                |r| r.get(0),
            )
            .optional(),
    )?;
    let (manifest, restore) = if let Some(raw) = manifest_id {
        let id = parse_id(&raw)?;
        let (record, _, unresolved) = read_record(connection, id, watermark)?;
        if legacy || record.manifest.step != intent.key || unresolved != bound.reconciliation {
            return Err(StorageError::CorruptDatabase);
        }
        let file = file_lifecycle::read(connection, &record, watermark)?;
        let registry = registry_lifecycle::read(connection, &record, watermark)?;
        let restore = restore_evidence(file.as_ref(), registry.as_ref())?;
        (
            Some(RecoveryManifestEvidence {
                id,
                revision: record.revision,
                status: record.status,
                receipt_recorded: record.receipt.is_some(),
            }),
            restore,
        )
    } else {
        (None, RecoveryRestoreEvidence::NotRecorded)
    };
    let reasons = reasons(legacy, bound.actual_outcome.as_ref(), manifest, restore);
    Ok(Some(RecoveryWorklistRow {
        intent: bound.intent,
        outcome: bound.actual_outcome,
        legacy,
        application_name: application_name(connection, operation_id)?,
        application_id: bound.op.application_id(),
        plan_id: bound.op.plan_id(),
        plan_revision: bound.op.plan_revision(),
        manifest,
        restore,
        reasons,
        artifact: RecoveryArtifactEvidence::NotChecked,
        source: RecoverySourceEvidence::Unknown,
    }))
}
impl Store {
    pub fn quarantine_recovery_worklist(
        &self,
        after: Option<RecoveryWorklistCursor>,
        limit: u32,
    ) -> Result<RecoveryWorklistPage, StorageError> {
        if limit == 0 || limit > PAGE_MAX {
            return Err(StorageError::Limit("recovery worklist page"));
        }
        let txn = sql(
            "quarantine_recovery_begin",
            self.connection.unchecked_transaction(),
        )?;
        let (_, watermark) = read_settings(&txn)?;
        let current = stamp(&txn)?;
        if after.is_some_and(|cursor| cursor.stamp != current) {
            return Err(StorageError::Conflict("recovery worklist changed"));
        }
        let mut keys = Vec::new();
        {
            let query = if after.is_some() {
                "SELECT operation_id,step_index FROM steps WHERE (operation_id,step_index)>(?1,?2) ORDER BY operation_id,step_index LIMIT ?3"
            } else {
                "SELECT operation_id,step_index FROM steps ORDER BY operation_id,step_index LIMIT ?3"
            };
            let mut stmt = sql("quarantine_recovery_keys", txn.prepare(query))?;
            let rows = sql(
                "quarantine_recovery_key_rows",
                stmt.query_map(
                    params![
                        after.map(|c| c.operation_id.to_string()),
                        after.map(|c| c.step_index),
                        limit + 1
                    ],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?)),
                ),
            )?;
            for key in rows {
                keys.push(sql("quarantine_recovery_key", key)?);
            }
        }
        let more = keys.len() > limit as usize;
        keys.truncate(limit as usize);
        let examined = keys.len() as u32;
        let mut rows = Vec::new();
        let mut last = None;
        for (raw, index) in keys {
            let id = OperationId::parse_str(&raw).map_err(|_| StorageError::CorruptDatabase)?;
            if id.to_string() != raw {
                return Err(StorageError::CorruptDatabase);
            }
            last = Some(RecoveryWorklistCursor {
                operation_id: id,
                step_index: index,
                stamp: current,
            });
            if let Some(row) = row(&txn, id, index, watermark)? {
                rows.push(row);
            }
        }
        let next = if more {
            Some(last.ok_or(StorageError::CorruptDatabase)?)
        } else {
            None
        };
        sql("quarantine_recovery_end", txn.commit())?;
        Ok(RecoveryWorklistPage {
            rows,
            examined,
            next,
            stamp: current,
        })
    }
}
