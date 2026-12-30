//! Bounded read-only operation history, with exact audit evidence and explicit
//! legacy gaps. No target paths, commands, SID or operation execution APIs.
mod read;

use crate::{
    Store,
    codec::decode,
    error::{StorageError, sql},
};
use rusqlite::params;
use rustyclear_domain::{
    ApplicationId, AuditSequence, OperationAuditEntry, OperationFailure, OperationId,
    OperationStatus, PlanAction, PlanId, PlanMode, PlanRevision, StepIntent, StepOutcome,
    ThemePreference, TimestampMs,
};

const HISTORY_LIMIT: u32 = 50;
const QUERY_LIMIT: u32 = 100;

#[derive(Clone, PartialEq, Eq)]
pub enum HistoryApplicationName {
    RecordedAtStart(String),
    /// A current persisted application name, not a reconstruction of its old name.
    CurrentRegistration(String),
    Unavailable,
}
impl std::fmt::Debug for HistoryApplicationName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::RecordedAtStart(_) => "RecordedAtStart(<local name>)",
            Self::CurrentRegistration(_) => "CurrentRegistration(<local name>)",
            Self::Unavailable => "Unavailable",
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryScope {
    Machine,
    User,
    Provisioned,
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub operation_id: OperationId,
    pub application_id: ApplicationId,
    pub application_name: HistoryApplicationName,
    pub plan_id: PlanId,
    pub revision: PlanRevision,
    pub plan_mode: PlanMode,
    pub scope: HistoryScope,
    pub status: OperationStatus,
    pub failure: Option<OperationFailure>,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
    pub unresolved_steps: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryCursor {
    pub updated_at: TimestampMs,
    pub operation_id: OperationId,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPage {
    pub rows: Vec<HistoryEntry>,
    pub next: Option<HistoryCursor>,
}
/// Effective durable timestamp plus the actual latest audit sequence. Pages
/// from different observations must not be presented as one consistent detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryReadStamp {
    pub updated_at: TimestampMs,
    pub audit_high_water: Option<AuditSequence>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryStep {
    pub action: PlanAction,
    pub intent: StepIntent,
    pub outcome: Option<StepOutcome>,
    pub requires_reconciliation: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryStepPage {
    pub rows: Vec<HistoryStep>,
    pub next: Option<u32>,
    pub stamp: HistoryReadStamp,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryAuditPage {
    pub rows: Vec<OperationAuditEntry>,
    pub next: Option<AuditSequence>,
    pub stamp: HistoryReadStamp,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryDetail {
    pub entry: HistoryEntry,
    pub standard_attempt: Option<rustyclear_domain::StandardAttemptRecord>,
    pub copy_attempt: Option<rustyclear_domain::QuarantineCopyAttemptRecord>,
    pub package_removal_attempt: Option<rustyclear_domain::PackageRemovalAttemptRecord>,
    pub planned_steps: u32,
    pub recorded_steps: u32,
    pub audit_events: u32,
    pub legacy_phase_events: u32,
    pub steps: HistoryStepPage,
    pub audit: HistoryAuditPage,
    pub stamp: HistoryReadStamp,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSnapshot {
    pub schema_version: u32,
    pub theme: ThemePreference,
    pub program_table_preferences: crate::ProgramTablePreferences,
    pub shell_preferences: crate::ShellPreferences,
    pub history: Vec<HistoryEntry>,
    pub history_next: Option<HistoryCursor>,
    pub unresolved_steps: u32,
    pub history_truncated: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedStep {
    pub intent: StepIntent,
    pub outcome: Option<StepOutcome>,
}

fn page_limit(limit: u32) -> Result<(), StorageError> {
    if limit == 0 || limit > QUERY_LIMIT {
        return Err(StorageError::Limit("history page"));
    }
    Ok(())
}
impl Store {
    pub fn snapshot(&self) -> Result<StorageSnapshot, StorageError> {
        let history = self.history_page_after(None, HISTORY_LIMIT)?;
        let unresolved_steps: u32 = sql(
            "unresolved_total",
            self.connection.query_row(
                "SELECT COUNT(*) FROM steps WHERE outcome IS NULL OR reconciliation=1",
                [],
                |row| row.get(0),
            ),
        )?;
        Ok(StorageSnapshot {
            schema_version: self.schema_version(),
            theme: self.load_theme()?,
            program_table_preferences: self.load_program_table_preferences()?,
            shell_preferences: self.load_shell_preferences()?,
            history: history.rows,
            history_next: history.next,
            unresolved_steps,
            history_truncated: history.next.is_some(),
        })
    }
    /// Compatible bounded initial history list, no fabricated rows.
    pub fn history_page(&self, limit: u32) -> Result<Vec<HistoryEntry>, StorageError> {
        if limit == 0 {
            return Ok(vec![]);
        }
        Ok(self.history_page_after(None, limit)?.rows)
    }
    pub fn history_page_after(
        &self,
        cursor: Option<HistoryCursor>,
        limit: u32,
    ) -> Result<HistoryPage, StorageError> {
        page_limit(limit)?;
        let txn = sql(
            "history_read_begin",
            self.connection.unchecked_transaction(),
        )?;
        let result = read::list(&txn, cursor, limit)?;
        sql("history_read_end", txn.commit())?;
        Ok(result)
    }
    pub fn history_detail(&self, id: OperationId) -> Result<Option<HistoryDetail>, StorageError> {
        let txn = sql(
            "history_detail_begin",
            self.connection.unchecked_transaction(),
        )?;
        let result = match read::context(&txn, id) {
            Ok(context) => {
                let steps = read::steps(&txn, &context, None, HISTORY_LIMIT)?;
                let audit = read::audit(&txn, &context, None, HISTORY_LIMIT)?;
                let standard_attempt = crate::review::read_standard_attempt(&txn, id)?;
                let copy_attempt = crate::quarantine::copy_attempt::read_copy_attempt(&txn, id)?;
                let package_removal_attempt = crate::packages::read_package_attempt(&txn, id)?;
                if u8::from(standard_attempt.is_some())
                    + u8::from(package_removal_attempt.is_some())
                    + u8::from(copy_attempt.is_some())
                    > 1
                    || (context.plan.mode() == rustyclear_domain::PlanMode::BackupOnly)
                        != copy_attempt.is_some()
                {
                    return Err(StorageError::CorruptDatabase);
                }
                Some(HistoryDetail {
                    copy_attempt,
                    standard_attempt,
                    package_removal_attempt,
                    planned_steps: context.plan.steps().len() as u32,
                    recorded_steps: context.recorded_steps,
                    audit_events: context.audit_events,
                    legacy_phase_events: context.legacy_phase_events,
                    stamp: context.stamp,
                    entry: context.entry,
                    steps,
                    audit,
                })
            }
            Err(StorageError::NotFound("operation")) => None,
            Err(error) => return Err(error),
        };
        sql("history_detail_end", txn.commit())?;
        Ok(result)
    }
    pub fn history_step_page(
        &self,
        id: OperationId,
        after: Option<u32>,
        limit: u32,
    ) -> Result<HistoryStepPage, StorageError> {
        page_limit(limit)?;
        let txn = sql(
            "history_step_begin",
            self.connection.unchecked_transaction(),
        )?;
        let context = read::context(&txn, id)?;
        let result = read::steps(&txn, &context, after, limit)?;
        sql("history_step_end", txn.commit())?;
        Ok(result)
    }
    pub fn history_audit_page(
        &self,
        id: OperationId,
        after: Option<AuditSequence>,
        limit: u32,
    ) -> Result<HistoryAuditPage, StorageError> {
        page_limit(limit)?;
        let txn = sql(
            "history_audit_begin",
            self.connection.unchecked_transaction(),
        )?;
        let context = read::context(&txn, id)?;
        let result = read::audit(&txn, &context, after, limit)?;
        sql("history_audit_end", txn.commit())?;
        Ok(result)
    }
    /// Unfinished or ambiguous durable records are returned for future
    /// reconciliation. There is deliberately no auto-resume/retry method.
    pub fn unresolved_steps(&self, limit: u32) -> Result<Vec<UnresolvedStep>, StorageError> {
        if limit > QUERY_LIMIT {
            return Err(StorageError::Limit("reconciliation"));
        }
        let mut statement = sql("unresolved_prepare", self.connection.prepare(
            "SELECT operation_id,step_index,intent,outcome FROM steps WHERE outcome IS NULL OR reconciliation=1 ORDER BY operation_id,step_index LIMIT ?1",
        ))?;
        let rows = sql(
            "unresolved_query",
            statement.query_map(params![limit], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                ))
            }),
        )?;
        let mut result = Vec::new();
        for row in rows {
            let (id, index, intent, outcome) = sql("unresolved_row", row)?;
            let intent: StepIntent = decode(&intent)?;
            intent
                .validate()
                .map_err(|_| StorageError::CorruptDatabase)?;
            if intent.key.operation_id.to_string() != id || intent.key.step_index != index {
                return Err(StorageError::CorruptDatabase);
            }
            let outcome = outcome
                .map(|bytes| decode::<StepOutcome>(&bytes))
                .transpose()?;
            if let Some(outcome) = &outcome {
                outcome
                    .validate_against(&intent)
                    .map_err(|_| StorageError::CorruptDatabase)?;
                if !outcome.disposition.requires_reconciliation() {
                    return Err(StorageError::CorruptDatabase);
                }
            }
            result.push(UnresolvedStep { intent, outcome });
        }
        Ok(result)
    }
}
