use rusqlite::params;
use rustyclear_domain::{
    ApplicationId, OperationId, OperationStatus, PlanId, PlanRevision, StepIntent, StepOutcome,
    ThemePreference, TimestampMs,
};

use crate::{
    Store,
    codec::decode,
    error::{StorageError, sql},
    journal::operation,
};

const HISTORY_LIMIT: u32 = 50;
const QUERY_LIMIT: u32 = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub operation_id: OperationId,
    pub application_id: ApplicationId,
    pub plan_id: PlanId,
    pub revision: PlanRevision,
    pub status: OperationStatus,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
    pub unresolved_steps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSnapshot {
    pub schema_version: u32,
    pub theme: ThemePreference,
    pub program_table_preferences: crate::ProgramTablePreferences,
    pub shell_preferences: crate::ShellPreferences,
    pub history: Vec<HistoryEntry>,
    pub unresolved_steps: u32,
    pub history_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedStep {
    pub intent: StepIntent,
    pub outcome: Option<StepOutcome>,
}

impl Store {
    /// Snapshot from genuine persisted rows, never sample data.
    pub fn snapshot(&self) -> Result<StorageSnapshot, StorageError> {
        let mut history = self.history_page(HISTORY_LIMIT + 1)?;
        let history_truncated = history.len() > HISTORY_LIMIT as usize;
        history.truncate(HISTORY_LIMIT as usize);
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
            history,
            unresolved_steps,
            history_truncated,
        })
    }

    pub fn history_page(&self, limit: u32) -> Result<Vec<HistoryEntry>, StorageError> {
        if limit > QUERY_LIMIT {
            return Err(StorageError::Limit("history"));
        }
        let mut statement = sql("history_prepare", self.connection.prepare(
            "SELECT id,(SELECT COUNT(*) FROM steps s WHERE s.operation_id=o.id AND (s.outcome IS NULL OR s.reconciliation=1)) FROM operations o ORDER BY updated_at DESC,id LIMIT ?1",
        ))?;
        let rows = sql(
            "history_query",
            statement.query_map(params![limit], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?))
            }),
        )?;
        let mut result = Vec::new();
        for row in rows {
            let (id, unresolved_steps) = sql("history_row", row)?;
            let id = OperationId::parse_str(&id).map_err(|_| StorageError::CorruptDatabase)?;
            let (header, updated_at) = operation(&self.connection, id)?;
            result.push(HistoryEntry {
                operation_id: id,
                application_id: header.application_id(),
                plan_id: header.plan_id(),
                revision: header.plan_revision(),
                status: header.status(),
                created_at: header.created_at(),
                updated_at,
                unresolved_steps,
            });
        }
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
