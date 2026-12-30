//! Explicit manual before/after sessions of actual immutable own-user F05
//! graphs. No monitoring, attribution, native acquisition or operation here.
use super::*;
use rustyclear_domain::{EvidenceCoverageStatus, ManualSnapshotSessionId};

const SESSION_LIMIT: i64 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManualSnapshotTarget {
    pub id: ManualSnapshotSessionId,
    pub revision: u8,
    pub baseline: EvidenceScanId,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualSnapshotPurpose {
    Standalone,
    Begin,
    Finish(ManualSnapshotTarget),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualSnapshotState {
    Active,
    Finished,
    Abandoned,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManualSnapshotSession {
    pub id: ManualSnapshotSessionId,
    pub application_id: ApplicationId,
    pub revision: u8,
    pub state: ManualSnapshotState,
    pub started_at: TimestampMs,
    pub terminal_at: Option<TimestampMs>,
    pub before: SnapshotChoice,
    pub after: Option<SnapshotChoice>,
}
impl ManualSnapshotSession {
    pub const fn target(&self) -> ManualSnapshotTarget {
        ManualSnapshotTarget {
            id: self.id,
            revision: self.revision,
            baseline: self.before.id,
        }
    }
}
pub struct ManualSnapshotSessions {
    pub application_id: ApplicationId,
    pub entries: Vec<ManualSnapshotSession>,
}

/// Only an actual Store preparation supplies this private, nonClone binding.
pub(in crate::review::evidence_scan) struct ManualCaptureBinding {
    owner: UserSid,
    purpose: ManualSnapshotPurpose,
    session: Option<ManualSnapshotSessionId>,
    before: Option<ManualSnapshotSession>,
}
impl ManualCaptureBinding {
    pub(in crate::review::evidence_scan) const fn purpose(&self) -> ManualSnapshotPurpose {
        self.purpose
    }
    pub(in crate::review::evidence_scan) fn verify_owner(&self) -> Result<(), StorageError> {
        if current_owner()? == self.owner {
            Ok(())
        } else {
            Err(StorageError::SnapshotOwnerUnavailable)
        }
    }
}

pub(in crate::review::evidence_scan) struct ManualPrepare<'a> {
    pub purpose: ManualSnapshotPurpose,
    pub owner: &'a UserSid,
    pub cancel: &'a AtomicBool,
}
pub(in crate::review::evidence_scan) fn manual_owner() -> Result<UserSid, StorageError> {
    current_owner()
}

fn count(connection: &Connection) -> Result<i64, StorageError> {
    let count: i64 = sql(
        "manual_session_count",
        connection.query_row(
            "SELECT COUNT(*) FROM (SELECT id FROM manual_snapshot_sessions LIMIT 129)",
            [],
            |row| row.get(0),
        ),
    )?;
    if (0..=SESSION_LIMIT).contains(&count) {
        Ok(count)
    } else {
        Err(StorageError::SnapshotLimit)
    }
}
fn active_count(connection: &Connection, app: ApplicationId) -> Result<i64, StorageError> {
    count(connection)?;
    let count: i64 = sql(
        "manual_session_active_count",
        connection.query_row(
            "SELECT COUNT(*) FROM manual_snapshot_sessions WHERE application_id=?1 AND state=1",
            [app.to_string()],
            |row| row.get(0),
        ),
    )?;
    if (0..=1).contains(&count) {
        Ok(count)
    } else {
        Err(StorageError::CorruptDatabase)
    }
}
fn roles(connection: &Connection, id: EvidenceScanId) -> Result<i64, StorageError> {
    sql(
        "manual_session_graph_roles",
        connection.query_row(
            "SELECT COUNT(*) FROM manual_snapshot_sessions WHERE before_id=?1 OR after_id=?1",
            [id.to_string()],
            |row| row.get(0),
        ),
    )
}
struct RawSession {
    id: String,
    app: String,
    revision: u8,
    state: u8,
    start: i64,
    terminal: Option<i64>,
    before: String,
    after: Option<String>,
}
fn raw_session(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawSession> {
    Ok(RawSession {
        id: row.get(0)?,
        app: row.get(1)?,
        revision: row.get(2)?,
        state: row.get(3)?,
        start: row.get(4)?,
        terminal: row.get(5)?,
        before: row.get(6)?,
        after: row.get(7)?,
    })
}
// Actual bounded TEXT columns; SQL never returns an unbounded identifier even
// if an external editor bypassed the canonical table constraints.
const SESSION_COLUMNS: &str =
    "CASE WHEN typeof(id)='text' AND length(CAST(id AS BLOB))=36 THEN id END,
     CASE WHEN typeof(application_id)='text' AND length(CAST(application_id AS BLOB))=36 THEN application_id END,
     revision,state,started_at,terminal_at,
     CASE WHEN typeof(before_id)='text' AND length(CAST(before_id AS BLOB))=36 THEN before_id END,
     after_id";
fn ids_safe(connection: &Connection) -> Result<(), StorageError> {
    count(connection)?;
    let invalid: bool = sql(
        "manual_session_ids",
        connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM manual_snapshot_sessions WHERE
             typeof(id)!='text' OR length(CAST(id AS BLOB))!=36
             OR typeof(application_id)!='text' OR length(CAST(application_id AS BLOB))!=36
             OR typeof(before_id)!='text' OR length(CAST(before_id AS BLOB))!=36
             OR (after_id IS NOT NULL AND (typeof(after_id)!='text' OR length(CAST(after_id AS BLOB))!=36)))",
            [],
            |row| row.get(0),
        ),
    )?;
    if invalid {
        Err(StorageError::CorruptDatabase)
    } else {
        Ok(())
    }
}
fn graph_id(raw: &str) -> Result<EvidenceScanId, StorageError> {
    let id = EvidenceScanId::parse_str(raw).map_err(|_| StorageError::CorruptDatabase)?;
    if id.to_string() != raw {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(id)
}
fn timestamp(raw: i64) -> Result<TimestampMs, StorageError> {
    TimestampMs::new(raw).map_err(|_| StorageError::CorruptDatabase)
}
fn usable(header: &EvidenceScanHeader) -> bool {
    header.row_count > 0
        || header
            .coverage
            .iter()
            .any(|c| c.status == EvidenceCoverageStatus::Complete)
}
fn eligible_request(request: &EvidencePrepareRequest, owner: &UserSid) -> bool {
    request.review.expected_scope == ApplicationScope::User(owner.clone())
        && request
            .review
            .expected_identity
            .matches_scope(&request.review.expected_scope)
        && matches!(
            request.review.expected_identity,
            IdentityKey::Arp { .. } | IdentityKey::Msi { .. }
        )
        && request.mode == EvidenceScanMode::Quick
        && request.file_scope == EvidenceFileScope::InstallTreeOnly
        && request.msi_scope == EvidenceMsiScope::NotRequested
        && request.msi_registry_scope == EvidenceMsiRegistryScope::NotRequested
        && request.msi_service_scope == EvidenceMsiServiceScope::NotRequested
        && request.msi_selected.is_none()
        && request.executable_hint.is_none()
        && request.shortcut_hints.is_empty()
        && !request.shortcut_hints_limited
}
fn checked_choice(
    connection: &Connection,
    app: ApplicationId,
    id: EvidenceScanId,
    owner: &UserSid,
    budget: &Budget<'_>,
    require_usable: bool,
) -> Result<BoundChoice, StorageError> {
    budget.check()?;
    let bound =
        read_choice(connection, app, id, owner)?.ok_or(StorageError::SnapshotScopeUnavailable)?;
    let choice = bound.choice;
    cap_graph(connection, &choice, budget)?;
    let header = read_header(connection, id)?;
    if header.application_id != app
        || header.version != choice.version
        || header.started_at != choice.started_at
        || header.finished_at != choice.finished_at
        || header.row_count != choice.row_count
        || header.mode != Some(EvidenceScanMode::Quick)
        || header.file_scope != Some(EvidenceFileScope::InstallTreeOnly)
        || choice.mode != header.mode
        || choice.file_scope != header.file_scope
        || header.msi_scope != Some(EvidenceMsiScope::NotRequested)
        || header.msi_registry_scope != Some(EvidenceMsiRegistryScope::NotRequested)
        || header.msi_service_scope != Some(EvidenceMsiServiceScope::NotRequested)
        || header.msi.is_some()
        || header.msi_registry.is_some()
        || header.msi_services.is_some()
    {
        return Err(StorageError::SnapshotChanged);
    }
    if require_usable && !usable(&header) {
        return Err(StorageError::SnapshotScopeUnavailable);
    }
    budget.check()?;
    Ok(bound)
}
struct CheckedSession {
    session: ManualSnapshotSession,
    identity: Vec<u8>,
}
fn checked_session(
    connection: &Connection,
    expected_app: ApplicationId,
    raw: RawSession,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<CheckedSession, StorageError> {
    let id =
        ManualSnapshotSessionId::parse_str(&raw.id).map_err(|_| StorageError::CorruptDatabase)?;
    if id.to_string() != raw.id || raw.app != expected_app.to_string() {
        return Err(StorageError::CorruptDatabase);
    }
    let started_at = timestamp(raw.start)?;
    let terminal_at = raw.terminal.map(timestamp).transpose()?;
    let before_id = graph_id(&raw.before)?;
    let after_id = raw.after.as_deref().map(graph_id).transpose()?;
    let state = match (raw.state, raw.revision, terminal_at, after_id) {
        (1, 1, None, None) => ManualSnapshotState::Active,
        (2, 2, Some(end), Some(after)) if end >= started_at && after != before_id => {
            ManualSnapshotState::Finished
        }
        (3, 2, Some(end), None) if end >= started_at => ManualSnapshotState::Abandoned,
        _ => return Err(StorageError::CorruptDatabase),
    };
    if roles(connection, before_id)? != 1 || after_id.is_some_and(|after| after == before_id) {
        return Err(StorageError::CorruptDatabase);
    }
    let before = checked_choice(connection, expected_app, before_id, owner, budget, true)?;
    if before.choice.finished_at > started_at {
        return Err(StorageError::CorruptDatabase);
    }
    let after = if let Some(after_id) = after_id {
        if roles(connection, after_id)? != 1 {
            return Err(StorageError::CorruptDatabase);
        }
        let after = checked_choice(connection, expected_app, after_id, owner, budget, true)?;
        if after.identity != before.identity
            || after.choice.primary != before.choice.primary
            || after.choice.started_at < started_at
            || after.choice.started_at <= before.choice.finished_at
            || terminal_at.is_none_or(|end| after.choice.finished_at > end)
        {
            return Err(StorageError::CorruptDatabase);
        }
        Some(after.choice)
    } else {
        None
    };
    Ok(CheckedSession {
        session: ManualSnapshotSession {
            id,
            application_id: expected_app,
            revision: raw.revision,
            state,
            started_at,
            terminal_at,
            before: before.choice,
            after,
        },
        identity: before.identity,
    })
}
fn selected_session(
    connection: &Connection,
    app: ApplicationId,
    target: ManualSnapshotTarget,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<CheckedSession, StorageError> {
    selected_own_app(connection, app, owner)?;
    ids_safe(connection)?;
    if active_count(connection, app)? != 1 || target.revision != 1 {
        return Err(StorageError::SnapshotChanged);
    }
    let raw = sql(
        "manual_session_selected",
        connection
            .query_row(
                &format!("SELECT {SESSION_COLUMNS} FROM manual_snapshot_sessions WHERE id=?1 AND application_id=?2"),
                params![target.id.to_string(), app.to_string()],
                raw_session,
            )
            .optional(),
    )?
    .ok_or(StorageError::SnapshotChanged)?;
    let bound = checked_session(connection, app, raw, owner, budget)?;
    if bound.session.target() != target || bound.session.state != ManualSnapshotState::Active {
        return Err(StorageError::SnapshotChanged);
    }
    // Explicit selected action revalidates the full prior bounded graph, not
    // just the history header. Completeness/comparability is not inferred.
    let _ = capture(connection, &bound.session.before, owner, budget)?;
    Ok(bound)
}
fn list(
    connection: &Connection,
    app: ApplicationId,
    owner: &UserSid,
    budget: &Budget<'_>,
) -> Result<ManualSnapshotSessions, StorageError> {
    selected_own_app(connection, app, owner)?;
    ids_safe(connection)?;
    let active = active_count(connection, app)?;
    let mut statement = sql(
        "manual_sessions_list",
        connection.prepare(&format!(
            "SELECT {SESSION_COLUMNS} FROM manual_snapshot_sessions WHERE application_id=?1 ORDER BY started_at DESC,id ASC LIMIT 129"
        )),
    )?;
    let rows = sql(
        "manual_sessions_rows",
        statement.query_map([app.to_string()], raw_session),
    )?;
    let mut entries = Vec::new();
    for row in rows {
        budget.check()?;
        if entries.len() >= SESSION_LIMIT as usize {
            return Err(StorageError::SnapshotLimit);
        }
        entries.push(
            checked_session(
                connection,
                app,
                sql("manual_sessions_row", row)?,
                owner,
                budget,
            )?
            .session,
        );
    }
    if entries
        .iter()
        .filter(|s| s.state == ManualSnapshotState::Active)
        .count() as i64
        != active
    {
        return Err(StorageError::CorruptDatabase);
    }
    budget.check()?;
    Ok(ManualSnapshotSessions {
        application_id: app,
        entries,
    })
}
pub(in crate::review::evidence_scan) fn prepare(
    connection: &Connection,
    request: &EvidencePrepareRequest,
    capture_request: ManualPrepare<'_>,
    now: TimestampMs,
    deadline: Instant,
) -> Result<ManualCaptureBinding, StorageError> {
    let owner = capture_request.owner;
    let budget = Budget {
        cancel: capture_request.cancel,
        end: deadline.min(Instant::now() + WORK_LIMIT),
    };
    budget.check()?;
    if !eligible_request(request, owner) {
        return Err(StorageError::SnapshotScopeUnavailable);
    }
    let app = request.review.application_id;
    selected_own_app(connection, app, owner)?;
    let (session, before) = match capture_request.purpose {
        ManualSnapshotPurpose::Standalone => (None, None),
        ManualSnapshotPurpose::Begin => {
            ids_safe(connection)?;
            if count(connection)? == SESSION_LIMIT {
                return Err(StorageError::SnapshotLimit);
            }
            if active_count(connection, app)? != 0 {
                return Err(StorageError::SnapshotChanged);
            }
            (Some(ManualSnapshotSessionId::new()), None)
        }
        ManualSnapshotPurpose::Finish(target) => {
            let bound = selected_session(connection, app, target, owner, &budget)?;
            if bound.identity != encode(&request.review.expected_identity)?
                || now < bound.session.started_at
                || now <= bound.session.before.finished_at
            {
                return Err(StorageError::SnapshotChanged);
            }
            (Some(target.id), Some(bound.session))
        }
    };
    budget.check()?;
    Ok(ManualCaptureBinding {
        owner: owner.clone(),
        purpose: capture_request.purpose,
        session,
        before,
    })
}
/// Called only inside the actual F05 commit transaction, after graph insertion.
pub(in crate::review::evidence_scan) fn persist(
    txn: &Connection,
    anchor: &EvidenceScanAnchor,
    binding: &ManualCaptureBinding,
    recorded_at: TimestampMs,
    cancel: &AtomicBool,
) -> Result<(), StorageError> {
    let budget = Budget {
        cancel,
        end: anchor.deadline.min(Instant::now() + WORK_LIMIT),
    };
    let app = anchor.request.application_id;
    selected_own_app(txn, app, &binding.owner)?;
    let bound = checked_choice(
        txn,
        app,
        anchor.id,
        &binding.owner,
        &budget,
        binding.purpose != ManualSnapshotPurpose::Standalone,
    )?;
    if bound.choice.version != anchor.version
        || bound.identity != encode(&anchor.request.expected_identity)?
        || bound.choice.finished_at > recorded_at
    {
        return Err(StorageError::SnapshotChanged);
    }
    // The F05 insert already independently validated every new row, but the
    // same F11 bounds/provenance checks also validate use as a manual snapshot.
    let _ = capture(txn, &bound.choice, &binding.owner, &budget)?;
    match binding.purpose {
        ManualSnapshotPurpose::Standalone => {
            if binding.session.is_some() || binding.before.is_some() {
                return Err(StorageError::CorruptDatabase);
            }
        }
        ManualSnapshotPurpose::Begin => {
            ids_safe(txn)?;
            if active_count(txn, app)? != 0 || roles(txn, anchor.id)? != 0 {
                return Err(StorageError::SnapshotChanged);
            }
            if count(txn)? >= SESSION_LIMIT {
                return Err(StorageError::SnapshotLimit);
            }
            let id = binding.session.ok_or(StorageError::CorruptDatabase)?;
            if binding.before.is_some() {
                return Err(StorageError::CorruptDatabase);
            }
            sql("manual_session_begin",txn.execute(
                "INSERT INTO manual_snapshot_sessions(id,application_id,revision,state,started_at,terminal_at,before_id,after_id) VALUES(?1,?2,1,1,?3,NULL,?4,NULL)",
                params![id.to_string(),app.to_string(),recorded_at.get(),anchor.id.to_string()],
            ))?;
        }
        ManualSnapshotPurpose::Finish(target) => {
            let old = selected_session(txn, app, target, &binding.owner, &budget)?;
            if binding.session != Some(target.id)
                || binding.before != Some(old.session)
                || old.identity != bound.identity
                || bound.choice.started_at < old.session.started_at
                || bound.choice.started_at <= old.session.before.finished_at
                || roles(txn, anchor.id)? != 0
            {
                return Err(StorageError::SnapshotChanged);
            }
            let changed = sql("manual_session_finish",txn.execute(
                "UPDATE manual_snapshot_sessions SET revision=2,state=2,terminal_at=?1,after_id=?2 WHERE id=?3 AND application_id=?4 AND before_id=?5 AND revision=1 AND state=1 AND after_id IS NULL AND terminal_at IS NULL",
                params![recorded_at.get(),anchor.id.to_string(),target.id.to_string(),app.to_string(),target.baseline.to_string()],
            ))?;
            if changed != 1 {
                return Err(StorageError::SnapshotChanged);
            }
        }
    }
    budget.check()
}
fn abandon(
    txn: &Connection,
    app: ApplicationId,
    target: ManualSnapshotTarget,
    owner: &UserSid,
    recorded_at: TimestampMs,
    budget: &Budget<'_>,
) -> Result<ManualSnapshotSession, StorageError> {
    let old = selected_session(txn, app, target, owner, budget)?.session;
    if recorded_at < old.started_at {
        return Err(StorageError::SnapshotChanged);
    }
    budget.check()?;
    let changed = sql("manual_session_abandon",txn.execute(
        "UPDATE manual_snapshot_sessions SET revision=2,state=3,terminal_at=?1 WHERE id=?2 AND application_id=?3 AND before_id=?4 AND revision=1 AND state=1 AND after_id IS NULL AND terminal_at IS NULL",
        params![recorded_at.get(),target.id.to_string(),app.to_string(),target.baseline.to_string()],
    ))?;
    if changed != 1 {
        return Err(StorageError::SnapshotChanged);
    }
    Ok(ManualSnapshotSession {
        revision: 2,
        state: ManualSnapshotState::Abandoned,
        terminal_at: Some(recorded_at),
        ..old
    })
}
impl Store {
    pub fn manual_snapshot_sessions(
        &self,
        app: ApplicationId,
        cancel: &AtomicBool,
    ) -> Result<ManualSnapshotSessions, StorageError> {
        let budget = Budget::new(cancel)?;
        let owner = current_owner()?;
        let txn = sql(
            "manual_sessions_read_begin",
            self.connection.unchecked_transaction(),
        )?;
        let result = list(&txn, app, &owner, &budget)?;
        sql("manual_sessions_read_end", txn.commit())?;
        budget.check()?;
        if current_owner()? != owner {
            return Err(StorageError::SnapshotOwnerUnavailable);
        }
        budget.check()?;
        Ok(result)
    }
    pub fn abandon_manual_snapshot_session(
        &mut self,
        app: ApplicationId,
        target: ManualSnapshotTarget,
        cancel: &AtomicBool,
    ) -> Result<ManualSnapshotSession, StorageError> {
        let budget = Budget::new(cancel)?;
        let owner = current_owner()?;
        let (now, _) = self.review_clock.now()?;
        let txn = sql(
            "manual_session_abandon_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let result = abandon(&txn, app, target, &owner, now, &budget)?;
        budget.check()?;
        let (last, _) = self.review_clock.now()?;
        if last < now {
            return Err(StorageError::SnapshotChanged);
        }
        if current_owner()? != owner {
            return Err(StorageError::SnapshotOwnerUnavailable);
        }
        budget.check()?;
        sql("manual_session_abandon_commit", txn.commit())?;
        Ok(result)
    }
    #[cfg(test)]
    pub(crate) fn manual_snapshot_sessions_for_test(
        &self,
        app: ApplicationId,
        owner: &UserSid,
        cancel: &AtomicBool,
    ) -> Result<ManualSnapshotSessions, StorageError> {
        let budget = Budget::new(cancel)?;
        let txn = sql(
            "manual_sessions_fixture_read",
            self.connection.unchecked_transaction(),
        )?;
        let result = list(&txn, app, owner, &budget)?;
        sql("manual_sessions_fixture_read_end", txn.commit())?;
        Ok(result)
    }
    #[cfg(test)]
    pub(crate) fn abandon_manual_snapshot_session_for_test(
        &mut self,
        app: ApplicationId,
        target: ManualSnapshotTarget,
        owner: &UserSid,
        now: TimestampMs,
        cancel: &AtomicBool,
    ) -> Result<ManualSnapshotSession, StorageError> {
        let budget = Budget::new(cancel)?;
        let txn = sql(
            "manual_session_fixture_abandon",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let result = abandon(&txn, app, target, owner, now, &budget)?;
        budget.check()?;
        sql("manual_session_fixture_commit", txn.commit())?;
        Ok(result)
    }
}
