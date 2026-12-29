//! Local inert rule catalog and exact current observation review. All writes
//! are single local SQLite transactions; no filesystem/registry/source access.
use super::*;
use rustyclear_domain::{
    LocalRuleDefinition, MAX_LOCAL_RULE_CHANGE_PAGE, MAX_LOCAL_RULE_CHANGES,
    MAX_LOCAL_RULE_REVISIONS, MAX_LOCAL_RULES, MAX_RULE_RECORD_BYTES, RuleCaptureProvenance,
    RuleEffect, RuleEvaluation, RuleEvaluationReport, RuleEvaluationStatus, RuleId,
    RuleRequirements, RuleVersion,
};
mod evaluation;
mod matcher;
pub(super) fn persist_evaluation(
    txn: &Connection,
    anchor: &EvidenceScanAnchor,
    result: &EvidenceScanResult,
    cancel: &AtomicBool,
) -> Result<(), StorageError> {
    evaluation::persist_evaluation(txn, anchor, result, cancel)
}

#[derive(Clone)]
pub struct RuleAuthorRequest {
    pub current: DryRunRequest,
    pub version: PlanVersion,
    pub scan_id: EvidenceScanId,
    pub object_id: rustyclear_domain::ObjectId,
    pub effect: RuleEffect,
    pub requirements: RuleRequirements,
    pub edit: Option<RuleVersion>,
}
pub struct RuleDraft {
    request: RuleAuthorRequest,
    definition: LocalRuleDefinition,
    seal: ReviewSeal,
    generation: u64,
    expected_active: Option<u32>,
}
impl RuleDraft {
    pub const fn definition(&self) -> &LocalRuleDefinition {
        &self.definition
    }
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSaveMode {
    KeepInactive,
    ActivateReviewed,
}
#[derive(Clone)]
pub struct RuleActivationRequest {
    pub current: DryRunRequest,
    pub version: PlanVersion,
    pub scan_id: EvidenceScanId,
    pub object_id: rustyclear_domain::ObjectId,
    pub rule: RuleVersion,
    pub expected_active: Option<u32>,
    pub expected_generation: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleChangeKind {
    Created = 1,
    Revised,
    Activated,
    RolledBack,
    Deactivated,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleChange {
    pub sequence: u64,
    pub at: TimestampMs,
    pub kind: RuleChangeKind,
    pub revision: u32,
    pub previous_active: Option<u32>,
    pub next_active: Option<u32>,
}
pub struct RuleSummary {
    pub latest: LocalRuleDefinition,
    pub active_revision: Option<u32>,
    pub active_effect: Option<RuleEffect>,
}
pub struct RuleCatalog {
    pub generation: u64,
    pub rules: Vec<RuleSummary>,
}
pub struct RuleDetail {
    pub generation: u64,
    pub id: RuleId,
    pub latest_revision: u32,
    pub active_revision: Option<u32>,
    pub revisions: Vec<LocalRuleDefinition>,
    pub changes: Vec<RuleChange>,
    pub changes_truncated: bool,
}

fn check_rule(cancel: &AtomicBool) -> Result<(), StorageError> {
    if cancel.load(AtomicOrdering::Acquire) {
        return Err(StorageError::RuleCancelled);
    }
    Ok(())
}
fn generation(connection: &Connection) -> Result<u64, StorageError> {
    let generation: i64 = sql(
        "rules_generation",
        connection.query_row(
            "SELECT generation FROM rule_catalog_state WHERE singleton=1",
            [],
            |row| row.get(0),
        ),
    )?;
    let (tail, count): (i64, i64) = sql(
        "rules_change_tail",
        connection.query_row(
            "SELECT COALESCE(MAX(sequence),0),COUNT(*) FROM rule_changes",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ),
    )?;
    if generation < 0
        || generation as u64 > MAX_LOCAL_RULE_CHANGES
        || generation != tail
        || generation != count
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(generation as u64)
}
fn parse_rule(raw: &str) -> Result<RuleId, StorageError> {
    let id = RuleId::parse_str(raw).map_err(|_| StorageError::CorruptDatabase)?;
    if id.to_string() != raw {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(id)
}
fn checked_revision(revision: u32) -> Result<u32, StorageError> {
    if !(1..=MAX_LOCAL_RULE_REVISIONS).contains(&revision) {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(revision)
}
fn active(connection: &Connection, id: RuleId) -> Result<Option<u32>, StorageError> {
    let raw: Option<u32> = sql(
        "rules_active",
        connection
            .query_row(
                "SELECT revision FROM rule_active WHERE rule_id=?1",
                [id.to_string()],
                |row| row.get(0),
            )
            .optional(),
    )?;
    let pointer = raw.map(checked_revision).transpose()?;
    let last: Option<Option<u32>> = sql("rules_active_history",connection.query_row(
        "SELECT next_active FROM rule_changes WHERE rule_id=?1 ORDER BY sequence DESC LIMIT 1",
        [id.to_string()], |row| row.get(0)).optional())?;
    let history = last.flatten().map(checked_revision).transpose()?;
    if pointer != history || (last.is_none() && latest(connection, id)?.is_some()) {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(pointer)
}
fn latest(connection: &Connection, id: RuleId) -> Result<Option<u32>, StorageError> {
    let raw: Option<u32> = sql(
        "rules_latest",
        connection.query_row(
            "SELECT MAX(revision) FROM rule_revisions WHERE rule_id=?1",
            [id.to_string()],
            |row| row.get(0),
        ),
    )?;
    raw.map(checked_revision).transpose()
}
fn families(connection: &Connection) -> Result<Vec<RuleId>, StorageError> {
    let mut statement = sql(
        "rules_families",
        connection.prepare("SELECT id FROM rules ORDER BY id LIMIT 129"),
    )?;
    let rows = sql(
        "rules_family_rows",
        statement.query_map([], |row| row.get::<_, String>(0)),
    )?;
    let mut ids = Vec::new();
    for row in rows {
        if ids.len() >= MAX_LOCAL_RULES {
            return Err(StorageError::CorruptDatabase);
        }
        ids.push(parse_rule(&sql("rules_family_row", row)?)?);
    }
    Ok(ids)
}
fn read_definition(
    connection: &Connection,
    version: RuleVersion,
) -> Result<LocalRuleDefinition, StorageError> {
    version
        .validate()
        .map_err(|_| StorageError::InvalidRecord("rule revision"))?;
    type DefinitionRow = (Vec<u8>, String, String, String);
    let (raw,app,scan,object):DefinitionRow=sql("rules_definition",connection.query_row(
        "SELECT v.record,r.application_id,v.capture_scan,v.capture_object FROM rule_revisions v JOIN rules r ON r.id=v.rule_id WHERE v.rule_id=?1 AND v.revision=?2",
        params![version.id.to_string(),version.revision],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))))?;
    if raw.len() > MAX_RULE_RECORD_BYTES {
        return Err(StorageError::CorruptDatabase);
    }
    let definition: LocalRuleDefinition = decode(&raw)?;
    definition
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    if definition.version != version
        || encode(&definition)? != raw
        || definition.application_id.to_string() != app
        || definition.captured.scan_id.to_string() != scan
        || definition.captured.object_id.to_string() != object
    {
        return Err(StorageError::CorruptDatabase);
    }
    let header = read_header(connection, definition.captured.scan_id)?;
    let bound = seal::read(connection, header.version)?;
    let capture_identity: IdentityKey = decode(&bound.identity)?;
    let capture_mode: u8 = sql(
        "rules_capture_mode",
        connection.query_row(
            "SELECT mode FROM evidence_rule_scan_modes WHERE scan_id=?1",
            [&scan],
            |row| row.get(0),
        ),
    )?;
    if header.application_id != definition.application_id
        || header.version.id != definition.captured.plan_id
        || header.version.revision != definition.captured.plan_revision
        || definition.created_at < header.finished_at
        || bound.plan.application_id() != definition.application_id
        || bound.plan.scope() != &definition.scope
        || capture_identity != definition.identity
        || bound.sealed.is_none()
        || capture_mode != 1
    {
        return Err(StorageError::CorruptDatabase);
    }
    let ordinal: u32 = sql(
        "rules_capture_object",
        connection.query_row(
            "SELECT ordinal FROM evidence_objects WHERE scan_id=?1 AND object_id=?2",
            params![&scan, &object],
            |row| row.get(0),
        ),
    )?;
    let row = read_object(connection, &header, ordinal)?;
    let root = if matches!(
        &definition.reference,
        rustyclear_domain::RuleReference::File { .. }
    ) {
        let ordinal:u32 = sql("rules_capture_root", connection.query_row(
            "SELECT ordinal FROM evidence_file_object_provenance WHERE scan_id=?1 AND origin<>4 ORDER BY ordinal LIMIT 1", [&scan], |row| row.get(0)))?;
        Some(read_object(connection, &header, ordinal)?)
    } else {
        None
    };
    let reference = matcher::reference(
        &row,
        root.as_ref(),
        &definition.scope,
        definition.requirements,
    )
    .ok_or(StorageError::CorruptDatabase)?;
    if !matcher::same_reference(&definition.reference, &reference)? {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(definition)
}
fn same_family(a: &LocalRuleDefinition, b: &LocalRuleDefinition) -> Result<bool, StorageError> {
    Ok(a.application_id == b.application_id
        && a.identity == b.identity
        && a.scope == b.scope
        && matcher::same_reference(&a.reference, &b.reference)?)
}
fn read_catalog(connection: &Connection) -> Result<RuleCatalog, StorageError> {
    let generation = generation(connection)?;
    let mut rules = Vec::new();
    for id in families(connection)? {
        let revision = latest(connection, id)?.ok_or(StorageError::CorruptDatabase)?;
        let latest = read_definition(connection, RuleVersion { id, revision })?;
        let active_revision = active(connection, id)?;
        let active_effect = active_revision
            .map(|revision| {
                read_definition(connection, RuleVersion { id, revision }).and_then(|rule| {
                    if !same_family(&latest, &rule)? {
                        return Err(StorageError::CorruptDatabase);
                    }
                    Ok(rule.effect)
                })
            })
            .transpose()?;
        rules.push(RuleSummary {
            latest,
            active_revision,
            active_effect,
        });
    }
    Ok(RuleCatalog { generation, rules })
}
fn read_detail(connection: &Connection, id: RuleId) -> Result<RuleDetail, StorageError> {
    let generation = generation(connection)?;
    let latest_revision = latest(connection, id)?.ok_or(StorageError::NotFound("local rule"))?;
    let active_revision = active(connection, id)?;
    let mut revisions: Vec<LocalRuleDefinition> = Vec::new();
    for revision in 1..=latest_revision {
        let rule = read_definition(connection, RuleVersion { id, revision })?;
        if let Some(first) = revisions.first()
            && !same_family(first, &rule)?
        {
            return Err(StorageError::CorruptDatabase);
        }
        revisions.push(rule);
    }
    if active_revision.is_some_and(|revision| revision > latest_revision) {
        return Err(StorageError::CorruptDatabase);
    }
    let mut changes = Vec::new();
    let mut stmt=sql("rules_changes_page",connection.prepare("SELECT sequence,at,kind,revision,previous_active,next_active FROM rule_changes WHERE rule_id=?1 ORDER BY sequence DESC LIMIT 65"))?;
    let rows = sql(
        "rules_change_rows",
        stmt.query_map([id.to_string()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, u8>(2)?,
                row.get::<_, u32>(3)?,
                row.get::<_, Option<u32>>(4)?,
                row.get::<_, Option<u32>>(5)?,
            ))
        }),
    )?;
    let mut changes_truncated = false;
    for row in rows {
        if changes.len() >= MAX_LOCAL_RULE_CHANGE_PAGE as usize {
            changes_truncated = true;
            break;
        }
        let (seq, at, code, revision, previous_active, next_active) = sql("rules_change_row", row)?;
        let kind = match code {
            1 => RuleChangeKind::Created,
            2 => RuleChangeKind::Revised,
            3 => RuleChangeKind::Activated,
            4 => RuleChangeKind::RolledBack,
            5 => RuleChangeKind::Deactivated,
            _ => return Err(StorageError::CorruptDatabase),
        };
        let before = previous_active.map(checked_revision).transpose()?;
        let after = next_active.map(checked_revision).transpose()?;
        checked_revision(revision)?;
        let valid = match kind {
            RuleChangeKind::Created => revision == 1 && before.is_none() && after.is_none(),
            RuleChangeKind::Revised => revision > 1 && before == after,
            RuleChangeKind::Activated | RuleChangeKind::RolledBack => {
                after == Some(revision) && before != after
            }
            RuleChangeKind::Deactivated => before == Some(revision) && after.is_none(),
        };
        if !valid
            || seq <= 0
            || seq as u64 > generation
            || revision > latest_revision
            || before.is_some_and(|r| r > latest_revision)
            || after.is_some_and(|r| r > latest_revision)
        {
            return Err(StorageError::CorruptDatabase);
        }
        changes.push(RuleChange {
            sequence: seq as u64,
            at: TimestampMs::new(at).map_err(|_| StorageError::CorruptDatabase)?,
            kind,
            revision,
            previous_active: before,
            next_active: after,
        });
    }
    if changes
        .first()
        .is_none_or(|change| change.next_active != active_revision)
        || changes
            .windows(2)
            .any(|pair| pair[0].previous_active != pair[1].next_active)
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(RuleDetail {
        generation,
        id,
        latest_revision,
        active_revision,
        revisions,
        changes,
        changes_truncated,
    })
}

struct CurrentGraph {
    header: EvidenceScanHeader,
    rows: Vec<EvidenceGraphRow>,
    target: Option<usize>,
    seal: ReviewSeal,
}
impl CurrentGraph {
    fn observed(&self) -> matcher::Observed<'_> {
        matcher::Observed {
            rows: &self.rows,
            origins: &self.header.origin_coverage,
            file_origins: &self.header.file_origin_coverage,
        }
    }
    fn target(&self) -> Result<&EvidenceGraphRow, StorageError> {
        self.target
            .map(|index| &self.rows[index])
            .ok_or(StorageError::NotFound("observed rule target"))
    }
}
struct Proof<'a> {
    current: &'a DryRunRequest,
    version: PlanVersion,
    scan_id: EvidenceScanId,
    object_id: Option<rustyclear_domain::ObjectId>,
}
impl<'a> From<&'a RuleAuthorRequest> for Proof<'a> {
    fn from(r: &'a RuleAuthorRequest) -> Self {
        Self {
            current: &r.current,
            version: r.version,
            scan_id: r.scan_id,
            object_id: Some(r.object_id),
        }
    }
}
impl<'a> From<&'a RuleActivationRequest> for Proof<'a> {
    fn from(r: &'a RuleActivationRequest) -> Self {
        Self {
            current: &r.current,
            version: r.version,
            scan_id: r.scan_id,
            object_id: Some(r.object_id),
        }
    }
}
fn current_graph(
    connection: &Connection,
    proof: Proof<'_>,
    now: TimestampMs,
    effective: TimestampMs,
    cancel: &AtomicBool,
) -> Result<CurrentGraph, StorageError> {
    check_rule(cancel)?;
    if proof
        .current
        .previous
        .is_some_and(|version| version != proof.version)
    {
        return Err(StorageError::EvidenceStale);
    }
    verify_review_high_water(connection, now).map_err(binding_error)?;
    verify_latest_revision(connection, proof.version).map_err(binding_error)?;
    let current =
        current_evidence(connection, proof.current, now, effective).map_err(binding_error)?;
    let sealed = seal::read(connection, proof.version).map_err(binding_error)?;
    let seal = sealed
        .compare_current(
            proof.current,
            &current.scan,
            &current.identity,
            current.material,
            now,
            effective,
        )
        .map_err(binding_error)?;
    let mut stmt=sql("rules_latest_graph",connection.prepare(
        "SELECT id,finished_at FROM evidence_scans WHERE application_id=?1 AND inventory_scan_id=?2 ORDER BY rowid DESC LIMIT 2"))?;
    let rows = sql(
        "rules_latest_graph_rows",
        stmt.query_map(
            params![proof.current.application_id.to_string(), &current.scan],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        ),
    )?;
    let mut latest = Vec::new();
    for row in rows {
        latest.push(sql("rules_latest_graph_row", row)?);
    }
    if latest
        .first()
        .is_none_or(|(id, _)| id != &proof.scan_id.to_string())
        || latest.get(1).is_some_and(|other| other.1 >= latest[0].1)
    {
        return Err(StorageError::EvidenceStale);
    }
    let header = read_header(connection, proof.scan_id)?;
    if header.application_id != proof.current.application_id
        || header.version != proof.version
        || header.finished_at > now
        || header.mode.is_none()
        || header.file_scope.is_none()
    {
        return Err(StorageError::EvidenceStale);
    }
    let current_mode: u8 = sql(
        "rules_current_graph_mode",
        connection.query_row(
            "SELECT mode FROM evidence_rule_scan_modes WHERE scan_id=?1",
            [proof.scan_id.to_string()],
            |row| row.get(0),
        ),
    )?;
    if current_mode != 1 {
        return Err(StorageError::EvidenceStale);
    }
    let mut graph_rows = Vec::with_capacity(header.row_count as usize);
    let mut target = None;
    for ordinal in 0..header.row_count {
        check_rule(cancel)?;
        let row = read_object(connection, &header, ordinal)?;
        if Some(row.candidate.object.id) == proof.object_id
            && target.replace(ordinal as usize).is_some()
        {
            return Err(StorageError::CorruptDatabase);
        }
        graph_rows.push(row);
    }
    check_rule(cancel)?;
    if proof.object_id.is_some() && target.is_none() {
        return Err(StorageError::NotFound("observed rule target"));
    }
    Ok(CurrentGraph {
        header,
        rows: graph_rows,
        target,
        seal,
    })
}
fn can_match_current(
    rule: &LocalRuleDefinition,
    current: &DryRunRequest,
    graph: &CurrentGraph,
) -> Result<(), StorageError> {
    if rule.application_id != current.application_id
        || rule.identity != current.expected_identity
        || rule.scope != current.expected_scope
    {
        return Err(StorageError::Conflict("rule identity or scope"));
    }
    let evaluated = matcher::evaluate(rule, &graph.observed())?;
    if evaluated.status != RuleEvaluationStatus::Matched
        || evaluated.object_id != Some(graph.target()?.candidate.object.id)
    {
        return Err(StorageError::Conflict("rule current reference evidence"));
    }
    Ok(())
}
fn reserve_events(
    connection: &Connection,
    generation: u64,
    requested: u64,
    adding_active: bool,
) -> Result<(), StorageError> {
    let active_count: i64 = sql(
        "rules_active_count",
        connection.query_row("SELECT COUNT(*) FROM rule_active", [], |row| row.get(0)),
    )?;
    if active_count < 0 || active_count as usize > MAX_LOCAL_RULES {
        return Err(StorageError::CorruptDatabase);
    }
    // Keep enough capacity for explicit disabling of every current active rule.
    let reserve = active_count as u64 + u64::from(adding_active);
    if generation.saturating_add(requested).saturating_add(reserve) > MAX_LOCAL_RULE_CHANGES {
        return Err(StorageError::Limit("local rule history"));
    }
    Ok(())
}
fn append_change(
    connection: &Connection,
    id: RuleId,
    change: RuleChange,
) -> Result<(), StorageError> {
    if change.sequence == 0 || change.sequence > MAX_LOCAL_RULE_CHANGES {
        return Err(StorageError::Limit("local rule history"));
    }
    let seq = change.sequence as i64;
    sql("rules_change",connection.execute(
        "INSERT INTO rule_changes(sequence,rule_id,revision,kind,at,previous_active,next_active) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![seq,id.to_string(),change.revision,change.kind as u8,change.at.get(),change.previous_active,change.next_active]))?;
    let updated = sql(
        "rules_generation_update",
        connection.execute(
            "UPDATE rule_catalog_state SET generation=?1 WHERE singleton=1 AND generation=?2",
            params![seq, seq - 1],
        ),
    )?;
    if updated != 1 {
        return Err(StorageError::Conflict("rule catalog generation"));
    }
    Ok(())
}
fn set_active(
    connection: &Connection,
    rule: RuleVersion,
    previous: Option<u32>,
    latest_revision: u32,
    next_generation: u64,
    now: TimestampMs,
) -> Result<(), StorageError> {
    if previous == Some(rule.revision) {
        return Err(StorageError::Conflict("rule already active"));
    }
    sql("rules_set_active",connection.execute("INSERT INTO rule_active(rule_id,revision) VALUES(?1,?2) ON CONFLICT(rule_id) DO UPDATE SET revision=excluded.revision",params![rule.id.to_string(),rule.revision]))?;
    append_change(
        connection,
        rule.id,
        RuleChange {
            sequence: next_generation,
            at: now,
            kind: if rule.revision < latest_revision {
                RuleChangeKind::RolledBack
            } else {
                RuleChangeKind::Activated
            },
            revision: rule.revision,
            previous_active: previous,
            next_active: Some(rule.revision),
        },
    )
}
fn build_draft(
    connection: &Connection,
    request: &RuleAuthorRequest,
    now: TimestampMs,
    effective: TimestampMs,
    cancel: &AtomicBool,
) -> Result<RuleDraft, StorageError> {
    let graph = current_graph(connection, request.into(), now, effective, cancel)?;
    let current = &request.current;
    let reference = matcher::reference(
        graph.target()?,
        graph.observed().first_root(),
        &current.expected_scope,
        request.requirements,
    )
    .ok_or(StorageError::InvalidRecord(
        "unsupported observed rule reference",
    ))?;
    let generation = generation(connection)?;
    let (id, revision, reference, expected_active) = if let Some(edit) = request.edit {
        if latest(connection, edit.id)? != Some(edit.revision) {
            return Err(StorageError::Conflict("rule revision stale"));
        }
        let prior = read_definition(connection, edit)?;
        if prior.application_id != current.application_id
            || prior.identity != current.expected_identity
            || prior.scope != current.expected_scope
            || !matcher::same_reference(&prior.reference, &reference)?
        {
            return Err(StorageError::Conflict("rule revision reference"));
        }
        let revision = edit
            .revision
            .checked_add(1)
            .filter(|r| *r <= MAX_LOCAL_RULE_REVISIONS)
            .ok_or(StorageError::Limit("rule revisions"))?;
        (
            edit.id,
            revision,
            prior.reference,
            active(connection, edit.id)?,
        )
    } else {
        let ids = families(connection)?;
        if ids.len() >= MAX_LOCAL_RULES {
            return Err(StorageError::Limit("local rules"));
        }
        for id in ids {
            check_rule(cancel)?;
            let revision = latest(connection, id)?.ok_or(StorageError::CorruptDatabase)?;
            let rule = read_definition(connection, RuleVersion { id, revision })?;
            if rule.application_id == current.application_id
                && rule.identity == current.expected_identity
                && rule.scope == current.expected_scope
                && matcher::same_reference(&rule.reference, &reference)?
            {
                return Err(StorageError::Conflict("matching local rule already exists"));
            }
        }
        (RuleId::new(), 1, reference, None)
    };
    let definition = LocalRuleDefinition {
        schema_version: 1,
        version: RuleVersion { id, revision },
        application_id: current.application_id,
        identity: current.expected_identity.clone(),
        scope: current.expected_scope.clone(),
        reference,
        effect: request.effect,
        requirements: request.requirements,
        captured: RuleCaptureProvenance {
            scan_id: request.scan_id,
            object_id: request.object_id,
            plan_id: request.version.id,
            plan_revision: request.version.revision,
        },
        created_at: now,
    };
    definition
        .validate()
        .map_err(|_| StorageError::InvalidRecord("local rule"))?;
    if encode(&definition)?.len() > MAX_RULE_RECORD_BYTES {
        return Err(StorageError::Limit("rule record"));
    }
    check_rule(cancel)?;
    Ok(RuleDraft {
        request: request.clone(),
        definition,
        seal: graph.seal,
        generation,
        expected_active,
    })
}
fn verify_activation_in(
    connection: &Connection,
    request: &RuleActivationRequest,
    now: TimestampMs,
    effective: TimestampMs,
    cancel: &AtomicBool,
) -> Result<(LocalRuleDefinition, u32), StorageError> {
    check_rule(cancel)?;
    if generation(connection)? != request.expected_generation
        || active(connection, request.rule.id)? != request.expected_active
    {
        return Err(StorageError::Conflict("rule state changed"));
    }
    if request.expected_active == Some(request.rule.revision) {
        return Err(StorageError::Conflict("rule already active"));
    }
    let latest =
        latest(connection, request.rule.id)?.ok_or(StorageError::NotFound("local rule"))?;
    let rule = read_definition(connection, request.rule)?;
    let newest = read_definition(
        connection,
        RuleVersion {
            id: request.rule.id,
            revision: latest,
        },
    )?;
    if !same_family(&rule, &newest)? {
        return Err(StorageError::CorruptDatabase);
    }
    let graph = current_graph(connection, request.into(), now, effective, cancel)?;
    can_match_current(&rule, &request.current, &graph)?;
    check_rule(cancel)?;
    Ok((rule, latest))
}
impl Store {
    pub fn rule_catalog(&self) -> Result<RuleCatalog, StorageError> {
        let txn = sql(
            "rules_catalog_begin",
            self.connection.unchecked_transaction(),
        )?;
        let catalog = read_catalog(&txn)?;
        sql("rules_catalog_end", txn.commit())?;
        Ok(catalog)
    }
    pub fn rule_detail(&self, id: RuleId) -> Result<RuleDetail, StorageError> {
        let txn = sql(
            "rules_detail_begin",
            self.connection.unchecked_transaction(),
        )?;
        let detail = read_detail(&txn, id)?;
        sql("rules_detail_end", txn.commit())?;
        Ok(detail)
    }
    pub fn prepare_rule_draft(
        &mut self,
        request: &RuleAuthorRequest,
        cancel: &AtomicBool,
    ) -> Result<RuleDraft, StorageError> {
        check_rule(cancel)?;
        let (now, effective) = self.review_clock.now().map_err(binding_error)?;
        self.prepare_rule_draft_times(request, now, effective, cancel)
    }
    fn prepare_rule_draft_times(
        &self,
        request: &RuleAuthorRequest,
        now: TimestampMs,
        effective: TimestampMs,
        cancel: &AtomicBool,
    ) -> Result<RuleDraft, StorageError> {
        check_rule(cancel)?;
        let txn = sql("rules_draft_begin", self.connection.unchecked_transaction())?;
        let draft = build_draft(&txn, request, now, effective, cancel)?;
        check_rule(cancel)?;
        sql("rules_draft_end", txn.commit())?;
        Ok(draft)
    }
    pub fn save_rule_draft(
        &mut self,
        draft: &RuleDraft,
        mode: RuleSaveMode,
        cancel: &AtomicBool,
    ) -> Result<RuleDetail, StorageError> {
        check_rule(cancel)?;
        let (now, effective) = self.review_clock.now().map_err(binding_error)?;
        self.save_rule_draft_times(draft, mode, now, effective, true, cancel)
    }
    fn save_rule_draft_times(
        &mut self,
        draft: &RuleDraft,
        mode: RuleSaveMode,
        now: TimestampMs,
        effective: TimestampMs,
        refresh_clock: bool,
        cancel: &AtomicBool,
    ) -> Result<RuleDetail, StorageError> {
        check_rule(cancel)?;
        let txn = sql(
            "rules_save_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let generation = generation(&txn)?;
        if generation != draft.generation {
            return Err(StorageError::Conflict("rule catalog changed"));
        }
        let graph = current_graph(&txn, (&draft.request).into(), now, effective, cancel)?;
        if graph.seal != draft.seal {
            return Err(StorageError::EvidenceStale);
        }
        let rule_id = draft.definition.version.id;
        let revision = draft.definition.version.revision;
        if active(&txn, rule_id)? != draft.expected_active {
            return Err(StorageError::Conflict("active rule changed"));
        }
        let expected = revision.checked_sub(1).filter(|n| *n > 0);
        if latest(&txn, rule_id)? != expected {
            return Err(StorageError::Conflict("rule revision changed"));
        }
        let Some(reference) = matcher::reference(
            graph.target()?,
            graph.observed().first_root(),
            &draft.definition.scope,
            draft.definition.requirements,
        ) else {
            return Err(StorageError::EvidenceStale);
        };
        if !matcher::same_reference(&draft.definition.reference, &reference)? {
            return Err(StorageError::EvidenceStale);
        }
        let mut rule = draft.definition.clone();
        rule.created_at = now;
        if mode == RuleSaveMode::ActivateReviewed {
            can_match_current(&rule, &draft.request.current, &graph)?;
        }
        reserve_events(
            &txn,
            generation,
            if mode == RuleSaveMode::ActivateReviewed {
                2
            } else {
                1
            },
            mode == RuleSaveMode::ActivateReviewed && draft.expected_active.is_none(),
        )?;
        if revision == 1 {
            if families(&txn)?.len() >= MAX_LOCAL_RULES {
                return Err(StorageError::Limit("local rules"));
            }
            sql(
                "rules_family_insert",
                txn.execute(
                    "INSERT INTO rules(id,application_id) VALUES(?1,?2)",
                    params![rule_id.to_string(), rule.application_id.to_string()],
                ),
            )?;
        } else {
            let prior = read_definition(
                &txn,
                RuleVersion {
                    id: rule_id,
                    revision: revision - 1,
                },
            )?;
            if !same_family(&rule, &prior)? {
                return Err(StorageError::Conflict("rule family reference"));
            }
        }
        let raw = encode(&rule)?;
        if raw.len() > MAX_RULE_RECORD_BYTES {
            return Err(StorageError::Limit("rule record"));
        }
        sql("rules_revision_insert",txn.execute("INSERT INTO rule_revisions(rule_id,revision,capture_scan,capture_object,record) VALUES(?1,?2,?3,?4,?5)",params![rule_id.to_string(),revision,rule.captured.scan_id.to_string(),rule.captured.object_id.to_string(),raw]))?;
        append_change(
            &txn,
            rule_id,
            RuleChange {
                sequence: generation + 1,
                at: now,
                kind: if revision == 1 {
                    RuleChangeKind::Created
                } else {
                    RuleChangeKind::Revised
                },
                revision,
                previous_active: draft.expected_active,
                next_active: draft.expected_active,
            },
        )?;
        if mode == RuleSaveMode::ActivateReviewed {
            set_active(
                &txn,
                rule.version,
                draft.expected_active,
                revision,
                generation + 2,
                now,
            )?;
        }
        let detail = read_detail(&txn, rule_id)?;
        if refresh_clock {
            let (wall, eff) = self.review_clock.now().map_err(binding_error)?;
            if wall < now
                || eff.get()
                    >= draft
                        .request
                        .current
                        .expected_observed_at
                        .get()
                        .checked_add(DRY_RUN_REVIEW_WINDOW_MS)
                        .ok_or(StorageError::EvidenceStale)?
            {
                return Err(StorageError::EvidenceStale);
            }
        }
        check_rule(cancel)?;
        sql("rules_save_commit", txn.commit())?;
        Ok(detail)
    }
    pub fn verify_rule_activation(
        &mut self,
        request: &RuleActivationRequest,
        cancel: &AtomicBool,
    ) -> Result<(), StorageError> {
        check_rule(cancel)?;
        let (now, effective) = self.review_clock.now().map_err(binding_error)?;
        let txn = sql(
            "rules_activate_review",
            self.connection.unchecked_transaction(),
        )?;
        verify_activation_in(&txn, request, now, effective, cancel)?;
        check_rule(cancel)?;
        sql("rules_activate_review_end", txn.commit())
    }
    pub fn activate_rule(
        &mut self,
        request: &RuleActivationRequest,
        cancel: &AtomicBool,
    ) -> Result<RuleDetail, StorageError> {
        check_rule(cancel)?;
        let (now, effective) = self.review_clock.now().map_err(binding_error)?;
        self.activate_rule_times(request, now, effective, true, cancel)
    }
    fn activate_rule_times(
        &mut self,
        request: &RuleActivationRequest,
        now: TimestampMs,
        effective: TimestampMs,
        refresh_clock: bool,
        cancel: &AtomicBool,
    ) -> Result<RuleDetail, StorageError> {
        check_rule(cancel)?;
        let txn = sql(
            "rules_activate_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let (rule, latest) = verify_activation_in(&txn, request, now, effective, cancel)?;
        reserve_events(
            &txn,
            request.expected_generation,
            1,
            request.expected_active.is_none(),
        )?;
        set_active(
            &txn,
            rule.version,
            request.expected_active,
            latest,
            request.expected_generation + 1,
            now,
        )?;
        let detail = read_detail(&txn, rule.version.id)?;
        if refresh_clock {
            let (wall, eff) = self.review_clock.now().map_err(binding_error)?;
            if wall < now
                || eff.get()
                    >= request
                        .current
                        .expected_observed_at
                        .get()
                        .checked_add(DRY_RUN_REVIEW_WINDOW_MS)
                        .ok_or(StorageError::EvidenceStale)?
            {
                return Err(StorageError::EvidenceStale);
            }
        }
        check_rule(cancel)?;
        sql("rules_activate_commit", txn.commit())?;
        Ok(detail)
    }
    pub fn deactivate_rule(
        &mut self,
        id: RuleId,
        expected_active: u32,
        expected_generation: u64,
        cancel: &AtomicBool,
    ) -> Result<RuleDetail, StorageError> {
        check_rule(cancel)?;
        // Disabling an inert rule needs no current scan/expiry. Wall time is
        // actual metadata only, never a new proof of freshness.
        let now = utc_now()?;
        let txn = sql(
            "rules_deactivate_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        if generation(&txn)? != expected_generation || active(&txn, id)? != Some(expected_active) {
            return Err(StorageError::Conflict("rule state changed"));
        }
        let removed = sql(
            "rules_deactivate",
            txn.execute(
                "DELETE FROM rule_active WHERE rule_id=?1 AND revision=?2",
                params![id.to_string(), expected_active],
            ),
        )?;
        if removed != 1 {
            return Err(StorageError::Conflict("rule state changed"));
        }
        append_change(
            &txn,
            id,
            RuleChange {
                sequence: expected_generation + 1,
                at: now,
                kind: RuleChangeKind::Deactivated,
                revision: expected_active,
                previous_active: Some(expected_active),
                next_active: None,
            },
        )?;
        let detail = read_detail(&txn, id)?;
        check_rule(cancel)?;
        sql("rules_deactivate_commit", txn.commit())?;
        Ok(detail)
    }

    #[cfg(test)]
    pub(crate) fn prepare_rule_draft_at(
        &self,
        request: &RuleAuthorRequest,
        now: TimestampMs,
    ) -> Result<RuleDraft, StorageError> {
        self.prepare_rule_draft_times(request, now, now, &AtomicBool::new(false))
    }
    #[cfg(test)]
    pub(crate) fn save_rule_draft_at(
        &mut self,
        draft: &RuleDraft,
        mode: RuleSaveMode,
        now: TimestampMs,
    ) -> Result<RuleDetail, StorageError> {
        self.save_rule_draft_times(draft, mode, now, now, false, &AtomicBool::new(false))
    }
    #[cfg(test)]
    pub(crate) fn activate_rule_at(
        &mut self,
        request: &RuleActivationRequest,
        now: TimestampMs,
    ) -> Result<RuleDetail, StorageError> {
        self.activate_rule_times(request, now, now, false, &AtomicBool::new(false))
    }
}
