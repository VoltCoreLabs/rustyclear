//! Immutable scan-specific annotation/exclusion overlay; never modifies
//! observed Candidate facts, scores, protection, ownership or action state.
use super::*;

fn app_families(connection: &Connection, app: ApplicationId) -> Result<Vec<RuleId>, StorageError> {
    let mut stmt = sql(
        "rules_app_families",
        connection.prepare("SELECT id FROM rules WHERE application_id=?1 ORDER BY id LIMIT 129"),
    )?;
    let rows = sql(
        "rules_app_family_rows",
        stmt.query_map([app.to_string()], |row| row.get::<_, String>(0)),
    )?;
    let mut ids = Vec::new();
    for row in rows {
        if ids.len() >= MAX_LOCAL_RULES {
            return Err(StorageError::CorruptDatabase);
        }
        ids.push(parse_rule(&sql("rules_app_family_row", row)?)?);
    }
    Ok(ids)
}
fn definition_matches(
    rule: &LocalRuleDefinition,
    app: ApplicationId,
    identity: &IdentityKey,
    scope: &ApplicationScope,
) -> bool {
    rule.application_id == app && &rule.identity == identity && &rule.scope == scope
}
fn active_definition(
    connection: &Connection,
    id: RuleId,
) -> Result<Option<LocalRuleDefinition>, StorageError> {
    let Some(revision) = active(connection, id)? else {
        return Ok(None);
    };
    let latest = latest(connection, id)?.ok_or(StorageError::CorruptDatabase)?;
    let definition = read_definition(connection, RuleVersion { id, revision })?;
    if latest != revision
        && !same_family(
            &definition,
            &read_definition(
                connection,
                RuleVersion {
                    id,
                    revision: latest,
                },
            )?,
        )?
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(Some(definition))
}
pub(super) fn persist_evaluation(
    txn: &Connection,
    anchor: &EvidenceScanAnchor,
    result: &EvidenceScanResult,
    cancel: &AtomicBool,
) -> Result<(), StorageError> {
    let generation = generation(txn)?;
    let scan = result.id.to_string();
    sql(
        "rules_scan_marker",
        txn.execute(
            "INSERT INTO evidence_rule_scan_modes(scan_id,mode,generation) VALUES(?1,1,?2)",
            params![&scan, generation as i64],
        ),
    )?;
    let observed = matcher::Observed {
        rows: &result.rows,
        origins: &result.origin_coverage,
        file_origins: &result.file_origin_coverage,
    };
    for id in app_families(txn, result.application_id)? {
        check_save(anchor, cancel)?;
        let Some(rule) = active_definition(txn, id)? else {
            continue;
        };
        let revision = rule.version.revision;
        if !definition_matches(
            &rule,
            result.application_id,
            &anchor.scope.application.identity,
            &anchor.scope.application.scope,
        ) {
            continue;
        }
        let evaluation = matcher::evaluate(&rule, &observed)?;
        evaluation
            .validate()
            .map_err(|_| StorageError::InvalidRecord("rule evaluation"))?;
        check_save(anchor, cancel)?;
        sql("rules_scan_evaluation",txn.execute(
            "INSERT INTO evidence_rule_evaluations(scan_id,rule_id,revision,object_id,record) VALUES(?1,?2,?3,?4,?5)",
            params![&scan,id.to_string(),revision,evaluation.object_id.map(|id|id.to_string()),encode(&evaluation)?]))?;
    }
    Ok(())
}
fn historical_active(
    connection: &Connection,
    id: RuleId,
    generation: u64,
) -> Result<Option<u32>, StorageError> {
    let raw:Option<Option<u32>>=sql("rules_historical_active",connection.query_row(
        "SELECT next_active FROM rule_changes WHERE rule_id=?1 AND sequence<=?2 ORDER BY sequence DESC LIMIT 1",
        params![id.to_string(),generation as i64],|row|row.get(0)).optional())?;
    raw.flatten().map(checked_revision).transpose()
}
fn read_report(
    connection: &Connection,
    scan_id: EvidenceScanId,
) -> Result<Option<RuleEvaluationReport>, StorageError> {
    let scan = scan_id.to_string();
    let (mode, raw): (u8, Option<i64>) = sql(
        "rules_scan_read_marker",
        connection.query_row(
            "SELECT mode,generation FROM evidence_rule_scan_modes WHERE scan_id=?1",
            [&scan],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ),
    )?;
    let count: u32 = sql(
        "rules_scan_read_count",
        connection.query_row(
            "SELECT COUNT(*) FROM evidence_rule_evaluations WHERE scan_id=?1",
            [&scan],
            |row| row.get(0),
        ),
    )?;
    if mode == 0 {
        if raw.is_some() || count != 0 {
            return Err(StorageError::CorruptDatabase);
        }
        return Ok(None);
    }
    let raw = raw.ok_or(StorageError::CorruptDatabase)?;
    if mode != 1
        || raw < 0
        || raw as u64 > generation(connection)?
        || count as usize > MAX_LOCAL_RULES
    {
        return Err(StorageError::CorruptDatabase);
    }
    let generation = raw as u64;
    let header = read_header(connection, scan_id)?;
    let bound = seal::read(connection, header.version)?;
    let identity: IdentityKey = decode(&bound.identity)?;
    if encode(&identity)? != bound.identity || !identity.matches_scope(bound.plan.scope()) {
        return Err(StorageError::CorruptDatabase);
    }
    let mut expected = Vec::new();
    for id in app_families(connection, header.application_id)? {
        if let Some(revision) = historical_active(connection, id, generation)? {
            let definition = read_definition(connection, RuleVersion { id, revision })?;
            if definition_matches(
                &definition,
                header.application_id,
                &identity,
                bound.plan.scope(),
            ) {
                expected.push(definition);
            }
        }
    }
    if expected.len() != count as usize {
        return Err(StorageError::CorruptDatabase);
    }
    let mut evaluations = Vec::new();
    if !expected.is_empty() {
        let mut rows = Vec::with_capacity(header.row_count as usize);
        for ordinal in 0..header.row_count {
            rows.push(read_object(connection, &header, ordinal)?);
        }
        let observed = matcher::Observed {
            rows: &rows,
            origins: &header.origin_coverage,
            file_origins: &header.file_origin_coverage,
        };
        for rule in expected {
            let (revision,object,raw):(u32,Option<String>,Vec<u8>)=sql("rules_scan_read_evaluation",connection.query_row(
                "SELECT revision,object_id,record FROM evidence_rule_evaluations WHERE scan_id=?1 AND rule_id=?2",params![&scan,rule.version.id.to_string()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
            let evaluation: RuleEvaluation = decode(&raw)?;
            evaluation
                .validate()
                .map_err(|_| StorageError::CorruptDatabase)?;
            if revision != rule.version.revision
                || evaluation.version != rule.version
                || evaluation.effect != rule.effect
                || evaluation.object_id.map(|id| id.to_string()) != object
                || encode(&evaluation)? != raw
                || evaluation != matcher::evaluate(&rule, &observed)?
            {
                return Err(StorageError::CorruptDatabase);
            }
            evaluations.push(evaluation);
        }
    }
    let report = RuleEvaluationReport {
        scan_id,
        generation,
        evaluations,
    };
    report
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    Ok(Some(report))
}
fn evaluate_current_in(
    connection: &Connection,
    current: &DryRunRequest,
    version: PlanVersion,
    scan_id: EvidenceScanId,
    now: TimestampMs,
    effective: TimestampMs,
    cancel: &AtomicBool,
) -> Result<RuleEvaluationReport, StorageError> {
    let graph = current_graph(
        connection,
        Proof {
            current,
            version,
            scan_id,
            object_id: None,
        },
        now,
        effective,
        cancel,
    )?;
    let generation = generation(connection)?;
    let observed = graph.observed();
    let mut evaluations = Vec::new();
    for id in app_families(connection, current.application_id)? {
        check_rule(cancel)?;
        if let Some(rule) = active_definition(connection, id)?
            && definition_matches(
                &rule,
                current.application_id,
                &current.expected_identity,
                &current.expected_scope,
            )
        {
            evaluations.push(matcher::evaluate(&rule, &observed)?);
        }
    }
    let report = RuleEvaluationReport {
        scan_id,
        generation,
        evaluations,
    };
    report
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    check_rule(cancel)?;
    Ok(report)
}
impl Store {
    /// Re-evaluate only the current active set against the same freshly
    /// bound latest graph. This does not update its immutable capture report.
    pub fn evaluate_current_rules(
        &mut self,
        current: &DryRunRequest,
        version: PlanVersion,
        scan_id: EvidenceScanId,
        cancel: &AtomicBool,
    ) -> Result<RuleEvaluationReport, StorageError> {
        check_rule(cancel)?;
        let (now, effective) = self.review_clock.now().map_err(binding_error)?;
        let txn = sql(
            "rules_current_preview_begin",
            self.connection.unchecked_transaction(),
        )?;
        let report = evaluate_current_in(&txn, current, version, scan_id, now, effective, cancel)?;
        let (wall, eff) = self.review_clock.now().map_err(binding_error)?;
        if wall < now
            || eff.get()
                >= current
                    .expected_observed_at
                    .get()
                    .checked_add(DRY_RUN_REVIEW_WINDOW_MS)
                    .ok_or(StorageError::EvidenceStale)?
        {
            return Err(StorageError::EvidenceStale);
        }
        check_rule(cancel)?;
        sql("rules_current_preview_end", txn.commit())?;
        Ok(report)
    }
    #[cfg(test)]
    pub(crate) fn evaluate_current_rules_at(
        &self,
        current: &DryRunRequest,
        version: PlanVersion,
        scan_id: EvidenceScanId,
        now: TimestampMs,
    ) -> Result<RuleEvaluationReport, StorageError> {
        let txn = sql(
            "rules_current_preview_fixture",
            self.connection.unchecked_transaction(),
        )?;
        let report = evaluate_current_in(
            &txn,
            current,
            version,
            scan_id,
            now,
            now,
            &AtomicBool::new(false),
        )?;
        sql("rules_current_preview_fixture_end", txn.commit())?;
        Ok(report)
    }
    pub fn rule_evaluation(
        &self,
        scan_id: EvidenceScanId,
    ) -> Result<Option<RuleEvaluationReport>, StorageError> {
        let txn = sql(
            "rules_evaluation_read_begin",
            self.connection.unchecked_transaction(),
        )?;
        let report = read_report(&txn, scan_id)?;
        sql("rules_evaluation_read_end", txn.commit())?;
        Ok(report)
    }
}
