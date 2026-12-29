//! Local selected service metadata sidecar. Actual ordinary File relation,
//! protected read-side context only; no new cleanup objects or commands.
use super::*;
use rustyclear_domain::{
    EvidenceMsiServiceCoverage, EvidenceMsiServiceNode, EvidenceMsiServiceOutcome,
    EvidenceMsiServiceRelation, EvidenceTaskAnchorAvailability, MAX_EVIDENCE_SERVICE_LOCATORS,
};
use std::collections::{HashMap, HashSet};

pub(super) fn persist(
    txn: &Connection,
    anchor: &EvidenceScanAnchor,
    result: &EvidenceScanResult,
    cancel: &AtomicBool,
) -> Result<(), StorageError> {
    let id = result.id.to_string();
    let Some(report) = &result.msi_services else {
        if anchor.scope.msi_service_scope != EvidenceMsiServiceScope::NotRequested {
            return Err(StorageError::Conflict("MSI service scope"));
        }
        sql("msi_service_off",txn.execute("INSERT INTO evidence_msi_service_scan_modes(scan_id,mode,coverage) VALUES(?1,1,NULL)",[&id]))?;
        return Ok(());
    };
    if anchor.scope.msi_service_scope != EvidenceMsiServiceScope::SelectedMachineServices
        || anchor.scope.application.scope != ApplicationScope::Machine
    {
        return Err(StorageError::Conflict("MSI service scope"));
    }
    let msi = result
        .msi
        .as_ref()
        .ok_or(StorageError::Conflict("MSI service component graph"))?;
    report
        .validate(msi, Some(&anchor.scope.application.scope))
        .map_err(|_| StorageError::Conflict("MSI service report"))?;
    report
        .validate_file_rows(&result.rows)
        .map_err(|_| StorageError::Conflict("MSI service file link"))?;
    report
        .validate_registry_context(result.msi_registry.as_ref())
        .map_err(|_| StorageError::Conflict("MSI service locator provenance"))?;
    check_save(anchor, cancel)?;
    sql(
        "msi_service_mode",
        txn.execute(
            "INSERT INTO evidence_msi_service_scan_modes(scan_id,mode,coverage) VALUES(?1,2,?2)",
            params![&id, encode(&report.coverage)?],
        ),
    )?;
    for node in &report.nodes {
        check_save(anchor, cancel)?;
        sql("msi_service_node",txn.execute("INSERT INTO evidence_msi_service_nodes(scan_id,ordinal,file_object,record) VALUES(?1,?2,?3,?4)",params![&id,node.id,node.file_object.to_string(),encode(node)?]))?;
    }
    let ordinals: HashMap<_, _> = msi
        .components
        .iter()
        .enumerate()
        .map(|(i, c)| (c.component_code, i as u32))
        .collect();
    for relation in &report.relations {
        check_save(anchor, cancel)?;
        let ordinal = ordinals
            .get(&relation.component_code)
            .ok_or(StorageError::CorruptDatabase)?;
        sql("msi_service_relation",txn.execute("INSERT INTO evidence_msi_service_relations(scan_id,component_ordinal,node_ordinal,observed_at,outcome) VALUES(?1,?2,?3,?4,?5)",params![&id,ordinal,relation.node,relation.observed_at.get(),encode(&relation.outcome)?]))?;
    }
    Ok(())
}
fn validate_historical_files(
    connection: &Connection,
    header: &EvidenceScanHeader,
    report: &EvidenceMsiServiceReport,
) -> Result<(), StorageError> {
    if !report.requires_file_scope() {
        return Ok(());
    }
    let scan = header.id.to_string();
    let root:u32=sql("msi_service_root",connection.query_row("SELECT ordinal FROM evidence_file_object_provenance WHERE scan_id=?1 AND origin<>4 ORDER BY ordinal LIMIT 1",[&scan],|row|row.get(0)))?;
    let mut rows = vec![read_object(connection, header, root)?];
    let mut seen = HashSet::new();
    for node in &report.nodes {
        if seen.insert(node.file_object) {
            let ordinal: u32 = sql(
                "msi_service_file",
                connection.query_row(
                    "SELECT ordinal FROM evidence_objects WHERE scan_id=?1 AND object_id=?2",
                    params![&scan, node.file_object.to_string()],
                    |row| row.get(0),
                ),
            )?;
            rows.push(read_object(connection, header, ordinal)?);
        }
    }
    if report.nodes.is_empty() {
        let mut stmt=sql("msi_service_scope_files",connection.prepare("SELECT ordinal FROM evidence_file_object_provenance WHERE scan_id=?1 AND origin<>4 AND ordinal<>?2 ORDER BY ordinal LIMIT 5001"))?;
        let ordinals = sql(
            "msi_service_scope_ordinals",
            stmt.query_map(params![&scan, root], |row| row.get::<_, u32>(0)),
        )?;
        for row in ordinals {
            let ordinal = sql("msi_service_scope_ordinal", row)?;
            if ordinal >= header.row_count {
                return Err(StorageError::CorruptDatabase);
            }
            let row = read_object(connection, header, ordinal)?;
            if rustyclear_domain::service_file_scope_row(&rows[0], &row) {
                rows.push(row);
                break;
            }
        }
    }
    report
        .validate_file_rows(&rows)
        .map_err(|_| StorageError::CorruptDatabase)
}
pub(super) fn read_report(
    connection: &Connection,
    header: &EvidenceScanHeader,
    scope: &ApplicationScope,
) -> Result<
    (
        Option<EvidenceMsiServiceScope>,
        Option<EvidenceMsiServiceReport>,
    ),
    StorageError,
> {
    let id = header.id.to_string();
    let (mode, raw): (u8, Option<Vec<u8>>) = sql(
        "msi_service_read_mode",
        connection.query_row(
            "SELECT mode,coverage FROM evidence_msi_service_scan_modes WHERE scan_id=?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ),
    )?;
    let (node_count,relation_count):(u32,u32)=sql("msi_service_counts",connection.query_row("SELECT (SELECT COUNT(*) FROM evidence_msi_service_nodes WHERE scan_id=?1),(SELECT COUNT(*) FROM evidence_msi_service_relations WHERE scan_id=?1)",[&id],|row|Ok((row.get(0)?,row.get(1)?))))?;
    if mode != 0 && header.msi_scope.is_none() {
        return Err(StorageError::CorruptDatabase);
    }
    if mode == 0 || mode == 1 {
        if raw.is_some() || node_count != 0 || relation_count != 0 {
            return Err(StorageError::CorruptDatabase);
        }
        return Ok((
            (mode == 1).then_some(EvidenceMsiServiceScope::NotRequested),
            None,
        ));
    }
    let msi = header.msi.as_ref().ok_or(StorageError::CorruptDatabase)?;
    if mode != 2
        || *scope != ApplicationScope::Machine
        || header.msi_scope != Some(EvidenceMsiScope::SelectedProductComponents)
        || node_count > MAX_EVIDENCE_SERVICE_LOCATORS
        || relation_count as usize != msi.components.len()
        || node_count > relation_count
    {
        return Err(StorageError::CorruptDatabase);
    }
    let raw = raw.ok_or(StorageError::CorruptDatabase)?;
    let coverage: EvidenceMsiServiceCoverage = decode(&raw)?;
    if encode(&coverage)? != raw {
        return Err(StorageError::CorruptDatabase);
    }
    let mut nodes = Vec::new();
    for ordinal in 0..node_count {
        let (file,raw):(String,Vec<u8>)=sql("msi_service_read_node",connection.query_row("SELECT file_object,record FROM evidence_msi_service_nodes WHERE scan_id=?1 AND ordinal=?2",params![&id,ordinal],|row|Ok((row.get(0)?,row.get(1)?))))?;
        let node: EvidenceMsiServiceNode = decode(&raw)?;
        if node.id != ordinal || node.file_object.to_string() != file || encode(&node)? != raw {
            return Err(StorageError::CorruptDatabase);
        }
        nodes.push(node);
    }
    let mut relations = Vec::new();
    for ordinal in 0..relation_count {
        let (node,time,raw):(Option<u32>,i64,Vec<u8>)=sql("msi_service_read_relation",connection.query_row("SELECT node_ordinal,observed_at,outcome FROM evidence_msi_service_relations WHERE scan_id=?1 AND component_ordinal=?2",params![&id,ordinal],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
        let outcome: EvidenceMsiServiceOutcome = decode(&raw)?;
        if encode(&outcome)? != raw {
            return Err(StorageError::CorruptDatabase);
        }
        relations.push(EvidenceMsiServiceRelation {
            component_code: msi.components[ordinal as usize].component_code,
            observed_at: TimestampMs::new(time).map_err(|_| StorageError::CorruptDatabase)?,
            outcome,
            node,
        });
    }
    let report = EvidenceMsiServiceReport {
        coverage,
        nodes,
        relations,
        task_anchor: EvidenceTaskAnchorAvailability::UnavailableNoExactAnchor,
    };
    report
        .validate(msi, Some(scope))
        .map_err(|_| StorageError::CorruptDatabase)?;
    report
        .validate_registry_context(header.msi_registry.as_ref())
        .map_err(|_| StorageError::CorruptDatabase)?;
    validate_historical_files(connection, header, &report)?;
    Ok((
        Some(EvidenceMsiServiceScope::SelectedMachineServices),
        Some(report),
    ))
}
