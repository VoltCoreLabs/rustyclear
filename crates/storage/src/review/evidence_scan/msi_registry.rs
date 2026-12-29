//! Registry key context sidecar: exact selected MSI component association,
//! not registry value access or a new candidate. Reuse logical existing key id.
use super::*;
use rustyclear_domain::{
    EvidenceMsiRegistryCoverage, EvidenceMsiRegistryKey, EvidenceMsiRegistryNode,
    EvidenceMsiRegistryOutcome, EvidenceMsiRegistryRelation, EvidenceMsiRegistryReport,
    EvidenceMsiRegistryScope, MAX_EVIDENCE_MSI_COMPONENTS, ObjectId,
};
use std::collections::HashMap;

struct ExistingKey {
    id: ObjectId,
    hive: RegistryHive,
    view: RegistryView,
    key: WindowsText,
}
fn existing(row: &EvidenceGraphRow) -> Option<ExistingKey> {
    if row.kind != EvidenceObjectKind::RegistryKey {
        return None;
    }
    if let ObjectLocation::RegistryKey { hive, view, key } = &row.candidate.object.location {
        return Some(ExistingKey {
            id: row.candidate.object.id,
            hive: hive.clone(),
            view: *view,
            key: key.clone(),
        });
    }
    None
}
fn same_logical(
    key: &EvidenceMsiRegistryKey,
    hive: &RegistryHive,
    view: RegistryView,
    other: &WindowsText,
) -> Result<bool, StorageError> {
    Ok(key.hive == *hive && key.view == view && compare_text(&key.key, other)? == Ordering::Equal)
}
fn validate_normalized(
    report: &EvidenceMsiRegistryReport,
    prior: &[ExistingKey],
) -> Result<(), StorageError> {
    for (index, node) in report.nodes.iter().enumerate() {
        for old in &report.nodes[..index] {
            if same_logical(&node.key, &old.key.hive, old.key.view, &old.key.key)? {
                return Err(StorageError::Conflict("MSI registry context duplicate"));
            }
        }
        let mut actual = None;
        for old in prior {
            if same_logical(&node.key, &old.hive, old.view, &old.key)?
                && actual.replace(old.id).is_some()
            {
                return Err(StorageError::Conflict(
                    "MSI registry existing key ambiguous",
                ));
            }
        }
        if actual != node.existing_object {
            return Err(StorageError::Conflict("MSI registry logical key link"));
        }
    }
    Ok(())
}

pub(super) fn persist(
    txn: &Connection,
    anchor: &EvidenceScanAnchor,
    result: &EvidenceScanResult,
    cancel: &AtomicBool,
) -> Result<(), StorageError> {
    let id = result.id.to_string();
    let Some(report) = &result.msi_registry else {
        sql("msi_registry_mode",txn.execute(
            "INSERT INTO evidence_msi_registry_scan_modes(scan_id,mode,coverage) VALUES(?1,1,NULL)",[&id]))?;
        return Ok(());
    };
    let msi = result
        .msi
        .as_ref()
        .ok_or(StorageError::Conflict("MSI registry needs component graph"))?;
    if anchor.scope.msi_registry_scope != EvidenceMsiRegistryScope::SelectedSharedKeyContexts {
        return Err(StorageError::Conflict("MSI registry mode"));
    }
    report
        .validate(msi, Some(&anchor.scope.application.scope))
        .map_err(|_| StorageError::Conflict("MSI registry context"))?;
    let prior: Vec<_> = result.rows.iter().filter_map(existing).collect();
    validate_normalized(report, &prior)?;
    check_save(anchor, cancel)?;
    sql(
        "msi_registry_mode",
        txn.execute(
            "INSERT INTO evidence_msi_registry_scan_modes(scan_id,mode,coverage) VALUES(?1,2,?2)",
            params![&id, encode(&report.coverage)?],
        ),
    )?;
    for (ordinal, node) in report.nodes.iter().enumerate() {
        check_save(anchor, cancel)?;
        sql("msi_registry_node",txn.execute(
            "INSERT INTO evidence_msi_registry_nodes(scan_id,ordinal,node_id,existing_object,record) VALUES(?1,?2,?3,?4,?5)",
            params![&id,ordinal as u32,node.id.to_string(),node.existing_object.map(|id|id.to_string()),encode(&node.key)?]))?;
    }
    let component_ordinals: HashMap<_, _> = msi
        .components
        .iter()
        .enumerate()
        .map(|(i, c)| (c.component_code, i as u32))
        .collect();
    for relation in &report.relations {
        check_save(anchor, cancel)?;
        let ordinal = component_ordinals
            .get(&relation.component_code)
            .ok_or(StorageError::CorruptDatabase)?;
        sql("msi_registry_relation",txn.execute(
            "INSERT INTO evidence_msi_registry_relations(scan_id,component_ordinal,node_id,observed_at,outcome) VALUES(?1,?2,?3,?4,?5)",
            params![&id,ordinal,relation.node_id.map(|id|id.to_string()),relation.observed_at.get(),encode(&relation.outcome)?]))?;
    }
    Ok(())
}
fn stored_existing_keys(
    connection: &Connection,
    header: &EvidenceScanHeader,
) -> Result<Vec<ExistingKey>, StorageError> {
    let mut keys = Vec::new();
    let mut stmt=sql("msi_registry_historical_keys",connection.prepare(
        "SELECT ordinal,record FROM evidence_objects WHERE scan_id=?1 AND source=2 ORDER BY ordinal LIMIT 5001"))?;
    let rows = sql(
        "msi_registry_historical_key_rows",
        stmt.query_map([header.id.to_string()], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, Vec<u8>>(1)?))
        }),
    )?;
    for (index, row) in rows.enumerate() {
        let (ordinal, raw) = sql("msi_registry_historical_key_row", row)?;
        if index >= MAX_EVIDENCE_OBJECTS {
            return Err(StorageError::CorruptDatabase);
        }
        let stored: StoredObject = decode(&raw)?;
        if stored.kind == EvidenceObjectKind::RegistryKey {
            let row = read_object(connection, header, ordinal)?;
            keys.push(existing(&row).ok_or(StorageError::CorruptDatabase)?);
        }
    }
    Ok(keys)
}
fn parse_object(raw: &str) -> Result<ObjectId, StorageError> {
    let id = ObjectId::parse_str(raw).map_err(|_| StorageError::CorruptDatabase)?;
    if id.to_string() != raw {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(id)
}
pub(super) fn read_report(
    connection: &Connection,
    header: &EvidenceScanHeader,
    scope: &ApplicationScope,
) -> Result<
    (
        Option<EvidenceMsiRegistryScope>,
        Option<EvidenceMsiRegistryReport>,
    ),
    StorageError,
> {
    let id = header.id.to_string();
    let (mode, raw): (u8, Option<Vec<u8>>) = sql(
        "msi_registry_read_mode",
        connection.query_row(
            "SELECT mode,coverage FROM evidence_msi_registry_scan_modes WHERE scan_id=?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ),
    )?;
    let (node_count,relation_count):(u32,u32)=sql("msi_registry_counts",connection.query_row(
        "SELECT (SELECT COUNT(*) FROM evidence_msi_registry_nodes WHERE scan_id=?1),(SELECT COUNT(*) FROM evidence_msi_registry_relations WHERE scan_id=?1)",[&id],|row|Ok((row.get(0)?,row.get(1)?))))?;
    if mode != 0 && header.msi_scope.is_none() {
        return Err(StorageError::CorruptDatabase);
    }
    if mode == 0 || mode == 1 {
        if raw.is_some() || node_count != 0 || relation_count != 0 {
            return Err(StorageError::CorruptDatabase);
        }
        return Ok((
            (mode == 1).then_some(EvidenceMsiRegistryScope::NotRequested),
            None,
        ));
    }
    let msi = header.msi.as_ref().ok_or(StorageError::CorruptDatabase)?;
    if mode != 2
        || header.msi_scope != Some(EvidenceMsiScope::SelectedProductComponents)
        || node_count as usize > MAX_EVIDENCE_MSI_COMPONENTS
        || relation_count as usize != msi.components.len()
        || node_count > relation_count
    {
        return Err(StorageError::CorruptDatabase);
    }
    let coverage: EvidenceMsiRegistryCoverage = decode(&raw.ok_or(StorageError::CorruptDatabase)?)?;
    let mut nodes = Vec::new();
    for ordinal in 0..node_count {
        let (node,existing,record):(String,Option<String>,Vec<u8>)=sql("msi_registry_read_node",connection.query_row(
            "SELECT node_id,existing_object,record FROM evidence_msi_registry_nodes WHERE scan_id=?1 AND ordinal=?2",params![&id,ordinal],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
        let key: EvidenceMsiRegistryKey = decode(&record)?;
        let node_id = parse_object(&node)?;
        if existing.is_none() {
            let collides:bool=sql("msi_registry_node_collision",connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM evidence_objects WHERE scan_id=?1 AND object_id=?2)",params![&id,&node],|row|row.get(0)))?;
            if collides {
                return Err(StorageError::CorruptDatabase);
            }
        }
        nodes.push(EvidenceMsiRegistryNode {
            id: node_id,
            key,
            existing_object: existing.as_deref().map(parse_object).transpose()?,
        });
    }
    let mut relations = Vec::new();
    for ordinal in 0..relation_count {
        let (node,time,raw):(Option<String>,i64,Vec<u8>)=sql("msi_registry_read_relation",connection.query_row(
            "SELECT node_id,observed_at,outcome FROM evidence_msi_registry_relations WHERE scan_id=?1 AND component_ordinal=?2",params![&id,ordinal],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
        let outcome: EvidenceMsiRegistryOutcome = decode(&raw)?;
        relations.push(EvidenceMsiRegistryRelation {
            component_code: msi.components[ordinal as usize].component_code,
            observed_at: TimestampMs::new(time).map_err(|_| StorageError::CorruptDatabase)?,
            outcome,
            node_id: node.as_deref().map(parse_object).transpose()?,
        });
    }
    let report = EvidenceMsiRegistryReport {
        coverage,
        nodes,
        relations,
    };
    report
        .validate(msi, Some(scope))
        .map_err(|_| StorageError::CorruptDatabase)?;
    if !report.nodes.is_empty() {
        validate_normalized(&report, &stored_existing_keys(connection, header)?)
            .map_err(|_| StorageError::CorruptDatabase)?;
    }
    Ok((
        Some(EvidenceMsiRegistryScope::SelectedSharedKeyContexts),
        Some(report),
    ))
}
