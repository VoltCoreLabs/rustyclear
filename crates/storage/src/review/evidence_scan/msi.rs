//! Immutable MSI component registration facts, never a physical ownership
//! decision. Raw peer identities and unqualified key paths are not persisted.
use super::*;
use rustyclear_domain::{
    EvidenceMsiBinding, EvidenceMsiClientCoverage, EvidenceMsiClientEdge, EvidenceMsiComponent,
    EvidenceMsiContext, EvidenceMsiCoverage, EvidenceMsiKeyPathStatus, EvidenceMsiKnownClient,
    EvidenceMsiReport, EvidenceMsiScope, MAX_EVIDENCE_MSI_CLIENTS, MAX_EVIDENCE_MSI_COMPONENTS,
    MAX_EVIDENCE_MSI_KNOWN_CLIENTS, MsiContext, ObjectId, UserSid,
};
use std::collections::HashMap;
use uuid::Uuid;

fn context(key: &IdentityKey) -> Result<EvidenceMsiContext, StorageError> {
    match key {
        IdentityKey::Msi { context, .. } => Ok(context.into()),
        _ => Err(StorageError::CorruptDatabase),
    }
}
fn source(kind: EvidenceMsiContext) -> InventorySource {
    match kind {
        EvidenceMsiContext::Machine => InventorySource::MsiMachine,
        EvidenceMsiContext::CurrentUserManaged => InventorySource::MsiUserManaged,
        EvidenceMsiContext::CurrentUserUnmanaged => InventorySource::MsiUserUnmanaged,
    }
}
fn user(key: &IdentityKey) -> Option<&UserSid> {
    match key {
        IdentityKey::Msi {
            context: MsiContext::UserManaged(sid) | MsiContext::UserUnmanaged(sid),
            ..
        } => Some(sid),
        _ => None,
    }
}
fn owner_binding(connection: &Connection, raw: &[u8], app: &str) -> Result<bool, StorageError> {
    let (all, exact):(i64,i64)=sql("msi_evidence_identity_owner",connection.query_row(
        "SELECT COUNT(*),COALESCE(SUM(application_id=?2),0) FROM (SELECT application_id FROM identities WHERE identity=?1 UNION ALL SELECT application_id FROM identity_aliases WHERE identity=?1)",
        params![raw,app],|row|Ok((row.get(0)?,row.get(1)?))))?;
    Ok(all == 1 && exact == 1)
}

pub(super) fn prepare_binding(
    connection: &Connection,
    request: &EvidencePrepareRequest,
    evidence: &CurrentEvidence,
    registrations: &[IdentityKey],
    application_id: ApplicationId,
) -> Result<Option<EvidenceMsiBinding>, StorageError> {
    if request.msi_scope == EvidenceMsiScope::NotRequested {
        return if request.msi_selected.is_none() {
            Ok(None)
        } else {
            Err(StorageError::InvalidRecord("unrequested MSI scope"))
        };
    }
    let selected = request
        .msi_selected
        .as_ref()
        .ok_or(StorageError::InvalidRecord("MSI selected identity"))?;
    if selected != &request.review.expected_identity {
        return Err(StorageError::Conflict("MSI requires current primary"));
    }
    let mut actual = registrations
        .iter()
        .filter(|key| matches!(key, IdentityKey::Msi { .. }));
    if actual.next() != Some(selected) || actual.next().is_some() {
        return Err(StorageError::Conflict(
            "MSI selected registration unavailable",
        ));
    }
    let selected_context = context(selected)?;
    if !evidence.coverage.iter().any(|entry| {
        entry.source == source(selected_context)
            && entry.status == InventoryCoverageStatus::Complete
    }) {
        return Err(StorageError::Conflict(
            "MSI selected registration unavailable",
        ));
    }
    let complete = |kind| {
        evidence.coverage.iter().any(|entry| {
            entry.source == source(kind) && entry.status == InventoryCoverageStatus::Complete
        })
    };
    let mut limited =
        evidence.scan_conflicts != 0 || EvidenceMsiContext::ALL.iter().any(|kind| !complete(*kind));
    let mut stmt=sql("msi_evidence_known_map",connection.prepare(
        "SELECT identity,source,application_id FROM sources WHERE last_scan=?1 AND source IN (5,6,7) ORDER BY identity,source LIMIT 4097"))?;
    let rows = sql(
        "msi_evidence_known_rows",
        stmt.query_map([&evidence.scan], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, u8>(1)?,
                row.get::<_, String>(2)?,
            ))
        }),
    )?;
    let mut known = Vec::new();
    let mut counts = HashMap::new();
    let mut sid = user(selected).cloned();
    let mut ambiguous_sid = false;
    for (index, row) in rows.enumerate() {
        let (raw, actual_source, app) = sql("msi_evidence_known_row", row)?;
        if index >= MAX_EVIDENCE_MSI_KNOWN_CLIENTS {
            known.clear();
            limited = true;
            break;
        }
        let identity: IdentityKey = decode(&raw)?;
        identity
            .validate()
            .map_err(|_| StorageError::CorruptDatabase)?;
        let kind = context(&identity)?;
        if encode(&identity)? != raw || source(kind) as u8 != actual_source {
            return Err(StorageError::CorruptDatabase);
        }
        if let Some(candidate) = user(&identity) {
            if sid.as_ref().is_some_and(|current| current != candidate) {
                ambiguous_sid = true;
            }
            if sid.is_none() {
                sid = Some(candidate.clone());
            }
        }
        let id = ApplicationId::parse_str(&app).map_err(|_| StorageError::CorruptDatabase)?;
        if id.to_string() != app || !owner_binding(connection, &raw, &app)? {
            return Err(StorageError::CorruptDatabase);
        }
        if id == application_id || !complete(kind) {
            continue;
        }
        *counts.entry((kind, id)).or_insert(0u32) += 1;
        known.push(EvidenceMsiKnownClient {
            identity,
            application_id: id,
        });
    }
    if ambiguous_sid {
        limited = true;
    }
    known.retain(|entry| {
        let Ok(kind) = context(&entry.identity) else {
            return false;
        };
        let valid = counts.get(&(kind, entry.application_id)) == Some(&1)
            && !(ambiguous_sid && kind != EvidenceMsiContext::Machine);
        limited |= !valid;
        valid
    });
    Ok(Some(EvidenceMsiBinding {
        selected: selected.clone(),
        known_clients: known,
        known_clients_limited: limited,
    }))
}

#[derive(Serialize, Deserialize)]
struct StoredComponent {
    observed_at: TimestampMs,
    client_coverage: Vec<EvidenceMsiClientCoverage>,
    key_path_status: EvidenceMsiKeyPathStatus,
    file_identity: Option<rustyclear_domain::FileIdentity>,
}

pub(super) fn persist(
    txn: &Connection,
    anchor: &EvidenceScanAnchor,
    result: &EvidenceScanResult,
    cancel: &AtomicBool,
) -> Result<(), StorageError> {
    let id = result.id.to_string();
    let Some(report) = &result.msi else {
        sql("msi_evidence_mode",txn.execute(
            "INSERT INTO evidence_msi_scan_modes(scan_id,mode,selected_identity,coverage) VALUES(?1,1,NULL,NULL)",[&id]))?;
        return Ok(());
    };
    report
        .validate_binding(&anchor.scope)
        .map_err(|_| StorageError::Conflict("MSI evidence binding"))?;
    let selected = anchor
        .scope
        .msi_binding
        .as_ref()
        .map(|b| encode(&b.selected))
        .transpose()?;
    sql("msi_evidence_mode",txn.execute(
        "INSERT INTO evidence_msi_scan_modes(scan_id,mode,selected_identity,coverage) VALUES(?1,2,?2,?3)",
        params![&id,selected,encode(&report.coverage)?]))?;
    for (ordinal, component) in report.components.iter().enumerate() {
        check_save(anchor, cancel)?;
        let stored = StoredComponent {
            observed_at: component.observed_at,
            client_coverage: component.client_coverage.clone(),
            key_path_status: component.key_path_status,
            file_identity: component.file_identity,
        };
        sql("msi_evidence_component",txn.execute(
            "INSERT INTO evidence_msi_components(scan_id,ordinal,component_id,file_object,record) VALUES(?1,?2,?3,?4,?5)",
            params![&id,ordinal as u32,component.component_code.hyphenated().to_string(),component.file_object.map(|id| id.to_string()),encode(&stored)?]))?;
        for edge in &component.clients {
            check_save(anchor, cancel)?;
            sql("msi_evidence_client",txn.execute(
                "INSERT INTO evidence_msi_clients(scan_id,ordinal,application_id,context) VALUES(?1,?2,?3,?4)",
                params![&id,ordinal as u32,edge.application_id.to_string(),edge.context as u8]))?;
        }
    }
    Ok(())
}

pub(super) fn read_report(
    connection: &Connection,
    header: &EvidenceScanHeader,
    scope: &ApplicationScope,
    primary: &[u8],
) -> Result<(Option<EvidenceMsiScope>, Option<EvidenceMsiReport>), StorageError> {
    let id = header.id.to_string();
    type HeaderRecord = (u8, Option<Vec<u8>>, Option<Vec<u8>>);
    let (mode, identity, raw): HeaderRecord = sql(
        "msi_evidence_read_mode",
        connection.query_row(
            "SELECT mode,selected_identity,coverage FROM evidence_msi_scan_modes WHERE scan_id=?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ),
    )?;
    let count: u32 = sql(
        "msi_evidence_count",
        connection.query_row(
            "SELECT COUNT(*) FROM evidence_msi_components WHERE scan_id=?1",
            [&id],
            |row| row.get(0),
        ),
    )?;
    if mode != 0 && (header.mode.is_none() || header.file_scope.is_none()) {
        return Err(StorageError::CorruptDatabase);
    }
    if mode == 0 || mode == 1 {
        if identity.is_some() || raw.is_some() || count != 0 {
            return Err(StorageError::CorruptDatabase);
        }
        return Ok(((mode == 1).then_some(EvidenceMsiScope::NotRequested), None));
    }
    if mode != 2 || count as usize > MAX_EVIDENCE_MSI_COMPONENTS {
        return Err(StorageError::CorruptDatabase);
    }
    let coverage: EvidenceMsiCoverage = decode(&raw.ok_or(StorageError::CorruptDatabase)?)?;
    if coverage.emitted != count {
        return Err(StorageError::CorruptDatabase);
    }
    if let Some(raw_identity) = identity {
        let identity: IdentityKey = decode(&raw_identity)?;
        identity
            .validate()
            .map_err(|_| StorageError::CorruptDatabase)?;
        if raw_identity.as_slice() != primary
            || encode(&identity)? != raw_identity
            || !identity.matches_scope(scope)
            || coverage.context != Some(context(&identity)?)
            || !owner_binding(
                connection,
                &raw_identity,
                &header.application_id.to_string(),
            )?
        {
            return Err(StorageError::CorruptDatabase);
        }
    } else if coverage.context.is_some() || coverage.reason != EvidenceOriginReason::NoExactAnchor {
        return Err(StorageError::CorruptDatabase);
    }
    let mut components = Vec::new();
    for ordinal in 0..count {
        let (component,file,record):(String,Option<String>,Vec<u8>)=sql("msi_evidence_read_component",connection.query_row(
            "SELECT component_id,file_object,record FROM evidence_msi_components WHERE scan_id=?1 AND ordinal=?2",params![&id,ordinal],
            |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))))?;
        let guid = Uuid::parse_str(&component).map_err(|_| StorageError::CorruptDatabase)?;
        if guid.is_nil() || guid.hyphenated().to_string() != component {
            return Err(StorageError::CorruptDatabase);
        }
        let stored: StoredComponent = decode(&record)?;
        let mut clients = Vec::new();
        let mut stmt=sql("msi_evidence_read_clients",connection.prepare(
            "SELECT application_id,context FROM evidence_msi_clients WHERE scan_id=?1 AND ordinal=?2 ORDER BY context,application_id LIMIT 65"))?;
        let rows = sql(
            "msi_evidence_client_rows",
            stmt.query_map(params![&id, ordinal], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, u8>(1)?))
            }),
        )?;
        for row in rows {
            let (app, code) = sql("msi_evidence_client_row", row)?;
            let app_id =
                ApplicationId::parse_str(&app).map_err(|_| StorageError::CorruptDatabase)?;
            let kind = EvidenceMsiContext::ALL
                .into_iter()
                .find(|kind| *kind as u8 == code)
                .ok_or(StorageError::CorruptDatabase)?;
            let observed_registration: bool = sql(
                "msi_evidence_historical_client_context",
                connection.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sources WHERE application_id=?1 AND source=?2)",
                    params![&app, source(kind) as u8],
                    |row| row.get(0),
                ),
            )?;
            if clients.len() >= MAX_EVIDENCE_MSI_CLIENTS
                || app_id.to_string() != app
                || !observed_registration
            {
                return Err(StorageError::CorruptDatabase);
            }
            clients.push(EvidenceMsiClientEdge {
                context: kind,
                application_id: app_id,
            });
        }
        let file_object = if let Some(file) = file {
            let object_id =
                ObjectId::parse_str(&file).map_err(|_| StorageError::CorruptDatabase)?;
            if object_id.to_string() != file {
                return Err(StorageError::CorruptDatabase);
            }
            let ordinal: u32 = sql(
                "msi_evidence_link_ordinal",
                connection.query_row(
                    "SELECT ordinal FROM evidence_objects WHERE scan_id=?1 AND object_id=?2",
                    params![&id, &file],
                    |row| row.get(0),
                ),
            )?;
            let row = read_object(connection, header, ordinal)?;
            if row.kind != EvidenceObjectKind::File
                || row.source != EvidenceSourceKind::InstallTree
                || row
                    .file_origin
                    .is_none_or(|origin| origin == EvidenceFileOrigin::DirectShortcut)
                || row.link_count != Some(1)
                || row.candidate.object.id != object_id
                || !matches!(&row.candidate.object.location, ObjectLocation::File { identity:Some(identity), .. } if Some(*identity)==stored.file_identity)
            {
                return Err(StorageError::CorruptDatabase);
            }
            Some(object_id)
        } else {
            None
        };
        components.push(EvidenceMsiComponent {
            component_code: guid,
            observed_at: stored.observed_at,
            clients,
            client_coverage: stored.client_coverage,
            key_path_status: stored.key_path_status,
            file_object,
            file_identity: stored.file_identity,
        });
    }
    let report = EvidenceMsiReport {
        coverage,
        components,
    };
    if report
        .components
        .iter()
        .any(|component| component.file_object.is_some())
    {
        let first:u32=sql("msi_evidence_root_ordinal",connection.query_row(
            "SELECT ordinal FROM evidence_file_object_provenance WHERE scan_id=?1 AND origin<>4 ORDER BY ordinal LIMIT 1",[&id],|row|row.get(0)))?;
        let root = read_object(connection, header, first)?;
        if root.kind != EvidenceObjectKind::Directory
            || root.source != EvidenceSourceKind::InstallTree
            || root
                .file_origin
                .is_none_or(|origin| origin == EvidenceFileOrigin::DirectShortcut)
        {
            return Err(StorageError::CorruptDatabase);
        }
    }
    report
        .validate(header.application_id, header.started_at, header.finished_at)
        .map_err(|_| StorageError::CorruptDatabase)?;
    Ok((
        Some(EvidenceMsiScope::SelectedProductComponents),
        Some(report),
    ))
}
