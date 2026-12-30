//! A scan commits only typed observed metadata/provenance and stable identities.
//! It never executes metadata, merges conflicting historical owners, or removes
//! an application because a scan did not observe it.
mod details;
mod identity;
pub use details::{
    ArchitectureOrigin, EmbeddedSignatureState, ExecutableOrigin, InventoryDetails,
    ObservedExecutable, RegistrationField, RegistrationFieldValue, RegistrationFlag,
    RegistrationMetadata, RegistrationState,
};
pub(crate) use details::{ShortcutSourceCount, shortcut_source_counts};
pub(crate) use identity::{MAX_IDENTITIES, MAX_IDENTITY_BYTES};

use rusqlite::{Connection, TransactionBehavior, params};
use rustyclear_domain::{
    Application, ApplicationId, IdentityKey, MsiContext, RegistryHive, RegistryView, TimestampMs,
    UserSid, WindowsText,
};
use rustyclear_windows::discovery::registry_key_order;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

use crate::{
    Store,
    codec::{decode, encode},
    error::{StorageError, sql},
};
use identity::{IdentityIndex, Owner, same_registry};

const MAX_RECORDS: usize = 20_000;
const MAX_SCAN_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum InventorySource {
    ArpMachine32 = 1,
    ArpMachine64,
    ArpCurrentUser,
    ArpLoadedCurrentUser,
    MsiMachine,
    MsiUserManaged,
    MsiUserUnmanaged,
    /// Display-only source for explicitly selected foreign loaded scope. Never committable.
    ArpExplicitLoadedUser,
}

impl InventorySource {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ArpMachine32 => "Реестр · HKLM 32",
            Self::ArpMachine64 => "Реестр · HKLM 64",
            Self::ArpCurrentUser => "Реестр · текущий пользователь",
            Self::ArpLoadedCurrentUser => "Реестр · загруженный профиль",
            Self::MsiMachine => "MSI · компьютер",
            Self::MsiUserManaged => "MSI · пользователь (managed)",
            Self::MsiUserUnmanaged => "MSI · пользователь",
            Self::ArpExplicitLoadedUser => "Реестр · выбранный SID (только память)",
        }
    }
    pub(crate) fn matches(self, key: &IdentityKey) -> bool {
        matches!(
            (self, key),
            (
                Self::ArpMachine32,
                IdentityKey::Arp {
                    hive: RegistryHive::Machine,
                    view: RegistryView::View32,
                    ..
                }
            ) | (
                Self::ArpMachine64,
                IdentityKey::Arp {
                    hive: RegistryHive::Machine,
                    view: RegistryView::View64,
                    ..
                }
            ) | (
                Self::ArpCurrentUser | Self::ArpLoadedCurrentUser,
                IdentityKey::Arp {
                    hive: RegistryHive::User(_),
                    view: RegistryView::Shared,
                    ..
                }
            ) | (
                Self::MsiMachine,
                IdentityKey::Msi {
                    context: MsiContext::Machine,
                    ..
                }
            ) | (
                Self::MsiUserManaged,
                IdentityKey::Msi {
                    context: MsiContext::UserManaged(_),
                    ..
                }
            ) | (
                Self::MsiUserUnmanaged,
                IdentityKey::Msi {
                    context: MsiContext::UserUnmanaged(_),
                    ..
                }
            )
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryCoverageStatus {
    Complete,
    Partial,
    Unavailable,
    Cancelled,
    Truncated,
    AliasSatisfied,
    NotRun,
}

impl InventoryCoverageStatus {
    pub const fn usable(self) -> bool {
        matches!(self, Self::Complete | Self::Partial | Self::Truncated)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryCoverage {
    pub source: InventorySource,
    pub status: InventoryCoverageStatus,
    pub observed: u32,
    pub emitted: u32,
    pub skipped: u32,
    pub issue_count: u32,
}

/// The native ARP flag is evidence, not execution permission. Raw command
/// strings and source values are deliberately absent from the stored DTO.
#[derive(Clone, Serialize, Deserialize)]
pub struct InventoryObservation {
    pub source: InventorySource,
    pub identity: IdentityKey,
    pub msi_registration: bool,
}

#[derive(Clone, Serialize)]
pub struct InventoryRecord {
    pub application: Application,
    pub observations: Vec<InventoryObservation>,
    #[serde(skip_serializing)]
    pub details: InventoryDetails,
}

/// Opaque identifier of an actual committed scan, not authorization.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InventoryObservationToken(pub(crate) Uuid);

#[derive(Clone)]
pub struct InventoryItem {
    pub application: Application,
    pub sources: Vec<InventorySource>,
    pub stable_id: bool,
    pub observation: Option<InventoryObservationToken>,
    pub details: InventoryDetails,
}

pub struct InventoryCommit {
    pub applications: Vec<InventoryItem>,
    pub conflicts: u32,
}

impl InventoryRecord {
    pub fn ram_item(&self) -> InventoryItem {
        let mut sources = Vec::new();
        for observation in &self.observations {
            if !sources.contains(&observation.source) {
                sources.push(observation.source);
            }
        }
        InventoryItem {
            application: self.application.clone(),
            sources,
            stable_id: false,
            observation: None,
            details: self.details.clone(),
        }
    }

    fn validate(&self) -> Result<(), StorageError> {
        self.application
            .validate()
            .map_err(|_| StorageError::InvalidRecord("inventory application"))?;
        if self.observations.is_empty() || self.observations.len() > 16 {
            return Err(StorageError::InvalidRecord("inventory observations"));
        }
        let primary = &self.application.identity;
        let mut seen = HashSet::new();
        let mut primary_seen = false;
        for observation in &self.observations {
            let key = &observation.identity;
            key.validate()
                .map_err(|_| StorageError::InvalidRecord("inventory identity"))?;
            if !observation.source.matches(key)
                || (matches!(key, IdentityKey::Arp { .. }) && arp_child(key).is_none())
                || !key.matches_scope(&self.application.scope)
                || !seen.insert((observation.source, key))
                || (observation.msi_registration && !matches!(key, IdentityKey::Arp { .. }))
            {
                return Err(StorageError::InvalidRecord("inventory provenance"));
            }
            if key == primary {
                primary_seen = true;
                continue;
            }
            if same_registry(primary, key)? {
                continue;
            }
            if let IdentityKey::Msi { product_code, .. } = primary
                && observation.msi_registration
                && arp_product_code(key) == Some(*product_code)
            {
                continue;
            }
            return Err(StorageError::Conflict("unproven inventory alias"));
        }
        self.details
            .validate(&self.application, &self.observations)?;
        if !primary_seen {
            return Err(StorageError::InvalidRecord("inventory primary observation"));
        }
        Ok(())
    }
}

/// A braced ASCII ProductCode is only an ARP claim. Callers must also verify
/// the MSI registration flag and exactly one installed matching context/SID.
pub(crate) fn arp_child(identity: &IdentityKey) -> Option<&[u16]> {
    let IdentityKey::Arp { key, .. } = identity else {
        return None;
    };
    const PREFIX: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\";
    let prefix = WindowsText::new(PREFIX.encode_utf16().collect()).ok()?;
    let wide = key.as_wide();
    let prefix_len = prefix.as_wide().len();
    let actual = WindowsText::new(wide.get(..prefix_len)?.to_vec()).ok()?;
    if registry_key_order(&actual, &prefix).ok() != Some(std::cmp::Ordering::Equal) {
        return None;
    }
    let child = wide.get(prefix_len..)?;
    (!child.is_empty() && !child.contains(&92)).then_some(child)
}
#[cfg(test)]
pub(crate) fn fixture_registration_summary(
    details: &InventoryDetails,
    source: InventorySource,
    key: &IdentityKey,
) -> Result<Vec<u8>, StorageError> {
    encode(
        &details
            .summary(source, key)
            .ok_or(StorageError::InvalidRecord("fixture registration summary"))?,
    )
}

pub fn arp_product_code(identity: &IdentityKey) -> Option<Uuid> {
    let text = String::from_utf16(arp_child(identity)?).ok()?;
    let value = text.strip_prefix('{')?.strip_suffix('}')?;
    if value.len() != 36
        || !value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    Uuid::parse_str(value).ok().filter(|id| !id.is_nil())
}

impl Store {
    /// Explicit user-requested local inventory only. All records and source
    /// coverage belong to one atomic observation, never a deletion decision.
    pub fn reconcile_inventory(
        &mut self,
        records: Vec<InventoryRecord>,
        coverage: Vec<InventoryCoverage>,
    ) -> Result<InventoryCommit, StorageError> {
        validate_scan(&records, &coverage)?;
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_millis()).ok())
            .and_then(|value| TimestampMs::new(value).ok())
            .ok_or(StorageError::InvalidRecord("scan time"))?;
        let observation = InventoryObservationToken(Uuid::new_v4());
        let scan = observation.0.to_string();
        let txn = sql(
            "inventory_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let mut index = IdentityIndex::load(&txn)?;
        let assignments = resolve_assignments(&txn, &index, &records)?;
        sql(
            "scan_record",
            txn.execute(
                "INSERT INTO scans(id,observed_at,coverage,conflicts) VALUES(?1,?2,?3,0)",
                params![&scan, at.get(), encode(&coverage)?],
            ),
        )?;
        let mut applications = Vec::with_capacity(records.len());
        let mut conflicts = 0;
        for (record, assignment) in records.into_iter().zip(assignments) {
            if assignment.conflict {
                conflicts += 1;
                let mut item = record.ram_item();
                item.application.id = ApplicationId::new(); // separate session-only row
                applications.push(item);
                continue;
            }
            let mut item = record.ram_item();
            let previous = assignment.id.is_some();
            if let Some(id) = assignment.id {
                item.application.id = id;
            }
            // UI preserves current observed identity. Only the persisted record
            // retains the immutable historical primary key.

            // Only metadata needed for the local catalogue is persisted; the
            // fresh UI may display an observed install path in RAM. Untrusted
            // commands, EXE paths and other source values are not stored.
            let mut persisted = item.application.clone();
            if let Some(primary) = assignment.primary {
                persisted.identity = primary;
            }
            persisted.install_location = None;
            persisted.executable = None;
            persisted.claims.clear();
            persisted.dependencies.clear();
            persisted
                .validate()
                .map_err(|_| StorageError::InvalidRecord("inventory record"))?;
            let id = persisted.id.to_string();
            let primary = encode(&persisted.identity)?;
            if previous {
                let count = sql(
                    "inventory_update",
                    txn.execute(
                        "UPDATE applications SET record=?2 WHERE id=?1",
                        params![&id, encode(&persisted)?],
                    ),
                )?;
                if count != 1 {
                    return Err(StorageError::CorruptDatabase);
                }
            } else {
                sql(
                    "inventory_application",
                    txn.execute(
                        "INSERT INTO applications(id,record) VALUES(?1,?2)",
                        params![&id, encode(&persisted)?],
                    ),
                )?;
                sql(
                    "inventory_identity",
                    txn.execute(
                        "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
                        params![primary, &id],
                    ),
                )?;
                index.insert(persisted.identity.clone(), persisted.id)?;
            }
            let msi_proof = matches!(record.application.identity, IdentityKey::Msi { .. });
            for observed in record.observations {
                let key = encode(&observed.identity)?;
                match index.exact_owner(&observed.identity) {
                    None => {
                        sql("inventory_alias",txn.execute("INSERT INTO identity_aliases(identity,application_id,proof,first_scan) VALUES(?1,?2,?3,?4)",
                            params![&key,&id,if msi_proof{2}else{1},&scan]))?;
                        index.insert(observed.identity.clone(), persisted.id)?;
                    }
                    Some(Owner::One(owner)) if owner == persisted.id => {}
                    _ => return Err(StorageError::Conflict("inventory alias owner")),
                }
                let count=sql("inventory_source",txn.execute(
                    "INSERT INTO sources(identity,source,application_id,last_scan,observed_at,msi_registration) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(identity,source) DO UPDATE SET last_scan=excluded.last_scan,observed_at=excluded.observed_at,msi_registration=excluded.msi_registration WHERE sources.application_id=excluded.application_id",
                    params![key,observed.source as u8,&id,&scan,persisted.observed_at.get(),observed.msi_registration],
                ))?;
                if count != 1 {
                    return Err(StorageError::Conflict("inventory source owner"));
                }
                if let Some(summary) = record.details.summary(observed.source, &observed.identity) {
                    sql("source_metadata",txn.execute("INSERT INTO source_metadata(identity,source,last_scan,record) VALUES(?1,?2,?3,?4) ON CONFLICT(identity,source) DO UPDATE SET last_scan=excluded.last_scan,record=excluded.record",params![encode(&observed.identity)?,observed.source as u8,&scan,encode(&summary)?]))?;
                }
            }
            item.stable_id = true;
            item.observation = Some(observation);
            applications.push(item);
        }
        sql(
            "scan_conflicts",
            txn.execute(
                "UPDATE scans SET conflicts=?2 WHERE id=?1",
                params![&scan, conflicts],
            ),
        )?;
        sql("inventory_commit", txn.commit())?;
        Ok(InventoryCommit {
            applications,
            conflicts,
        })
    }
}

struct Assignment {
    id: Option<ApplicationId>,
    primary: Option<IdentityKey>,
    conflict: bool,
}

fn resolve_assignments(
    connection: &Connection,
    index: &IdentityIndex,
    records: &[InventoryRecord],
) -> Result<Vec<Assignment>, StorageError> {
    // Resolve every current group against the SAME historical index before any
    // write. Separate current groups must never collapse to one persisted row.
    let mut uses = HashMap::<ApplicationId, u32>::new();
    let mut assignments = Vec::with_capacity(records.len());
    for record in records {
        let mut owners = HashSet::new();
        let mut conflict = false;
        for observation in &record.observations {
            match index.owner(&observation.identity)? {
                Some(Owner::One(id)) => {
                    owners.insert(id);
                }
                Some(Owner::Conflict) => {
                    conflict = true;
                    if let Some(Owner::One(id)) = index.exact_owner(&observation.identity) {
                        owners.insert(id);
                    }
                }
                None => {}
            }
        }
        for id in &owners {
            *uses.entry(*id).or_default() += 1;
        }
        conflict |= owners.len() > 1;
        let id = if owners.len() == 1 {
            owners.into_iter().next()
        } else {
            None
        };
        let primary = if let Some(id) = id {
            let bytes: Vec<u8> = sql(
                "inventory_primary",
                connection.query_row(
                    "SELECT identity FROM identities WHERE application_id=?1",
                    [id.to_string()],
                    |row| row.get(0),
                ),
            )?;
            let key: IdentityKey = decode(&bytes)?;
            key.validate().map_err(|_| StorageError::CorruptDatabase)?;
            if !key.matches_scope(&record.application.scope)
                || index.conflicts_with_historical_msi(id, &record.application.identity)
            {
                conflict = true;
            }
            // A historical cross-type alias alone is not fresh registration
            // proof. An ARP-only group cannot claim a different primary.
            if matches!(record.application.identity, IdentityKey::Arp { .. })
                && key != record.application.identity
                && !same_registry(&key, &record.application.identity)?
            {
                conflict = true;
            }
            Some(key)
        } else {
            None
        };
        assignments.push(Assignment {
            id,
            primary,
            conflict,
        });
    }
    for assignment in &mut assignments {
        if assignment
            .id
            .is_some_and(|id| uses.get(&id).is_some_and(|count| *count > 1))
        {
            assignment.conflict = true;
        }
    }
    Ok(assignments)
}

fn user_msi_key(identity: &IdentityKey) -> Option<(Uuid, UserSid, u8)> {
    match identity {
        IdentityKey::Msi {
            product_code,
            context: MsiContext::UserManaged(sid),
        } => Some((*product_code, sid.clone(), 1)),
        IdentityKey::Msi {
            product_code,
            context: MsiContext::UserUnmanaged(sid),
        } => Some((*product_code, sid.clone(), 2)),
        _ => None,
    }
}

fn validate_scan(
    records: &[InventoryRecord],
    coverage: &[InventoryCoverage],
) -> Result<(), StorageError> {
    if records.len() > MAX_RECORDS || coverage.is_empty() || coverage.len() > 7 {
        return Err(StorageError::Limit("inventory"));
    }
    let mut usable = HashSet::new();
    let mut all = HashSet::new();
    for row in coverage {
        if row.source == InventorySource::ArpExplicitLoadedUser
            || !all.insert(row.source)
            || row.status == InventoryCoverageStatus::Cancelled
            || row.emitted > row.observed
            || row.skipped > row.observed
        {
            return Err(StorageError::InvalidRecord("scan coverage"));
        }
        if row.status.usable() {
            usable.insert(row.source);
        }
    }
    if usable.is_empty() {
        return Err(StorageError::InvalidRecord("no observed sources"));
    }
    let mut observations = 0usize;
    let mut bytes = 0usize;
    let mut emitted = HashMap::<InventorySource, u32>::new();
    let mut exact_observations = HashSet::new();
    let mut group_ids = HashSet::new();
    let mut scan_index = IdentityIndex::empty();
    // Independently validate the engine's exact context uniqueness, not just
    // completeness flags. Different registered MSI contexts cannot share ARP.
    let mut contexts = HashMap::<(Uuid, UserSid), u8>::new();
    for record in records {
        if let Some((code, sid, flag)) = user_msi_key(&record.application.identity) {
            *contexts.entry((code, sid)).or_default() |= flag;
        }
    }
    let user_contexts_complete = [
        InventorySource::MsiUserManaged,
        InventorySource::MsiUserUnmanaged,
    ]
    .into_iter()
    .all(|source| {
        coverage
            .iter()
            .any(|row| row.source == source && row.status == InventoryCoverageStatus::Complete)
    });
    for record in records {
        record.validate()?;
        if !group_ids.insert(record.application.id) {
            return Err(StorageError::Conflict("duplicate inventory id"));
        }
        if let Some((code, sid, flag)) = user_msi_key(&record.application.identity)
            && record
                .observations
                .iter()
                .any(|row| matches!(row.identity, IdentityKey::Arp { .. }))
            && (!user_contexts_complete || contexts.get(&(code, sid)) != Some(&flag))
        {
            return Err(StorageError::Conflict("unproven MSI user context"));
        }
        observations = observations
            .checked_add(record.observations.len())
            .ok_or(StorageError::Limit("inventory"))?;
        bytes = bytes
            .checked_add(encode(record)?.len())
            .and_then(|bytes| bytes.checked_add(record.details.ram_bytes()))
            .ok_or(StorageError::Limit("inventory"))?;
        if observations > MAX_RECORDS || bytes > MAX_SCAN_BYTES {
            return Err(StorageError::Limit("inventory"));
        }
        for row in &record.observations {
            if !usable.contains(&row.source)
                || !exact_observations.insert((row.source, &row.identity))
            {
                return Err(StorageError::InvalidRecord(
                    "uncovered or duplicate inventory source",
                ));
            }
            if scan_index
                .owner(&row.identity)?
                .is_some_and(|owner| owner != Owner::One(record.application.id))
            {
                return Err(StorageError::Conflict("overlapping inventory groups"));
            }
            scan_index.insert(row.identity.clone(), record.application.id)?;
            *emitted.entry(row.source).or_default() += 1;
        }
    }
    if coverage
        .iter()
        .any(|row| emitted.get(&row.source).copied().unwrap_or(0) > row.emitted)
    {
        return Err(StorageError::InvalidRecord("inventory emitted count"));
    }
    Ok(())
}

#[cfg(test)]
mod explicit_scope_boundary_tests {
    use super::*;
    #[test]
    fn foreign_source_is_never_valid_for_default_catalogue_even_when_empty() {
        let coverage = InventoryCoverage {
            source: InventorySource::ArpExplicitLoadedUser,
            status: InventoryCoverageStatus::Complete,
            observed: 0,
            emitted: 0,
            skipped: 0,
            issue_count: 0,
        };
        assert!(validate_scan(&[], &[coverage]).is_err());
    }
}
