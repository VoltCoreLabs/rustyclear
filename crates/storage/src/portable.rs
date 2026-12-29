//! Explicit local manual catalogue, never the installed-app index or a Plan.
//! No native access beyond ordinal comparison of already recorded strings.
use crate::{
    Store,
    codec::{decode, encode},
    error::{StorageError, sql},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use rustyclear_domain::{
    FileIdentity, MAX_PORTABLE_ENTRIES, PortableEntryId, PortableObservation, PortableObserveError,
    TimestampMs, WindowsText, portable_path_units,
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_PREVIEW_AGE_MS: i64 = 300_000;
const MAX_PREVIEW_AGE: Duration = Duration::from_secs(300);
const MAX_PORTABLE_RECORD: usize = 65_536;
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableEntry {
    pub id: PortableEntryId,
    pub revision: u32,
    /// Last successfully observed exact object. A later failed check never
    /// replaces it with new identity or labels those old values as current.
    pub observation: PortableObservation,
    pub last_checked_at: TimestampMs,
    pub latest_failure: Option<PortableObserveError>,
}
#[derive(Clone)]
pub enum PortableRefreshResult {
    Observed(PortableObservation),
    Failed {
        reason: PortableObserveError,
        checked_at: TimestampMs,
    },
}
impl PortableEntry {
    fn validate(&self) -> Result<(), StorageError> {
        self.observation
            .validate()
            .map_err(|_| StorageError::CorruptDatabase)?;
        if self.revision == 0
            || self.last_checked_at < self.observation.observed_at
            || self.latest_failure == Some(PortableObserveError::Cancelled)
            || (self.latest_failure.is_some()
                && (self.revision == 1 || self.last_checked_at <= self.observation.observed_at))
            || (self.latest_failure.is_none()
                && self.last_checked_at != self.observation.observed_at)
        {
            return Err(StorageError::CorruptDatabase);
        }
        Ok(())
    }
}
fn check_cancel(cancel: &AtomicBool) -> Result<(), StorageError> {
    if cancel.load(AtomicOrdering::Acquire) {
        return Err(StorageError::PortableCancelled);
    }
    Ok(())
}
fn wall_now() -> Result<TimestampMs, StorageError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|v| i64::try_from(v.as_millis()).ok())
        .and_then(|v| TimestampMs::new(v).ok())
        .ok_or(StorageError::PortableStale)
}
fn fresh(now: TimestampMs, observed: TimestampMs) -> Result<(), StorageError> {
    if now < observed || now.get() - observed.get() >= MAX_PREVIEW_AGE_MS {
        return Err(StorageError::PortableStale);
    }
    Ok(())
}
struct PreviewTime {
    wall: TimestampMs,
    deadline: Instant,
    recheck_wall: bool,
}
impl PreviewTime {
    fn current(deadline: Instant) -> Result<Self, StorageError> {
        let instant = Instant::now();
        if deadline <= instant || deadline.saturating_duration_since(instant) > MAX_PREVIEW_AGE {
            return Err(StorageError::PortableStale);
        }
        Ok(Self {
            wall: wall_now()?,
            deadline,
            recheck_wall: true,
        })
    }
    fn before(&self, observed: TimestampMs, cancel: &AtomicBool) -> Result<(), StorageError> {
        check_cancel(cancel)?;
        if Instant::now() >= self.deadline {
            return Err(StorageError::PortableStale);
        }
        fresh(self.wall, observed)
    }
    fn finish(&self, observed: TimestampMs, cancel: &AtomicBool) -> Result<(), StorageError> {
        if self.recheck_wall {
            let actual = wall_now()?;
            if actual < self.wall {
                return Err(StorageError::PortableStale);
            }
            fresh(actual, observed)?;
        }
        self.before(observed, cancel)
    }
    #[cfg(test)]
    fn fixture(wall: TimestampMs) -> Self {
        Self {
            wall,
            deadline: Instant::now() + Duration::from_secs(30),
            recheck_wall: false,
        }
    }
}
fn path_bytes(path: &WindowsText) -> Result<Vec<u8>, StorageError> {
    let units = portable_path_units(path).ok_or(StorageError::InvalidRecord("portable path"))?;
    Ok(units.iter().flat_map(|unit| unit.to_le_bytes()).collect())
}
fn identity_bytes(identity: FileIdentity) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(24);
    bytes.extend(identity.volume_serial.to_le_bytes());
    bytes.extend(identity.file_id);
    bytes
}
fn normalized_path(path: &WindowsText) -> Result<WindowsText, StorageError> {
    WindowsText::new(
        portable_path_units(path)
            .ok_or(StorageError::InvalidRecord("portable path"))?
            .to_vec(),
    )
    .map_err(|_| StorageError::InvalidRecord("portable path"))
}
fn path_order(left: &WindowsText, right: &WindowsText) -> Result<Ordering, StorageError> {
    // Conservative conflict on ordinal-equal recorded paths (including
    // case aliases). Never merge different physical identities or open them.
    rustyclear_windows::discovery::registry_key_order(left, right)
        .map_err(|_| StorageError::InvalidRecord("portable ordinal path comparison"))
}
fn insert_unique(ordered: &mut Vec<WindowsText>, value: WindowsText) -> Result<(), StorageError> {
    let (mut low, mut high) = (0, ordered.len());
    while low < high {
        let middle = low + (high - low) / 2;
        match path_order(&ordered[middle], &value)? {
            Ordering::Less => low = middle + 1,
            Ordering::Greater => high = middle,
            Ordering::Equal => return Err(StorageError::CorruptDatabase),
        }
    }
    ordered.insert(low, value);
    Ok(())
}
type EntryRow = (String, u32, Vec<u8>, Vec<u8>, Vec<u8>);
fn decode_entry(row: EntryRow) -> Result<PortableEntry, StorageError> {
    let (id, revision, path, identity, raw) = row;
    if raw.len() > MAX_PORTABLE_RECORD {
        return Err(StorageError::CorruptDatabase);
    }
    let entry: PortableEntry = decode(&raw)?;
    entry.validate()?;
    if entry.id.to_string() != id
        || entry.revision != revision
        || path_bytes(&entry.observation.selection.path)? != path
        || identity_bytes(entry.observation.identity) != identity
        || encode(&entry)? != raw
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(entry)
}
fn read_catalog(connection: &Connection) -> Result<Vec<PortableEntry>, StorageError> {
    let mut stmt=sql("portable_catalog",connection.prepare("SELECT id,revision,path_key,identity_key,record FROM portable_entries ORDER BY id LIMIT 513"))?;
    let rows = sql(
        "portable_catalog_rows",
        stmt.query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        }),
    )?;
    let mut result = Vec::new();
    let mut ordered = Vec::new();
    for row in rows {
        if result.len() >= MAX_PORTABLE_ENTRIES {
            return Err(StorageError::CorruptDatabase);
        }
        let entry = decode_entry(sql("portable_catalog_row", row)?)?;
        insert_unique(
            &mut ordered,
            normalized_path(&entry.observation.selection.path)?,
        )?;
        result.push(entry);
    }
    Ok(result)
}
fn read_entry(connection: &Connection, id: PortableEntryId) -> Result<PortableEntry, StorageError> {
    let row: Option<EntryRow> = sql(
        "portable_entry",
        connection
            .query_row(
                "SELECT id,revision,path_key,identity_key,record FROM portable_entries WHERE id=?1",
                [id.to_string()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional(),
    )?;
    decode_entry(row.ok_or(StorageError::NotFound("portable entry"))?)
}
fn entry_record(entry: &PortableEntry) -> Result<Vec<u8>, StorageError> {
    entry.validate()?;
    let raw = encode(entry)?;
    if raw.len() > MAX_PORTABLE_RECORD {
        return Err(StorageError::Limit("portable entry"));
    }
    Ok(raw)
}
impl Store {
    pub fn portable_catalog(&self) -> Result<Vec<PortableEntry>, StorageError> {
        let txn = sql(
            "portable_catalog_begin",
            self.connection.unchecked_transaction(),
        )?;
        let entries = read_catalog(&txn)?;
        sql("portable_catalog_end", txn.commit())?;
        Ok(entries)
    }
    pub fn add_portable_observation(
        &mut self,
        observation: &PortableObservation,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<PortableEntry, StorageError> {
        check_cancel(cancel)?;
        self.portable_add_at(observation, cancel, PreviewTime::current(deadline)?)
    }
    fn portable_add_at(
        &mut self,
        observation: &PortableObservation,
        cancel: &AtomicBool,
        time: PreviewTime,
    ) -> Result<PortableEntry, StorageError> {
        observation
            .validate()
            .map_err(|_| StorageError::InvalidRecord("portable observation"))?;
        time.before(observation.observed_at, cancel)?;
        let txn = sql(
            "portable_add_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let entries = read_catalog(&txn)?;
        if entries.len() >= MAX_PORTABLE_ENTRIES {
            return Err(StorageError::Limit("portable catalogue"));
        }
        let path = normalized_path(&observation.selection.path)?;
        for entry in entries {
            check_cancel(cancel)?;
            if entry.observation.identity == observation.identity
                || path_order(&normalized_path(&entry.observation.selection.path)?, &path)?
                    == Ordering::Equal
            {
                return Err(StorageError::Conflict(
                    "portable path or physical identity already recorded",
                ));
            }
        }
        let entry = PortableEntry {
            id: PortableEntryId::new(),
            revision: 1,
            observation: observation.clone(),
            last_checked_at: observation.observed_at,
            latest_failure: None,
        };
        sql("portable_add",txn.execute("INSERT INTO portable_entries(id,revision,path_key,identity_key,record) VALUES(?1,?2,?3,?4,?5)",params![entry.id.to_string(),entry.revision,path_bytes(&observation.selection.path)?,identity_bytes(observation.identity),entry_record(&entry)?]))?;
        time.finish(observation.observed_at, cancel)?;
        sql("portable_add_commit", txn.commit())?;
        Ok(entry)
    }
    pub fn refresh_portable_entry(
        &mut self,
        id: PortableEntryId,
        expected_revision: u32,
        refresh: PortableRefreshResult,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<PortableEntry, StorageError> {
        check_cancel(cancel)?;
        self.portable_refresh_at(
            id,
            expected_revision,
            refresh,
            cancel,
            PreviewTime::current(deadline)?,
        )
    }
    fn portable_refresh_at(
        &mut self,
        id: PortableEntryId,
        expected_revision: u32,
        refresh: PortableRefreshResult,
        cancel: &AtomicBool,
        time: PreviewTime,
    ) -> Result<PortableEntry, StorageError> {
        let checked_at = match &refresh {
            PortableRefreshResult::Observed(observation) => {
                observation
                    .validate()
                    .map_err(|_| StorageError::InvalidRecord("portable observation"))?;
                observation.observed_at
            }
            PortableRefreshResult::Failed {
                reason: PortableObserveError::Cancelled,
                ..
            } => return Err(StorageError::PortableCancelled),
            PortableRefreshResult::Failed { checked_at, .. } => *checked_at,
        };
        time.before(checked_at, cancel)?;
        let txn = sql(
            "portable_refresh_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let mut entry = read_entry(&txn, id)?;
        if entry.revision != expected_revision || checked_at <= entry.last_checked_at {
            return Err(StorageError::PortableStale);
        }
        match refresh {
            PortableRefreshResult::Observed(observation) => {
                if observation.identity != entry.observation.identity
                    || observation.selection.kind != entry.observation.selection.kind
                    || observation.selection.path != entry.observation.selection.path
                {
                    return Err(StorageError::PortableStale);
                }
                // The optional PE-header mode is current user consent, not identity.
                entry.observation = observation;
                entry.latest_failure = None;
            }
            PortableRefreshResult::Failed { reason, .. } => entry.latest_failure = Some(reason),
        }
        entry.revision = entry
            .revision
            .checked_add(1)
            .ok_or(StorageError::Limit("portable revision"))?;
        entry.last_checked_at = checked_at;
        let updated = sql(
            "portable_refresh",
            txn.execute(
                "UPDATE portable_entries SET revision=?1,record=?2 WHERE id=?3 AND revision=?4",
                params![
                    entry.revision,
                    entry_record(&entry)?,
                    id.to_string(),
                    expected_revision
                ],
            ),
        )?;
        if updated != 1 {
            return Err(StorageError::PortableStale);
        }
        time.finish(checked_at, cancel)?;
        sql("portable_refresh_commit", txn.commit())?;
        Ok(entry)
    }
    /// Forget the local record only, no filesystem/registry/operation call.
    pub fn forget_portable(
        &mut self,
        id: PortableEntryId,
        expected_revision: u32,
        cancel: &AtomicBool,
    ) -> Result<(), StorageError> {
        check_cancel(cancel)?;
        let txn = sql(
            "portable_forget_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let entry = read_entry(&txn, id)?;
        if entry.revision != expected_revision {
            return Err(StorageError::PortableStale);
        }
        let removed = sql(
            "portable_forget",
            txn.execute(
                "DELETE FROM portable_entries WHERE id=?1 AND revision=?2",
                params![id.to_string(), expected_revision],
            ),
        )?;
        if removed != 1 {
            return Err(StorageError::PortableStale);
        }
        check_cancel(cancel)?;
        sql("portable_forget_commit", txn.commit())
    }
    #[cfg(test)]
    pub(crate) fn add_portable_observation_at(
        &mut self,
        observation: &PortableObservation,
        now: TimestampMs,
    ) -> Result<PortableEntry, StorageError> {
        self.portable_add_at(
            observation,
            &AtomicBool::new(false),
            PreviewTime::fixture(now),
        )
    }
    #[cfg(test)]
    pub(crate) fn refresh_portable_entry_at(
        &mut self,
        id: PortableEntryId,
        expected_revision: u32,
        refresh: PortableRefreshResult,
        now: TimestampMs,
    ) -> Result<PortableEntry, StorageError> {
        self.portable_refresh_at(
            id,
            expected_revision,
            refresh,
            &AtomicBool::new(false),
            PreviewTime::fixture(now),
        )
    }
}
