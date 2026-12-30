//! Separate own-user latest historical package metadata and stable package
//! IDs. Catalogue refresh saves no F03 observation, Plan, operation or native
//! path. The separate gated removal attempt alone may create a genuine bridge.
mod dependencies;
mod family_data;
mod removal;
use crate::{
    Store,
    codec::{decode, encode},
    error::{StorageError, sql},
};
pub use dependencies::PackageDependencyAnchor;
pub use family_data::PackageDataAnchor;
pub use removal::{
    PackageRemovalActionConfirmation, PackageRemovalAnchor, PackageRemovalAttemptDraft,
    PackageRemovalDurableAttempt, PackageRemovalReviewReport,
};
pub(crate) use removal::{
    ensure_no_unresolved_package, read_package_attempt, reject_package_application,
    reject_package_operation, reject_package_plan,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use rustyclear_domain::{
    MAX_PACKAGE_EXAMINED, MAX_PACKAGE_IDENTITIES, MAX_PACKAGE_RETAINED_TEXT_BYTES,
    PackageCatalogEntry, PackageCatalogSnapshot, PackageMetadata, PackageScanResult,
    PackageScanSummary, RegisteredPackageId, TimestampMs, UserSid,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_RECORD: usize = 32 * 1024;
const MAX_SUMMARY: usize = 4096;
const MAX_AGE_MS: i64 = 300_000;
const MAX_AGE: Duration = Duration::from_secs(300);

fn owner_now() -> Result<UserSid, StorageError> {
    rustyclear_windows::appx::current_package_owner()
        .map_err(|_| StorageError::PackageOwnerUnavailable)
}
fn wall_now() -> Result<TimestampMs, StorageError> {
    let raw = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|value| i64::try_from(value.as_millis()).ok())
        .ok_or(StorageError::PackageStale)?;
    TimestampMs::new(raw).map_err(|_| StorageError::PackageStale)
}
fn own(expected: &UserSid, actual: &UserSid) -> Result<(), StorageError> {
    if expected != actual {
        return Err(StorageError::PackageOwnerUnavailable);
    }
    Ok(())
}
fn count_identities(connection: &Connection, owner: &UserSid) -> Result<u32, StorageError> {
    let (total, foreign): (u32, u32) = sql(
        "package_identity_counts",
        connection.query_row(
            "SELECT COUNT(*),COUNT(CASE WHEN owner_sid<>?1 THEN 1 END) FROM package_identities",
            [owner.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ),
    )?;
    if foreign != 0 {
        return Err(StorageError::PackageOwnerUnavailable);
    }
    if total > MAX_PACKAGE_IDENTITIES {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(total)
}
fn state_revision(connection: &Connection, owner: &UserSid) -> Result<Option<u32>, StorageError> {
    // Compare the sole owner binding before reading any stored metadata.
    let header: Option<(String, u32)> = sql(
        "package_state_owner",
        connection
            .query_row(
                "SELECT owner_sid,revision FROM package_catalog_state WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional(),
    )?;
    if let Some((raw, revision)) = header {
        if raw != owner.as_str() {
            return Err(StorageError::PackageOwnerUnavailable);
        }
        if revision == 0 {
            return Err(StorageError::CorruptDatabase);
        }
        Ok(Some(revision))
    } else {
        let identities = count_identities(connection, owner)?;
        let rows: u32 = sql(
            "package_empty_entries",
            connection.query_row("SELECT COUNT(*) FROM package_entries", [], |r| r.get(0)),
        )?;
        if identities != 0 || rows != 0 {
            return Err(StorageError::CorruptDatabase);
        }
        Ok(None)
    }
}
fn parse_id(raw: &str) -> Result<RegisteredPackageId, StorageError> {
    let id = RegisteredPackageId::parse_str(raw).map_err(|_| StorageError::CorruptDatabase)?;
    if id.to_string() != raw {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(id)
}
fn read_catalogue(
    connection: &Connection,
    owner: &UserSid,
) -> Result<Option<PackageCatalogSnapshot>, StorageError> {
    let Some(revision) = state_revision(connection, owner)? else {
        return Ok(None);
    };
    let identities = count_identities(connection, owner)?;
    type StateRow = (String, i64, i64, Option<Vec<u8>>);
    let (scan,started,finished,summary):StateRow=sql("package_state",connection.query_row("SELECT scan_id,started_at,finished_at,CASE WHEN typeof(summary)='blob' AND length(summary) BETWEEN 1 AND 4096 THEN summary END FROM package_catalog_state WHERE singleton=1 AND owner_sid=?1",[owner.as_str()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))))?;
    let raw = summary.ok_or(StorageError::CorruptDatabase)?;
    if raw.len() > MAX_SUMMARY {
        return Err(StorageError::CorruptDatabase);
    }
    let summary: PackageScanSummary = decode(&raw)?;
    summary
        .validate_usable()
        .map_err(|_| StorageError::CorruptDatabase)?;
    if encode(&summary)? != raw
        || summary.owner.as_ref() != Some(owner)
        || summary.id.to_string() != scan
        || summary.started_at.map(TimestampMs::get) != Some(started)
        || summary.finished_at.map(TimestampMs::get) != Some(finished)
        || summary.emitted > identities
    {
        return Err(StorageError::CorruptDatabase);
    }
    let total: u32 = sql(
        "package_entry_count",
        connection.query_row("SELECT COUNT(*) FROM package_entries", [], |r| r.get(0)),
    )?;
    if total != summary.emitted {
        return Err(StorageError::CorruptDatabase);
    }
    let mut statement=sql("package_entries",connection.prepare("SELECT e.id,i.logical_full_name,e.scan_id,CASE WHEN typeof(e.metadata)='blob' AND length(e.metadata) BETWEEN 1 AND 32768 THEN e.metadata END FROM package_entries e JOIN package_identities i ON i.id=e.id WHERE i.owner_sid=?1 ORDER BY i.logical_full_name LIMIT 5001"))?;
    let records = sql(
        "package_entry_rows",
        statement.query_map([owner.as_str()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?,
            ))
        }),
    )?;
    let mut rows = Vec::new();
    let mut unknown = 0u32;
    let mut text = 0usize;
    let mut previous = None::<String>;
    for record in records {
        let (raw_id, key, row_scan, raw) = sql("package_entry_row", record)?;
        if rows.len() >= MAX_PACKAGE_EXAMINED as usize
            || row_scan != scan
            || previous.as_ref().is_some_and(|last| last >= &key)
        {
            return Err(StorageError::CorruptDatabase);
        }
        let raw = raw.ok_or(StorageError::CorruptDatabase)?;
        if raw.len() > MAX_RECORD {
            return Err(StorageError::CorruptDatabase);
        }
        let metadata: PackageMetadata = decode(&raw)?;
        metadata
            .validate_owner(owner)
            .map_err(|_| StorageError::CorruptDatabase)?;
        if encode(&metadata)? != raw || metadata.identity.logical_full_name() != key {
            return Err(StorageError::CorruptDatabase);
        }
        text = text
            .checked_add(
                metadata.identity.full_name.len()
                    + metadata.identity.family_name.len()
                    + metadata.identity.name.len()
                    + metadata.publisher.as_ref().map_or(0, String::len),
            )
            .ok_or(StorageError::CorruptDatabase)?;
        unknown += metadata.unknown_fields();
        rows.push(PackageCatalogEntry {
            id: parse_id(&raw_id)?,
            metadata,
        });
        previous = Some(key);
    }
    if rows.len() != total as usize
        || unknown != summary.unknown_fields
        || text > MAX_PACKAGE_RETAINED_TEXT_BYTES
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(Some(PackageCatalogSnapshot {
        revision,
        summary,
        rows,
    }))
}
struct CommitGate<'a> {
    owner: UserSid,
    wall: TimestampMs,
    deadline: Instant,
    cancel: &'a AtomicBool,
}
impl CommitGate<'_> {
    fn before(&self, finished: TimestampMs) -> Result<(), StorageError> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(StorageError::PackageCancelled);
        }
        if Instant::now() >= self.deadline
            || self.deadline.saturating_duration_since(Instant::now()) > MAX_AGE
            || self
                .wall
                .get()
                .checked_sub(finished.get())
                .is_none_or(|age| !(0..MAX_AGE_MS).contains(&age))
        {
            return Err(StorageError::PackageStale);
        }
        Ok(())
    }
    fn final_check(
        &self,
        finished: TimestampMs,
        current: (UserSid, TimestampMs),
    ) -> Result<(), StorageError> {
        own(&self.owner, &current.0)?;
        if current.1 < self.wall
            || current
                .1
                .get()
                .checked_sub(finished.get())
                .is_none_or(|age| !(0..MAX_AGE_MS).contains(&age))
        {
            return Err(StorageError::PackageStale);
        }
        self.before(finished)
    }
}
impl Store {
    /// No native package enumeration. Owner token only; returns historical
    /// metadata for this exact owner, or no recorded snapshot.
    pub fn load_package_catalogue(&self) -> Result<Option<PackageCatalogSnapshot>, StorageError> {
        let owner = owner_now()?;
        let txn = sql(
            "package_load_begin",
            self.connection.unchecked_transaction(),
        )?;
        let snapshot = read_catalogue(&txn, &owner)?;
        own(&owner, &owner_now()?)?;
        sql("package_load_end", txn.commit())?;
        Ok(snapshot)
    }
    pub fn commit_package_scan(
        &mut self,
        scan: &PackageScanResult,
        expected_revision: Option<u32>,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<PackageCatalogSnapshot, StorageError> {
        let gate = CommitGate {
            owner: owner_now()?,
            wall: wall_now()?,
            deadline,
            cancel,
        };
        self.commit_packages_inner(scan, expected_revision, gate, || {
            Ok((owner_now()?, wall_now()?))
        })
    }
    fn commit_packages_inner(
        &mut self,
        scan: &PackageScanResult,
        expected_revision: Option<u32>,
        gate: CommitGate<'_>,
        current: impl FnOnce() -> Result<(UserSid, TimestampMs), StorageError>,
    ) -> Result<PackageCatalogSnapshot, StorageError> {
        scan.validate_usable()
            .map_err(|_| StorageError::InvalidRecord("package observation"))?;
        own(
            &gate.owner,
            scan.summary
                .owner
                .as_ref()
                .ok_or(StorageError::InvalidRecord("package owner"))?,
        )?;
        let started = scan
            .summary
            .started_at
            .ok_or(StorageError::InvalidRecord("package start"))?;
        let finished = scan
            .summary
            .finished_at
            .ok_or(StorageError::InvalidRecord("package finish"))?;
        gate.before(finished)?;
        let txn = sql(
            "package_commit_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let previous = read_catalogue(&txn, &gate.owner)?;
        if previous.as_ref().map(|value| value.revision) != expected_revision {
            return Err(StorageError::PackageStale);
        }
        if previous.as_ref().is_some_and(|value| {
            value.summary.id == scan.summary.id
                || value.summary.finished_at.is_none_or(|at| at > started)
        }) {
            return Err(StorageError::PackageStale);
        }
        let revision = expected_revision
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(StorageError::Limit("package revision"))?;
        let mut identities = count_identities(&txn, &gate.owner)?;
        let raw = encode(&scan.summary)?;
        if raw.len() > MAX_SUMMARY {
            return Err(StorageError::Limit("package summary"));
        }
        // Atomic replacement of the prior historical snapshot; the separate
        // identity map retains exact instance IDs. No removal inference.
        sql(
            "package_replace_entries",
            txn.execute("DELETE FROM package_entries", []),
        )?;
        let scan_id = scan.summary.id.to_string();
        let changed = if let Some(expected) = expected_revision {
            sql("package_state_update",txn.execute("UPDATE package_catalog_state SET revision=?1,scan_id=?2,started_at=?3,finished_at=?4,summary=?5 WHERE singleton=1 AND owner_sid=?6 AND revision=?7",params![revision,&scan_id,started.get(),finished.get(),raw,gate.owner.as_str(),expected]))?
        } else {
            sql("package_state_insert",txn.execute("INSERT INTO package_catalog_state(singleton,owner_sid,revision,scan_id,started_at,finished_at,summary) VALUES(1,?1,?2,?3,?4,?5,?6)",params![gate.owner.as_str(),revision,&scan_id,started.get(),finished.get(),raw]))?
        };
        if changed != 1 {
            return Err(StorageError::PackageStale);
        }
        for observation in &scan.observations {
            gate.before(finished)?;
            let key = observation.metadata.identity.logical_full_name();
            let prior: Option<String> = sql(
                "package_identity",
                txn.query_row(
                    "SELECT id FROM package_identities WHERE owner_sid=?1 AND logical_full_name=?2",
                    params![gate.owner.as_str(), &key],
                    |r| r.get(0),
                )
                .optional(),
            )?;
            let id = if let Some(raw) = prior {
                parse_id(&raw)?
            } else {
                if identities >= MAX_PACKAGE_IDENTITIES {
                    return Err(StorageError::Limit("package identities"));
                }
                let id = RegisteredPackageId::new();
                sql("package_identity_insert",txn.execute("INSERT INTO package_identities(id,owner_sid,logical_full_name) VALUES(?1,?2,?3)",params![id.to_string(),gate.owner.as_str(),&key]))?;
                identities += 1;
                id
            };
            // Deliberately encode only metadata, never observation path.
            let raw = encode(&observation.metadata)?;
            if raw.len() > MAX_RECORD {
                return Err(StorageError::Limit("package metadata"));
            }
            sql(
                "package_entry_insert",
                txn.execute(
                    "INSERT INTO package_entries(id,scan_id,metadata) VALUES(?1,?2,?3)",
                    params![id.to_string(), &scan_id, raw],
                ),
            )?;
        }
        let snapshot = read_catalogue(&txn, &gate.owner)?.ok_or(StorageError::CorruptDatabase)?;
        gate.final_check(finished, current()?)?;
        sql("package_commit_end", txn.commit())?;
        Ok(snapshot)
    }
    #[cfg(test)]
    pub(crate) fn fixture_load_package_catalogue(
        &self,
        owner: &UserSid,
    ) -> Result<Option<PackageCatalogSnapshot>, StorageError> {
        read_catalogue(&self.connection, owner)
    }
    #[cfg(test)]
    pub(crate) fn fixture_commit_package_scan(
        &mut self,
        owner: UserSid,
        scan: &PackageScanResult,
        expected_revision: Option<u32>,
        wall: TimestampMs,
        final_owner: UserSid,
        cancel: &AtomicBool,
    ) -> Result<PackageCatalogSnapshot, StorageError> {
        let gate = CommitGate {
            owner: owner.clone(),
            wall,
            deadline: Instant::now() + Duration::from_secs(30),
            cancel,
        };
        self.commit_packages_inner(scan, expected_revision, gate, || Ok((final_owner, wall)))
    }
}
