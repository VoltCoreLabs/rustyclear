//! One bounded historical family aggregate for the exact current saved
//! owner/package snapshot. Selected origin and category scope remain explicit.
use super::{CommitGate, own, owner_now, read_catalogue, wall_now};
use crate::{
    Store,
    codec::{decode, encode},
    error::{StorageError, sql},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use rustyclear_domain::{
    MAX_PACKAGE_DATA_REPORTS, PackageCatalogSnapshot, PackageDataNative, PackageDataReport,
    PackageDataScope, PackageDataTarget, PackageIdentity, TimestampMs, UserSid,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

const MAX_REPORT_BYTES: usize = 32 * 1024;

/// Opaque exact request binding, not permission to modify a family directory.
pub struct PackageDataAnchor {
    owner: UserSid,
    target: PackageDataTarget,
    identity: PackageIdentity,
    scope: PackageDataScope,
    expected_revision: Option<u32>,
    prepared_at: TimestampMs,
}
impl PackageDataAnchor {
    pub fn target(&self) -> PackageDataTarget {
        self.target
    }
    pub fn owner(&self) -> &UserSid {
        &self.owner
    }
    pub fn identity(&self) -> &PackageIdentity {
        &self.identity
    }
    pub fn scope(&self) -> PackageDataScope {
        self.scope
    }
    pub fn expected_revision(&self) -> Option<u32> {
        self.expected_revision
    }
}
fn cancelled(cancel: &AtomicBool) -> Result<(), StorageError> {
    if cancel.load(Ordering::Acquire) {
        return Err(StorageError::PackageCancelled);
    }
    Ok(())
}
fn exact_snapshot(
    connection: &Connection,
    owner: &UserSid,
    target: PackageDataTarget,
) -> Result<PackageCatalogSnapshot, StorageError> {
    let snapshot = read_catalogue(connection, owner)?.ok_or(StorageError::PackageStale)?;
    target
        .entry(&snapshot)
        .map_err(|_| StorageError::PackageStale)?;
    Ok(snapshot)
}
fn report_count(connection: &Connection, target: PackageDataTarget) -> Result<u32, StorageError> {
    let (total, stale): (u32,u32) = sql(
        "package_family_data_counts",
        connection.query_row(
            "SELECT COUNT(*),COUNT(CASE WHEN scan_id<>?1 OR catalogue_revision<>?2 THEN 1 END) FROM package_family_data_reports",
            params![target.scan_id.to_string(),target.catalogue_revision],
            |r| Ok((r.get(0)?,r.get(1)?)),
        ),
    )?;
    if total > MAX_PACKAGE_DATA_REPORTS || stale != 0 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(total)
}
fn key(
    target: PackageDataTarget,
    snapshot: &PackageCatalogSnapshot,
) -> Result<String, StorageError> {
    Ok(target
        .entry(snapshot)
        .map_err(|_| StorageError::PackageStale)?
        .metadata
        .identity
        .family_name
        .to_ascii_lowercase())
}
fn read_report(
    connection: &Connection,
    target: PackageDataTarget,
    snapshot: &PackageCatalogSnapshot,
) -> Result<Option<PackageDataReport>, StorageError> {
    let family_key = key(target, snapshot)?;
    type ReportRow = (String, String, u32, u32, i64, i64, Option<Vec<u8>>);
    let row: Option<ReportRow> = sql("package_family_data_report",
        connection.query_row(
            "SELECT selected_id,scan_id,catalogue_revision,revision,started_at,finished_at,CASE WHEN typeof(report)='blob' AND length(report) BETWEEN 1 AND 32768 THEN report END FROM package_family_data_reports WHERE family_key=?1",
            [&family_key],
            |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?)),
        ).optional(),
    )?;
    let Some((source_id, scan, catalogue_revision, revision, started, finished, raw)) = row else {
        return Ok(None);
    };
    let raw = raw.ok_or(StorageError::CorruptDatabase)?;
    if raw.len() > MAX_REPORT_BYTES {
        return Err(StorageError::CorruptDatabase);
    }
    let report: PackageDataReport = decode(&raw)?;
    if encode(&report)? != raw
        || scan != target.scan_id.to_string()
        || catalogue_revision != target.catalogue_revision
        || report.source.selected_id.to_string() != source_id
        || report.source.scan_id != target.scan_id
        || report.source.catalogue_revision != target.catalogue_revision
        || report.revision != revision
        || report.family_key() != family_key
        || report.started_at.get() != started
        || report.finished_at.get() != finished
    {
        return Err(StorageError::CorruptDatabase);
    }
    report
        .validate_for_view(target, snapshot)
        .map_err(|_| StorageError::CorruptDatabase)?;
    Ok(Some(report))
}
fn prepare(
    connection: &Connection,
    owner: UserSid,
    target: PackageDataTarget,
    scope: PackageDataScope,
    wall: TimestampMs,
) -> Result<PackageDataAnchor, StorageError> {
    scope
        .validate()
        .map_err(|_| StorageError::InvalidRecord("package family data scope"))?;
    let snapshot = exact_snapshot(connection, &owner, target)?;
    let entry = target
        .entry(&snapshot)
        .map_err(|_| StorageError::PackageStale)?;
    if !entry.metadata.family_data_eligible() {
        return Err(StorageError::PackageDataIneligible);
    }
    if snapshot.summary.finished_at.is_none_or(|at| at > wall) {
        return Err(StorageError::PackageStale);
    }
    let count = report_count(connection, target)?;
    let previous = read_report(connection, target, &snapshot)?;
    if previous
        .as_ref()
        .is_some_and(|report| report.finished_at > wall)
    {
        return Err(StorageError::PackageStale);
    }
    if previous.is_none() && count >= MAX_PACKAGE_DATA_REPORTS {
        return Err(StorageError::Limit("package family data reports"));
    }
    Ok(PackageDataAnchor {
        owner,
        target,
        identity: entry.metadata.identity.clone(),
        scope,
        expected_revision: previous.as_ref().map(|report| report.revision),
        prepared_at: wall,
    })
}

impl Store {
    /// Historical local metadata only; a same-family viewer sees the
    /// originating selected instance, not a new scan of that version.
    pub fn load_package_family_data(
        &self,
        target: PackageDataTarget,
    ) -> Result<Option<PackageDataReport>, StorageError> {
        let owner = owner_now()?;
        let txn = sql(
            "package_family_data_load_begin",
            self.connection.unchecked_transaction(),
        )?;
        let snapshot = exact_snapshot(&txn, &owner, target)?;
        report_count(&txn, target)?;
        let report = read_report(&txn, target, &snapshot)?;
        own(&owner, &owner_now()?)?;
        sql("package_family_data_load_end", txn.commit())?;
        Ok(report)
    }
    pub fn prepare_package_family_data(
        &self,
        target: PackageDataTarget,
        scope: PackageDataScope,
        cancel: &AtomicBool,
    ) -> Result<PackageDataAnchor, StorageError> {
        cancelled(cancel)?;
        let owner = owner_now()?;
        let txn = sql(
            "package_family_data_prepare_begin",
            self.connection.unchecked_transaction(),
        )?;
        let anchor = prepare(&txn, owner.clone(), target, scope, wall_now()?)?;
        own(&owner, &owner_now()?)?;
        cancelled(cancel)?;
        sql("package_family_data_prepare_end", txn.commit())?;
        Ok(anchor)
    }
    pub fn commit_package_family_data(
        &mut self,
        anchor: &PackageDataAnchor,
        native: &PackageDataNative,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<PackageDataReport, StorageError> {
        cancelled(cancel)?;
        let gate = CommitGate {
            owner: owner_now()?,
            wall: wall_now()?,
            deadline,
            cancel,
        };
        self.commit_family_data_inner(anchor, native, gate, || Ok((owner_now()?, wall_now()?)))
    }
    fn commit_family_data_inner(
        &mut self,
        anchor: &PackageDataAnchor,
        native: &PackageDataNative,
        gate: CommitGate<'_>,
        current: impl FnOnce() -> Result<(UserSid, TimestampMs), StorageError>,
    ) -> Result<PackageDataReport, StorageError> {
        own(&gate.owner, &anchor.owner)?;
        own(
            &gate.owner,
            native
                .owner
                .as_ref()
                .ok_or(StorageError::PackageOwnerUnavailable)?,
        )?;
        native
            .validate_observed(&anchor.owner, &anchor.identity, anchor.scope)
            .map_err(|_| StorageError::InvalidRecord("package family data observation"))?;
        let started = native
            .started_at
            .ok_or(StorageError::InvalidRecord("package family data start"))?;
        let finished = native
            .finished_at
            .ok_or(StorageError::InvalidRecord("package family data finish"))?;
        if started < anchor.prepared_at {
            return Err(StorageError::PackageStale);
        }
        gate.before(finished)?;
        let target = anchor.target;
        let txn = sql(
            "package_family_data_commit_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let snapshot = exact_snapshot(&txn, &gate.owner, target)?;
        let entry = target
            .entry(&snapshot)
            .map_err(|_| StorageError::PackageStale)?;
        if entry.metadata.identity != anchor.identity {
            return Err(StorageError::PackageStale);
        }
        if !entry.metadata.family_data_eligible() {
            return Err(StorageError::PackageDataIneligible);
        }
        let count = report_count(&txn, target)?;
        let prior = read_report(&txn, target, &snapshot)?;
        if prior.as_ref().map(|report| report.revision) != anchor.expected_revision
            || prior
                .as_ref()
                .is_some_and(|report| report.finished_at > started)
        {
            return Err(StorageError::PackageStale);
        }
        if prior.is_none() && count >= MAX_PACKAGE_DATA_REPORTS {
            return Err(StorageError::Limit("package family data reports"));
        }
        let revision = anchor
            .expected_revision
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(StorageError::Limit("package family data revision"))?;
        let report =
            PackageDataReport::from_native(native, &snapshot, target, anchor.scope, revision)
                .map_err(|_| StorageError::InvalidRecord("package family data report"))?;
        let family_key = key(target, &snapshot)?;
        if report.family_key() != family_key {
            return Err(StorageError::CorruptDatabase);
        }
        let raw = encode(&report)?;
        if raw.len() > MAX_REPORT_BYTES {
            return Err(StorageError::Limit("package family data report"));
        }
        gate.before(finished)?;
        let changed = if let Some(expected) = anchor.expected_revision {
            sql("package_family_data_update", txn.execute(
                "UPDATE package_family_data_reports SET selected_id=?1,revision=?2,started_at=?3,finished_at=?4,report=?5 WHERE family_key=?6 AND scan_id=?7 AND catalogue_revision=?8 AND revision=?9",
                params![target.selected_id.to_string(),revision,started.get(),finished.get(),raw,&family_key,target.scan_id.to_string(),target.catalogue_revision,expected],
            ))?
        } else {
            sql("package_family_data_insert",txn.execute(
                "INSERT INTO package_family_data_reports(family_key,selected_id,scan_id,catalogue_revision,revision,started_at,finished_at,report) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![&family_key,target.selected_id.to_string(),target.scan_id.to_string(),target.catalogue_revision,revision,started.get(),finished.get(),raw],
            ))?
        };
        if changed != 1 {
            return Err(StorageError::PackageStale);
        }
        if read_report(&txn, target, &snapshot)?.as_ref() != Some(&report) {
            return Err(StorageError::CorruptDatabase);
        }
        gate.final_check(finished, current()?)?;
        sql("package_family_data_commit_end", txn.commit())?;
        Ok(report)
    }
    #[cfg(test)]
    pub(crate) fn fixture_prepare_package_family_data(
        &self,
        owner: UserSid,
        target: PackageDataTarget,
        scope: PackageDataScope,
        wall: TimestampMs,
    ) -> Result<PackageDataAnchor, StorageError> {
        prepare(&self.connection, owner, target, scope, wall)
    }
    #[cfg(test)]
    pub(crate) fn fixture_load_package_family_data(
        &self,
        owner: &UserSid,
        target: PackageDataTarget,
    ) -> Result<Option<PackageDataReport>, StorageError> {
        let snapshot = exact_snapshot(&self.connection, owner, target)?;
        report_count(&self.connection, target)?;
        read_report(&self.connection, target, &snapshot)
    }
    #[cfg(test)]
    pub(crate) fn fixture_commit_package_family_data(
        &mut self,
        anchor: &PackageDataAnchor,
        native: &PackageDataNative,
        wall: TimestampMs,
        final_owner: UserSid,
        cancel: &AtomicBool,
    ) -> Result<PackageDataReport, StorageError> {
        let gate = CommitGate {
            owner: anchor.owner.clone(),
            wall,
            deadline: Instant::now() + std::time::Duration::from_secs(30),
            cancel,
        };
        self.commit_family_data_inner(anchor, native, gate, || Ok((final_owner, wall)))
    }
}
