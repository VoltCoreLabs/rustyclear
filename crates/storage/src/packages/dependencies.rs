//! One bounded reported dependency observation per selected current catalogue
//! instance. All inspection material derives from the exact owner-bound Store.
use super::{CommitGate, own, owner_now, read_catalogue, wall_now};
use crate::{
    Store,
    codec::{decode, encode},
    error::{StorageError, sql},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use rustyclear_domain::{
    MAX_PACKAGE_DEPENDENCY_REPORTS, PackageCatalogSnapshot, PackageDependencyNative,
    PackageDependencyReport, PackageDependencyTarget, PackageIdentity, TimestampMs, UserSid,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};

const MAX_REPORT_BYTES: usize = 32 * 1024;

/// Opaque request binding, never permission to act on a package or a path.
pub struct PackageDependencyAnchor {
    owner: UserSid,
    target: PackageDependencyTarget,
    identity: PackageIdentity,
    expected_revision: Option<u32>,
    prepared_at: TimestampMs,
}
impl PackageDependencyAnchor {
    pub fn target(&self) -> PackageDependencyTarget {
        self.target
    }
    pub fn owner(&self) -> &UserSid {
        &self.owner
    }
    pub fn identity(&self) -> &PackageIdentity {
        &self.identity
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
    target: PackageDependencyTarget,
) -> Result<PackageCatalogSnapshot, StorageError> {
    let snapshot = read_catalogue(connection, owner)?.ok_or(StorageError::PackageStale)?;
    target
        .entry(&snapshot)
        .map_err(|_| StorageError::PackageStale)?;
    Ok(snapshot)
}
fn report_count(
    connection: &Connection,
    target: PackageDependencyTarget,
) -> Result<u32, StorageError> {
    let (total, stale): (u32, u32) = sql(
        "package_dependency_counts",
        connection.query_row(
            "SELECT COUNT(*),COUNT(CASE WHEN scan_id<>?1 OR catalogue_revision<>?2 THEN 1 END) FROM package_dependency_reports",
            params![target.scan_id.to_string(), target.catalogue_revision],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ),
    )?;
    if total > MAX_PACKAGE_DEPENDENCY_REPORTS || stale != 0 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(total)
}
fn read_report(
    connection: &Connection,
    target: PackageDependencyTarget,
    snapshot: &PackageCatalogSnapshot,
) -> Result<Option<PackageDependencyReport>, StorageError> {
    type ReportRow = (String, u32, u32, i64, i64, Option<Vec<u8>>);
    let row: Option<ReportRow> = sql(
        "package_dependency_report",
        connection.query_row(
            "SELECT scan_id,catalogue_revision,revision,started_at,finished_at,CASE WHEN typeof(report)='blob' AND length(report) BETWEEN 1 AND 32768 THEN report END FROM package_dependency_reports WHERE selected_id=?1",
            [target.selected_id.to_string()],
            |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)),
        ).optional(),
    )?;
    let Some((scan, catalogue_revision, revision, started, finished, raw)) = row else {
        return Ok(None);
    };
    let raw = raw.ok_or(StorageError::CorruptDatabase)?;
    if raw.len() > MAX_REPORT_BYTES {
        return Err(StorageError::CorruptDatabase);
    }
    let report: PackageDependencyReport = decode(&raw)?;
    if encode(&report)? != raw
        || scan != target.scan_id.to_string()
        || catalogue_revision != target.catalogue_revision
        || report.target != target
        || report.revision != revision
        || report.started_at.get() != started
        || report.finished_at.get() != finished
    {
        return Err(StorageError::CorruptDatabase);
    }
    report
        .validate_for_snapshot(snapshot)
        .map_err(|_| StorageError::CorruptDatabase)?;
    Ok(Some(report))
}
fn prepare(
    connection: &Connection,
    owner: UserSid,
    target: PackageDependencyTarget,
    wall: TimestampMs,
) -> Result<PackageDependencyAnchor, StorageError> {
    let snapshot = exact_snapshot(connection, &owner, target)?;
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
    if previous.is_none() && count >= MAX_PACKAGE_DEPENDENCY_REPORTS {
        return Err(StorageError::Limit("package dependency reports"));
    }
    let identity = target
        .entry(&snapshot)
        .map_err(|_| StorageError::PackageStale)?
        .metadata
        .identity
        .clone();
    Ok(PackageDependencyAnchor {
        owner,
        target,
        identity,
        expected_revision: previous.as_ref().map(|report| report.revision),
        prepared_at: wall,
    })
}

impl Store {
    /// Historical saved report only; owner token checks, no package graph query.
    pub fn load_package_dependencies(
        &self,
        target: PackageDependencyTarget,
    ) -> Result<Option<PackageDependencyReport>, StorageError> {
        let owner = owner_now()?;
        let txn = sql(
            "package_dependency_load_begin",
            self.connection.unchecked_transaction(),
        )?;
        let snapshot = exact_snapshot(&txn, &owner, target)?;
        report_count(&txn, target)?;
        let report = read_report(&txn, target, &snapshot)?;
        own(&owner, &owner_now()?)?;
        sql("package_dependency_load_end", txn.commit())?;
        Ok(report)
    }
    /// Called only following an explicit scope consent; binds native work to
    /// the actual current selected entry and expected report revision.
    pub fn prepare_package_dependencies(
        &self,
        target: PackageDependencyTarget,
        cancel: &AtomicBool,
    ) -> Result<PackageDependencyAnchor, StorageError> {
        cancelled(cancel)?;
        let owner = owner_now()?;
        let txn = sql(
            "package_dependency_prepare_begin",
            self.connection.unchecked_transaction(),
        )?;
        let anchor = prepare(&txn, owner.clone(), target, wall_now()?)?;
        own(&owner, &owner_now()?)?;
        cancelled(cancel)?;
        sql("package_dependency_prepare_end", txn.commit())?;
        Ok(anchor)
    }
    pub fn commit_package_dependencies(
        &mut self,
        anchor: &PackageDependencyAnchor,
        native: &PackageDependencyNative,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> Result<PackageDependencyReport, StorageError> {
        cancelled(cancel)?;
        let gate = CommitGate {
            owner: owner_now()?,
            wall: wall_now()?,
            deadline,
            cancel,
        };
        self.commit_dependencies_inner(anchor, native, gate, || Ok((owner_now()?, wall_now()?)))
    }
    fn commit_dependencies_inner(
        &mut self,
        anchor: &PackageDependencyAnchor,
        native: &PackageDependencyNative,
        gate: CommitGate<'_>,
        current: impl FnOnce() -> Result<(UserSid, TimestampMs), StorageError>,
    ) -> Result<PackageDependencyReport, StorageError> {
        own(&gate.owner, &anchor.owner)?;
        own(
            &gate.owner,
            native
                .owner
                .as_ref()
                .ok_or(StorageError::PackageOwnerUnavailable)?,
        )?;
        native
            .validate_complete(&anchor.owner, &anchor.identity)
            .map_err(|_| StorageError::InvalidRecord("package dependency observation"))?;
        let started = native
            .started_at
            .ok_or(StorageError::InvalidRecord("package dependency start"))?;
        let finished = native
            .finished_at
            .ok_or(StorageError::InvalidRecord("package dependency finish"))?;
        if started < anchor.prepared_at {
            return Err(StorageError::PackageStale);
        }
        gate.before(finished)?;
        let target = anchor.target;
        let txn = sql(
            "package_dependency_commit_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let snapshot = exact_snapshot(&txn, &gate.owner, target)?;
        if target
            .entry(&snapshot)
            .map_err(|_| StorageError::PackageStale)?
            .metadata
            .identity
            != anchor.identity
        {
            return Err(StorageError::PackageStale);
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
        if prior.is_none() && count >= MAX_PACKAGE_DEPENDENCY_REPORTS {
            return Err(StorageError::Limit("package dependency reports"));
        }
        let revision = anchor
            .expected_revision
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(StorageError::Limit("package dependency revision"))?;
        let report = PackageDependencyReport::from_native(native, &snapshot, target, revision)
            .map_err(|_| StorageError::InvalidRecord("package dependency report"))?;
        let raw = encode(&report)?;
        if raw.len() > MAX_REPORT_BYTES {
            return Err(StorageError::Limit("package dependency report"));
        }
        gate.before(finished)?;
        let changed = if let Some(expected) = anchor.expected_revision {
            sql("package_dependency_update", txn.execute(
                "UPDATE package_dependency_reports SET revision=?1,started_at=?2,finished_at=?3,report=?4 WHERE selected_id=?5 AND scan_id=?6 AND catalogue_revision=?7 AND revision=?8",
                params![revision, started.get(), finished.get(), raw, target.selected_id.to_string(), target.scan_id.to_string(),target.catalogue_revision,expected],
            ))?
        } else {
            sql("package_dependency_insert", txn.execute(
                "INSERT INTO package_dependency_reports(selected_id,scan_id,catalogue_revision,revision,started_at,finished_at,report) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![target.selected_id.to_string(),target.scan_id.to_string(),target.catalogue_revision,revision,started.get(),finished.get(),raw],
            ))?
        };
        if changed != 1 {
            return Err(StorageError::PackageStale);
        }
        if read_report(&txn, target, &snapshot)?.as_ref() != Some(&report) {
            return Err(StorageError::CorruptDatabase);
        }
        gate.final_check(finished, current()?)?;
        sql("package_dependency_commit_end", txn.commit())?;
        Ok(report)
    }

    #[cfg(test)]
    pub(crate) fn fixture_prepare_package_dependencies(
        &self,
        owner: UserSid,
        target: PackageDependencyTarget,
        wall: TimestampMs,
    ) -> Result<PackageDependencyAnchor, StorageError> {
        prepare(&self.connection, owner, target, wall)
    }
    #[cfg(test)]
    pub(crate) fn fixture_load_package_dependencies(
        &self,
        owner: &UserSid,
        target: PackageDependencyTarget,
    ) -> Result<Option<PackageDependencyReport>, StorageError> {
        let snapshot = exact_snapshot(&self.connection, owner, target)?;
        report_count(&self.connection, target)?;
        read_report(&self.connection, target, &snapshot)
    }
    #[cfg(test)]
    pub(crate) fn fixture_commit_package_dependencies(
        &mut self,
        anchor: &PackageDependencyAnchor,
        native: &PackageDependencyNative,
        wall: TimestampMs,
        final_owner: UserSid,
        cancel: &AtomicBool,
    ) -> Result<PackageDependencyReport, StorageError> {
        let gate = CommitGate {
            owner: anchor.owner.clone(),
            wall,
            deadline: Instant::now() + std::time::Duration::from_secs(30),
            cancel,
        };
        self.commit_dependencies_inner(anchor, native, gate, || Ok((final_owner, wall)))
    }
}
