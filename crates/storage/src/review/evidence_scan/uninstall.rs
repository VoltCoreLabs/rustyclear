//! Explicit selected-provider preflight. There is deliberately no DB writer,
//! operation, execution token or raw command serialization in this module.
use super::*;
mod standard;
use rustyclear_domain::{
    EvidenceCoverageStatus, InstallationSource, MsiContext, Protection, UninstallArpBinding,
    UninstallFileWitness, UninstallProviderBinding, UninstallProviderKind, UninstallProviderNative,
    UninstallProviderObservation, UninstallProviderStatus, UninstallRootWitness, UserSid,
    service_file_scope_row, uninstall_witness_owner,
};
pub use standard::{
    StandardActionConfirmation, StandardAttemptDraft, StandardDurableAttempt,
    StandardUninstallReviewReport,
};
pub(crate) use standard::{
    ensure_no_unresolved_standard, read_standard_attempt, reject_standard_operation,
    reject_standard_plan,
};

#[derive(Clone)]
pub enum UninstallProviderRequestScope {
    MsiProductState,
    ArpStandard {
        graph_id: EvidenceScanId,
        competing_roots: Vec<EvidenceDeclaredRoot>,
    },
}

#[derive(Clone)]
pub struct UninstallProviderRequest {
    pub review: DryRunRequest,
    pub version: PlanVersion,
    pub scope: UninstallProviderRequestScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UninstallPreflightTarget {
    pub application_id: ApplicationId,
    pub version: PlanVersion,
    pub kind: UninstallProviderKind,
    pub graph_id: Option<EvidenceScanId>,
}

impl UninstallProviderRequest {
    pub fn target(&self) -> UninstallPreflightTarget {
        let (kind, graph_id) = match &self.scope {
            UninstallProviderRequestScope::MsiProductState => {
                (UninstallProviderKind::MsiProductState, None)
            }
            UninstallProviderRequestScope::ArpStandard { graph_id, .. } => {
                (UninstallProviderKind::ArpStandard, Some(*graph_id))
            }
        };
        UninstallPreflightTarget {
            application_id: self.review.application_id,
            version: self.version,
            kind,
            graph_id,
        }
    }
}

/// Private, process-local binding, not persisted and not execution authority.
pub struct UninstallPreflightAnchor {
    request: UninstallProviderRequest,
    binding: UninstallProviderBinding,
    seal: ReviewSeal,
    prepared_at: TimestampMs,
    expires_at: TimestampMs,
    deadline: Instant,
}
impl UninstallPreflightAnchor {
    pub fn binding(&self) -> &UninstallProviderBinding {
        &self.binding
    }
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }
    pub fn target(&self) -> UninstallPreflightTarget {
        self.request.target()
    }
}

/// Safe worker projection: the selected object ID is already in the current
/// graph. No native command, path, SID, digest, physical ID or token reaches UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UninstallPreflightReport {
    pub target: UninstallPreflightTarget,
    pub status: UninstallProviderStatus,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub observation: Option<UninstallProviderObservation>,
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), StorageError> {
    if cancel.load(AtomicOrdering::Acquire) {
        Err(StorageError::UninstallPreflightCancelled)
    } else {
        Ok(())
    }
}
fn stale(error: StorageError) -> StorageError {
    match error {
        StorageError::Conflict(_) | StorageError::NotFound(_) | StorageError::EvidenceStale => {
            StorageError::UninstallPreflightStale
        }
        other => other,
    }
}

/// Same typed primary source rule as the existing D1 design: the stable
/// historical canonical IdentityKey may have changed, but the currently
/// observed provider must be the actual type and uniquely selected identity.
pub(super) fn check_primary(
    connection: &Connection,
    request: &UninstallProviderRequest,
    evidence: &CurrentEvidence,
    owner: &UserSid,
) -> Result<(), StorageError> {
    let identity = &request.review.expected_identity;
    if matches!(&request.review.expected_scope, ApplicationScope::User(sid) if sid != owner) {
        return Err(StorageError::UninstallPreflightOwnerUnavailable);
    }
    let declared_provider = match (&request.scope, identity) {
        (UninstallProviderRequestScope::MsiProductState, IdentityKey::Msi { .. }) => {
            InstallationSource::WindowsInstaller
        }
        (UninstallProviderRequestScope::ArpStandard { .. }, IdentityKey::Arp { .. })
            if crate::inventory::arp_child(identity).is_some() =>
        {
            InstallationSource::Arp
        }
        _ => return Err(StorageError::UninstallPreflightIneligible),
    };
    if evidence.application.installation_source != declared_provider
        || evidence.application.protection == Protection::Protected
    {
        return Err(StorageError::UninstallPreflightIneligible);
    }
    let expected: &[InventorySource] = match identity {
        IdentityKey::Msi { context, .. } => match context {
            MsiContext::Machine => &[InventorySource::MsiMachine],
            MsiContext::UserManaged(_) => &[InventorySource::MsiUserManaged],
            MsiContext::UserUnmanaged(_) => &[InventorySource::MsiUserUnmanaged],
        },
        IdentityKey::Arp {
            hive: RegistryHive::Machine,
            view: RegistryView::View32,
            ..
        } => &[InventorySource::ArpMachine32],
        IdentityKey::Arp {
            hive: RegistryHive::Machine,
            view: RegistryView::View64,
            ..
        } => &[InventorySource::ArpMachine64],
        IdentityKey::Arp {
            hive: RegistryHive::User(sid),
            view: RegistryView::Shared,
            ..
        } if sid == owner => &[
            InventorySource::ArpCurrentUser,
            InventorySource::ArpLoadedCurrentUser,
        ],
        _ => return Err(StorageError::UninstallPreflightIneligible),
    };
    let mut exact_source = false;
    for source in expected {
        if evidence.coverage.iter().any(|entry| {
            entry.source == *source && entry.status == InventoryCoverageStatus::Complete
        }) {
            exact_source |= sql("uninstall_primary_source", connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM sources WHERE identity=?1 AND source=?2 AND application_id=?3 AND last_scan=?4 AND observed_at=?5)",
                params![&evidence.identity, *source as u8, request.review.application_id.to_string(), &evidence.scan, evidence.observed.get()],
                |row| row.get::<_, bool>(0),
            ))?;
        }
    }
    if !exact_source {
        return Err(StorageError::UninstallPreflightIneligible);
    }
    // A current second registration of the same provider type is not an alias
    // we can silently pick instead of the selected current primary.
    let msi = declared_provider == InstallationSource::WindowsInstaller;
    let unique: u32 = sql("uninstall_primary_unique", connection.query_row(
        "SELECT COUNT(DISTINCT identity) FROM sources WHERE application_id=?1 AND last_scan=?2 AND observed_at=?3 AND ((?4=1 AND source IN(5,6,7)) OR (?4=0 AND source IN(1,2,3,4)))",
        params![request.review.application_id.to_string(), &evidence.scan, evidence.observed.get(), msi],
        |row| row.get(0),
    ))?;
    if unique != 1 {
        return Err(StorageError::UninstallPreflightIneligible);
    }
    Ok(())
}

fn latest_graph(
    connection: &Connection,
    request: &UninstallProviderRequest,
    evidence: &CurrentEvidence,
    graph_id: EvidenceScanId,
    now: TimestampMs,
) -> Result<EvidenceScanHeader, StorageError> {
    let mut statement = sql("uninstall_latest_graph", connection.prepare(
        "SELECT id,finished_at FROM evidence_scans WHERE application_id=?1 AND inventory_scan_id=?2 ORDER BY rowid DESC LIMIT 2"
    ))?;
    let rows = sql(
        "uninstall_latest_graph_rows",
        statement.query_map(
            params![request.review.application_id.to_string(), &evidence.scan],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        ),
    )?;
    let mut latest = Vec::new();
    for row in rows {
        latest.push(sql("uninstall_latest_graph_row", row)?);
    }
    if latest
        .first()
        .is_none_or(|(id, _)| id != &graph_id.to_string())
        || latest.get(1).is_some_and(|other| other.1 >= latest[0].1)
    {
        return Err(StorageError::UninstallPreflightStale);
    }
    let header = read_header(connection, graph_id).map_err(stale)?;
    if header.application_id != request.review.application_id
        || header.version != request.version
        || header.finished_at > now
        || header.finished_at < evidence.observed
        || header.mode.is_none()
        || header.file_scope.is_none()
    {
        return Err(StorageError::UninstallPreflightStale);
    }
    Ok(header)
}

pub(super) fn selected_row(row: &EvidenceGraphRow, application_id: ApplicationId) -> bool {
    row.candidate.protection != Protection::Protected
        && row.owners.len() == 1
        && row.owners[0].application_id == application_id
        && row.owners[0].relationship == EvidenceRelationship::Inferred
        && row.candidate.object.snapshot.content_sha256.is_none()
}

fn competing_path(
    path: &WindowsText,
    roots: &[EvidenceDeclaredRoot],
) -> Result<bool, StorageError> {
    for other in roots {
        if evidence_path_contains(&other.path, path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn root_witness(
    row: &EvidenceGraphRow,
    header: &EvidenceScanHeader,
    scope: &ApplicationScope,
    roots: &[EvidenceDeclaredRoot],
) -> Result<UninstallRootWitness, StorageError> {
    let origin = row
        .file_origin
        .ok_or(StorageError::UninstallPreflightIneligible)?;
    let ObjectLocation::File {
        path,
        identity: Some(identity),
        owner_sid: Some(owner),
    } = &row.candidate.object.location
    else {
        return Err(StorageError::UninstallPreflightIneligible);
    };
    if row.kind != EvidenceObjectKind::Directory
        || origin == EvidenceFileOrigin::DirectShortcut
        || !selected_row(row, header.application_id)
        || !uninstall_witness_owner(scope, owner)
        || competing_path(path, roots)?
        || !header.file_origin_coverage.iter().any(|coverage| {
            coverage.origin == origin
                && coverage.emitted > 0
                && matches!(
                    coverage.status,
                    EvidenceCoverageStatus::Complete
                        | EvidenceCoverageStatus::Partial
                        | EvidenceCoverageStatus::Truncated
                )
        })
    {
        return Err(StorageError::UninstallPreflightIneligible);
    }
    Ok(UninstallRootWitness {
        object_id: row.candidate.object.id,
        path: path.clone(),
        identity: *identity,
        owner_sid: owner.clone(),
        origin,
    })
}

fn file_witness(
    root: &EvidenceGraphRow,
    row: &EvidenceGraphRow,
    app: ApplicationId,
    scope: &ApplicationScope,
    competing: &[EvidenceDeclaredRoot],
) -> Result<Option<UninstallFileWitness>, StorageError> {
    if !service_file_scope_row(root, row) || !selected_row(row, app) {
        return Ok(None);
    }
    let ObjectLocation::File {
        path,
        identity: Some(identity),
        owner_sid: Some(owner),
    } = &row.candidate.object.location
    else {
        return Ok(None);
    };
    let snapshot = &row.candidate.object.snapshot;
    let (Some(logical_bytes), Some(allocated_bytes)) =
        (snapshot.logical_bytes, snapshot.allocated_bytes)
    else {
        return Ok(None);
    };
    if !uninstall_witness_owner(scope, owner) || competing_path(path, competing)? {
        return Ok(None);
    }
    Ok(Some(UninstallFileWitness {
        object_id: row.candidate.object.id,
        path: path.clone(),
        identity: *identity,
        owner_sid: owner.clone(),
        logical_bytes,
        allocated_bytes,
    }))
}

struct ReadTimes {
    now: TimestampMs,
    effective: TimestampMs,
    monotonic: Instant,
}

fn arp_binding(
    connection: &Connection,
    request: &UninstallProviderRequest,
    evidence: &CurrentEvidence,
    times: &ReadTimes,
    cancel: &AtomicBool,
) -> Result<(UninstallArpBinding, ReviewSeal), StorageError> {
    let UninstallProviderRequestScope::ArpStandard {
        graph_id,
        competing_roots,
    } = &request.scope
    else {
        return Err(StorageError::UninstallPreflightIneligible);
    };
    if competing_roots.len() > MAX_EVIDENCE_COMPETING_ROOTS
        || competing_roots
            .iter()
            .map(|root| root.path.as_wide().len())
            .sum::<usize>()
            > MAX_EVIDENCE_PATH_UNITS
    {
        return Err(StorageError::Limit("uninstall competing roots"));
    }
    let header = latest_graph(connection, request, evidence, *graph_id, times.now)?;
    let mut root_row = None;
    let mut root = None;
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    for ordinal in 0..header.row_count {
        check_cancel(cancel)?;
        let row = read_object(connection, &header, ordinal)?;
        if !seen.insert(row.candidate.object.id) {
            return Err(StorageError::CorruptDatabase);
        }
        if row.source != EvidenceSourceKind::InstallTree
            || row.file_origin == Some(EvidenceFileOrigin::DirectShortcut)
        {
            continue;
        }
        if let Some(first) = &root_row {
            if let Some(witness) = file_witness(
                first,
                &row,
                header.application_id,
                &request.review.expected_scope,
                competing_roots,
            )? {
                files.push(witness);
            }
        } else {
            root = Some(root_witness(
                &row,
                &header,
                &request.review.expected_scope,
                competing_roots,
            )?);
            root_row = Some(row);
        }
    }
    let root = root.ok_or(StorageError::UninstallPreflightIneligible)?;
    // Reuse the existing verified current source/competing-root contract, but
    // never prepare an additional native scan or broaden to another alias.
    let prep = EvidencePrepareRequest {
        review: request.review.clone(),
        version: request.version,
        mode: EvidenceScanMode::Quick,
        file_scope: header
            .file_scope
            .ok_or(StorageError::UninstallPreflightIneligible)?,
        msi_scope: EvidenceMsiScope::NotRequested,
        msi_selected: None,
        msi_registry_scope: EvidenceMsiRegistryScope::NotRequested,
        msi_service_scope: EvidenceMsiServiceScope::NotRequested,
        executable_hint: None,
        shortcut_hints: Vec::new(),
        shortcut_hints_limited: false,
        declared_install_location: Some(root.path.clone()),
        competing_roots: competing_roots.clone(),
    };
    let (mut scope, seal, _) =
        current_scope(connection, &prep, times.now, times.effective).map_err(stale)?;
    if !scope
        .registrations
        .contains(&request.review.expected_identity)
    {
        return Err(StorageError::UninstallPreflightIneligible);
    }
    scope
        .registrations
        .retain(|key| key == &request.review.expected_identity);
    Ok((
        UninstallArpBinding {
            scan_id: *graph_id,
            scope,
            root,
            files,
        },
        seal,
    ))
}

fn read_binding(
    connection: &Connection,
    request: &UninstallProviderRequest,
    owner: &UserSid,
    times: &ReadTimes,
    cancel: &AtomicBool,
) -> Result<(UninstallProviderBinding, ReviewSeal, TimestampMs), StorageError> {
    check_cancel(cancel)?;
    if request
        .review
        .previous
        .is_some_and(|version| version != request.version)
    {
        return Err(StorageError::UninstallPreflightStale);
    }
    verify_review_high_water(connection, times.now).map_err(stale)?;
    verify_latest_revision(connection, request.version).map_err(stale)?;
    let evidence =
        current_evidence(connection, &request.review, times.now, times.effective).map_err(stale)?;
    check_primary(connection, request, &evidence, owner)?;
    let latest: Option<(String, u32)> = sql(
        "uninstall_latest_selected_review",
        connection.query_row(
            "SELECT r.plan_id,r.revision FROM dry_run_reviews r JOIN plans p ON p.id=r.plan_id AND p.revision=r.revision WHERE p.application_id=?1 AND r.scan_id=?2 ORDER BY r.rowid DESC LIMIT 1",
            params![request.review.application_id.to_string(), &evidence.scan],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional(),
    )?;
    if latest
        != Some((
            request.version.id.to_string(),
            request.version.revision.get(),
        ))
    {
        return Err(StorageError::UninstallPreflightStale);
    }
    let sealed = seal::read(connection, request.version).map_err(stale)?;
    let expires = evidence.expires;
    let (arp, arp_seal) = match &request.scope {
        UninstallProviderRequestScope::MsiProductState => (None, None),
        UninstallProviderRequestScope::ArpStandard { .. } => {
            let (proof, seal) = arp_binding(connection, request, &evidence, times, cancel)?;
            (Some(proof), Some(seal))
        }
    };
    let seal = sealed
        .compare_current(
            &request.review,
            &evidence.scan,
            &evidence.identity,
            evidence.material,
            times.now,
            times.effective,
        )
        .map_err(stale)?;
    if arp_seal.is_some_and(|actual| actual != seal) {
        return Err(StorageError::UninstallPreflightStale);
    }
    let binding = UninstallProviderBinding {
        owner: owner.clone(),
        selected: request.review.expected_identity.clone(),
        scope: request.review.expected_scope.clone(),
        kind: request.target().kind,
        arp,
    };
    binding
        .validate()
        .map_err(|_| StorageError::UninstallPreflightIneligible)?;
    check_cancel(cancel)?;
    Ok((binding, seal, expires))
}

impl Store {
    pub fn prepare_uninstall_preflight(
        &mut self,
        request: &UninstallProviderRequest,
        cancel: &AtomicBool,
    ) -> Result<UninstallPreflightAnchor, StorageError> {
        check_cancel(cancel)?;
        let owner = rustyclear_windows::uninstall::current_uninstall_owner()
            .ok_or(StorageError::UninstallPreflightOwnerUnavailable)?;
        let monotonic = Instant::now();
        let (now, effective) = self.review_clock.now().map_err(stale)?;
        let anchor = self.prepare_uninstall_preflight_times(
            request,
            &owner,
            ReadTimes {
                now,
                effective,
                monotonic,
            },
            cancel,
        )?;
        if rustyclear_windows::uninstall::current_uninstall_owner().as_ref() != Some(&owner) {
            return Err(StorageError::UninstallPreflightOwnerUnavailable);
        }
        check_cancel(cancel)?;
        if Instant::now() >= anchor.deadline {
            return Err(StorageError::UninstallPreflightStale);
        }
        Ok(anchor)
    }
    fn prepare_uninstall_preflight_times(
        &self,
        request: &UninstallProviderRequest,
        owner: &UserSid,
        times: ReadTimes,
        cancel: &AtomicBool,
    ) -> Result<UninstallPreflightAnchor, StorageError> {
        let prepared = times.monotonic;
        let txn = sql(
            "uninstall_preflight_begin",
            self.connection.unchecked_transaction(),
        )?;
        let (binding, seal, expires_at) = read_binding(&txn, request, owner, &times, cancel)?;
        let remaining = expires_at
            .get()
            .checked_sub(times.effective.get())
            .filter(|value| *value > 0)
            .ok_or(StorageError::UninstallPreflightStale)?;
        let deadline = prepared
            .checked_add(Duration::from_millis(
                u64::try_from(remaining).map_err(|_| StorageError::UninstallPreflightStale)?,
            ))
            .ok_or(StorageError::UninstallPreflightStale)?;
        check_cancel(cancel)?;
        if Instant::now() >= deadline {
            return Err(StorageError::UninstallPreflightStale);
        }
        sql("uninstall_preflight_end", txn.commit())?;
        Ok(UninstallPreflightAnchor {
            request: request.clone(),
            binding,
            seal,
            prepared_at: times.now,
            expires_at,
            deadline,
        })
    }

    pub fn finish_uninstall_preflight(
        &mut self,
        anchor: &UninstallPreflightAnchor,
        native: &UninstallProviderNative,
        cancel: &AtomicBool,
    ) -> Result<UninstallPreflightReport, StorageError> {
        check_cancel(cancel)?;
        let owner = rustyclear_windows::uninstall::current_uninstall_owner()
            .ok_or(StorageError::UninstallPreflightOwnerUnavailable)?;
        let monotonic = Instant::now();
        let (now, effective) = self.review_clock.now().map_err(stale)?;
        let report = self.finish_uninstall_preflight_times(
            anchor,
            native,
            &owner,
            ReadTimes {
                now,
                effective,
                monotonic,
            },
            cancel,
        )?;
        if rustyclear_windows::uninstall::current_uninstall_owner().as_ref() != Some(&owner) {
            return Err(StorageError::UninstallPreflightOwnerUnavailable);
        }
        check_cancel(cancel)?;
        if Instant::now() >= anchor.deadline {
            return Err(StorageError::UninstallPreflightStale);
        }
        Ok(report)
    }
    fn finish_uninstall_preflight_times(
        &self,
        anchor: &UninstallPreflightAnchor,
        native: &UninstallProviderNative,
        owner: &UserSid,
        times: ReadTimes,
        cancel: &AtomicBool,
    ) -> Result<UninstallPreflightReport, StorageError> {
        check_cancel(cancel)?;
        if native.status == UninstallProviderStatus::Cancelled {
            return Err(StorageError::UninstallPreflightCancelled);
        }
        if owner != &anchor.binding.owner || native.owner.as_ref() != Some(owner) {
            return Err(StorageError::UninstallPreflightOwnerUnavailable);
        }
        if Instant::now() >= anchor.deadline
            || times.effective >= anchor.expires_at
            || times.now < anchor.prepared_at
            || native
                .started_at
                .is_some_and(|value| value < anchor.prepared_at || value > times.now)
            || native.finished_at.is_some_and(|value| value > times.now)
        {
            return Err(StorageError::UninstallPreflightStale);
        }
        native
            .validate_for_binding(&anchor.binding)
            .map_err(|_| StorageError::InvalidRecord("uninstall native observation"))?;
        let txn = sql(
            "uninstall_preflight_post_begin",
            self.connection.unchecked_transaction(),
        )?;
        let (actual, seal, expires) = read_binding(&txn, &anchor.request, owner, &times, cancel)?;
        if expires != anchor.expires_at
            || seal != anchor.seal
            || !actual.same_binding(&anchor.binding)
        {
            return Err(StorageError::UninstallPreflightStale);
        }
        check_cancel(cancel)?;
        if Instant::now() >= anchor.deadline {
            return Err(StorageError::UninstallPreflightStale);
        }
        sql("uninstall_preflight_post_end", txn.commit())?;
        Ok(UninstallPreflightReport {
            target: anchor.target(),
            status: native.status,
            started_at: native.started_at,
            finished_at: native.finished_at,
            observation: native.observation,
        })
    }

    #[cfg(test)]
    pub(crate) fn prepare_uninstall_preflight_at(
        &self,
        request: &UninstallProviderRequest,
        owner: &UserSid,
        now: TimestampMs,
        cancel: &AtomicBool,
    ) -> Result<UninstallPreflightAnchor, StorageError> {
        self.prepare_uninstall_preflight_times(
            request,
            owner,
            ReadTimes {
                now,
                effective: now,
                monotonic: Instant::now(),
            },
            cancel,
        )
    }

    #[cfg(test)]
    pub(crate) fn finish_uninstall_preflight_at(
        &self,
        anchor: &UninstallPreflightAnchor,
        native: &UninstallProviderNative,
        owner: &UserSid,
        now: TimestampMs,
        cancel: &AtomicBool,
    ) -> Result<UninstallPreflightReport, StorageError> {
        self.finish_uninstall_preflight_times(
            anchor,
            native,
            owner,
            ReadTimes {
                now,
                effective: now,
                monotonic: Instant::now(),
            },
            cancel,
        )
    }
}
