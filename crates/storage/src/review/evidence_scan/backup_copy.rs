//! Exact selected own current graph binding for a separately confirmed
//! backup-only copy. No content/authority inferred from the metadata graph.
use super::*;
use crate::quarantine::copy_attempt;
use rustyclear_domain::{
    FileIdentity, MAX_QUARANTINE_COPY_BYTES, ObjectId, ObjectRef, OperationId,
    QuarantineCopyAttemptOrigin, QuarantineCopyAttemptRecord, QuarantineCopyDisposition,
    QuarantineCopyNative, QuarantineCopyReason, QuarantineCopyReview, QuarantineCopyReviewStatus,
    QuarantineCopyTarget, QuarantineFileCopyBinding, QuarantineManifest, QuarantineSettings,
    UserSid, quarantine_copy_path_safe,
};
use rustyclear_windows::quarantine_copy::QuarantineCopyPrepared;

#[derive(Clone)]
pub struct QuarantineCopyRequest {
    pub review: DryRunRequest,
    pub version: PlanVersion,
    pub graph_id: EvidenceScanId,
    pub object_id: ObjectId,
    pub expected_source: String,
    pub expected_bytes: u64,
    pub competing_roots: Vec<EvidenceDeclaredRoot>,
}
impl QuarantineCopyRequest {
    pub fn target(&self) -> QuarantineCopyTarget {
        QuarantineCopyTarget {
            application_id: self.review.application_id,
            review_plan_id: self.version.id,
            review_revision: self.version.revision,
            graph_id: self.graph_id,
            object_id: self.object_id,
        }
    }
}
pub struct QuarantineCopyAnchor {
    request: QuarantineCopyRequest,
    binding: QuarantineFileCopyBinding,
    seal: ReviewSeal,
    prepared_at: TimestampMs,
    expires_at: TimestampMs,
    deadline: Instant,
    settings: QuarantineSettings,
    reserved_before: u64,
}
impl QuarantineCopyAnchor {
    pub fn binding(&self) -> &QuarantineFileCopyBinding {
        &self.binding
    }
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct QuarantineCopyReviewReport {
    pub target: QuarantineCopyTarget,
    pub source_label: String,
    pub expected_bytes: u64,
    pub settings: QuarantineSettings,
    pub reserved_bytes: u64,
    pub review: QuarantineCopyReview,
    pub launch_qualified: bool,
}
pub struct QuarantineCopyDraft {
    anchor: QuarantineCopyAnchor,
    version: PlanVersion,
    review: QuarantineCopyReview,
}
impl QuarantineCopyDraft {
    pub const fn version(&self) -> PlanVersion {
        self.version
    }
    pub fn target(&self) -> QuarantineCopyTarget {
        self.anchor.binding.target
    }
    pub fn review(&self) -> QuarantineCopyReviewReport {
        report(&self.anchor, self.review, true)
    }
}
pub struct QuarantineCopyConfirmation {
    pub version: PlanVersion,
    pub target: QuarantineCopyTarget,
    pub source_label: String,
    pub expected_bytes: u64,
    pub settings: QuarantineSettings,
    pub reserved_before: u64,
    pub content_copy_consent: bool,
}
pub struct QuarantineCopyDurableAttempt {
    origin: QuarantineCopyAttemptOrigin,
    manifest: QuarantineManifest,
}
impl QuarantineCopyDurableAttempt {
    pub fn manifest(&self) -> &QuarantineManifest {
        &self.manifest
    }
    pub const fn operation_id(&self) -> OperationId {
        self.origin.key.operation_id
    }
}
fn current_owner() -> Result<UserSid, StorageError> {
    rustyclear_windows::uninstall::current_uninstall_owner()
        .ok_or(StorageError::QuarantineCopyOwnerUnavailable)
}
fn recheck_owner(owner: &UserSid) -> Result<(), StorageError> {
    if &current_owner()? != owner {
        return Err(StorageError::QuarantineCopyOwnerUnavailable);
    }
    Ok(())
}
fn check(deadline: Instant, cancel: &AtomicBool) -> Result<(), StorageError> {
    if cancel.load(AtomicOrdering::Acquire) {
        return Err(StorageError::QuarantineCopyCancelled);
    }
    if Instant::now() >= deadline {
        return Err(StorageError::QuarantineCopyStale);
    }
    Ok(())
}
fn stale(error: StorageError) -> StorageError {
    match error {
        StorageError::SnapshotCancelled => StorageError::QuarantineCopyCancelled,
        StorageError::SnapshotLimit => StorageError::Limit("backup graph"),
        StorageError::SnapshotScopeUnavailable
        | StorageError::SnapshotOwnerUnavailable
        | StorageError::UninstallPreflightOwnerUnavailable => {
            StorageError::QuarantineCopyOwnerUnavailable
        }
        StorageError::Conflict(_)
        | StorageError::NotFound(_)
        | StorageError::EvidenceStale
        | StorageError::SnapshotChanged
        | StorageError::UninstallPreflightStale => StorageError::QuarantineCopyStale,
        StorageError::UninstallPreflightIneligible => StorageError::QuarantineCopyIneligible,
        other => other,
    }
}
fn file_parts(object: &ObjectRef) -> Option<(&WindowsText, FileIdentity, &UserSid)> {
    match &object.location {
        ObjectLocation::File {
            path,
            identity: Some(id),
            owner_sid: Some(owner),
        } => Some((path, *id, owner)),
        _ => None,
    }
}
fn units(location: &ObjectLocation) -> usize {
    match location {
        ObjectLocation::File { path, .. } => path.as_wide().len(),
        ObjectLocation::RegistryKey { key, .. } => key.as_wide().len(),
        ObjectLocation::RegistryValue { key, value, .. } => {
            key.as_wide().len()
                + match value {
                    RegistryValueName::Default => 0,
                    RegistryValueName::Named(name) => name.as_wide().len(),
                }
        }
        ObjectLocation::Native { name, .. } => name.as_wide().len(),
    }
}
/// Full bounded selected historical graph validation, with exact prior
/// root/object identity uniqueness across all actual ordinary rows. No
/// extension filter or inferred ownership promotion.
pub(crate) fn read_copy_graph(
    connection: &Connection,
    target: QuarantineCopyTarget,
    owner: &UserSid,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(ObjectRef, ObjectRef, SnapshotChoice, Vec<u8>), StorageError> {
    let (choice, identity) = snapshots::bounded_copy_choice(
        connection,
        target.application_id,
        target.graph_id,
        owner,
        deadline,
        cancel,
    )
    .map_err(stale)?;
    let primary: IdentityKey = decode(&identity)?;
    if !matches!(primary,IdentityKey::Arp{hive:RegistryHive::User(sid),view:RegistryView::Shared,..} if sid==*owner)
        || choice.version
            != (PlanVersion {
                id: target.review_plan_id,
                revision: target.review_revision,
            })
        || choice.mode != Some(EvidenceScanMode::Quick)
        || choice.file_scope != Some(EvidenceFileScope::InstallTreeOnly)
    {
        return Err(StorageError::QuarantineCopyIneligible);
    }
    let header = read_header(connection, target.graph_id)?;
    if header.version != choice.version
        || header.application_id != target.application_id
        || header.row_count != choice.row_count
        || header.started_at != choice.started_at
        || header.finished_at != choice.finished_at
        || header.mode != choice.mode
        || header.file_scope != choice.file_scope
        || !header.file_origin_coverage.iter().any(|entry| {
            entry.origin == EvidenceFileOrigin::StandardInstallRoot
                && entry.emitted > 0
                && matches!(
                    entry.status,
                    rustyclear_domain::EvidenceCoverageStatus::Complete
                        | rustyclear_domain::EvidenceCoverageStatus::Partial
                        | rustyclear_domain::EvidenceCoverageStatus::Truncated
                )
        })
    {
        return Err(StorageError::CorruptDatabase);
    }
    let mut root = None;
    let mut selected = None;
    let mut path_units = 0usize;
    let mut paths = Vec::new();
    let mut ids = std::collections::HashMap::<FileIdentity, u32>::new();
    let mut objects = HashSet::new();
    for ordinal in 0..header.row_count {
        check(deadline, cancel)?;
        let row = read_object(connection, &header, ordinal)?;
        path_units = path_units
            .checked_add(units(&row.candidate.object.location))
            .ok_or(StorageError::Limit("backup graph paths"))?;
        if path_units > MAX_EVIDENCE_PATH_UNITS || !objects.insert(row.candidate.object.id) {
            return Err(StorageError::CorruptDatabase);
        }
        if row.source != EvidenceSourceKind::InstallTree {
            continue;
        }
        if row.file_origin != Some(EvidenceFileOrigin::StandardInstallRoot)
            || !matches!(
                row.kind,
                EvidenceObjectKind::File | EvidenceObjectKind::Directory
            )
        {
            return Err(StorageError::QuarantineCopyIneligible);
        }
        let ObjectLocation::File { path, identity, .. } = &row.candidate.object.location else {
            return Err(StorageError::CorruptDatabase);
        };
        paths.push(path.clone());
        if let Some(id) = identity {
            *ids.entry(*id).or_default() += 1;
        }
        if root.is_none() {
            if row.kind != EvidenceObjectKind::Directory
                || row.link_count != Some(1)
                || row.candidate.object.snapshot.logical_bytes.is_some()
                || row.candidate.object.snapshot.allocated_bytes.is_some()
                || !uninstall::selected_row(&row, target.application_id)
            {
                return Err(StorageError::QuarantineCopyIneligible);
            }
            root = Some(row.candidate.object.clone());
        }
        if row.candidate.object.id == target.object_id {
            if row.kind != EvidenceObjectKind::File
                || row.link_count != Some(1)
                || !uninstall::selected_row(&row, target.application_id)
            {
                return Err(StorageError::QuarantineCopyIneligible);
            }
            selected = Some(row.candidate.object);
        }
    }
    let root = root.ok_or(StorageError::QuarantineCopyIneligible)?;
    let source = selected.ok_or(StorageError::QuarantineCopyIneligible)?;
    let (root_path, root_id, root_owner) =
        file_parts(&root).ok_or(StorageError::QuarantineCopyIneligible)?;
    let (source_path, source_id, source_owner) =
        file_parts(&source).ok_or(StorageError::QuarantineCopyIneligible)?;
    let r = root_path.as_wide();
    let s = source_path.as_wide();
    if root_owner != owner
        || source_owner != owner
        || root_id == source_id
        || root_id.volume_serial != source_id.volume_serial
        || !quarantine_copy_path_safe(root_path)
        || !quarantine_copy_path_safe(source_path)
        || s.len() <= r.len() + 1
        || s.get(..r.len()) != Some(r)
        || s.get(r.len()) != Some(&92)
        || root.id == source.id
        || ids.get(&root_id) != Some(&1)
        || ids.get(&source_id) != Some(&1)
        || source
            .snapshot
            .logical_bytes
            .is_none_or(|n| n > MAX_QUARANTINE_COPY_BYTES)
        || source.snapshot.allocated_bytes.is_none()
        || source.snapshot.content_sha256.is_some()
    {
        return Err(StorageError::QuarantineCopyIneligible);
    }
    let mut matches = [0u32; 2];
    for path in &paths {
        check(deadline, cancel)?;
        for (index, expected) in [root_path, source_path].into_iter().enumerate() {
            if compare_text(path, expected)? == Ordering::Equal {
                matches[index] += 1;
            }
        }
    }
    if matches != [1, 1] {
        return Err(StorageError::QuarantineCopyIneligible);
    }
    Ok((root, source, choice, identity))
}

type CopyRead = (
    QuarantineFileCopyBinding,
    ReviewSeal,
    TimestampMs,
    QuarantineSettings,
    u64,
);
fn read_binding(
    connection: &Connection,
    request: &QuarantineCopyRequest,
    owner: &UserSid,
    times: (TimestampMs, TimestampMs),
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<CopyRead, StorageError> {
    let (now, effective) = times;
    check(deadline, cancel)?;
    if request.competing_roots.len() > MAX_EVIDENCE_COMPETING_ROOTS
        || request
            .competing_roots
            .iter()
            .try_fold(0usize, |total, root| {
                total.checked_add(root.path.as_wide().len())
            })
            .is_none_or(|n| n > MAX_EVIDENCE_PATH_UNITS)
    {
        return Err(StorageError::Limit("backup competing roots"));
    }
    if request.review.expected_scope != ApplicationScope::User(owner.clone())
        || !matches!(&request.review.expected_identity,IdentityKey::Arp{hive:RegistryHive::User(sid),view:RegistryView::Shared,..} if sid==owner)
        || request.expected_bytes > MAX_QUARANTINE_COPY_BYTES
        || !rustyclear_domain::standard_review_label_safe(&request.expected_source, 259)
        || request
            .review
            .previous
            .is_some_and(|version| version != request.version)
    {
        return Err(StorageError::QuarantineCopyIneligible);
    }
    verify_review_high_water(connection, now).map_err(stale)?;
    verify_latest_revision(connection, request.version).map_err(stale)?;
    let evidence = current_evidence(connection, &request.review, now, effective).map_err(stale)?;
    // Reuse the exact current primary registration rule of F07A, never its
    // .exe command/file scope or native command query.
    let primary = UninstallProviderRequest {
        review: request.review.clone(),
        version: request.version,
        scope: UninstallProviderRequestScope::ArpStandard {
            graph_id: request.graph_id,
            competing_roots: request.competing_roots.clone(),
        },
    };
    uninstall::check_primary(connection, &primary, &evidence, owner).map_err(stale)?;
    let latest:Option<(String,u32)>=sql("backup_latest_review",connection.query_row(
        "SELECT r.plan_id,r.revision FROM dry_run_reviews r JOIN plans p ON p.id=r.plan_id AND p.revision=r.revision WHERE p.application_id=?1 AND r.scan_id=?2 ORDER BY r.rowid DESC LIMIT 1",
        params![request.review.application_id.to_string(),&evidence.scan],|r|Ok((r.get(0)?,r.get(1)?))).optional())?;
    if latest
        != Some((
            request.version.id.to_string(),
            request.version.revision.get(),
        ))
    {
        return Err(StorageError::QuarantineCopyStale);
    }
    let mut stmt=sql("backup_latest_graph",connection.prepare(
        "SELECT id,finished_at FROM evidence_scans WHERE application_id=?1 AND inventory_scan_id=?2 ORDER BY rowid DESC LIMIT 2"))?;
    let rows = sql(
        "backup_latest_graph_rows",
        stmt.query_map(
            params![request.review.application_id.to_string(), &evidence.scan],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        ),
    )?;
    let mut latest = Vec::new();
    for row in rows {
        latest.push(sql("backup_latest_graph_row", row)?);
    }
    if latest
        .first()
        .is_none_or(|(id, _)| id != &request.graph_id.to_string())
        || latest.get(1).is_some_and(|other| other.1 >= latest[0].1)
    {
        return Err(StorageError::QuarantineCopyStale);
    }
    let (root, source, choice, identity) =
        read_copy_graph(connection, request.target(), owner, deadline, cancel)?;
    if choice.finished_at > now
        || choice.finished_at < evidence.observed
        || identity != evidence.identity
    {
        return Err(StorageError::QuarantineCopyStale);
    }
    let (root_path, _, _) = file_parts(&root).ok_or(StorageError::CorruptDatabase)?;
    let (source_path, _, _) = file_parts(&source).ok_or(StorageError::CorruptDatabase)?;
    if source.snapshot.logical_bytes != Some(request.expected_bytes)
        || !request
            .expected_source
            .encode_utf16()
            .eq(source_path.as_wide().iter().copied())
    {
        return Err(StorageError::QuarantineCopyStale);
    }
    for other in &request.competing_roots {
        check(deadline, cancel)?;
        if evidence_path_contains(&other.path, root_path)?
            || evidence_path_contains(root_path, &other.path)?
            || evidence_path_contains(&other.path, source_path)?
        {
            return Err(StorageError::QuarantineCopyIneligible);
        }
    }
    let prep = EvidencePrepareRequest {
        review: request.review.clone(),
        version: request.version,
        mode: EvidenceScanMode::Quick,
        file_scope: EvidenceFileScope::InstallTreeOnly,
        msi_scope: EvidenceMsiScope::NotRequested,
        msi_selected: None,
        msi_registry_scope: EvidenceMsiRegistryScope::NotRequested,
        msi_service_scope: EvidenceMsiServiceScope::NotRequested,
        executable_hint: None,
        shortcut_hints: Vec::new(),
        shortcut_hints_limited: false,
        declared_install_location: Some(root_path.clone()),
        competing_roots: request.competing_roots.clone(),
    };
    let (mut scope, seal, expires) =
        current_scope(connection, &prep, now, effective).map_err(stale)?;
    if !scope
        .registrations
        .contains(&request.review.expected_identity)
    {
        return Err(StorageError::QuarantineCopyIneligible);
    }
    scope
        .registrations
        .retain(|key| key == &request.review.expected_identity);
    let binding = QuarantineFileCopyBinding {
        owner: owner.clone(),
        target: request.target(),
        scope,
        root,
        source,
    };
    binding
        .validate()
        .map_err(|_| StorageError::QuarantineCopyIneligible)?;
    let (settings, accounting) = copy_attempt::copy_context(connection)?;
    if accounting.items >= rustyclear_domain::MAX_QUARANTINE_ITEMS
        || accounting
            .reserved_bytes
            .checked_add(request.expected_bytes)
            .is_none_or(|n| n > settings.quota.bytes())
    {
        return Err(StorageError::Limit("quarantine quota"));
    }
    check(deadline, cancel)?;
    Ok((binding, seal, expires, settings, accounting.reserved_bytes))
}
fn verify_anchor(
    connection: &Connection,
    a: &QuarantineCopyAnchor,
    owner: &UserSid,
    times: (TimestampMs, TimestampMs),
    cancel: &AtomicBool,
) -> Result<(), StorageError> {
    check(a.deadline, cancel)?;
    if owner != &a.binding.owner {
        return Err(StorageError::QuarantineCopyOwnerUnavailable);
    }
    if times.0 < a.prepared_at || times.1 >= a.expires_at {
        return Err(StorageError::QuarantineCopyStale);
    }
    let (b, seal, expires, settings, reserved) = read_binding(
        connection,
        &a.request,
        owner,
        times,
        a.deadline.min(Instant::now() + Duration::from_secs(20)),
        cancel,
    )?;
    if !b.same_binding(&a.binding)
        || seal != a.seal
        || expires != a.expires_at
        || settings != a.settings
        || reserved != a.reserved_before
    {
        return Err(StorageError::QuarantineCopyStale);
    }
    check(a.deadline, cancel)
}
fn report(
    a: &QuarantineCopyAnchor,
    review: QuarantineCopyReview,
    launch_qualified: bool,
) -> QuarantineCopyReviewReport {
    QuarantineCopyReviewReport {
        target: a.binding.target,
        source_label: a.request.expected_source.clone(),
        expected_bytes: a.request.expected_bytes,
        settings: a.settings,
        reserved_bytes: a.reserved_before,
        review,
        launch_qualified,
    }
}
impl Store {
    pub fn prepare_quarantine_copy(
        &mut self,
        request: &QuarantineCopyRequest,
        cancel: &AtomicBool,
    ) -> Result<QuarantineCopyAnchor, StorageError> {
        let owner = current_owner()?;
        let mono = Instant::now();
        let times = self.review_clock.now().map_err(stale)?;
        let anchor = self.prepare_copy_at(request, &owner, times, mono, cancel)?;
        recheck_owner(&owner)?;
        check(anchor.deadline, cancel)?;
        Ok(anchor)
    }
    fn prepare_copy_at(
        &self,
        request: &QuarantineCopyRequest,
        owner: &UserSid,
        times: (TimestampMs, TimestampMs),
        mono: Instant,
        cancel: &AtomicBool,
    ) -> Result<QuarantineCopyAnchor, StorageError> {
        let txn = sql("backup_prepare", self.connection.unchecked_transaction())?;
        let (binding, seal, expires_at, settings, reserved_before) = read_binding(
            &txn,
            request,
            owner,
            times,
            mono + Duration::from_secs(20),
            cancel,
        )?;
        let remaining = expires_at
            .get()
            .checked_sub(times.1.get())
            .filter(|n| *n > 0)
            .ok_or(StorageError::QuarantineCopyStale)?;
        let deadline = mono
            .checked_add(Duration::from_millis(
                u64::try_from(remaining).map_err(|_| StorageError::QuarantineCopyStale)?,
            ))
            .ok_or(StorageError::QuarantineCopyStale)?;
        check(deadline, cancel)?;
        sql("backup_prepare_end", txn.commit())?;
        Ok(QuarantineCopyAnchor {
            request: request.clone(),
            binding,
            seal,
            prepared_at: times.0,
            expires_at,
            deadline,
            settings,
            reserved_before,
        })
    }
    pub fn finish_quarantine_copy_review(
        &mut self,
        a: &QuarantineCopyAnchor,
        review: QuarantineCopyReview,
        prepared: Option<&QuarantineCopyPrepared>,
        cancel: &AtomicBool,
    ) -> Result<QuarantineCopyReviewReport, StorageError> {
        review
            .validate()
            .map_err(|_| StorageError::InvalidRecord("backup metadata"))?;
        if review.status == QuarantineCopyReviewStatus::OwnerChanged {
            return Err(StorageError::QuarantineCopyOwnerUnavailable);
        }
        let owner = current_owner()?;
        let times = self.review_clock.now().map_err(stale)?;
        if review.started_at.is_some_and(|at| at < a.prepared_at)
            || review
                .finished_at
                .is_some_and(|at| at > times.0 || at >= a.expires_at)
            || (review.status == QuarantineCopyReviewStatus::QualifiedMetadata)
                != prepared.is_some()
        {
            return Err(StorageError::InvalidRecord("backup metadata binding"));
        }
        let launch_qualified = if let Some(prepared) = prepared {
            if !prepared.matches_binding(&a.binding) || prepared.observation() != &review {
                return Err(StorageError::InvalidRecord("backup capability"));
            }
            prepared.launch_qualified()
        } else {
            false
        };
        let txn = sql("backup_review", self.connection.unchecked_transaction())?;
        verify_anchor(&txn, a, &owner, times, cancel)?;
        recheck_owner(&owner)?;
        check(a.deadline, cancel)?;
        sql("backup_review_end", txn.commit())?;
        Ok(report(a, review, launch_qualified))
    }
    pub fn prepare_quarantine_copy_draft(
        &mut self,
        anchor: QuarantineCopyAnchor,
        prepared: &QuarantineCopyPrepared,
        cancel: &AtomicBool,
    ) -> Result<QuarantineCopyDraft, StorageError> {
        if !prepared.launch_qualified() || !prepared.matches_binding(&anchor.binding) {
            return Err(StorageError::Conflict("backup qualification unavailable"));
        }
        let review = *prepared.observation();
        self.finish_quarantine_copy_review(&anchor, review, Some(prepared), cancel)?;
        let version = new_version()?;
        Ok(QuarantineCopyDraft {
            anchor,
            version,
            review,
        })
    }
    pub fn begin_quarantine_copy(
        &mut self,
        draft: QuarantineCopyDraft,
        confirmation: QuarantineCopyConfirmation,
        prepared: &QuarantineCopyPrepared,
        cancel: &AtomicBool,
    ) -> Result<QuarantineCopyDurableAttempt, StorageError> {
        if !prepared.launch_qualified()
            || !prepared.matches_binding(&draft.anchor.binding)
            || prepared.observation() != &draft.review
        {
            return Err(StorageError::Conflict("backup qualification unavailable"));
        }
        let owner = current_owner()?;
        let times = self.review_clock.now().map_err(stale)?;
        self.begin_copy_at(draft, confirmation, &owner, times, cancel, || {
            recheck_owner(&owner)
        })
    }
    fn begin_copy_at(
        &mut self,
        draft: QuarantineCopyDraft,
        confirmation: QuarantineCopyConfirmation,
        owner: &UserSid,
        times: (TimestampMs, TimestampMs),
        cancel: &AtomicBool,
        recheck: impl FnOnce() -> Result<(), StorageError>,
    ) -> Result<QuarantineCopyDurableAttempt, StorageError> {
        let a = &draft.anchor;
        if confirmation.version != draft.version
            || confirmation.target != a.binding.target
            || confirmation.source_label != a.request.expected_source
            || confirmation.expected_bytes != a.request.expected_bytes
            || confirmation.settings != a.settings
            || confirmation.reserved_before != a.reserved_before
            || !confirmation.content_copy_consent
        {
            return Err(StorageError::Conflict("backup copy confirmation"));
        }
        let proof_at = draft
            .review
            .finished_at
            .ok_or(StorageError::InvalidRecord("backup proof clock"))?;
        draft
            .review
            .validate()
            .map_err(|_| StorageError::InvalidRecord("backup proof"))?;
        if draft.review.status != QuarantineCopyReviewStatus::QualifiedMetadata
            || draft.review.started_at.is_none_or(|at| at < a.prepared_at)
            || proof_at > times.0
            || proof_at >= a.expires_at
        {
            return Err(StorageError::QuarantineCopyStale);
        }
        let txn = sql(
            "backup_intent_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        verify_anchor(&txn, a, owner, times, cancel)?;
        let (origin, manifest) = copy_attempt::begin_in(
            &txn,
            &a.binding,
            draft.version,
            a.settings,
            a.reserved_before,
            proof_at,
            (times.0, a.expires_at),
        )?;
        recheck()?;
        check(a.deadline, cancel)?;
        sql("backup_intent_commit", txn.commit())?;
        Ok(QuarantineCopyDurableAttempt { origin, manifest })
    }
    pub fn finish_quarantine_copy(
        &mut self,
        attempt: QuarantineCopyDurableAttempt,
        mut native: QuarantineCopyNative,
    ) -> Result<QuarantineCopyAttemptRecord, StorageError> {
        let expected = match &attempt.manifest.scope {
            ApplicationScope::User(owner) => owner,
            _ => return Err(StorageError::CorruptDatabase),
        };
        if current_owner().ok().as_ref() != Some(expected)
            && native.observation.disposition == QuarantineCopyDisposition::Verified
        {
            native.observation.disposition = QuarantineCopyDisposition::CreatedUnverified;
            native.observation.reason = Some(QuarantineCopyReason::Changed);
            native.receipt = None;
            native.source = None;
        }
        let (now, _) = self.review_clock.now().map_err(stale)?;
        self.finish_copy_at(attempt, native, now)
    }
    fn finish_copy_at(
        &mut self,
        attempt: QuarantineCopyDurableAttempt,
        native: QuarantineCopyNative,
        now: TimestampMs,
    ) -> Result<QuarantineCopyAttemptRecord, StorageError> {
        let txn = sql(
            "backup_outcome_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let record =
            copy_attempt::finish_in(&txn, &attempt.origin, &attempt.manifest, native, now)?;
        sql("backup_outcome_commit", txn.commit())?;
        Ok(record)
    }
    #[cfg(test)]
    pub(crate) fn fixture_backup_copy_begin(
        &mut self,
        request: &QuarantineCopyRequest,
        owner: &UserSid,
        review: QuarantineCopyReview,
        at: TimestampMs,
        cancel: &AtomicBool,
    ) -> Result<QuarantineCopyDurableAttempt, StorageError> {
        let start = review
            .started_at
            .ok_or(StorageError::InvalidRecord("fixture backup start"))?;
        let anchor =
            self.prepare_copy_at(request, owner, (start, start), Instant::now(), cancel)?;
        let version = new_version()?;
        let confirmation = QuarantineCopyConfirmation {
            version,
            target: anchor.binding.target,
            source_label: request.expected_source.clone(),
            expected_bytes: request.expected_bytes,
            settings: anchor.settings,
            reserved_before: anchor.reserved_before,
            content_copy_consent: true,
        };
        self.begin_copy_at(
            QuarantineCopyDraft {
                anchor,
                version,
                review,
            },
            confirmation,
            owner,
            (at, at),
            cancel,
            || Ok(()),
        )
    }
    #[cfg(test)]
    pub(crate) fn fixture_backup_copy_finish(
        &mut self,
        attempt: QuarantineCopyDurableAttempt,
        native: QuarantineCopyNative,
        at: TimestampMs,
    ) -> Result<QuarantineCopyAttemptRecord, StorageError> {
        self.finish_copy_at(attempt, native, at)
    }
}
fn new_version() -> Result<PlanVersion, StorageError> {
    Ok(PlanVersion {
        id: PlanId::new(),
        revision: PlanRevision::new(1).map_err(|_| StorageError::CorruptDatabase)?,
    })
}
