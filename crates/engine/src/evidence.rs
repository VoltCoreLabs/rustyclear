//! Selected-app evidence acquisition and conservative graph projection.
//! No operation, mutation, backup or authorization is created by this module.
use rustyclear_domain::{
    ApplicationScope, Candidate, CandidateId, Confidence, DataCategory, EvidenceDeclaredRoot,
    EvidenceFactReason, EvidenceFileOrigin, EvidenceFileScope, EvidenceGraphRow,
    EvidenceNativeEvent, EvidenceNativeObject, EvidenceObjectKind, EvidenceOrigin,
    EvidenceOwnerEdge, EvidenceProgress, EvidenceRelationship, EvidenceScanMode,
    EvidenceScanResult, EvidenceScanScope, EvidenceSourceKind, IdentityKey, MAX_EVIDENCE_OBJECTS,
    ObjectId, ObjectLocation, ObjectRef, Ownership, Protection, RegistryHive, RegistryLinkProof,
    RegistryView, RestoreCapability, TimestampMs,
};
use rustyclear_storage::{
    EvidenceScanAnchor, evidence_app_paths_key, evidence_path_contains, evidence_same_declared_path,
};
use std::{
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[derive(Debug)]
pub enum EvidenceScanError {
    Cancelled,
    Expired,
    Clock,
    InvalidScope,
    Invalidated,
    InvalidNativeEvidence,
    Limit,
}
impl std::fmt::Display for EvidenceScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Cancelled => "Сканирование отменено",
            Self::Expired => "Наблюдение или предварительная проверка устарели",
            Self::Clock => "Не удалось проверить время сканирования",
            Self::InvalidScope => "Область сканирования не подтверждена",
            Self::Invalidated => {
                "Привязка выбранной регистрации или каталога изменилась; результат отброшен"
            }
            Self::InvalidNativeEvidence => "Не удалось проверить метаданные объекта",
            Self::Limit => "Достигнут предел сканирования",
        })
    }
}
impl std::error::Error for EvidenceScanError {}
fn wall_now() -> Result<TimestampMs, EvidenceScanError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .and_then(|raw| TimestampMs::new(raw).ok())
        .ok_or(EvidenceScanError::Clock)
}
struct Deadline {
    expires: TimestampMs,
    deadline: Instant,
    last_wall: TimestampMs,
}
impl Deadline {
    fn new(anchor: &EvidenceScanAnchor, start: TimestampMs) -> Result<Self, EvidenceScanError> {
        if start < anchor.prepared_at() {
            return Err(EvidenceScanError::Clock);
        }
        let remaining = anchor
            .expires_at()
            .get()
            .checked_sub(start.get())
            .filter(|value| *value > 0)
            .ok_or(EvidenceScanError::Expired)?;
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(remaining as u64))
            .ok_or(EvidenceScanError::Clock)?
            .min(anchor.deadline());
        Ok(Self {
            expires: anchor.expires_at(),
            deadline,
            last_wall: start,
        })
    }
    fn check(&mut self, cancel: &AtomicBool) -> Result<TimestampMs, EvidenceScanError> {
        if cancel.load(Ordering::Acquire) {
            return Err(EvidenceScanError::Cancelled);
        }
        let now = wall_now()?;
        if now < self.last_wall {
            return Err(EvidenceScanError::Clock);
        }
        if now >= self.expires || Instant::now() >= self.deadline {
            return Err(EvidenceScanError::Expired);
        }
        self.last_wall = now;
        Ok(now)
    }
}

/// Actual source coverage and bounded batches from the native adapter. A
/// successful return only means a metadata snapshot, not exclusive ownership.
pub fn scan_selected(
    anchor: &EvidenceScanAnchor,
    cancel: &AtomicBool,
    mut emit: impl FnMut(EvidenceProgress) -> ControlFlow<()>,
) -> Result<EvidenceScanResult, EvidenceScanError> {
    anchor
        .scope()
        .validate()
        .map_err(|_| EvidenceScanError::InvalidScope)?;
    let started_at = wall_now()?;
    let mut time = Deadline::new(anchor, started_at)?;
    time.check(cancel)?;
    let mut rows = Vec::new();
    let mut error = None;
    let summary = rustyclear_windows::evidence::scan_selected_app(
        anchor.scope(),
        cancel,
        time.deadline,
        |event| {
            let result = (|| {
                let now = time.check(cancel)?;
                match event {
                    EvidenceNativeEvent::Progress(coverage) => {
                        coverage
                            .validate()
                            .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
                        if emit(EvidenceProgress::Group(coverage)).is_break() {
                            return Err(EvidenceScanError::Cancelled);
                        }
                    }
                    EvidenceNativeEvent::OriginProgress(coverage) => {
                        coverage
                            .validate()
                            .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
                        if !anchor.scope().mode.origins().contains(&coverage.origin) {
                            return Err(EvidenceScanError::InvalidNativeEvidence);
                        }
                        if emit(EvidenceProgress::Origin(coverage)).is_break() {
                            return Err(EvidenceScanError::Cancelled);
                        }
                    }
                    EvidenceNativeEvent::FileOriginProgress(coverage) => {
                        coverage
                            .validate()
                            .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
                        if !anchor
                            .scope()
                            .file_scope
                            .origins()
                            .contains(&coverage.origin)
                        {
                            return Err(EvidenceScanError::InvalidNativeEvidence);
                        }
                        if emit(EvidenceProgress::FileOrigin(coverage)).is_break() {
                            return Err(EvidenceScanError::Cancelled);
                        }
                    }
                    EvidenceNativeEvent::Batch(batch) => {
                        if batch.is_empty()
                            || batch.len() > 64
                            || rows.len().saturating_add(batch.len()) > MAX_EVIDENCE_OBJECTS
                        {
                            return Err(EvidenceScanError::Limit);
                        }
                        for observed in batch {
                            if observed.snapshot.observed_at < started_at
                                || observed.snapshot.observed_at > now
                            {
                                return Err(EvidenceScanError::InvalidNativeEvidence);
                            }
                            rows.push(graph_row(
                                anchor.scope(),
                                anchor.competing_roots(),
                                observed,
                            )?);
                        }
                    }
                }
                Ok(())
            })();
            if let Err(failure) = result {
                error = Some(failure);
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        },
    );
    if let Some(error) = error {
        return Err(error);
    }
    if cancel.load(Ordering::Acquire) {
        return Err(EvidenceScanError::Cancelled);
    }
    if summary.binding_invalidated {
        return Err(EvidenceScanError::Invalidated);
    }
    let finished_at = time.check(cancel)?;
    let result = EvidenceScanResult {
        id: anchor.id(),
        application_id: anchor.scope().application.id,
        mode: anchor.scope().mode,
        file_scope: anchor.scope().file_scope,
        started_at,
        finished_at,
        coverage: summary.coverage,
        origin_coverage: summary.origin_coverage,
        file_origin_coverage: summary.file_origin_coverage,
        rows,
    };
    if result.cancelled() {
        return Err(EvidenceScanError::Cancelled);
    }
    result
        .validate()
        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
    rustyclear_domain::validate_file_origin_scope(
        &anchor.scope().application.scope,
        &result.file_origin_coverage,
    )
    .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
    if result
        .rows
        .iter()
        .any(|row| row.file_origin == Some(EvidenceFileOrigin::DirectShortcut))
    {
        let root = anchor
            .scope()
            .application
            .install_location
            .as_ref()
            .ok_or(EvidenceScanError::InvalidScope)?;
        let first = result
            .rows
            .iter()
            .find(|row| {
                row.source == EvidenceSourceKind::InstallTree
                    && row.file_origin != Some(EvidenceFileOrigin::DirectShortcut)
            })
            .ok_or(EvidenceScanError::InvalidNativeEvidence)?;
        if first.kind != EvidenceObjectKind::Directory
            || !matches!(&first.candidate.object.location,ObjectLocation::File{path,..} if evidence_same_declared_path(root,path))
        {
            return Err(EvidenceScanError::InvalidNativeEvidence);
        }
    }
    Ok(result)
}
fn graph_row(
    scope: &EvidenceScanScope,
    competing_roots: &[EvidenceDeclaredRoot],
    observed: EvidenceNativeObject,
) -> Result<EvidenceGraphRow, EvidenceScanError> {
    observed
        .validate()
        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
    if observed
        .origins
        .iter()
        .any(|origin| !scope.mode.origins().contains(origin))
        || observed
            .file_origin
            .is_some_and(|origin| !scope.file_scope.origins().contains(&origin))
    {
        return Err(EvidenceScanError::InvalidNativeEvidence);
    }
    use EvidenceFactReason as F;
    let at = observed.snapshot.observed_at;
    let mut reasons = Vec::new();
    let mut owners = Vec::new();
    let mut score = match observed.source {
        EvidenceSourceKind::InstallTree => {
            if observed.file_origin == Some(EvidenceFileOrigin::DirectShortcut) {
                reasons.push(F::ExactShortcutReference);
            } else {
                reasons.push(F::DeclaredInstallRoot);
            }
            reasons.push(F::PhysicalFileId);
            owners.push(EvidenceOwnerEdge {
                application_id: scope.application.id,
                relationship: EvidenceRelationship::Inferred,
            });
            72
        }
        EvidenceSourceKind::Registration
            if observed.registry_proof == Some(RegistryLinkProof::ExactExecutableReference) =>
        {
            reasons.push(F::ExactExecutableRegistryReference);
            owners.push(EvidenceOwnerEdge {
                application_id: scope.application.id,
                relationship: EvidenceRelationship::Inferred,
            });
            78
        }
        EvidenceSourceKind::Registration => {
            reasons.push(F::ExactRegistration);
            owners.push(EvidenceOwnerEdge {
                application_id: scope.application.id,
                relationship: EvidenceRelationship::Declared,
            });
            82
        }
    };
    if let ObjectLocation::File { path, identity, .. } = &observed.location {
        if observed.file_origin == Some(EvidenceFileOrigin::DirectShortcut) {
            let proof = observed
                .shortcut_proof
                .ok_or(EvidenceScanError::InvalidNativeEvidence)?;
            let root = scope
                .application
                .install_location
                .as_ref()
                .ok_or(EvidenceScanError::InvalidScope)?;
            if evidence_path_contains(root, path)
                .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?
            {
                return Err(EvidenceScanError::InvalidNativeEvidence);
            }
            for other in competing_roots {
                if evidence_path_contains(&other.path, path)
                    .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?
                {
                    return Err(EvidenceScanError::InvalidNativeEvidence);
                }
            }
            let target = scope
                .executable_hint
                .as_ref()
                .ok_or(EvidenceScanError::InvalidScope)?;
            if scope.file_scope != EvidenceFileScope::ExpandedVerifiedFiles
                || scope.shortcut_hints_limited
                || proof.target_identity != target.identity
                || !proof.source.matches_scope(&scope.application.scope)
                || !scope.shortcut_hints.iter().any(|hint| {
                    &hint.path == path
                        && Some(hint.identity) == *identity
                        && hint.source == proof.source
                        && hint.last_write == proof.last_write
                        && Some(hint.logical_bytes) == observed.snapshot.logical_bytes
                })
            {
                return Err(EvidenceScanError::InvalidNativeEvidence);
            }
        } else {
            if observed.file_origin == Some(EvidenceFileOrigin::SelectedLocalLowRoot)
                && !matches!(scope.application.scope, ApplicationScope::User(_))
                || observed.file_origin == Some(EvidenceFileOrigin::SelectedProgramDataRoot)
                    && scope.application.scope != ApplicationScope::Machine
            {
                return Err(EvidenceScanError::InvalidScope);
            }
            let root = scope
                .application
                .install_location
                .as_ref()
                .ok_or(EvidenceScanError::InvalidScope)?;
            if !evidence_path_contains(root, path)
                .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?
            {
                return Err(EvidenceScanError::InvalidNativeEvidence);
            }
            for other in competing_roots {
                if evidence_path_contains(&other.path, path)
                    .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?
                {
                    // Such competing subtrees should never have been entered.
                    return Err(EvidenceScanError::InvalidNativeEvidence);
                }
                if observed.kind == EvidenceObjectKind::Directory
                    && evidence_path_contains(path, &other.path)
                        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?
                {
                    owners.push(EvidenceOwnerEdge {
                        application_id: other.application_id,
                        relationship: EvidenceRelationship::Inferred,
                    });
                }
            }
            if owners.len() > 1 {
                reasons.push(F::OtherDeclaredRoot);
                score = score.min(59);
            }
            if observed.kind == EvidenceObjectKind::File
                && observed.link_count.is_some_and(|links| links > 1)
            {
                reasons.push(F::MultipleLinks);
                score = score.min(59);
            }
            if observed.kind == EvidenceObjectKind::Directory {
                reasons.push(F::DirectoryContext);
                score = score.min(59);
            }
        }
    }
    if let ObjectLocation::RegistryKey { hive, view, key }
    | ObjectLocation::RegistryValue {
        hive, view, key, ..
    } = &observed.location
    {
        if observed.registry_proof == Some(RegistryLinkProof::ExactExecutableReference) {
            let hint = scope
                .executable_hint
                .as_ref()
                .ok_or(EvidenceScanError::InvalidNativeEvidence)?;
            let root = scope
                .application
                .install_location
                .as_ref()
                .ok_or(EvidenceScanError::InvalidScope)?;
            let expected_hive = match &scope.application.scope {
                ApplicationScope::Machine => RegistryHive::Machine,
                ApplicationScope::User(sid) => RegistryHive::User(sid.clone()),
                _ => return Err(EvidenceScanError::InvalidScope),
            };
            let expected_key = evidence_app_paths_key(hint)
                .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
            if scope.mode != EvidenceScanMode::ExpandedRegistry
                || observed.origins != [EvidenceOrigin::AppPaths]
                || hive != &expected_hive
                || *view != RegistryView::Shared
                || !evidence_path_contains(root, &hint.path)
                    .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?
                || rustyclear_windows::discovery::registry_key_order(key, &expected_key)
                    .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?
                    != std::cmp::Ordering::Equal
            {
                return Err(EvidenceScanError::InvalidNativeEvidence);
            }
        } else {
            let mut exact = false;
            for registration in &scope.registrations {
                if let IdentityKey::Arp {
                    hive: expected_hive,
                    view: expected_view,
                    key: expected_key,
                } = registration
                    && hive == expected_hive
                    && view == expected_view
                    && rustyclear_windows::discovery::registry_key_order(key, expected_key)
                        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?
                        == std::cmp::Ordering::Equal
                {
                    exact = true;
                    break;
                }
            }
            if !exact {
                return Err(EvidenceScanError::InvalidNativeEvidence);
            }
        }
    }
    let mut protection = Protection::Unknown;
    if scope.application.protection == Protection::Protected {
        protection = Protection::Protected;
        reasons.push(F::ProtectedApplication);
    }
    if let ObjectLocation::RegistryKey { hive, key, .. }
    | ObjectLocation::RegistryValue { hive, key, .. } = &observed.location
        && crate::security::protected_registry(hive, key)
            == crate::security::RegistryProtection::Protected
    {
        protection = Protection::Protected;
        reasons.push(F::ProtectedRegistry);
    }
    if protection == Protection::Unknown {
        reasons.push(F::UnverifiedProtection);
    }
    reasons.push(F::UnverifiedOwnership);
    // Association score is heuristic only, not probability or delete authority.
    let candidate = Candidate {
        id: CandidateId::new(),
        size_bytes: observed.snapshot.logical_bytes,
        object: ObjectRef {
            id: ObjectId::new(),
            location: observed.location,
            snapshot: observed.snapshot,
        },
        evidence: reasons.into_iter().map(|reason| reason.fact(at)).collect(),
        confidence: Confidence::new(score).map_err(|_| EvidenceScanError::InvalidNativeEvidence)?,
        ownership: Ownership::Unknown,
        protection,
        category: DataCategory::Unknown,
        restore: RestoreCapability::Unknown,
    };
    let row = EvidenceGraphRow {
        candidate,
        kind: observed.kind,
        source: observed.source,
        link_count: observed.link_count,
        owners,
        origins: observed.origins,
        registry_proof: observed.registry_proof,
        value_read: observed.value_read,
        file_origin: observed.file_origin,
        shortcut_proof: observed.shortcut_proof,
    };
    row.validate(scope.application.id)
        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        Application, ApplicationId, Architecture, FileIdentity, InstallationSource,
        InstallationType, ObjectSnapshot, ReviewSuggestion, SignatureStatus, WindowsText,
    };
    fn text(value: &str) -> WindowsText {
        WindowsText::new(value.encode_utf16().collect()).expect("fixture text")
    }
    #[test]
    fn exact_graph_association_keeps_competing_root_hardlinks_and_unknown_owner_blocked() {
        let at = TimestampMs::new(1).expect("time");
        let selected = ApplicationId::new();
        let other = ApplicationId::new();
        let identity = IdentityKey::Arp {
            hive: RegistryHive::Machine,
            view: RegistryView::View64,
            key: text(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\SyntheticGraph"),
        };
        let root = text(r"C:\Program Files\Fixture");
        let competing = text(r"C:\Program Files\Fixture\Other");
        let scope = EvidenceScanScope {
            mode: EvidenceScanMode::Quick,
            file_scope: EvidenceFileScope::InstallTreeOnly,
            application: Application {
                id: selected,
                identity: identity.clone(),
                name: "Synthetic graph".into(),
                version: None,
                publisher: None,
                architecture: Architecture::X64,
                installation_type: InstallationType::Win32,
                installation_source: InstallationSource::Arp,
                scope: ApplicationScope::Machine,
                install_location: Some(root.clone()),
                executable: None,
                signature: SignatureStatus::Unknown,
                estimated_size: None,
                installation_date: None,
                observed_at: at,
                protection: Protection::Unknown,
                claims: vec![],
                dependencies: vec![],
            },
            registrations: vec![identity],
            competing_roots: vec![competing.clone()],
            executable_hint: None,
            shortcut_hints: vec![],
            shortcut_hints_limited: false,
        };
        let roots = vec![EvidenceDeclaredRoot {
            application_id: other,
            path: competing,
        }];
        let object =
            |path: WindowsText, kind: EvidenceObjectKind, links: u32| EvidenceNativeObject {
                source: EvidenceSourceKind::InstallTree,
                kind,
                location: ObjectLocation::File {
                    path,
                    identity: Some(FileIdentity {
                        volume_serial: 1,
                        file_id: [1; 16],
                    }),
                    owner_sid: None,
                },
                snapshot: ObjectSnapshot {
                    observed_at: at,
                    logical_bytes: (kind == EvidenceObjectKind::File).then_some(12),
                    allocated_bytes: (kind == EvidenceObjectKind::File).then_some(4096),
                    content_sha256: None,
                },
                link_count: Some(links),
                origins: vec![EvidenceOrigin::InstallTree],
                registry_proof: None,
                value_read: None,
                file_origin: Some(EvidenceFileOrigin::StandardInstallRoot),
                shortcut_proof: None,
            };
        let parent = graph_row(
            &scope,
            &roots,
            object(root, EvidenceObjectKind::Directory, 1),
        )
        .expect("directory context");
        assert_eq!(parent.owners.len(), 2);
        assert!(parent.owners.iter().any(|edge| edge.application_id == other
            && edge.relationship == EvidenceRelationship::Inferred));
        assert_eq!(parent.candidate.ownership, Ownership::Unknown);
        assert_eq!(
            parent.candidate.review_suggestion(),
            ReviewSuggestion::DoNotSelect
        );
        let file = graph_row(
            &scope,
            &roots,
            object(
                text(r"\\?\C:\Program Files\Fixture\data.bin"),
                EvidenceObjectKind::File,
                2,
            ),
        )
        .expect("hardlink metadata");
        assert!(file.candidate.confidence.get() < 60);
        assert_eq!(file.candidate.object.snapshot.allocated_bytes, Some(4096));
        assert_eq!(
            file.candidate.review_suggestion(),
            ReviewSuggestion::DoNotSelect
        );
        assert!(
            graph_row(
                &scope,
                &roots,
                object(
                    text(r"C:\Program Files\Fixture\Other\file"),
                    EvidenceObjectKind::File,
                    1
                )
            )
            .is_err()
        );
        assert!(
            graph_row(
                &scope,
                &roots,
                object(
                    text(r"C:\Program Files\Fixture2\file"),
                    EvidenceObjectKind::File,
                    1
                )
            )
            .is_err()
        );
    }
}
