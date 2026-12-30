//! Read-only selected-provider observation, attached to one fresh sealed review.
//! Only a previous acknowledged F05 graph summary survives returning to review.
use crate::evidence_scan::{EvidenceBinding, EvidencePhase, EvidenceSession};
use rustyclear_domain::{
    EvidenceCoverageStatus, EvidenceFileOrigin, EvidenceFileScope, EvidenceGraphRow,
    EvidenceObjectKind, EvidenceRelationship, EvidenceScanId, EvidenceSourceKind, IdentityKey,
    ObjectId, ObjectLocation, Protection, UninstallCommandStatus, UninstallProviderKind,
    UninstallProviderObservation, UninstallProviderStatus, service_file_scope_row,
    uninstall_witness_owner,
};
use rustyclear_storage::{
    StorageError, Store, UninstallPreflightReport, UninstallPreflightTarget,
    UninstallProviderRequest,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(crate) struct ProviderGraph {
    pub binding: EvidenceBinding,
    pub id: EvidenceScanId,
    pub file_scope: EvidenceFileScope,
    /// Prior shape-bound candidate object IDs only; Store independently
    /// re-qualifies all actual witnesses, competitors and current handles.
    pub files: Vec<ObjectId>,
    // Prior exact renderable endpoint labels, kept only with this current
    // graph. They are never authority and never drive a native path request.
    endpoints: Vec<(ObjectId, String)>,
}
impl ProviderGraph {
    pub fn from_ready(session: &EvidenceSession, binding: &EvidenceBinding) -> Option<Self> {
        if session.phase != EvidencePhase::Ready
            || &session.binding != binding
            || !matches!(binding.target.identity, IdentityKey::Arp { .. })
        {
            return None;
        }
        let result = session.result.as_ref()?;
        if result.application_id != binding.target.application_id
            || result.file_scope != session.scope.file_scope
        {
            return None;
        }
        let declared = session.scope.declared_path.as_ref()?;
        let root = result.rows.iter().find(|row| {
            row.source == EvidenceSourceKind::InstallTree
                && row.file_origin != Some(EvidenceFileOrigin::DirectShortcut)
        })?;
        let origin = root.file_origin?;
        let ObjectLocation::File {
            path,
            identity: Some(_),
            owner_sid: Some(owner),
        } = &root.candidate.object.location
        else {
            return None;
        };
        if !rustyclear_storage::evidence_same_declared_path(path, declared)
            || root.kind != EvidenceObjectKind::Directory
            || !selected_row(root, binding)
            || !uninstall_witness_owner(&binding.target.scope, owner)
            || !result.file_origin_coverage.iter().any(|coverage| {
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
            return None;
        }
        let eligible = result.rows.iter().filter(|row| {
            service_file_scope_row(root,row)&&selected_row(row,binding)
                &&matches!(&row.candidate.object.location,ObjectLocation::File{identity:Some(_),owner_sid:Some(owner),..} if uninstall_witness_owner(&binding.target.scope,owner))
                &&row.candidate.object.snapshot.logical_bytes.is_some()&&row.candidate.object.snapshot.allocated_bytes.is_some()
        });
        let files = eligible
            .clone()
            .map(|row| row.candidate.object.id)
            .collect();
        let endpoints = eligible
            .filter_map(|row| {
                if !matches!(
                    &binding.target.scope,
                    rustyclear_domain::ApplicationScope::User(_)
                ) || !matches!(
                    &binding.target.identity,
                    IdentityKey::Arp {
                        hive: rustyclear_domain::RegistryHive::User(_),
                        view: rustyclear_domain::RegistryView::Shared,
                        ..
                    }
                ) {
                    return None;
                }
                let ObjectLocation::File { path, .. } = &row.candidate.object.location else {
                    return None;
                };
                let endpoint = String::from_utf16(path.as_wide()).ok()?;
                rustyclear_domain::standard_review_label_safe(&endpoint, 4096)
                    .then_some((row.candidate.object.id, endpoint))
            })
            .collect();
        Some(Self {
            binding: binding.clone(),
            id: result.id,
            file_scope: result.file_scope,
            files,
            endpoints,
        })
    }
}
fn selected_row(row: &EvidenceGraphRow, binding: &EvidenceBinding) -> bool {
    row.candidate.protection != Protection::Protected
        && row.owners.len() == 1
        && row.owners[0].application_id == binding.target.application_id
        && row.owners[0].relationship == EvidenceRelationship::Inferred
        && row.candidate.object.snapshot.content_sha256.is_none()
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProviderStamp {
    pub sequence: u64,
    pub generation: u64,
    pub target: UninstallPreflightTarget,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderFailure {
    Stale,
    Owner,
    Cancelled,
    Ineligible,
    Unavailable,
}
impl ProviderFailure {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stale => {
                "Текущая проверка или связанный граф больше не подтверждены. Обновите список программ."
            }
            Self::Owner => "Текущий пользователь не подтверждён. Наблюдение не принято.",
            Self::Cancelled => "Проверка отменена; новый результат не получен.",
            Self::Ineligible => {
                "Выбранный источник или прежние файловые сведения не удовлетворяют условиям. Нативное наблюдение не подтверждено."
            }
            Self::Unavailable => {
                "Локальная проверка провайдера недоступна. Новый результат не получен."
            }
        }
    }
    pub(crate) fn from_storage(error: StorageError) -> Self {
        match error {
            StorageError::UninstallPreflightStale => Self::Stale,
            StorageError::UninstallPreflightOwnerUnavailable => Self::Owner,
            StorageError::UninstallPreflightCancelled => Self::Cancelled,
            StorageError::UninstallPreflightIneligible => Self::Ineligible,
            _ => Self::Unavailable,
        }
    }
}
pub(crate) struct ProviderJob {
    pub stamp: ProviderStamp,
    request: UninstallProviderRequest,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct ProviderCompletion {
    pub stamp: ProviderStamp,
    pub result: Result<UninstallPreflightReport, ProviderFailure>,
}
impl ProviderJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> ProviderCompletion {
        let result = opened
            .map_err(|_| ProviderFailure::Unavailable)
            .and_then(|store| {
                if self.cancel.load(Ordering::Acquire) {
                    return Err(ProviderFailure::Cancelled);
                }
                if self.request.target() != self.stamp.target {
                    return Err(ProviderFailure::Stale);
                }
                rustyclear_engine::uninstall::inspect_uninstall_provider(
                    store,
                    &self.request,
                    &self.cancel,
                )
                .map_err(ProviderFailure::from_storage)
            });
        ProviderCompletion {
            stamp: self.stamp,
            result,
        }
    }
}
#[derive(Default)]
pub(crate) enum ProviderPhase {
    #[default]
    Idle,
    Consent,
    Working,
    Result(UninstallPreflightReport),
    Error(ProviderFailure),
}

#[derive(Default)]
pub(crate) struct ProviderView {
    pub graph: Option<ProviderGraph>,
    generation: u64,
    pub target: Option<UninstallPreflightTarget>,
    pub phase: ProviderPhase,
    pending: Option<(ProviderStamp, Arc<AtomicBool>)>,
}
impl ProviderView {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn visible(&self) -> bool {
        !matches!(self.phase, ProviderPhase::Idle)
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn standard_endpoint(&self) -> Option<(UninstallPreflightTarget, ObjectId, &str)> {
        let ProviderPhase::Result(report) = &self.phase else {
            return None;
        };
        let graph = self.graph.as_ref()?;
        if self.busy()
            || self.target != Some(report.target)
            || report.status != UninstallProviderStatus::Observed
            || report.target.kind != UninstallProviderKind::ArpStandard
            || !report_consistent(report, Some(graph))
        {
            return None;
        }
        let Some(UninstallProviderObservation::Arp(arp)) = report.observation else {
            return None;
        };
        if arp.command != UninstallCommandStatus::MatchedMetadata
            || arp.arguments_present != Some(false)
        {
            return None;
        }
        let matched = arp.matched_object?;
        let (_, endpoint) = graph.endpoints.iter().find(|(id, _)| *id == matched)?;
        Some((report.target, matched, endpoint))
    }
    pub fn close(&mut self) {
        if let Some((_, cancel)) = &self.pending {
            cancel.store(true, Ordering::Release)
        }
        self.generation = self.generation.wrapping_add(1);
        self.target = None;
        self.phase = ProviderPhase::Idle;
    }
    pub fn invalidate(&mut self) {
        self.close();
        self.graph = None;
    }
    pub fn open(&mut self, target: UninstallPreflightTarget) -> bool {
        if self.visible() || self.busy() {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        self.target = Some(target);
        self.phase = ProviderPhase::Consent;
        true
    }
    pub fn start(
        &mut self,
        sequence: u64,
        generation: u64,
        target: UninstallPreflightTarget,
        request: UninstallProviderRequest,
    ) -> Option<ProviderJob> {
        if self.generation != generation
            || self.target != Some(target)
            || request.target() != target
            || !matches!(self.phase, ProviderPhase::Consent)
            || self.busy()
        {
            return None;
        }
        self.generation = self.generation.wrapping_add(1);
        let stamp = ProviderStamp {
            sequence,
            generation: self.generation,
            target,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some((stamp, cancel.clone()));
        self.phase = ProviderPhase::Working;
        Some(ProviderJob {
            stamp,
            request,
            cancel,
        })
    }
    pub fn cancel(&mut self, generation: u64) -> bool {
        if self.generation != generation || !matches!(self.phase, ProviderPhase::Working) {
            return false;
        }
        if let Some((_, cancel)) = &self.pending {
            cancel.store(true, Ordering::Release)
        }
        self.generation = self.generation.wrapping_add(1);
        self.phase = ProviderPhase::Error(ProviderFailure::Cancelled);
        true
    }
    /// True only when the exact phase/target was accepted, never a run token.
    pub fn accept(
        &mut self,
        completion: ProviderCompletion,
        current: Option<UninstallPreflightTarget>,
    ) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|(stamp, _)| *stamp != completion.stamp)
        {
            return false;
        }
        let (_, cancel) = self.pending.take().expect("checked provider pending");
        if cancel.load(Ordering::Acquire)
            || self.generation != completion.stamp.generation
            || self.target != Some(completion.stamp.target)
            || current != self.target
            || !matches!(self.phase, ProviderPhase::Working)
        {
            return false;
        }
        self.phase = match completion.result {
            Ok(report)
                if report.target == completion.stamp.target
                    && report_consistent(&report, self.graph.as_ref()) =>
            {
                ProviderPhase::Result(report)
            }
            Ok(_) => ProviderPhase::Error(ProviderFailure::Stale),
            Err(error) => ProviderPhase::Error(error),
        };
        true
    }
}
impl Drop for ProviderView {
    fn drop(&mut self) {
        self.invalidate()
    }
}
fn report_consistent(report: &UninstallPreflightReport, graph: Option<&ProviderGraph>) -> bool {
    if report.finished_at.is_some() && report.started_at.is_none()
        || matches!((report.started_at,report.finished_at),(Some(a),Some(b)) if a>b)
    {
        return false;
    }
    if report.status != UninstallProviderStatus::Observed {
        return report.observation.is_none();
    }
    if report.started_at.is_none() || report.finished_at.is_none() {
        return false;
    }
    match (report.target.kind, report.observation) {
        (UninstallProviderKind::MsiProductState, Some(UninstallProviderObservation::Msi(msi))) => {
            report.target.graph_id.is_none()
                && msi.api_attempts == 6
                && msi.states.iter().any(|state| state.known())
        }
        (UninstallProviderKind::ArpStandard, Some(UninstallProviderObservation::Arp(arp))) => {
            let Some(graph) = graph.filter(|g| Some(g.id) == report.target.graph_id) else {
                return false;
            };
            let matched = arp.command == UninstallCommandStatus::MatchedMetadata;
            arp.matched_object.is_some() == matched
                && arp.arguments_present.is_some() == matched
                && arp
                    .matched_object
                    .is_none_or(|id| graph.files.contains(&id))
                && (!matched || matched_arp_metadata(&arp))
                && arp.command_reads <= 2
                && arp.command_bytes_read
                    <= u64::from(rustyclear_domain::MAX_UNINSTALL_COMMAND_BYTES) * 2
        }
        _ => false,
    }
}

fn matched_arp_metadata(arp: &rustyclear_domain::UninstallArpObservation) -> bool {
    use rustyclear_domain::{
        MAX_UNINSTALL_COMMAND_BYTES, UninstallFlagState as Flag, UninstallValueMetadata as Value,
    };
    let flags = [arp.system_component, arp.no_remove, arp.windows_installer];
    flags
        .into_iter()
        .all(|flag| matches!(flag, Flag::Missing | Flag::False))
        && arp.command_reads == 2
        && matches!(arp.standard,Value::Present{registry_type:1,byte_count} if (2..=MAX_UNINSTALL_COMMAND_BYTES).contains(&byte_count)&&byte_count%2==0&&arp.command_bytes_read==2*u64::from(byte_count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        ApplicationId, PlanId, PlanRevision, TimestampMs, UninstallMsiObservation,
        UninstallMsiState,
    };
    use rustyclear_storage::PlanVersion;
    #[test]
    fn cancelled_or_contradictory_provider_ack_never_becomes_a_report() {
        let target = UninstallPreflightTarget {
            application_id: ApplicationId::new(),
            version: PlanVersion {
                id: PlanId::new(),
                revision: PlanRevision::new(1).unwrap(),
            },
            kind: UninstallProviderKind::MsiProductState,
            graph_id: None,
        };
        let now = TimestampMs::new(1).unwrap();
        let report = UninstallPreflightReport {
            target,
            status: UninstallProviderStatus::Observed,
            started_at: Some(now),
            finished_at: Some(now),
            observation: Some(UninstallProviderObservation::Msi(UninstallMsiObservation {
                states: [
                    UninstallMsiState::Installed,
                    UninstallMsiState::UnknownProduct,
                    UninstallMsiState::UnknownProduct,
                ],
                api_attempts: 6,
            })),
        };
        assert!(report_consistent(&report, None));
        let contradictory = UninstallPreflightReport {
            status: UninstallProviderStatus::Changed,
            ..report
        };
        assert!(!report_consistent(&contradictory, None));
        use rustyclear_domain::{
            UninstallArpObservation, UninstallFlagState as Flag, UninstallValueMetadata as Value,
        };
        let arp = UninstallArpObservation {
            system_component: Flag::Missing,
            no_remove: Flag::False,
            windows_installer: Flag::False,
            standard: Value::Present {
                registry_type: 1,
                byte_count: 4,
            },
            quiet: Value::Missing,
            command: UninstallCommandStatus::MatchedMetadata,
            matched_object: Some(ObjectId::new()),
            arguments_present: Some(false),
            command_reads: 2,
            command_bytes_read: 8,
        };
        assert!(matched_arp_metadata(&arp));
        assert!(!matched_arp_metadata(&UninstallArpObservation {
            no_remove: Flag::True,
            ..arp
        }));
        assert!(!matched_arp_metadata(&UninstallArpObservation {
            command_bytes_read: 4,
            ..arp
        }));
        assert!(!matched_arp_metadata(&UninstallArpObservation {
            standard: Value::Present {
                registry_type: 2,
                byte_count: 4
            },
            ..arp
        }));
        let mut view = ProviderView::default();
        assert!(view.open(target));
        let stamp = ProviderStamp {
            sequence: 1,
            generation: view.generation(),
            target,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        // Pure synthetic completion shape. No native job is constructed/run.
        view.pending = Some((stamp, cancel.clone()));
        view.phase = ProviderPhase::Working;
        assert!(view.cancel(stamp.generation));
        assert!(cancel.load(Ordering::Acquire));
        assert!(!view.accept(
            ProviderCompletion {
                stamp,
                result: Ok(report)
            },
            Some(target)
        ));
        assert!(matches!(
            view.phase,
            ProviderPhase::Error(ProviderFailure::Cancelled)
        ));
        assert!(!view.busy());
    }
}
