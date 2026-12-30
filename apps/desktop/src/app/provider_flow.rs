use super::{Desktop, Page};
use crate::{
    review::{
        ReviewContent,
        provider::{ProviderCompletion, ProviderFailure, ProviderGraph, ProviderPhase},
    },
    storage_worker::EvidenceStorageJob,
};
use gpui::{Context, Window};
use rustyclear_domain::{
    EvidenceMsiRegistryScope, EvidenceMsiScope, EvidenceMsiServiceScope, EvidenceScanMode,
    IdentityKey, InstallationSource, Protection, UninstallProviderKind, UninstallProviderStatus,
};
use rustyclear_storage::{
    DryRunRequest, UninstallPreflightTarget, UninstallProviderRequest,
    UninstallProviderRequestScope,
};

impl Desktop {
    /// Actual current sealed review and primary provider only. Never infer
    /// MSI from a flag or treat an ARP GUID as a native MSI registration.
    pub(crate) fn provider_target(&self) -> Option<UninstallPreflightTarget> {
        if self.page != Page::Programs
            || self.manual_capture.active()
            || self.evidence.active.is_some()
            || self.rules.active.is_some()
            || self.evidence.busy()
        {
            return None;
        }
        let binding = self.evidence_binding()?;
        let row = self.inventory.current_row(binding.target.application_id)?;
        if row.application.identity != binding.target.identity
            || row.application.protection == Protection::Protected
        {
            return None;
        }
        let session = self.review.active.as_ref()?;
        let (kind, graph_id) = match &binding.target.identity {
            IdentityKey::Msi { .. } if self.evidence_msi_identity(&binding).is_some() => {
                (UninstallProviderKind::MsiProductState, None)
            }
            IdentityKey::Arp { .. }
                if row.application.installation_source == InstallationSource::Arp =>
            {
                let graph = session
                    .provider
                    .graph
                    .as_ref()
                    .filter(|graph| graph.binding == binding)?;
                (UninstallProviderKind::ArpStandard, Some(graph.id))
            }
            _ => return None,
        };
        Some(UninstallPreflightTarget {
            application_id: binding.target.application_id,
            version: binding.version,
            kind,
            graph_id,
        })
    }
    pub(super) fn provider_request(
        &self,
        target: UninstallPreflightTarget,
    ) -> Option<UninstallProviderRequest> {
        if self.provider_target() != Some(target) {
            return None;
        }
        let binding = self.evidence_binding()?;
        let scope = match target.kind {
            UninstallProviderKind::MsiProductState => {
                UninstallProviderRequestScope::MsiProductState
            }
            UninstallProviderKind::ArpStandard => {
                let graph = self.review.active.as_ref()?.provider.graph.as_ref()?;
                if Some(graph.id) != target.graph_id || graph.binding != binding {
                    return None;
                }
                // Recreate the current competitor/declared-root boundary using
                // the same F05 source, without widening scope or re-scanning.
                let (input, hint) = self.evidence_inputs(
                    &binding,
                    EvidenceScanMode::Quick,
                    graph.file_scope,
                    EvidenceMsiScope::NotRequested,
                    EvidenceMsiRegistryScope::NotRequested,
                    EvidenceMsiServiceScope::NotRequested,
                )?;
                if input.declared_install_location.is_none()
                    || hint.competing_overflow
                    || hint.competing_conflict
                    || hint.declared_unrenderable
                {
                    return None;
                }
                UninstallProviderRequestScope::ArpStandard {
                    graph_id: graph.id,
                    competing_roots: input.competing_roots,
                }
            }
        };
        let request = UninstallProviderRequest {
            review: DryRunRequest {
                observation: binding.target.observation,
                application_id: binding.target.application_id,
                expected_identity: binding.target.identity.clone(),
                expected_scope: binding.target.scope.clone(),
                expected_observed_at: binding.target.observed_at,
                previous: Some(binding.version),
            },
            version: binding.version,
            scope,
        };
        (request.target() == target).then_some(request)
    }
    /// Only accepted Ready F05 results may provide this bounded RAM summary.
    /// A failed, cancelled or newer attempt never leaves the previous graph.
    pub(super) fn capture_provider_graph(&mut self) {
        let summary = if self.evidence.busy() {
            None
        } else {
            self.evidence_binding().and_then(|binding| {
                ProviderGraph::from_ready(self.evidence.active.as_ref()?, &binding)
            })
        };
        if let Some(session) = self.review.active.as_mut() {
            session.provider.invalidate();
            session.provider.graph = summary;
        }
    }
    pub(super) fn open_provider(
        &mut self,
        sequence: u64,
        target: UninstallPreflightTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.standard.busy()
            || !window.is_window_active()
            || !self.native_scan_available()
            || !self.review.check_expiry(sequence)
            || self.provider_target() != Some(target)
        {
            return;
        }
        if let Some(session) = self
            .review
            .active
            .as_mut()
            .filter(|session| session.sequence == sequence)
            && session.provider.open(target)
        {
            window.focus(&self.provider_back_focus);
            cx.notify()
        }
    }
    pub(super) fn start_provider(
        &mut self,
        sequence: u64,
        generation: u64,
        target: UninstallPreflightTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.standard.busy()
            || !window.is_window_active()
            || !self.native_scan_available()
            || !self.review.check_expiry(sequence)
        {
            return;
        }
        let Some(request) = self.provider_request(target) else {
            if let Some(session) = self.review.active.as_mut().filter(|s| {
                s.sequence == sequence
                    && s.provider.generation() == generation
                    && s.provider.target == Some(target)
            }) {
                session.provider.phase = ProviderPhase::Error(ProviderFailure::Ineligible);
                cx.notify();
            }
            return;
        };
        let Some(job) = self
            .review
            .active
            .as_mut()
            .filter(|session| session.sequence == sequence)
            .and_then(|session| {
                session
                    .provider
                    .start(sequence, generation, target, request)
            })
        else {
            return;
        };
        window.focus(&self.provider_back_focus);
        self.storage
            .queue_evidence(EvidenceStorageJob::Provider(Box::new(job)));
        self.accept_evidence_storage(window, cx);
        self.poll_storage(window, cx);
        cx.notify();
    }
    pub(super) fn back_provider(
        &mut self,
        sequence: u64,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(session) = self.review.active.as_mut().filter(|s| {
            s.sequence == sequence && s.provider.generation() == generation && s.provider.visible()
        }) {
            session.provider.close();
            if session.provider.busy() {
                window.focus(&self.review_back_focus)
            } else {
                window.focus(&self.provider_open_focus)
            }
            cx.notify();
        }
    }
    pub(super) fn cancel_provider(
        &mut self,
        sequence: u64,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(session) = self
            .review
            .active
            .as_mut()
            .filter(|s| s.sequence == sequence)
            && session.provider.cancel(generation)
        {
            window.focus(&self.provider_back_focus);
            cx.notify();
        }
    }
    pub(super) fn accept_provider(&mut self, completion: ProviderCompletion) {
        // Re-sample review clock/high water before accepting anything. A
        // completion after expiry/revision/selection change never revives UI.
        let sequence = completion.stamp.sequence;
        let current = if self.review.check_expiry(sequence) {
            self.provider_target()
        } else {
            None
        };
        let Some(session) = self
            .review
            .active
            .as_mut()
            .filter(|s| s.sequence == sequence)
        else {
            return;
        };
        let accepted = session.provider.accept(completion, current);
        if !matches!(session.content, ReviewContent::Ready(_)) || !accepted {
            return;
        }
        let invalidate = match &session.provider.phase {
            ProviderPhase::Error(ProviderFailure::Owner) => Some(
                "Текущий пользователь не подтверждён при проверке провайдера. Обновите список программ.",
            ),
            ProviderPhase::Error(ProviderFailure::Stale) => Some(
                "Локальная проверка или связанный граф больше не подтверждены. Обновите список программ.",
            ),
            ProviderPhase::Result(report)
                if report.status == UninstallProviderStatus::OwnerChanged =>
            {
                Some("Текущий пользователь изменился. Наблюдение провайдера отброшено.")
            }
            ProviderPhase::Result(report) if report.status == UninstallProviderStatus::Changed => {
                Some(
                    "Точная регистрация или физическая привязка изменились. Обновите список программ.",
                )
            }
            _ => None,
        };
        if let Some(message) = invalidate {
            self.review.invalidate(message);
        }
    }
}
