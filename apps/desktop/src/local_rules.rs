//! Local inert rule review workflow. A settings catalog never owns an evidence
//! receipt; authoring and activation require the exact current selected object.
mod worker;
pub(crate) use worker::{RuleCompletion, RuleData, RuleFailure, RuleJob, RuleJobKind};

use crate::evidence_scan::EvidenceBinding;
use gpui::{ScrollHandle, UniformListScrollHandle};
use rustyclear_domain::{
    CandidateId, EvidenceFileOrigin, EvidenceObjectKind, EvidenceScanId, FileIdentity, ObjectId,
    RuleEffect, RuleEvaluationReport, RuleId, RuleReference, RuleRequirements, RuleVersion,
};
use rustyclear_storage::{
    DryRunRequest, RuleActivationRequest, RuleAuthorRequest, RuleCatalog, RuleDetail, RuleDraft,
    RuleSaveMode,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum RuleTargetHint {
    File {
        origin: EvidenceFileOrigin,
        identity: FileIdentity,
        kind: EvidenceObjectKind,
    },
    Registry(RuleReference),
}
impl RuleTargetHint {
    fn may_match(&self, reference: &RuleReference) -> bool {
        match (self, reference) {
            (
                Self::File {
                    origin,
                    identity,
                    kind,
                },
                RuleReference::File {
                    origin: other,
                    target_identity,
                    kind: other_kind,
                    ..
                },
            ) => origin == other && identity == target_identity && kind == other_kind,
            (Self::Registry(actual), reference) => actual == reference,
            _ => false,
        }
    }
}
/// Exact selected registration identity, with the current user's SID intentionally omitted.
pub(crate) fn identity_label(identity: &rustyclear_domain::IdentityKey) -> Option<String> {
    use rustyclear_domain::{IdentityKey, MsiContext, RegistryHive, RegistryView};
    let label = match identity {
        IdentityKey::Msi {
            product_code,
            context,
        } => {
            let context = match context {
                MsiContext::Machine => "Компьютер",
                MsiContext::UserManaged(_) => "Текущий пользователь · Managed",
                MsiContext::UserUnmanaged(_) => "Текущий пользователь · Unmanaged",
            };
            format!("MSI ProductCode {product_code} · контекст {context}")
        }
        IdentityKey::Arp { hive, view, key } => {
            let hive = match hive {
                RegistryHive::Machine => "HKLM",
                RegistryHive::User(_) => "HKCU (текущий пользователь)",
            };
            let view = match view {
                RegistryView::View32 => "32-bit",
                RegistryView::View64 => "64-bit",
                RegistryView::Shared => "Shared",
            };
            let key = String::from_utf16(key.as_wide()).ok()?;
            format!(r"ARP {hive} [{view}]\{key}")
        }
        _ => return None,
    };
    (crate::evidence_scan::safe_display(&label) == label).then_some(label)
}

/// Safe presentation includes the entire exact selector, not a truncated path.
pub(crate) fn definition_displayable(definition: &rustyclear_domain::LocalRuleDefinition) -> bool {
    if identity_label(&definition.identity).is_none() {
        return false;
    }
    let exact = |text: &rustyclear_domain::WindowsText| {
        String::from_utf16(text.as_wide())
            .ok()
            .filter(|value| crate::evidence_scan::safe_display(value) == *value)
    };
    let joined = match &definition.reference {
        RuleReference::File { relative, .. } => relative
            .iter()
            .map(exact)
            .collect::<Option<Vec<_>>>()
            .map(|parts| parts.join(r"\")),
        RuleReference::RegistryKey { key, .. } => exact(key),
        RuleReference::RegistryValue { key, value, .. } => exact(key).and_then(|key| match value {
            rustyclear_domain::RegistryValueName::Default => {
                Some(format!("{key} · Безымянное (по умолчанию)"))
            }
            rustyclear_domain::RegistryValueName::Named(name) => {
                Some(format!("{key} · Именованное: {}", exact(name)?))
            }
        }),
    };
    joined.is_some_and(|text| crate::evidence_scan::safe_display(&text) == text)
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RuleTarget {
    pub evidence_generation: u64,
    pub binding: EvidenceBinding,
    pub scan_id: EvidenceScanId,
    pub candidate_id: CandidateId,
    pub object_id: ObjectId,
    pub application: String,
    pub location: String,
    pub kind: String,
    pub is_file: bool,
    pub hint: RuleTargetHint,
}
impl RuleTarget {
    fn current(&self) -> DryRunRequest {
        DryRunRequest {
            observation: self.binding.target.observation,
            application_id: self.binding.target.application_id,
            expected_identity: self.binding.target.identity.clone(),
            expected_scope: self.binding.target.scope.clone(),
            expected_observed_at: self.binding.target.observed_at,
            previous: Some(self.binding.version),
        }
    }
}

pub(crate) enum RuleOrigin {
    Settings,
    Evidence(Box<RuleTarget>),
}
impl RuleOrigin {
    pub fn target(&self) -> Option<&RuleTarget> {
        match self {
            Self::Settings => None,
            Self::Evidence(target) => Some(target),
        }
    }
    fn evaluation_context(&self) -> Option<worker::RuleEvaluationContext> {
        let target = self.target()?;
        Some(worker::RuleEvaluationContext {
            current: target.current(),
            version: target.binding.version,
            scan_id: target.scan_id,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) enum RuleEvaluationProvenance {
    Captured,
    CurrentPreview,
}
impl RuleEvaluationProvenance {
    pub fn label(self) -> &'static str {
        match self {
            Self::Captured => "Неизменяемая оценка при сохранении",
            Self::CurrentPreview => "Предварительная проверка текущего поколения правил",
        }
    }
    pub fn badge(self) -> &'static str {
        match self {
            Self::Captured => "при сохранении",
            Self::CurrentPreview => "текущая проверенная отметка",
        }
    }
}

#[derive(Clone)]
pub(crate) enum RuleEvaluationState {
    NotRequested,
    Unavailable,
    Ready(RuleEvaluationReport, RuleEvaluationProvenance),
    Error(String),
}
impl RuleEvaluationState {
    pub fn from_query(
        scan_id: EvidenceScanId,
        provenance: RuleEvaluationProvenance,
        result: Result<Option<RuleEvaluationReport>, String>,
    ) -> Self {
        match result {
            Ok(Some(report)) if report.scan_id == scan_id => Self::Ready(report, provenance),
            Ok(None) => Self::Unavailable,
            Ok(Some(_)) => Self::Error("Оценка относится к другому наблюдению.".into()),
            Err(error) => Self::Error(error),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Requirement {
    CompleteSource,
    SingleLink,
    NoOtherObservedOwner,
}
impl Requirement {
    pub const ALL: [Self; 3] = [
        Self::CompleteSource,
        Self::SingleLink,
        Self::NoOtherObservedOwner,
    ];
    pub fn enabled(self, requirements: RuleRequirements) -> bool {
        match self {
            Self::CompleteSource => requirements.complete_source,
            Self::SingleLink => requirements.single_link,
            Self::NoOtherObservedOwner => requirements.no_other_observed_owner,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::CompleteSource => "Только полное покрытие источника",
            Self::SingleLink => "Одна физическая ссылка файла",
            Self::NoOtherObservedOwner => "Нет других наблюдавшихся владельцев",
        }
    }
    fn toggle(self, requirements: &mut RuleRequirements) {
        let current = self.enabled(*requirements);
        match self {
            Self::CompleteSource => requirements.complete_source = !current,
            Self::SingleLink => requirements.single_link = !current,
            Self::NoOtherObservedOwner => requirements.no_other_observed_owner = !current,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Deactivation {
    pub id: RuleId,
    pub active: u32,
    pub generation: u64,
}

pub(crate) enum RulePage {
    Catalog,
    Detail,
    Evaluation,
    Configure(Option<RuleVersion>),
    Draft(Box<RuleDraft>),
    Activation(Box<RuleActivationRequest>),
    Deactivation(Deactivation),
    Invalidated,
}
pub(crate) struct RuleSession {
    pub origin: RuleOrigin,
    pub page: RulePage,
    pub catalog: Option<RuleCatalog>,
    pub detail: Option<RuleDetail>,
    pub selected_revision: Option<u32>,
    pub effect: RuleEffect,
    pub requirements: RuleRequirements,
    pub evaluation: RuleEvaluationState,
    pub notice: Option<String>,
    pub error: Option<String>,
    pub focused: Option<usize>,
    pub scroll: UniformListScrollHandle,
    pub horizontal: ScrollHandle,
}
impl RuleSession {
    fn new(origin: RuleOrigin) -> Self {
        let evaluation = if origin.target().is_some() {
            RuleEvaluationState::Unavailable
        } else {
            RuleEvaluationState::NotRequested
        };
        Self {
            origin,
            page: RulePage::Catalog,
            catalog: None,
            detail: None,
            selected_revision: None,
            effect: RuleEffect::RequireReview,
            requirements: RuleRequirements::default(),
            evaluation,
            notice: None,
            error: None,
            focused: None,
            scroll: UniformListScrollHandle::default(),
            horizontal: ScrollHandle::new(),
        }
    }
    pub fn selected_definition(&self) -> Option<&rustyclear_domain::LocalRuleDefinition> {
        let revision = self.selected_revision?;
        self.detail
            .as_ref()?
            .revisions
            .iter()
            .find(|row| row.version.revision == revision)
    }
    fn show_detail(&mut self, detail: RuleDetail) {
        self.selected_revision = Some(detail.active_revision.unwrap_or(detail.latest_revision));
        self.detail = Some(detail);
        self.page = RulePage::Detail;
    }
    pub fn selected_can_activate(&self) -> bool {
        let Some(target) = self.origin.target() else {
            return false;
        };
        let Some(definition) = self.selected_definition() else {
            return false;
        };
        self.can_edit_current()
            && self
                .detail
                .as_ref()
                .is_some_and(|detail| detail.active_revision != Some(definition.version.revision))
            && target.hint.may_match(&definition.reference)
            && definition_displayable(definition)
    }
    pub fn can_edit_current(&self) -> bool {
        let Some(target) = self.origin.target() else {
            return false;
        };
        let Some(detail) = self.detail.as_ref() else {
            return false;
        };
        // This is a conservative presentation hint; Store must prove exact
        // physical/root-relative or registry selector before any review.
        detail.revisions.iter().any(|definition| {
            definition.application_id == target.binding.target.application_id
                && definition.identity == target.binding.target.identity
                && definition.scope == target.binding.target.scope
                && target.hint.may_match(&definition.reference)
                && definition_displayable(definition)
        })
    }
}

struct Pending {
    generation: u64,
    writing: bool,
    cancelled: Arc<AtomicBool>,
}
#[derive(Default)]
pub(crate) struct RuleState {
    pub active: Option<RuleSession>,
    generation: u64,
    pending: Option<Pending>,
}
impl RuleState {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn writing(&self) -> bool {
        self.pending.as_ref().is_some_and(|pending| pending.writing)
    }
    fn issue(&mut self, kind: RuleJobKind) -> Option<RuleJob> {
        if self.busy() {
            return None;
        }
        let session = self.active.as_mut()?;
        self.generation = self.generation.wrapping_add(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let writing = matches!(
            &kind,
            RuleJobKind::SaveDraft(..) | RuleJobKind::Activate(_) | RuleJobKind::Deactivate(_)
        );
        self.pending = Some(Pending {
            generation: self.generation,
            writing,
            cancelled: cancelled.clone(),
        });
        session.error = None;
        Some(RuleJob {
            generation: self.generation,
            evaluation_context: session.origin.evaluation_context(),
            kind,
            cancelled,
        })
    }
    pub fn open(&mut self, origin: RuleOrigin) -> Option<RuleJob> {
        if self.active.is_some() || self.busy() {
            return None;
        }
        self.active = Some(RuleSession::new(origin));
        self.issue(RuleJobKind::Catalog)
    }
    pub fn leave(&mut self) {
        if let Some(pending) = &self.pending {
            pending.cancelled.store(true, Ordering::Release);
        }
        self.generation = self.generation.wrapping_add(1);
        self.active = None;
    }
    pub fn invalidate(&mut self) -> bool {
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if session.origin.target().is_none() || matches!(session.page, RulePage::Invalidated) {
            return false;
        }
        if let Some(pending) = &self.pending {
            pending.cancelled.store(true, Ordering::Release);
        }
        self.generation = self.generation.wrapping_add(1);
        session.page = RulePage::Invalidated;
        session.catalog = None;
        session.detail = None;
        session.evaluation = RuleEvaluationState::Unavailable;
        session.notice = None;
        session.error=Some("Исходное наблюдение больше не подтверждено. Переданное на сохранение изменение могло завершиться; откройте локальные правила в настройках для проверки.".into());
        true
    }
    fn current(&self, generation: u64) -> bool {
        self.generation == generation && !self.busy() && self.active.is_some()
    }
    pub fn refresh(&mut self, generation: u64) -> Option<RuleJob> {
        if !self.current(generation) {
            return None;
        }
        let session = self.active.as_mut()?;
        if matches!(session.page, RulePage::Invalidated) {
            return None;
        }
        session.page = RulePage::Catalog;
        session.detail = None;
        session.catalog = None;
        session.selected_revision = None;
        session.notice = None;
        self.issue(RuleJobKind::Catalog)
    }
    pub fn inspect(&mut self, generation: u64, index: usize, id: RuleId) -> Option<RuleJob> {
        if !self.current(generation) {
            return None;
        }
        let session = self.active.as_mut()?;
        if !matches!(session.page, RulePage::Catalog)
            || session
                .catalog
                .as_ref()?
                .rules
                .get(index)?
                .latest
                .version
                .id
                != id
        {
            return None;
        }
        session.focused = Some(index);
        session.detail = None;
        session.notice = None;
        self.issue(RuleJobKind::Detail(id))
    }
    pub fn step(&mut self, down: bool) -> Option<usize> {
        if self.busy() {
            return None;
        }
        let session = self.active.as_mut()?;
        if !matches!(session.page, RulePage::Catalog) {
            return None;
        }
        let count = session.catalog.as_ref()?.rules.len();
        if count == 0 {
            return None;
        }
        let index = match session.focused {
            Some(index) if down => (index + 1).min(count - 1),
            Some(index) => index.saturating_sub(1),
            None if down => 0,
            None => count - 1,
        };
        session.focused = Some(index);
        Some(index)
    }
    pub fn inspect_focused(&mut self) -> Option<RuleJob> {
        let session = self.active.as_ref()?;
        let index = session.focused?;
        let id = session
            .catalog
            .as_ref()?
            .rules
            .get(index)?
            .latest
            .version
            .id;
        self.inspect(self.generation, index, id)
    }
    pub fn show_evaluation(&mut self, generation: u64) -> bool {
        if !self.current(generation) {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if session.origin.target().is_none()
            || !matches!(session.page, RulePage::Catalog | RulePage::Detail)
        {
            return false;
        }
        session.page = RulePage::Evaluation;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn select_revision(&mut self, generation: u64, revision: u32) -> bool {
        if !self.current(generation) {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if !matches!(session.page, RulePage::Detail)
            || !session.detail.as_ref().is_some_and(|detail| {
                detail
                    .revisions
                    .iter()
                    .any(|row| row.version.revision == revision)
            })
        {
            return false;
        }
        session.selected_revision = Some(revision);
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn configure(&mut self, generation: u64, edit: bool) -> bool {
        if !self.current(generation) {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        let Some(target) = session.origin.target() else {
            return false;
        };
        if !matches!(session.page, RulePage::Catalog | RulePage::Detail) {
            return false;
        }
        let edit_version = if edit {
            if !session.can_edit_current() {
                return false;
            }
            let Some(detail) = session.detail.as_ref() else {
                return false;
            };
            let Some(latest) = detail
                .revisions
                .iter()
                .find(|row| row.version.revision == detail.latest_revision)
            else {
                return false;
            };
            if !target.hint.may_match(&latest.reference) || !definition_displayable(latest) {
                return false;
            }
            session.effect = latest.effect;
            session.requirements = latest.requirements;
            Some(latest.version)
        } else {
            session.effect = RuleEffect::RequireReview;
            session.requirements = RuleRequirements::default();
            None
        };
        if !target.is_file {
            session.requirements.single_link = false;
        }
        session.page = RulePage::Configure(edit_version);
        session.notice = None;
        session.error = None;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn set_effect(&mut self, generation: u64, effect: RuleEffect) -> bool {
        if !self.current(generation) {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if !matches!(session.page, RulePage::Configure(_)) {
            return false;
        }
        session.effect = effect;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn toggle_requirement(&mut self, generation: u64, requirement: Requirement) -> bool {
        if !self.current(generation) {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if !matches!(session.page, RulePage::Configure(_))
            || requirement == Requirement::SingleLink
                && !session.origin.target().is_some_and(|target| target.is_file)
        {
            return false;
        }
        requirement.toggle(&mut session.requirements);
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn prepare_draft(&mut self, generation: u64) -> Option<RuleJob> {
        if !self.current(generation) {
            return None;
        }
        let session = self.active.as_ref()?;
        let RulePage::Configure(edit) = session.page else {
            return None;
        };
        let target = session.origin.target()?;
        let request = RuleAuthorRequest {
            current: target.current(),
            version: target.binding.version,
            scan_id: target.scan_id,
            object_id: target.object_id,
            effect: session.effect,
            requirements: session.requirements,
            edit,
        };
        self.issue(RuleJobKind::PrepareDraft(Box::new(request)))
    }
    pub fn save_draft(&mut self, generation: u64, mode: RuleSaveMode) -> Option<RuleJob> {
        if !self.current(generation) {
            return None;
        }
        let session = self.active.as_mut()?;
        session.origin.target()?;
        if !matches!(session.page, RulePage::Draft(_)) {
            return None;
        }
        let RulePage::Draft(draft) = std::mem::replace(&mut session.page, RulePage::Catalog) else {
            return None;
        };
        self.issue(RuleJobKind::SaveDraft(draft, mode))
    }
    pub fn prepare_activation(&mut self, generation: u64) -> Option<RuleJob> {
        if !self.current(generation) {
            return None;
        }
        let session = self.active.as_ref()?;
        if !matches!(session.page, RulePage::Detail) || !session.can_edit_current() {
            return None;
        }
        let target = session.origin.target()?;
        let detail = session.detail.as_ref()?;
        let definition = session.selected_definition()?;
        if !target.hint.may_match(&definition.reference) || !definition_displayable(definition) {
            return None;
        }
        let revision = definition.version;
        if detail.active_revision == Some(revision.revision) {
            return None;
        }
        let request = RuleActivationRequest {
            current: target.current(),
            version: target.binding.version,
            scan_id: target.scan_id,
            object_id: target.object_id,
            rule: revision,
            expected_active: detail.active_revision,
            expected_generation: detail.generation,
        };
        self.issue(RuleJobKind::PrepareActivation(Box::new(request)))
    }
    pub fn activate(&mut self, generation: u64) -> Option<RuleJob> {
        if !self.current(generation) {
            return None;
        }
        let session = self.active.as_mut()?;
        session.origin.target()?;
        if !matches!(session.page, RulePage::Activation(_)) {
            return None;
        }
        let RulePage::Activation(request) = std::mem::replace(&mut session.page, RulePage::Detail)
        else {
            return None;
        };
        self.issue(RuleJobKind::Activate(request))
    }
    pub fn review_deactivation(&mut self, generation: u64) -> bool {
        if !self.current(generation) {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if !matches!(session.page, RulePage::Detail) {
            return false;
        }
        let Some(detail) = &session.detail else {
            return false;
        };
        let Some(active) = detail.active_revision else {
            return false;
        };
        session.page = RulePage::Deactivation(Deactivation {
            id: detail.id,
            active,
            generation: detail.generation,
        });
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn deactivate(&mut self, generation: u64) -> Option<RuleJob> {
        if !self.current(generation) {
            return None;
        }
        let session = self.active.as_mut()?;
        let RulePage::Deactivation(request) = session.page else {
            return None;
        };
        session.page = RulePage::Detail;
        self.issue(RuleJobKind::Deactivate(request))
    }
    pub fn back(&mut self, generation: u64) -> bool {
        if !self.current(generation) {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        session.page = match session.page {
            RulePage::Catalog | RulePage::Invalidated => return false,
            RulePage::Detail => RulePage::Catalog,
            _ if session.detail.is_some() => RulePage::Detail,
            _ => RulePage::Catalog,
        };
        session.error = None;
        session.notice = None;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn accept(&mut self, completion: RuleCompletion) -> bool {
        let Some(pending) = &self.pending else {
            return false;
        };
        if pending.generation != completion.generation {
            return false;
        }
        let current =
            self.generation == completion.generation && !pending.cancelled.load(Ordering::Acquire);
        self.pending = None;
        if !current {
            return true;
        }
        let Some(session) = self.active.as_mut() else {
            return true;
        };
        match completion.result {
            Ok(data) => match *data {
                RuleData::Catalog(load) => {
                    session.evaluation = load.evaluation;
                    session.catalog = Some(load.catalog);
                    session.page = RulePage::Catalog;
                }
                RuleData::Detail(detail) => session.show_detail(detail),
                RuleData::Draft(draft) => {
                    if definition_displayable(draft.definition()) {
                        session.page = RulePage::Draft(draft);
                    } else {
                        session.error=Some("Точный селектор нельзя полностью и безопасно показать. Черновик отброшен; запись не создана.".into());
                    }
                }
                RuleData::Activation(request) => session.page = RulePage::Activation(request),
                RuleData::Mutation(change) => {
                    session.show_detail(change.detail);
                    session.evaluation = change.evaluation;
                    session.notice=Some("Изменение локального правила подтверждено базой. Никаких действий над объектами не выполнено.".into());
                    match change.catalog {
                        Ok(catalog) => session.catalog = Some(catalog),
                        Err(error) => {
                            session.catalog = None;
                            session.error =
                                Some(format!("Изменение сохранено; список не обновлён: {error}"));
                        }
                    }
                }
            },
            Err(failure) => {
                session.error = Some(failure.detail);
                if failure.evidence_stale {
                    session.page = RulePage::Invalidated;
                    session.catalog = None;
                    session.detail = None;
                    session.evaluation = RuleEvaluationState::Unavailable;
                }
            }
        }
        true
    }
}
impl Drop for RuleState {
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_never_authorizes_rule_creation_and_departed_jobs_drain() {
        let mut state = RuleState::default();
        let initial = state.open(RuleOrigin::Settings).unwrap();
        let generation = initial.generation;
        assert!(state.accept(RuleCompletion {
            generation,
            result: Err(RuleFailure::unavailable("synthetic"))
        }));
        assert!(!state.configure(generation, false));
        assert!(state.prepare_draft(generation).is_none());
        assert!(state.prepare_activation(generation).is_none());
        let next = state.refresh(generation).unwrap();
        state.leave();
        assert!(next.cancelled.load(Ordering::Acquire));
        assert!(state.accept(RuleCompletion {
            generation: next.generation,
            result: Err(RuleFailure::unavailable("synthetic"))
        }));
        assert!(!state.busy());
        assert!(state.active.is_none());
    }
}
