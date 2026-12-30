//! Explicit selected-app, read-only object evidence lifecycle. Native I/O is
//! downstream of a fresh Store anchor and a separate consent/start action.
//! No operation, mutation plan, helper launch or deletion selection is created.
use crate::{local_rules::RuleEvaluationState, review::ReviewTarget};
use gpui::{ScrollHandle, UniformListScrollHandle};
use rustyclear_domain::{
    ApplicationId, CandidateId, EvidenceCoverage, EvidenceFileOriginCoverage, EvidenceFileScope,
    EvidenceMsiComponent, EvidenceMsiCoverage, EvidenceMsiRegistryCoverage,
    EvidenceMsiRegistryScope, EvidenceMsiScope, EvidenceMsiServiceCoverage,
    EvidenceMsiServiceScope, EvidenceObjectKind, EvidenceOriginCoverage, EvidenceProgress,
    EvidenceScanId, EvidenceScanMode, EvidenceScanResult, EvidenceShortcutHint, FileIdentity,
    IdentityKey, MAX_EVIDENCE_OBJECTS, ObjectLocation, WindowsText,
};
use rustyclear_storage::{
    EvidencePrepareRequest, EvidenceScanAnchor, ManualSnapshotPurpose, PlanVersion,
};
use std::{
    collections::HashMap,
    ops::ControlFlow,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EvidenceBinding {
    pub target: ReviewTarget,
    pub review_sequence: u64,
    pub version: PlanVersion,
}

/// The scope summary is fixed from the current observed catalogue in RAM. It
/// is deliberately a declaration, not a physical path/ownership proof.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EvidenceScopeHint {
    pub mode: EvidenceScanMode,
    pub file_scope: EvidenceFileScope,
    pub msi_scope: EvidenceMsiScope,
    pub msi_registry_scope: EvidenceMsiRegistryScope,
    pub msi_service_scope: EvidenceMsiServiceScope,
    pub msi_eligible: Option<IdentityKey>,
    pub msi_selected: Option<IdentityKey>,
    pub shortcut_hints: Vec<EvidenceShortcutHint>,
    pub shortcut_hints_limited: bool,
    pub executable_hint: Option<(WindowsText, FileIdentity)>,
    pub executable_unrenderable: bool,
    pub declared_path: Option<WindowsText>,
    pub exact_competing_roots: Vec<(ApplicationId, WindowsText)>,
    pub competing_count: usize,
    pub competing_overflow: bool,
    pub competing_conflict: bool,
    pub declared_unrenderable: bool,
}

/// Exact complete consent stamp carried by a delayed Start UI callback.
pub(crate) type EvidenceConsentStamp = (
    u64,
    EvidenceScanMode,
    EvidenceFileScope,
    EvidenceMsiScope,
    EvidenceMsiRegistryScope,
    EvidenceMsiServiceScope,
);
pub(crate) fn mode_stamp_matches(
    current: EvidenceConsentStamp,
    rendered: EvidenceConsentStamp,
) -> bool {
    current == rendered
}

/// Deselecting D1 always removes dependent D2a consent; selecting D1
/// anew never re-enables it implicitly.
pub(crate) fn retained_msi_registry_scope(
    msi_scope: EvidenceMsiScope,
    previous: EvidenceMsiRegistryScope,
) -> EvidenceMsiRegistryScope {
    if msi_scope == EvidenceMsiScope::NotRequested {
        EvidenceMsiRegistryScope::NotRequested
    } else {
        previous
    }
}

/// A dependent SCM mode is never enabled implicitly after MSI is deselected.
pub(crate) fn retained_msi_service_scope(
    msi_scope: EvidenceMsiScope,
    previous: EvidenceMsiServiceScope,
) -> EvidenceMsiServiceScope {
    if msi_scope == EvidenceMsiScope::NotRequested {
        EvidenceMsiServiceScope::NotRequested
    } else {
        previous
    }
}

/// A Store-side validation may remove an unqualified EXE hint, never
/// substitute or add an executable not shown in the consent scope.
fn executable_within_consent(
    consent: Option<(&WindowsText, FileIdentity)>,
    actual: Option<(&WindowsText, FileIdentity)>,
) -> bool {
    actual.is_none() || actual == consent
}
/// C2 may only keep the entire displayed shortcut hint set or remove
/// all of it with an explicit limit marker. No unseen path or stamp.
fn shortcuts_within_consent(
    consent: &[EvidenceShortcutHint],
    consent_limited: bool,
    actual: &[EvidenceShortcutHint],
    actual_limited: bool,
) -> bool {
    (actual == consent && actual_limited == consent_limited)
        || (!consent.is_empty() && actual.is_empty() && actual_limited)
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvidencePhase {
    Consent,
    Preparing,
    Scanning,
    Saving,
    Ready,
    Cancelled,
    Denied,
    Error,
    Invalidated,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingStage {
    Prepare,
    Scan,
    Commit,
}
struct Pending {
    generation: u64,
    stage: PendingStage,
    cancelled: Arc<AtomicBool>,
}

pub(crate) struct EvidenceFailure {
    phase: EvidencePhase,
    detail: String,
}
impl EvidenceFailure {
    pub fn new(phase: EvidencePhase, detail: impl Into<String>) -> Self {
        Self {
            phase,
            detail: detail.into(),
        }
    }
    pub fn storage(error: rustyclear_storage::StorageError, preparing: bool) -> Self {
        use rustyclear_storage::StorageError as E;
        match error {
            E::EvidenceStale => Self::new(
                EvidencePhase::Invalidated,
                "Исходная проверка или точная область изменились; обновите список программ.",
            ),
            E::EvidenceCancelled => Self::new(
                EvidencePhase::Cancelled,
                "Перед сохранением запрос отменён.",
            ),
            other => Self::new(
                if preparing {
                    EvidencePhase::Denied
                } else {
                    EvidencePhase::Error
                },
                other.to_string(),
            ),
        }
    }
}
pub(crate) struct EvidencePrepareJob {
    pub generation: u64,
    pub request: EvidencePrepareRequest,
    pub manual_purpose: Option<ManualSnapshotPurpose>,
    pub cancelled: Arc<AtomicBool>,
}
pub(crate) struct EvidencePrepareCompletion {
    pub generation: u64,
    pub result: Result<EvidenceScanAnchor, EvidenceFailure>,
}
pub(crate) struct EvidenceNativeJob {
    pub generation: u64,
    anchor: EvidenceScanAnchor,
    cancelled: Arc<AtomicBool>,
}
pub(crate) struct EvidenceNativeCompletion {
    generation: u64,
    anchor: EvidenceScanAnchor,
    result: Result<EvidenceScanResult, EvidenceFailure>,
}
pub(crate) struct EvidenceCommitJob {
    pub generation: u64,
    pub anchor: EvidenceScanAnchor,
    pub result: EvidenceScanResult,
    pub cancelled: Arc<AtomicBool>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvidenceCommitDelivery {
    RejectedBeforeCommit,
    StoreReturned,
    OutcomeUnknown,
}
pub(crate) struct EvidenceCommitCompletion {
    pub generation: u64,
    pub delivery: EvidenceCommitDelivery,
    pub result: Result<(EvidenceScanId, EvidenceScanResult, RuleEvaluationState), EvidenceFailure>,
}

fn scan_failure(error: rustyclear_engine::evidence::EvidenceScanError) -> EvidenceFailure {
    use rustyclear_engine::evidence::EvidenceScanError as E;
    let (phase, detail) = match error {
        E::Cancelled => (EvidencePhase::Cancelled, "Сканирование отменено."),
        E::Invalidated => (
            EvidencePhase::Invalidated,
            "Точная регистрация или физический корень изменились. Прежние сведения отброшены; обновите список программ.",
        ),
        E::Expired => (
            EvidencePhase::Invalidated,
            "Исходная проверка устарела. Нужна новая предварительная проверка.",
        ),
        E::Clock => (
            EvidencePhase::Invalidated,
            "Не подтверждена актуальность данных по времени.",
        ),
        E::InvalidScope => (
            EvidencePhase::Invalidated,
            "Не подтверждена точная выбранная область.",
        ),
        E::InvalidNativeEvidence => (
            EvidencePhase::Error,
            "Не подтверждены согласованные нативные сведения.",
        ),
        E::Limit => (
            EvidencePhase::Error,
            "Превышено ограничение объёма сведений.",
        ),
    };
    EvidenceFailure::new(phase, detail)
}

impl EvidenceNativeJob {
    pub fn progress_channel() -> (SyncSender<EvidenceProgress>, Receiver<EvidenceProgress>) {
        mpsc::sync_channel(8)
    }
    pub fn run(self, progress: SyncSender<EvidenceProgress>) -> EvidenceNativeCompletion {
        let result =
            rustyclear_engine::evidence::scan_selected(&self.anchor, &self.cancelled, |event| {
                if self.cancelled.load(Ordering::Acquire) {
                    ControlFlow::Break(())
                } else {
                    // Intermediate updates are advisory; the final actual source
                    // coverage always comes from the immutable completed result.
                    let _ = progress.try_send(event);
                    ControlFlow::Continue(())
                }
            })
            .map_err(scan_failure);
        EvidenceNativeCompletion {
            generation: self.generation,
            anchor: self.anchor,
            result,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvidenceFilter {
    All,
    Files,
    Registry,
}
impl EvidenceFilter {
    pub const ALL: [Self; 3] = [Self::All, Self::Files, Self::Registry];
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::Files => "Файлы",
            Self::Registry => "Реестр",
        }
    }
}

#[derive(Default)]
pub(crate) struct EvidenceFileTotals {
    pub paths: usize,
    pub unique: usize,
    pub identity_unknown: usize,
    pub logical_known: u128,
    pub logical_unknown: usize,
    pub allocated_known: u128,
    pub allocated_unknown: usize,
}
impl EvidenceFileTotals {
    fn from_result(result: &EvidenceScanResult) -> Self {
        let mut totals = Self::default();
        let mut sizes: HashMap<FileIdentity, (Option<u64>, Option<u64>)> = HashMap::new();
        for row in result
            .rows
            .iter()
            .filter(|row| row.kind == EvidenceObjectKind::File)
        {
            totals.paths += 1;
            let ObjectLocation::File {
                identity: Some(id), ..
            } = &row.candidate.object.location
            else {
                totals.identity_unknown += 1;
                continue;
            };
            let snapshot = &row.candidate.object.snapshot;
            sizes
                .entry(*id)
                .and_modify(|(logical, allocated)| {
                    if *logical != snapshot.logical_bytes {
                        *logical = None;
                    }
                    if *allocated != snapshot.allocated_bytes {
                        *allocated = None;
                    }
                })
                .or_insert((snapshot.logical_bytes, snapshot.allocated_bytes));
        }
        totals.unique = sizes.len();
        totals.logical_unknown = totals.identity_unknown;
        totals.allocated_unknown = totals.identity_unknown;
        for (logical, allocated) in sizes.into_values() {
            match logical {
                Some(bytes) => totals.logical_known += u128::from(bytes),
                None => totals.logical_unknown += 1,
            };
            match allocated {
                Some(bytes) => totals.allocated_known += u128::from(bytes),
                None => totals.allocated_unknown += 1,
            };
        }
        totals
    }
}

pub(crate) struct EvidenceSession {
    pub binding: EvidenceBinding,
    pub manual_purpose: Option<ManualSnapshotPurpose>,
    pub scope: EvidenceScopeHint,
    pub phase: EvidencePhase,
    pub coverage: Vec<EvidenceCoverage>,
    pub origin_coverage: Vec<EvidenceOriginCoverage>,
    pub file_origin_coverage: Vec<EvidenceFileOriginCoverage>,
    pub msi_progress: Option<EvidenceMsiCoverage>,
    pub msi_registry_progress: Option<EvidenceMsiRegistryCoverage>,
    pub msi_service_progress: Option<EvidenceMsiServiceCoverage>,
    pub result: Option<EvidenceScanResult>,
    pub rule_evaluation: RuleEvaluationState,
    pub totals: EvidenceFileTotals,
    pub message: Option<String>,
    pub filter: EvidenceFilter,
    pub visible: Vec<usize>,
    pub focused: Option<CandidateId>,
    pub inspected: Option<CandidateId>,
    pub show_coverage: bool,
    pub show_msi: bool,
    pub show_msi_coverage: bool,
    pub msi_focused: Option<usize>,
    pub msi_inspected: Option<usize>,
    pub msi_scroll: UniformListScrollHandle,
    pub msi_horizontal: ScrollHandle,
    pub scroll: UniformListScrollHandle,
    pub horizontal: ScrollHandle,
}
impl EvidenceSession {
    fn new(
        binding: EvidenceBinding,
        scope: EvidenceScopeHint,
        manual_purpose: Option<ManualSnapshotPurpose>,
    ) -> Self {
        Self {
            binding,
            manual_purpose,
            scope,
            phase: EvidencePhase::Consent,
            coverage: Vec::new(),
            origin_coverage: Vec::new(),
            file_origin_coverage: Vec::new(),
            msi_progress: None,
            msi_registry_progress: None,
            msi_service_progress: None,
            result: None,
            rule_evaluation: RuleEvaluationState::NotRequested,
            totals: EvidenceFileTotals::default(),
            message: None,
            filter: EvidenceFilter::All,
            visible: Vec::new(),
            focused: None,
            inspected: None,
            show_coverage: false,
            show_msi: false,
            show_msi_coverage: false,
            msi_focused: None,
            msi_inspected: None,
            msi_scroll: UniformListScrollHandle::default(),
            msi_horizontal: ScrollHandle::new(),
            scroll: UniformListScrollHandle::default(),
            horizontal: ScrollHandle::new(),
        }
    }
    fn clear_result(&mut self) {
        self.coverage.clear();
        self.origin_coverage.clear();
        self.file_origin_coverage.clear();
        self.msi_progress = None;
        self.msi_registry_progress = None;
        self.msi_service_progress = None;
        self.result = None;
        self.rule_evaluation = RuleEvaluationState::NotRequested;
        self.totals = EvidenceFileTotals::default();
        self.visible.clear();
        self.focused = None;
        self.inspected = None;
        self.show_coverage = false;
        self.show_msi = false;
        self.show_msi_coverage = false;
        self.msi_focused = None;
        self.msi_inspected = None;
        self.msi_scroll = UniformListScrollHandle::default();
        self.msi_horizontal = ScrollHandle::new();
        self.scroll = UniformListScrollHandle::default();
        self.horizontal = ScrollHandle::new();
    }
    fn apply_filter(&mut self) {
        self.visible = self.result.as_ref().map_or_else(Vec::new, |result| {
            result
                .rows
                .iter()
                .enumerate()
                .filter(|(_, row)| match self.filter {
                    EvidenceFilter::All => true,
                    EvidenceFilter::Files => {
                        matches!(row.candidate.object.location, ObjectLocation::File { .. })
                    }
                    EvidenceFilter::Registry => matches!(
                        row.candidate.object.location,
                        ObjectLocation::RegistryKey { .. } | ObjectLocation::RegistryValue { .. }
                    ),
                })
                .map(|(index, _)| index)
                .collect()
        });
        if self
            .focused
            .is_some_and(|id| self.visible_position(id).is_none())
        {
            self.focused = None;
        }
        if self
            .inspected
            .is_some_and(|id| self.visible_position(id).is_none())
        {
            self.inspected = None;
        }
        self.scroll = UniformListScrollHandle::default();
    }
    pub fn row(&self, visible_index: usize) -> Option<&rustyclear_domain::EvidenceGraphRow> {
        if self.phase != EvidencePhase::Ready {
            return None;
        }
        self.result
            .as_ref()?
            .rows
            .get(*self.visible.get(visible_index)?)
    }
    pub fn visible_position(&self, id: CandidateId) -> Option<usize> {
        self.visible.iter().position(|&index| {
            self.result
                .as_ref()
                .and_then(|result| result.rows.get(index))
                .is_some_and(|row| row.candidate.id == id)
        })
    }
    pub fn inspected_row(&self) -> Option<&rustyclear_domain::EvidenceGraphRow> {
        let index = self.visible_position(self.inspected?)?;
        self.row(index)
    }
    fn set_filter(&mut self, filter: EvidenceFilter) {
        self.filter = filter;
        self.apply_filter();
    }
    pub fn msi_component(&self, index: usize) -> Option<&EvidenceMsiComponent> {
        self.result.as_ref()?.msi.as_ref()?.components.get(index)
    }
    pub fn inspected_msi(&self) -> Option<&EvidenceMsiComponent> {
        self.msi_component(self.msi_inspected?)
    }
    fn set_progress(&mut self, event: EvidenceProgress) {
        match event {
            EvidenceProgress::Group(event) => {
                if let Some(previous) = self
                    .coverage
                    .iter_mut()
                    .find(|row| row.source == event.source)
                {
                    *previous = event;
                } else {
                    self.coverage.push(event);
                }
            }
            EvidenceProgress::MsiService(event) => {
                if self.scope.msi_service_scope == EvidenceMsiServiceScope::SelectedMachineServices
                {
                    self.msi_service_progress = Some(event);
                }
            }
            EvidenceProgress::MsiRegistry(event) => {
                if self.scope.msi_registry_scope
                    == EvidenceMsiRegistryScope::SelectedSharedKeyContexts
                {
                    self.msi_registry_progress = Some(event);
                }
            }
            EvidenceProgress::Msi(event) => {
                if self.scope.msi_scope == EvidenceMsiScope::SelectedProductComponents {
                    self.msi_progress = Some(event);
                }
            }
            EvidenceProgress::FileOrigin(event) => {
                if !self.scope.file_scope.origins().contains(&event.origin) {
                    return;
                }
                if let Some(previous) = self
                    .file_origin_coverage
                    .iter_mut()
                    .find(|row| row.origin == event.origin)
                {
                    *previous = event;
                } else {
                    self.file_origin_coverage.push(event);
                }
            }
            EvidenceProgress::Origin(event) => {
                if !self.scope.mode.origins().contains(&event.origin) {
                    return;
                }
                if let Some(previous) = self
                    .origin_coverage
                    .iter_mut()
                    .find(|row| row.origin == event.origin)
                {
                    *previous = event;
                } else {
                    self.origin_coverage.push(event);
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct EvidenceState {
    pub active: Option<EvidenceSession>,
    generation: u64,
    pending: Option<Pending>,
}
impl EvidenceState {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn actively_scanning(&self, generation: u64) -> bool {
        self.pending_matches(generation, PendingStage::Scan) && self.current_pending(generation)
    }
    pub fn enter(
        &mut self,
        binding: EvidenceBinding,
        scope: EvidenceScopeHint,
        manual_purpose: Option<ManualSnapshotPurpose>,
    ) {
        self.leave();
        self.active = Some(EvidenceSession::new(binding, scope, manual_purpose));
    }
    pub fn leave(&mut self) {
        if let Some(pending) = &self.pending {
            pending.cancelled.store(true, Ordering::Release);
        }
        self.generation = self.generation.wrapping_add(1);
        self.active = None;
    }
    pub fn invalidate(&mut self) -> bool {
        let Some(session) = &mut self.active else {
            return false;
        };
        if session.phase == EvidencePhase::Invalidated {
            return false;
        }
        if let Some(pending) = &self.pending {
            pending.cancelled.store(true, Ordering::Release);
        }
        self.generation = self.generation.wrapping_add(1);
        session.clear_result();
        session.phase = EvidencePhase::Invalidated;
        session.message=Some("Исходная проверка устарела или изменился выбранный объект. Выполните новую предварительную проверку.".to_owned());
        true
    }
    pub fn cancel(&mut self, generation: u64) -> bool {
        if self.generation != generation {
            return false;
        }
        let Some(session) = &mut self.active else {
            return false;
        };
        // A started local SQLite transaction is not promised to be revoked.
        if !matches!(
            session.phase,
            EvidencePhase::Preparing | EvidencePhase::Scanning
        ) {
            return false;
        }
        if let Some(pending) = &self.pending {
            pending.cancelled.store(true, Ordering::Release);
        }
        self.generation = self.generation.wrapping_add(1);
        session.clear_result();
        session.phase = EvidencePhase::Cancelled;
        session.message =
            Some("Результат отменённой проверки не будет принят или сохранён.".to_owned());
        true
    }
    pub fn select_mode(&mut self, generation: u64, scope: EvidenceScopeHint) -> bool {
        if self.generation != generation || self.busy() {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if session.phase != EvidencePhase::Consent || session.manual_purpose.is_some() {
            return false;
        }
        if session.scope != scope {
            self.generation = self.generation.wrapping_add(1);
            session.scope = scope;
            session.clear_result();
            session.message = None;
        }
        true
    }
    pub fn reset(&mut self, generation: u64, scope: EvidenceScopeHint) -> bool {
        if self.generation != generation || self.busy() {
            return false;
        }
        let Some(session) = &mut self.active else {
            return false;
        };
        if session.phase == EvidencePhase::Invalidated || session.manual_purpose.is_some() {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        session.clear_result();
        session.scope = scope;
        session.phase = EvidencePhase::Consent;
        session.message = None;
        true
    }
    pub fn begin(
        &mut self,
        generation: u64,
        request: EvidencePrepareRequest,
    ) -> Option<EvidencePrepareJob> {
        if self.busy() || self.generation != generation {
            return None;
        }
        let session = self.active.as_mut()?;
        if session.phase != EvidencePhase::Consent
            || session.manual_purpose.is_some()
                && (request.mode != EvidenceScanMode::Quick
                    || request.file_scope != EvidenceFileScope::InstallTreeOnly
                    || request.msi_scope != EvidenceMsiScope::NotRequested
                    || request.msi_registry_scope != EvidenceMsiRegistryScope::NotRequested
                    || request.msi_service_scope != EvidenceMsiServiceScope::NotRequested)
            || !mode_stamp_matches(
                (
                    self.generation,
                    session.scope.mode,
                    session.scope.file_scope,
                    session.scope.msi_scope,
                    session.scope.msi_registry_scope,
                    session.scope.msi_service_scope,
                ),
                (
                    generation,
                    request.mode,
                    request.file_scope,
                    request.msi_scope,
                    request.msi_registry_scope,
                    request.msi_service_scope,
                ),
            )
        {
            return None;
        }
        self.generation = self.generation.wrapping_add(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            generation: self.generation,
            stage: PendingStage::Prepare,
            cancelled: cancelled.clone(),
        });
        session.phase = EvidencePhase::Preparing;
        session.message = None;
        Some(EvidencePrepareJob {
            generation: self.generation,
            request,
            manual_purpose: session.manual_purpose,
            cancelled,
        })
    }
    fn pending_matches(&self, generation: u64, stage: PendingStage) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| pending.generation == generation && pending.stage == stage)
    }
    fn current_pending(&self, generation: u64) -> bool {
        self.active.is_some()
            && self.generation == generation
            && self
                .pending
                .as_ref()
                .is_some_and(|p| !p.cancelled.load(Ordering::Acquire))
    }
    pub fn accept_prepare(
        &mut self,
        completion: EvidencePrepareCompletion,
    ) -> Option<EvidenceNativeJob> {
        if !self.pending_matches(completion.generation, PendingStage::Prepare) {
            return None;
        }
        if !self.current_pending(completion.generation) {
            self.pending = None;
            return None;
        }
        let session = self.active.as_mut()?;
        let anchor = match completion.result {
            Ok(anchor)
                if anchor.manual_snapshot_purpose() == session.manual_purpose
                    && anchor.scope().application.id == session.binding.target.application_id
                    && anchor.scope().application.scope == session.binding.target.scope
                    && (session.manual_purpose.is_none()
                        || anchor.scope().application.identity
                            == session.binding.target.identity)
                    && anchor.scope().mode == session.scope.mode
                    && anchor.scope().file_scope == session.scope.file_scope
                    && anchor.scope().msi_scope == session.scope.msi_scope
                    && anchor.scope().msi_registry_scope == session.scope.msi_registry_scope
                    && anchor.scope().msi_service_scope == session.scope.msi_service_scope
                    && anchor
                        .scope()
                        .msi_binding
                        .as_ref()
                        .map(|binding| &binding.selected)
                        == session.scope.msi_selected.as_ref()
                    && shortcuts_within_consent(
                        &session.scope.shortcut_hints,
                        session.scope.shortcut_hints_limited,
                        &anchor.scope().shortcut_hints,
                        anchor.scope().shortcut_hints_limited,
                    )
                    && executable_within_consent(
                        session
                            .scope
                            .executable_hint
                            .as_ref()
                            .map(|(path, id)| (path, *id)),
                        anchor
                            .scope()
                            .executable_hint
                            .as_ref()
                            .map(|hint| (&hint.path, hint.identity)),
                    )
                    && anchor.scope().application.install_location
                        == session.scope.declared_path
                    && anchor
                        .competing_roots()
                        .iter()
                        .map(|root| (root.application_id, &root.path))
                        .eq(session
                            .scope
                            .exact_competing_roots
                            .iter()
                            .map(|(id, path)| (*id, path)))
                    && anchor
                        .scope()
                        .registrations
                        .contains(&session.binding.target.identity) =>
            {
                anchor
            }
            Ok(_) => {
                self.pending = None;
                session.phase = EvidencePhase::Invalidated;
                session.message = Some(
                    "Область сохранённой проверки не совпала с выбранным приложением.".to_owned(),
                );
                return None;
            }
            Err(error) => {
                self.pending = None;
                session.phase = error.phase;
                session.message = Some(error.detail);
                return None;
            }
        };
        if session.scope.executable_hint.is_some() && anchor.scope().executable_hint.is_none() {
            session.message=Some("Заявленный EXE не прошёл проверку допустимости якоря. App Paths не будет читаться; остаётся ограниченная базовая проверка.".to_owned());
        }
        if !session.scope.shortcut_hints.is_empty() && anchor.scope().shortcut_hints.is_empty() {
            session.message=Some("Полный показанный набор якорей ярлыков не подтверждён. Ни один ярлык не будет прочитан; остальные согласованные источники проверяются отдельно.".to_owned());
        }
        let pending = self.pending.as_mut()?;
        pending.stage = PendingStage::Scan;
        session.phase = EvidencePhase::Scanning;
        Some(EvidenceNativeJob {
            generation: completion.generation,
            anchor,
            cancelled: pending.cancelled.clone(),
        })
    }
    pub fn poll_progress(&mut self, generation: u64, receive: &Receiver<EvidenceProgress>) -> bool {
        if !self.pending_matches(generation, PendingStage::Scan)
            || !self.current_pending(generation)
        {
            return false;
        }
        let Some(session) = &mut self.active else {
            return false;
        };
        let mut changed = false;
        for _ in 0..8 {
            match receive.try_recv() {
                Ok(event) => {
                    session.set_progress(event);
                    changed = true;
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        changed
    }
    pub fn accept_scan(
        &mut self,
        completion: EvidenceNativeCompletion,
    ) -> Option<EvidenceCommitJob> {
        if !self.pending_matches(completion.generation, PendingStage::Scan) {
            return None;
        }
        if !self.current_pending(completion.generation) {
            self.pending = None;
            return None;
        }
        let session = self.active.as_mut()?;
        let result = match completion.result {
            Ok(result)
                if result.id == completion.anchor.id()
                    && completion.anchor.manual_snapshot_purpose() == session.manual_purpose
                    && result.mode == session.scope.mode
                    && result.file_scope == session.scope.file_scope
                    && result.msi_scope == session.scope.msi_scope
                    && result.msi_registry_scope == session.scope.msi_registry_scope
                    && result.msi_service_scope == session.scope.msi_service_scope
                    && result.application_id == session.binding.target.application_id
                    && result.rows.len() <= MAX_EVIDENCE_OBJECTS
                    && !result.coverage.iter().any(|row| {
                        matches!(
                            row.status,
                            rustyclear_domain::EvidenceCoverageStatus::Cancelled
                        )
                    }) =>
            {
                result
            }
            Ok(_) => {
                self.pending = None;
                session.clear_result();
                session.phase = EvidencePhase::Error;
                session.message = Some(
                    "Сканирование не дало согласованного результата для выбранной записи."
                        .to_owned(),
                );
                return None;
            }
            Err(error) => {
                self.pending = None;
                session.clear_result();
                session.phase = error.phase;
                session.message = Some(error.detail);
                return None;
            }
        };
        let pending = self.pending.as_mut()?;
        pending.stage = PendingStage::Commit;
        session.coverage = result.coverage.clone();
        session.origin_coverage = result.origin_coverage.clone();
        session.file_origin_coverage = result.file_origin_coverage.clone();
        session.msi_progress = result.msi.as_ref().map(|report| report.coverage);
        session.msi_registry_progress = result.msi_registry.as_ref().map(|report| report.coverage);
        session.msi_service_progress = result.msi_services.as_ref().map(|report| report.coverage);
        session.phase = EvidencePhase::Saving;
        Some(EvidenceCommitJob {
            generation: completion.generation,
            anchor: completion.anchor,
            result,
            cancelled: pending.cancelled.clone(),
        })
    }
    pub fn accept_commit(&mut self, completion: EvidenceCommitCompletion) -> bool {
        if !self.pending_matches(completion.generation, PendingStage::Commit) {
            return false;
        }
        let current = self.current_pending(completion.generation);
        self.pending = None;
        if !current {
            return true;
        }
        let Some(session) = self.active.as_mut() else {
            return true;
        };
        match completion.result {
            Ok((id, result, evaluation))
                if id == result.id
                    && result.mode == session.scope.mode
                    && result.file_scope == session.scope.file_scope
                    && result.msi_scope == session.scope.msi_scope
                    && result.msi_registry_scope == session.scope.msi_registry_scope
                    && result.msi_service_scope == session.scope.msi_service_scope
                    && result.application_id == session.binding.target.application_id =>
            {
                session.coverage = result.coverage.clone();
                session.origin_coverage = result.origin_coverage.clone();
                session.file_origin_coverage = result.file_origin_coverage.clone();
                session.msi_progress = result.msi.as_ref().map(|report| report.coverage);
                session.msi_registry_progress =
                    result.msi_registry.as_ref().map(|report| report.coverage);
                session.msi_service_progress =
                    result.msi_services.as_ref().map(|report| report.coverage);
                session.phase = EvidencePhase::Ready;
                session.totals = EvidenceFileTotals::from_result(&result);
                session.result = Some(result);
                session.rule_evaluation = evaluation;
                session.filter = EvidenceFilter::All;
                session.apply_filter();
            }
            result => {
                session.clear_result();
                let failure = result.err().unwrap_or_else(|| {
                    EvidenceFailure::new(
                        EvidencePhase::Error,
                        "Не подтверждено сохранение точного результата.",
                    )
                });
                session.phase = failure.phase;
                session.message = Some(failure.detail);
            }
        }
        true
    }
    pub fn toggle_msi(&mut self, generation: u64) -> bool {
        if self.generation != generation {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if session.phase != EvidencePhase::Ready
            || session
                .result
                .as_ref()
                .and_then(|result| result.msi.as_ref())
                .is_none()
        {
            return false;
        }
        session.show_msi = !session.show_msi;
        session.show_msi_coverage = false;
        session.show_coverage = false;
        session.msi_inspected = None;
        true
    }
    pub fn toggle_msi_coverage(&mut self, generation: u64) -> bool {
        if self.generation != generation {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if !session.show_msi
            || session.phase != EvidencePhase::Ready
            || session
                .result
                .as_ref()
                .and_then(|result| result.msi.as_ref())
                .is_none()
        {
            return false;
        }
        session.show_msi_coverage = !session.show_msi_coverage;
        session.msi_inspected = None;
        true
    }
    pub fn close_msi_inspector(&mut self, generation: u64) -> bool {
        if self.generation != generation {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        session.show_msi && !session.show_msi_coverage && session.msi_inspected.take().is_some()
    }
    pub fn inspect_msi(&mut self, generation: u64, index: usize, component_code: &str) -> bool {
        if self.generation != generation {
            return false;
        }
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        if !session.show_msi
            || session.show_msi_coverage
            || session.phase != EvidencePhase::Ready
            || session
                .msi_component(index)
                .is_none_or(|component| component.component_code.to_string() != component_code)
        {
            return false;
        }
        session.msi_focused = Some(index);
        session.msi_inspected = Some(index);
        true
    }
    pub fn step_msi(&mut self, down: bool) -> Option<usize> {
        let session = self.active.as_mut()?;
        if !session.show_msi || session.show_msi_coverage || session.phase != EvidencePhase::Ready {
            return None;
        }
        let count = session.result.as_ref()?.msi.as_ref()?.components.len();
        if count == 0 {
            return None;
        }
        let index = match session.msi_focused {
            Some(index) if down => (index + 1).min(count - 1),
            Some(index) => index.saturating_sub(1),
            None if down => 0,
            None => count - 1,
        };
        session.msi_focused = Some(index);
        Some(index)
    }
    pub fn inspect_focused_msi(&mut self) -> bool {
        let Some(session) = self.active.as_mut() else {
            return false;
        };
        let Some(index) = session.msi_focused else {
            return false;
        };
        if !session.show_msi
            || session.show_msi_coverage
            || session.phase != EvidencePhase::Ready
            || session.msi_component(index).is_none()
        {
            return false;
        }
        session.msi_inspected = Some(index);
        true
    }
    pub fn filter(&mut self, generation: u64, filter: EvidenceFilter) -> bool {
        if self.generation != generation {
            return false;
        }
        let Some(session) = &mut self.active else {
            return false;
        };
        if session.phase != EvidencePhase::Ready || session.show_coverage || session.show_msi {
            return false;
        }
        session.set_filter(filter);
        true
    }
    pub fn inspect(&mut self, generation: u64, index: usize, id: CandidateId) -> bool {
        if self.generation != generation {
            return false;
        }
        let Some(session) = &mut self.active else {
            return false;
        };
        if session.phase != EvidencePhase::Ready
            || session.show_coverage
            || session.show_msi
            || session.row(index).is_none_or(|row| row.candidate.id != id)
        {
            return false;
        }
        session.focused = Some(id);
        session.inspected = Some(id);
        true
    }
    pub fn step(&mut self, down: bool) -> Option<usize> {
        let session = self.active.as_mut()?;
        if session.phase != EvidencePhase::Ready
            || session.show_coverage
            || session.show_msi
            || session.visible.is_empty()
        {
            return None;
        }
        let index = match session.focused.and_then(|id| session.visible_position(id)) {
            Some(index) if down => (index + 1).min(session.visible.len() - 1),
            Some(index) => index.saturating_sub(1),
            None if down => 0,
            None => session.visible.len() - 1,
        };
        session.focused = Some(session.row(index)?.candidate.id);
        Some(index)
    }
    pub fn inspect_focused(&mut self) -> bool {
        let Some(session) = &mut self.active else {
            return false;
        };
        let Some(id) = session.focused else {
            return false;
        };
        if session.phase != EvidencePhase::Ready
            || session.show_coverage
            || session.show_msi
            || session.visible_position(id).is_none()
        {
            return false;
        }
        session.inspected = Some(id);
        true
    }
    pub fn close_inspector(&mut self) -> bool {
        self.active.as_mut().is_some_and(|session| {
            !session.show_msi && !session.show_coverage && session.inspected.take().is_some()
        })
    }
}
impl Drop for EvidenceState {
    fn drop(&mut self) {
        self.leave();
    }
}

pub(crate) fn safe_display(value: &str) -> String {
    let mut output: String=value.chars().take(2048).map(|character| {
        if character.is_control() || matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{206f}') { '\u{fffd}' } else {character}
    }).collect();
    if value.chars().nth(2048).is_some() {
        output.push('…');
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_mode_or_generation_does_not_confirm_a_new_scope() {
        use EvidenceFileScope::{ExpandedVerifiedFiles, InstallTreeOnly};
        use EvidenceMsiScope::{NotRequested, SelectedProductComponents};
        use EvidenceScanMode::{ExpandedRegistry, Quick};
        let off = EvidenceMsiRegistryScope::NotRequested;
        let on = EvidenceMsiRegistryScope::SelectedSharedKeyContexts;
        let service_off = EvidenceMsiServiceScope::NotRequested;
        let service_on = EvidenceMsiServiceScope::SelectedMachineServices;
        let stamp = (4, Quick, InstallTreeOnly, NotRequested, off, service_off);
        assert!(mode_stamp_matches(stamp, stamp));
        assert!(!mode_stamp_matches(
            stamp,
            (5, Quick, InstallTreeOnly, NotRequested, off, service_off)
        ));
        assert!(!mode_stamp_matches(
            stamp,
            (
                4,
                ExpandedRegistry,
                InstallTreeOnly,
                NotRequested,
                off,
                service_off
            )
        ));
        assert!(!mode_stamp_matches(
            stamp,
            (
                4,
                Quick,
                ExpandedVerifiedFiles,
                NotRequested,
                off,
                service_off
            )
        ));
        assert!(!mode_stamp_matches(
            stamp,
            (
                4,
                Quick,
                InstallTreeOnly,
                SelectedProductComponents,
                off,
                service_off
            )
        ));
        let cleared = retained_msi_registry_scope(NotRequested, on);
        assert_eq!(cleared, off);
        assert_eq!(
            retained_msi_registry_scope(SelectedProductComponents, cleared),
            off
        );
        assert_eq!(
            retained_msi_registry_scope(SelectedProductComponents, on),
            on
        );
        let service_cleared = retained_msi_service_scope(NotRequested, service_on);
        assert_eq!(service_cleared, service_off);
        assert_eq!(
            retained_msi_service_scope(SelectedProductComponents, service_cleared),
            service_off
        );
        let selected = (
            5,
            Quick,
            InstallTreeOnly,
            SelectedProductComponents,
            off,
            service_off,
        );
        assert!(!mode_stamp_matches(
            selected,
            (
                5,
                Quick,
                InstallTreeOnly,
                SelectedProductComponents,
                on,
                service_off
            )
        ));
        assert!(!mode_stamp_matches(
            selected,
            (
                5,
                Quick,
                InstallTreeOnly,
                SelectedProductComponents,
                off,
                service_on
            )
        ));
    }

    #[test]
    fn store_can_only_narrow_executable_consent() {
        let path = WindowsText::new("C:/Program/example.exe".encode_utf16().collect()).unwrap();
        let other = WindowsText::new("C:/Program/other.exe".encode_utf16().collect()).unwrap();
        let id = FileIdentity {
            volume_serial: 1,
            file_id: [1; 16],
        };
        let changed = FileIdentity {
            volume_serial: 1,
            file_id: [2; 16],
        };
        assert!(executable_within_consent(Some((&path, id)), None));
        assert!(executable_within_consent(
            Some((&path, id)),
            Some((&path, id))
        ));
        assert!(!executable_within_consent(None, Some((&path, id))));
        assert!(!executable_within_consent(
            Some((&path, id)),
            Some((&other, id))
        ));
        assert!(!executable_within_consent(
            Some((&path, id)),
            Some((&path, changed))
        ));
    }

    #[test]
    fn shortcut_consent_is_exact_or_explicitly_narrowed_as_a_whole() {
        let hint = EvidenceShortcutHint {
            source: rustyclear_domain::EvidenceShortcutSource::DesktopCommon,
            path: WindowsText::new(r"C:\Synthetic\Example.lnk".encode_utf16().collect()).unwrap(),
            identity: FileIdentity {
                volume_serial: 8,
                file_id: [3; 16],
            },
            logical_bytes: 100,
            last_write: 116_444_736_000_000_000,
        };
        let mut changed = hint.clone();
        changed.last_write += 1;
        assert!(shortcuts_within_consent(
            std::slice::from_ref(&hint),
            false,
            std::slice::from_ref(&hint),
            false
        ));
        assert!(shortcuts_within_consent(
            std::slice::from_ref(&hint),
            false,
            &[],
            true
        ));
        assert!(!shortcuts_within_consent(
            std::slice::from_ref(&hint),
            false,
            &[],
            false
        ));
        assert!(!shortcuts_within_consent(
            std::slice::from_ref(&hint),
            false,
            std::slice::from_ref(&changed),
            false
        ));
        assert!(!shortcuts_within_consent(
            &[],
            false,
            std::slice::from_ref(&hint),
            false
        ));
    }

    #[test]
    fn stale_prepare_completion_drains_without_starting_native_worker() {
        let mut state = EvidenceState::default();
        let cancelled = Arc::new(AtomicBool::new(false));
        state.pending = Some(Pending {
            generation: state.generation,
            stage: PendingStage::Prepare,
            cancelled: cancelled.clone(),
        });
        let previous = state.generation;
        state.leave();
        assert!(cancelled.load(Ordering::Acquire));
        assert!(state.busy());
        assert!(
            state
                .accept_prepare(EvidencePrepareCompletion {
                    generation: previous,
                    result: Err(EvidenceFailure::new(EvidencePhase::Error, "old"))
                })
                .is_none()
        );
        assert!(!state.busy());
        assert!(state.active.is_none());
    }
}
