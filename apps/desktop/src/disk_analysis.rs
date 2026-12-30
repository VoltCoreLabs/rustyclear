//! Historical analysis of one explicitly selected current-own saved graph.
//! No live disk/registry read, storage write, deletion or free-space claim.
use crate::snapshots::{SnapshotApp, SnapshotAppKey};
use gpui::{ScrollHandle, UniformListScrollHandle};
use rustyclear_domain::{DiskAnalysis, DiskMetric, DiskObservation, EvidenceScanId};
use rustyclear_storage::{
    DiskAnalysisReport, DiskAnalysisRequest, SnapshotChoice, SnapshotHistoryCursor,
    SnapshotHistoryPage, SnapshotHistoryRequest, StorageError, Store,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskViewMode {
    Files,
    Branches,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskSort {
    Allocated,
    Logical,
}
impl DiskSort {
    pub fn label(self) -> &'static str {
        match self {
            Self::Allocated => "Известно выделено",
            Self::Logical => "Известно логически",
        }
    }
}
#[derive(Clone)]
struct Trail {
    current: Option<SnapshotHistoryCursor>,
    back: VecDeque<Option<SnapshotHistoryCursor>>,
    number: u64,
}
impl Default for Trail {
    fn default() -> Self {
        Self {
            current: None,
            back: VecDeque::new(),
            number: 1,
        }
    }
}
enum Request {
    History(Trail),
    Analyze(DiskAnalysisRequest),
}
struct HistoryResponse {
    page: SnapshotHistoryPage,
    trail: Trail,
    restarted: bool,
}
enum Response {
    History(Box<HistoryResponse>),
    Analyze(Box<DiskAnalysisReport>),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    Owner,
    Scope,
    Changed,
    Incompatible,
    Cancelled,
    Limit,
    Unavailable,
}
impl Failure {
    fn from_storage(error: StorageError) -> Self {
        match error {
            StorageError::SnapshotOwnerUnavailable => Self::Owner,
            StorageError::SnapshotScopeUnavailable => Self::Scope,
            StorageError::SnapshotChanged => Self::Changed,
            StorageError::SnapshotIncompatible(_) => Self::Incompatible,
            StorageError::SnapshotCancelled => Self::Cancelled,
            StorageError::SnapshotLimit => Self::Limit,
            _ => Self::Unavailable,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Owner => "Текущий пользователь не подтверждён; сохранённые сведения скрыты.",
            Self::Scope => "Точная область выбранного приложения не подтверждена.",
            Self::Changed => "Сохранённые сведения изменились; обновите список наблюдений.",
            Self::Incompatible => {
                "В наблюдении отсутствует обязательная точная информация для анализа."
            }
            Self::Cancelled => "Локальный запрос отменён.",
            Self::Limit => "Достигнут предел локальной проверки; результат не получен.",
            Self::Unavailable => "Локальные данные наблюдения недоступны.",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiskStamp {
    generation: u64,
    app: SnapshotAppKey,
}
pub(crate) struct DiskJob {
    pub stamp: DiskStamp,
    request: Request,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct DiskCompletion {
    stamp: DiskStamp,
    result: Result<Response, Failure>,
}
impl DiskCompletion {
    pub fn failed(stamp: DiskStamp) -> Self {
        Self {
            stamp,
            result: Err(Failure::Unavailable),
        }
    }
}
impl DiskJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> DiskCompletion {
        let result = opened.map_err(|_| Failure::Unavailable).and_then(|store| {
            if self.cancel.load(Ordering::Acquire) {
                return Err(Failure::Cancelled);
            }
            match self.request {
                Request::History(trail) => {
                    let page = store.snapshot_history(
                        &SnapshotHistoryRequest {
                            application_id: self.stamp.app.id,
                            cursor: trail.current.clone(),
                        },
                        &self.cancel,
                    );
                    let (page, trail, restarted) = match page {
                        Ok(page) => (page, trail, false),
                        Err(StorageError::SnapshotChanged) if trail.current.is_some() => {
                            if self.cancel.load(Ordering::Acquire) {
                                return Err(Failure::Cancelled);
                            }
                            (
                                store
                                    .snapshot_history(
                                        &SnapshotHistoryRequest {
                                            application_id: self.stamp.app.id,
                                            cursor: None,
                                        },
                                        &self.cancel,
                                    )
                                    .map_err(Failure::from_storage)?,
                                Trail::default(),
                                true,
                            )
                        }
                        Err(error) => return Err(Failure::from_storage(error)),
                    };
                    if page.application_id != self.stamp.app.id
                        || usize::from(page.examined) > 100
                        || page.entries.len() > usize::from(page.examined)
                        || page
                            .entries
                            .iter()
                            .any(|entry| entry.application_id != self.stamp.app.id)
                        || page.next.is_some() && page.examined == 0
                    {
                        return Err(Failure::Changed);
                    }
                    Ok(Response::History(Box::new(HistoryResponse {
                        page,
                        trail,
                        restarted,
                    })))
                }
                Request::Analyze(request) => {
                    if request.application_id != self.stamp.app.id
                        || request.choice.application_id != self.stamp.app.id
                    {
                        return Err(Failure::Changed);
                    }
                    let report = store
                        .analyze_saved_disk(&request, &self.cancel)
                        .map_err(Failure::from_storage)?;
                    if report.choice != request.choice || report.validate().is_err() {
                        return Err(Failure::Changed);
                    }
                    Ok(Response::Analyze(Box::new(report)))
                }
            }
        });
        DiskCompletion {
            stamp: self.stamp,
            result,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    History,
    Analyze,
}
struct Pending {
    stamp: DiskStamp,
    stage: Stage,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct DiskState {
    pub active: bool,
    pub target: Option<SnapshotApp>,
    generation: u64,
    pub page: Option<SnapshotHistoryPage>,
    trail: Trail,
    pub choice: Option<SnapshotChoice>,
    pub report: Option<Box<DiskAnalysisReport>>,
    pub mode: DiskViewMode,
    pub sort: DiskSort,
    pub visible: Vec<usize>,
    pub focused: Option<usize>,
    pub inspected: Option<usize>,
    pub error: Option<&'static str>,
    pub notice: Option<&'static str>,
    pub choice_scroll: UniformListScrollHandle,
    pub choice_horizontal: ScrollHandle,
    pub row_scroll: UniformListScrollHandle,
    pub row_horizontal: ScrollHandle,
    pending: Option<Pending>,
}
impl Default for DiskState {
    fn default() -> Self {
        Self {
            active: false,
            target: None,
            generation: 0,
            page: None,
            trail: Trail::default(),
            choice: None,
            report: None,
            mode: DiskViewMode::Files,
            sort: DiskSort::Allocated,
            visible: Vec::new(),
            focused: None,
            inspected: None,
            error: None,
            notice: None,
            choice_scroll: UniformListScrollHandle::default(),
            choice_horizontal: ScrollHandle::new(),
            row_scroll: UniformListScrollHandle::default(),
            row_horizontal: ScrollHandle::new(),
            pending: None,
        }
    }
}
fn metric(metric: DiskMetric) -> Option<u128> {
    (metric.known_ids > 0).then_some(metric.known_bytes)
}
impl DiskState {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn cancel_requested(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|job| job.cancel.load(Ordering::Acquire))
    }
    pub fn pending_label(&self) -> Option<&'static str> {
        if self.cancel_requested() {
            return Some("Отмена запрошена; ждём завершения локального чтения.");
        }
        Some(match self.pending.as_ref()?.stage {
            Stage::History => "Читаем ограниченную страницу сохранённых наблюдений.",
            Stage::Analyze => {
                "Анализируем только выбранное сохранённое наблюдение. Другие локальные запросы могут ждать."
            }
        })
    }
    fn bump(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }
    fn current(&self, generation: u64) -> bool {
        self.active && self.generation == generation && self.target.is_some() && !self.busy()
    }
    fn issue(&mut self, request: Request, stage: Stage) -> Option<DiskJob> {
        self.bump();
        let stamp = DiskStamp {
            generation: self.generation,
            app: self.target.as_ref()?.key,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            stamp,
            stage,
            cancel: cancel.clone(),
        });
        Some(DiskJob {
            stamp,
            request,
            cancel,
        })
    }
    fn clear_report(&mut self) {
        self.report = None;
        self.mode = DiskViewMode::Files;
        self.sort = DiskSort::Allocated;
        self.visible.clear();
        self.focused = None;
        self.inspected = None;
        self.row_scroll = UniformListScrollHandle::default();
        self.row_horizontal = ScrollHandle::new();
    }
    fn clear_choices(&mut self) {
        self.page = None;
        self.choice = None;
        self.trail = Trail::default();
        self.choice_scroll = UniformListScrollHandle::default();
        self.choice_horizontal = ScrollHandle::new();
        self.clear_report();
    }
    pub fn leave(&mut self) {
        if let Some(job) = &self.pending {
            job.cancel.store(true, Ordering::Release);
        }
        self.bump();
        self.active = false;
        self.target = None;
        self.clear_choices();
        self.error = None;
        self.notice = None;
    }
    pub fn enter(&mut self, target: Option<SnapshotApp>) -> Option<DiskJob> {
        self.active = true;
        self.target = target;
        self.refresh(self.generation)
    }
    pub fn invalidate(&mut self) {
        if let Some(job) = &self.pending {
            job.cancel.store(true, Ordering::Release);
        }
        self.bump();
        self.target = None;
        self.clear_choices();
        self.error = Some("Выбранная запись или её область больше не подтверждены.");
        self.notice = None;
    }
    pub fn refresh(&mut self, generation: u64) -> Option<DiskJob> {
        if !self.current(generation) {
            return None;
        }
        self.clear_choices();
        self.error = None;
        self.notice = None;
        self.issue(Request::History(Trail::default()), Stage::History)
    }
    pub fn can_next(&self) -> bool {
        self.page.as_ref().is_some_and(|page| page.next.is_some())
    }
    pub fn can_prev(&self) -> bool {
        !self.trail.back.is_empty()
    }
    pub fn number(&self) -> u64 {
        self.trail.number
    }
    pub fn move_page(&mut self, generation: u64, next: bool) -> Option<DiskJob> {
        if !self.current(generation) || self.report.is_some() {
            return None;
        }
        let mut trail = self.trail.clone();
        if next {
            let cursor = self.page.as_ref()?.next.as_ref()?.clone();
            if trail.back.len() >= 128 {
                trail.back.pop_front();
            }
            trail.back.push_back(trail.current.take());
            trail.current = Some(cursor);
            trail.number = trail.number.saturating_add(1);
        } else {
            trail.current = trail.back.pop_back()?;
            trail.number = trail.number.saturating_sub(1);
        }
        self.choice = None;
        self.error = None;
        self.notice = None;
        self.issue(Request::History(trail), Stage::History)
    }
    pub fn select(&mut self, generation: u64, id: EvidenceScanId) -> bool {
        if !self.current(generation) || self.report.is_some() {
            return false;
        }
        let Some(choice) = self
            .page
            .as_ref()
            .and_then(|page| page.entries.iter().find(|row| row.id == id))
            .copied()
        else {
            return false;
        };
        self.choice = Some(choice);
        self.bump();
        self.error = None;
        self.notice = None;
        true
    }
    pub fn analyze(&mut self, generation: u64, id: EvidenceScanId) -> Option<DiskJob> {
        if !self.current(generation) || self.report.is_some() {
            return None;
        }
        let choice = self.choice.filter(|choice| choice.id == id)?;
        let application_id = self.target.as_ref()?.key.id;
        self.clear_report();
        self.error = None;
        self.notice = None;
        self.issue(
            Request::Analyze(DiskAnalysisRequest {
                application_id,
                choice,
            }),
            Stage::Analyze,
        )
    }
    pub fn cancel(&mut self, generation: u64) {
        if !self.active || self.generation != generation || self.cancel_requested() {
            return;
        }
        let Some(job) = &self.pending else { return };
        job.cancel.store(true, Ordering::Release);
        self.bump();
        self.clear_choices();
        self.error = None;
        self.notice = Some("Отмена запрошена; прежний выбор и поздний результат не показываются.");
    }
    pub fn accept(&mut self, completion: DiskCompletion) {
        if self
            .pending
            .as_ref()
            .is_none_or(|job| job.stamp != completion.stamp)
        {
            return;
        }
        let job = self.pending.take().expect("checked disk job");
        if !self.active
            || self.generation != job.stamp.generation
            || self.target.as_ref().map(|app| app.key) != Some(job.stamp.app)
            || job.cancel.load(Ordering::Acquire)
        {
            return;
        }
        match completion.result {
            Ok(Response::History(response)) if job.stage == Stage::History => {
                let HistoryResponse {
                    page,
                    trail,
                    restarted,
                } = *response;
                if restarted {
                    self.clear_choices();
                    self.notice =
                        Some("История изменилась; получена первая страница без прежнего выбора.");
                }
                self.page = Some(page);
                self.trail = trail;
                self.choice = None;
                self.choice_scroll = UniformListScrollHandle::default();
                self.choice_horizontal = ScrollHandle::new();
            }
            Ok(Response::Analyze(report))
                if job.stage == Stage::Analyze && self.choice == Some(report.choice) =>
            {
                self.clear_report();
                self.report = Some(report);
                self.rebuild();
            }
            Err(error) => {
                self.clear_report();
                if matches!(error, Failure::Owner | Failure::Scope) {
                    self.invalidate();
                } else if job.stage == Stage::History || error == Failure::Changed {
                    self.clear_choices();
                }
                self.error = Some(error.label());
            }
            _ => {
                self.clear_choices();
                self.error = Some(Failure::Changed.label());
            }
        }
    }
    pub fn observation(&self) -> Option<&DiskObservation> {
        match &self.report.as_ref()?.analysis {
            DiskAnalysis::Observed(observed) => Some(observed),
            DiskAnalysis::Unavailable(_) => None,
        }
    }
    fn rebuild(&mut self) {
        self.focused = None;
        self.inspected = None;
        self.row_scroll = UniformListScrollHandle::default();
        let sort = self.sort;
        let mode = self.mode;
        let visible = if let Some(observation) = self.observation() {
            let mut indexes: Vec<_> = (0..match mode {
                DiskViewMode::Files => observation.files.len(),
                DiskViewMode::Branches => observation.branches.len(),
            })
                .collect();
            indexes.sort_unstable_by(|a, b| {
                let key = |i: usize| match mode {
                    DiskViewMode::Files => {
                        let row = &observation.files[i];
                        (
                            match sort {
                                DiskSort::Logical => row.logical_bytes,
                                DiskSort::Allocated => row.allocated_bytes,
                            }
                            .map(u128::from),
                            row.ordinal,
                        )
                    }
                    DiskViewMode::Branches => {
                        let row = &observation.branches[i];
                        (
                            metric(match sort {
                                DiskSort::Logical => row.totals.logical,
                                DiskSort::Allocated => row.totals.allocated,
                            }),
                            row.directory_ordinal,
                        )
                    }
                };
                let (am, ai) = key(*a);
                let (bm, bi) = key(*b);
                bm.cmp(&am).then_with(|| ai.cmp(&bi))
            });
            indexes
        } else {
            Vec::new()
        };
        self.visible = visible;
    }
    pub fn set_mode(&mut self, generation: u64, mode: DiskViewMode) {
        if self.current(generation) && self.observation().is_some() && self.mode != mode {
            self.bump();
            self.mode = mode;
            self.row_horizontal = ScrollHandle::new();
            self.rebuild();
        }
    }
    pub fn set_sort(&mut self, generation: u64, sort: DiskSort) {
        if self.current(generation) && self.observation().is_some() && self.sort != sort {
            self.bump();
            self.sort = sort;
            self.rebuild();
        }
    }
    pub fn inspect(&mut self, generation: u64, index: usize) -> bool {
        if !self.current(generation)
            || self.observation().is_none()
            || !self.visible.contains(&index)
        {
            return false;
        }
        self.focused = Some(index);
        self.inspected = Some(index);
        self.bump();
        true
    }
    pub fn step(&mut self, down: bool) -> Option<usize> {
        if !self.current(self.generation) || self.inspected.is_some() {
            return None;
        }
        if self.report.is_some() {
            if self.visible.is_empty() {
                return None;
            }
            let current = self
                .focused
                .and_then(|id| self.visible.iter().position(|row| *row == id));
            let index = position(current, self.visible.len(), down);
            self.focused = self.visible.get(index).copied();
            Some(index)
        } else {
            let page = self.page.as_ref()?;
            if page.entries.is_empty() {
                return None;
            }
            let current = self
                .choice
                .and_then(|choice| page.entries.iter().position(|row| *row == choice));
            let index = position(current, page.entries.len(), down);
            self.choice = page.entries.get(index).copied();
            self.bump();
            Some(index)
        }
    }
    pub fn back(&mut self, generation: u64) -> bool {
        if !self.current(generation) {
            return false;
        }
        if self.inspected.take().is_none() {
            if self.report.is_none() {
                return false;
            }
            self.clear_report();
        }
        self.bump();
        true
    }
}
fn position(current: Option<usize>, len: usize, down: bool) -> usize {
    match current {
        Some(index) if down => (index + 1).min(len - 1),
        Some(index) => index.saturating_sub(1),
        None if down => 0,
        None => len - 1,
    }
}
impl Drop for DiskState {
    fn drop(&mut self) {
        self.leave()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        ApplicationId, EvidenceFileScope, EvidenceScanMode, PlanId, PlanRevision,
        SnapshotObservedPrimary, TimestampMs,
    };
    use rustyclear_storage::PlanVersion;
    #[test]
    fn analysis_binds_actual_choice_and_cancelled_ack_is_not_displayed() {
        let app = SnapshotAppKey {
            id: ApplicationId::new(),
            catalog_generation: 2,
        };
        let now = TimestampMs::new(1).unwrap();
        let choice = SnapshotChoice {
            id: EvidenceScanId::new(),
            application_id: app.id,
            version: PlanVersion {
                id: PlanId::new(),
                revision: PlanRevision::new(1).unwrap(),
            },
            observed_at: now,
            started_at: now,
            finished_at: now,
            row_count: 0,
            primary: SnapshotObservedPrimary::Arp,
            mode: Some(EvidenceScanMode::Quick),
            file_scope: Some(EvidenceFileScope::InstallTreeOnly),
        };
        let mut state = DiskState::default();
        let job = state
            .enter(Some(SnapshotApp {
                key: app,
                name: "Fixture".into(),
            }))
            .unwrap();
        state.accept(DiskCompletion {
            stamp: job.stamp,
            result: Ok(Response::History(Box::new(HistoryResponse {
                page: SnapshotHistoryPage {
                    application_id: app.id,
                    examined: 1,
                    entries: vec![choice],
                    next: None,
                },
                trail: Trail::default(),
                restarted: false,
            }))),
        });
        let first = state.generation();
        assert!(state.analyze(first, choice.id).is_none());
        assert!(!state.select(first, EvidenceScanId::new()));
        assert!(state.select(first, choice.id));
        assert!(state.analyze(first, choice.id).is_none());
        let job = state.analyze(state.generation(), choice.id).unwrap();
        state.cancel(state.generation());
        state.accept(DiskCompletion::failed(job.stamp));
        assert!(!state.busy());
        assert!(state.report.is_none() && state.choice.is_none() && state.error.is_none());
        assert_eq!(metric(DiskMetric::from_value(Some(0))), Some(0));
        assert_eq!(metric(DiskMetric::from_value(None)), None);
    }
}
