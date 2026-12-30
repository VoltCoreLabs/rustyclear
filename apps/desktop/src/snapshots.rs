//! Read-only historical comparison for one explicitly selected current-user app.
use gpui::{ScrollHandle, UniformListScrollHandle};
use rustyclear_domain::{ApplicationId, EvidenceScanId, SnapshotDiffDisposition};
use rustyclear_storage::{
    ManualSnapshotPurpose, ManualSnapshotSession, ManualSnapshotSessions, ManualSnapshotState,
    ManualSnapshotTarget, SnapshotChoice, SnapshotCompareReport, SnapshotCompareRequest,
    SnapshotHistoryCursor, SnapshotHistoryPage, SnapshotHistoryRequest, StorageError, Store,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SnapshotAppKey {
    pub id: ApplicationId,
    pub catalog_generation: u64,
}
#[derive(Clone)]
pub(crate) struct SnapshotApp {
    pub key: SnapshotAppKey,
    pub name: String,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnapshotSide {
    A,
    B,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SnapshotFilter {
    All,
    Different,
    OnlyObserved,
    NotComparable,
    Same,
}
impl SnapshotFilter {
    pub const ALL: [Self; 5] = [
        Self::All,
        Self::Different,
        Self::OnlyObserved,
        Self::NotComparable,
        Self::Same,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::Different => "Различия",
            Self::OnlyObserved => "Только A / B",
            Self::NotComparable => "Несопоставимые",
            Self::Same => "Совпавшие метаданные",
        }
    }
    fn matches(self, disposition: SnapshotDiffDisposition) -> bool {
        use SnapshotDiffDisposition as D;
        match self {
            Self::All => true,
            Self::Different => matches!(
                disposition,
                D::RecordedMetadataDifferent | D::DifferentPhysicalIdentityAtRecordedPath
            ),
            Self::OnlyObserved => matches!(disposition, D::OnlyObservedA | D::OnlyObservedB),
            Self::NotComparable => matches!(disposition, D::NotComparable(_)),
            Self::Same => disposition == D::SameRecordedMetadata,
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
    Compare(SnapshotCompareRequest),
    Abandon(ManualSnapshotTarget),
}
struct HistoryResponse {
    page: SnapshotHistoryPage,
    trail: Trail,
    restarted: bool,
    sessions: ManualSnapshotSessions,
}
enum Response {
    History(Box<HistoryResponse>),
    Compare(Box<SnapshotCompareReport>),
    Abandoned(Box<ManualSnapshotSession>),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    Owner,
    Scope,
    Changed,
    Incompatible(&'static str),
    Cancelled,
    Limit,
    Unavailable,
}
fn failure(error: StorageError) -> Failure {
    match error {
        StorageError::SnapshotOwnerUnavailable => Failure::Owner,
        StorageError::SnapshotScopeUnavailable => Failure::Scope,
        StorageError::SnapshotChanged => Failure::Changed,
        StorageError::SnapshotIncompatible(reason) => {
            use rustyclear_domain::SnapshotIncompatibility as I;
            Failure::Incompatible(match reason {
                I::SameSnapshot => "Нужно выбрать два разных снимка.",
                I::PrimaryChanged => {
                    "Исторический первичный источник изменился; эти снимки несопоставимы."
                }
                I::ScopeModeChanged => {
                    "Записанные области или режимы отличаются; эти снимки несопоставимы."
                }
                I::LegacyProvenance => {
                    "В старом снимке отсутствует обязательная точная информация об источнике."
                }
            })
        }
        StorageError::SnapshotCancelled => Failure::Cancelled,
        StorageError::SnapshotLimit => Failure::Limit,
        _ => Failure::Unavailable,
    }
}
impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Owner => "Текущий пользователь не подтверждён; сохранённые сведения скрыты.",
            Self::Scope => "Точная область выбранного приложения не подтверждена.",
            Self::Changed => "Сохранённые сведения изменились; обновите список снимков.",
            Self::Incompatible(detail) => detail,
            Self::Cancelled => "Локальный запрос отменён.",
            Self::Limit => "Достигнут предел локальной проверки; результат сравнения не получен.",
            Self::Unavailable => "Локальные данные снимков недоступны.",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SnapshotStamp {
    pub generation: u64,
    pub app: SnapshotAppKey,
}
pub(crate) struct SnapshotJob {
    pub stamp: SnapshotStamp,
    request: Request,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct SnapshotCompletion {
    pub stamp: SnapshotStamp,
    result: Result<Response, Failure>,
    // True only when the worker definitely admitted a request but its result was lost.
    lost_after_submit: bool,
    rejected_before_store: bool,
}
impl SnapshotCompletion {
    pub fn failed(stamp: SnapshotStamp, submitted: bool) -> Self {
        Self {
            stamp,
            result: Err(Failure::Unavailable),
            lost_after_submit: submitted,
            rejected_before_store: !submitted,
        }
    }
}
impl SnapshotJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> SnapshotCompletion {
        let mut rejected_before_store = true;
        let result = opened.map_err(|_| Failure::Unavailable).and_then(|store| {
            if self.cancel.load(Ordering::Acquire) {
                return Err(Failure::Cancelled);
            }
            match self.request {
                Request::History(trail) => {
                    let read = store.snapshot_history(
                        &SnapshotHistoryRequest {
                            application_id: self.stamp.app.id,
                            cursor: trail.current.clone(),
                        },
                        &self.cancel,
                    );
                    let (page, trail, restarted) = match read {
                        Ok(page) => (page, trail, false),
                        Err(StorageError::SnapshotChanged) if trail.current.is_some() => {
                            if self.cancel.load(Ordering::Acquire) {
                                return Err(Failure::Cancelled);
                            }
                            let first = store
                                .snapshot_history(
                                    &SnapshotHistoryRequest {
                                        application_id: self.stamp.app.id,
                                        cursor: None,
                                    },
                                    &self.cancel,
                                )
                                .map_err(failure)?;
                            (first, Trail::default(), true)
                        }
                        Err(error) => return Err(failure(error)),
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
                    let sessions = store
                        .manual_snapshot_sessions(self.stamp.app.id, &self.cancel)
                        .map_err(failure)?;
                    if sessions.application_id != self.stamp.app.id
                        || sessions.entries.len() > 128
                        || sessions
                            .entries
                            .iter()
                            .any(|session| !valid_manual(session, self.stamp.app.id))
                    {
                        return Err(Failure::Changed);
                    }
                    Ok(Response::History(Box::new(HistoryResponse {
                        page,
                        trail,
                        restarted,
                        sessions,
                    })))
                }
                Request::Compare(request) => {
                    if request.application_id != self.stamp.app.id || request.a.id == request.b.id {
                        return Err(Failure::Changed);
                    }
                    let report = store
                        .compare_snapshots(&request, &self.cancel)
                        .map_err(failure)?;
                    if report.a != request.a
                        || report.b != request.b
                        || report.entries.len() > 10_000
                    {
                        return Err(Failure::Changed);
                    }
                    Ok(Response::Compare(Box::new(report)))
                }
                Request::Abandon(target) => {
                    rejected_before_store = false;
                    let session = store
                        .abandon_manual_snapshot_session(self.stamp.app.id, target, &self.cancel)
                        .map_err(failure)?;
                    if !valid_manual(&session, self.stamp.app.id)
                        || session.id != target.id
                        || session.before.id != target.baseline
                        || session.revision != target.revision.saturating_add(1)
                        || session.state != ManualSnapshotState::Abandoned
                    {
                        return Err(Failure::Changed);
                    }
                    Ok(Response::Abandoned(Box::new(session)))
                }
            }
        });
        SnapshotCompletion {
            stamp: self.stamp,
            result,
            lost_after_submit: false,
            rejected_before_store,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    History,
    Compare,
    Abandon(ManualSnapshotTarget),
}
struct Pending {
    stamp: SnapshotStamp,
    stage: Stage,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct SnapshotState {
    pub active: bool,
    pub target: Option<SnapshotApp>,
    generation: u64,
    pub page: Option<SnapshotHistoryPage>,
    pub sessions: Option<ManualSnapshotSessions>,
    pub manual_open: bool,
    pub manual_index: usize,
    pub abandon_review: Option<ManualSnapshotTarget>,
    pub abandon_receipt: Option<(u64, &'static str)>,
    trail: Trail,
    pub candidate: Option<SnapshotChoice>,
    pub a: Option<SnapshotChoice>,
    pub b: Option<SnapshotChoice>,
    pub report: Option<Arc<SnapshotCompareReport>>,
    pub inspected: Option<usize>,
    pub focused_diff: Option<usize>,
    pub filter: SnapshotFilter,
    pub visible: Vec<usize>,
    pub error: Option<&'static str>,
    pub notice: Option<&'static str>,
    pub choice_scroll: UniformListScrollHandle,
    pub choice_horizontal: ScrollHandle,
    pub diff_scroll: UniformListScrollHandle,
    pub diff_horizontal: ScrollHandle,
    pending: Option<Pending>,
}
impl Default for SnapshotState {
    fn default() -> Self {
        Self {
            active: false,
            target: None,
            generation: 0,
            page: None,
            sessions: None,
            manual_open: false,
            manual_index: 0,
            abandon_review: None,
            abandon_receipt: None,
            trail: Trail::default(),
            candidate: None,
            a: None,
            b: None,
            report: None,
            inspected: None,
            focused_diff: None,
            filter: SnapshotFilter::All,
            visible: Vec::new(),
            error: None,
            notice: None,
            choice_scroll: UniformListScrollHandle::default(),
            choice_horizontal: ScrollHandle::new(),
            diff_scroll: UniformListScrollHandle::default(),
            diff_horizontal: ScrollHandle::new(),
            pending: None,
        }
    }
}
impl SnapshotState {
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
            return Some(if self.abandoning() {
                "Отмена запрошена; изменение могло завершиться, ждём фактический ответ."
            } else {
                "Отмена запрошена; ждём завершения локального чтения."
            });
        }
        Some(match self.pending.as_ref()?.stage {
            Stage::History => "Читаем ограниченную страницу сохранённых наблюдений.",
            Stage::Compare => {
                "Сравниваем только две сохранённые записи; другие локальные запросы могут ждать."
            }
            Stage::Abandon(_) => "Записываем отказ от ожидания второго снимка. Графы не удаляются.",
        })
    }
    fn current(&self, generation: u64) -> bool {
        self.active && self.generation == generation && self.target.is_some() && !self.busy()
    }
    fn issue(&mut self, request: Request, stage: Stage) -> Option<SnapshotJob> {
        self.generation = self.generation.wrapping_add(1);
        let stamp = SnapshotStamp {
            generation: self.generation,
            app: self.target.as_ref()?.key,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            stamp,
            stage,
            cancel: cancel.clone(),
        });
        Some(SnapshotJob {
            stamp,
            request,
            cancel,
        })
    }
    fn clear_report(&mut self) {
        self.report = None;
        self.inspected = None;
        self.focused_diff = None;
        self.filter = SnapshotFilter::All;
        self.visible.clear();
        self.diff_scroll = UniformListScrollHandle::default();
        self.diff_horizontal = ScrollHandle::new();
    }
    fn clear_choices(&mut self) {
        self.page = None;
        self.sessions = None;
        self.manual_index = 0;
        self.abandon_review = None;
        self.trail = Trail::default();
        self.candidate = None;
        self.a = None;
        self.b = None;
        self.clear_report();
        self.choice_scroll = UniformListScrollHandle::default();
        self.choice_horizontal = ScrollHandle::new();
    }
    pub fn leave(&mut self) {
        if let Some(job) = &self.pending {
            job.cancel.store(true, Ordering::Release)
        }
        self.generation = self.generation.wrapping_add(1);
        self.active = false;
        self.manual_open = false;
        self.target = None;
        self.clear_choices();
        self.error = None;
        self.notice = None;
    }
    pub fn enter(&mut self, target: Option<SnapshotApp>) -> Option<SnapshotJob> {
        self.active = true;
        self.target = target;
        self.refresh(self.generation)
    }
    pub fn invalidate(&mut self) {
        if let Some(job) = &self.pending {
            job.cancel.store(true, Ordering::Release)
        }
        self.generation = self.generation.wrapping_add(1);
        self.target = None;
        self.manual_open = false;
        self.clear_choices();
        self.error = Some("Выбранная запись или её область больше не подтверждены.");
        self.notice = None;
    }
    pub fn refresh(&mut self, generation: u64) -> Option<SnapshotJob> {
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
    pub fn move_page(&mut self, generation: u64, next: bool) -> Option<SnapshotJob> {
        if !self.current(generation) || self.report.is_some() || self.manual_open {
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
        self.candidate = None;
        self.error = None;
        self.notice = None;
        self.issue(Request::History(trail), Stage::History)
    }
    pub fn inspect_choice(&mut self, generation: u64, id: EvidenceScanId) -> bool {
        if !self.current(generation) || self.report.is_some() || self.manual_open {
            return false;
        }
        let Some(row) = self
            .page
            .as_ref()
            .and_then(|page| page.entries.iter().find(|row| row.id == id))
            .copied()
        else {
            return false;
        };
        self.candidate = Some(row);
        true
    }
    pub fn choose(&mut self, generation: u64, id: EvidenceScanId, side: SnapshotSide) -> bool {
        if !self.current(generation) || self.report.is_some() || self.manual_open {
            return false;
        }
        let Some(row) = self.candidate.filter(|row| row.id == id) else {
            return false;
        };
        let other = match side {
            SnapshotSide::A => self.b,
            SnapshotSide::B => self.a,
        };
        if other.is_some_and(|other| other.id == id) {
            return false;
        }
        match side {
            SnapshotSide::A => self.a = Some(row),
            SnapshotSide::B => self.b = Some(row),
        }
        self.generation = self.generation.wrapping_add(1);
        self.error = None;
        self.notice = None;
        true
    }
    pub fn can_compare(&self) -> bool {
        matches!((self.a,self.b),(Some(a),Some(b)) if a.id!=b.id)
    }
    pub fn compare(
        &mut self,
        generation: u64,
        a: EvidenceScanId,
        b: EvidenceScanId,
    ) -> Option<SnapshotJob> {
        if !self.current(generation)
            || !self.can_compare()
            || self.report.is_some()
            || self.manual_open
        {
            return None;
        }
        let left = self.a.filter(|row| row.id == a)?;
        let right = self.b.filter(|row| row.id == b)?;
        let application_id = self.target.as_ref()?.key.id;
        self.clear_report();
        self.error = None;
        self.notice = None;
        self.issue(
            Request::Compare(SnapshotCompareRequest {
                application_id,
                a: left,
                b: right,
            }),
            Stage::Compare,
        )
    }
    pub fn cancel(&mut self, generation: u64) {
        if !self.active || self.generation != generation || self.cancel_requested() {
            return;
        }
        let Some(job) = &self.pending else { return };
        job.cancel.store(true, Ordering::Release);
        let history = job.stage == Stage::History;
        let abandon = matches!(job.stage, Stage::Abandon(_));
        self.generation = self.generation.wrapping_add(1);
        self.clear_report();
        if history || abandon {
            self.clear_choices();
        }
        self.notice = Some(if abandon {
            "Отмена запрошена; переданное изменение локальной записи могло завершиться. Ждём фактический ответ."
        } else {
            "Отмена запрошена; поздний результат не будет показан."
        });
        self.error = None;
    }
    pub fn accept(&mut self, completion: SnapshotCompletion) {
        if self
            .pending
            .as_ref()
            .is_none_or(|job| job.stamp != completion.stamp)
        {
            return;
        }
        let job = self.pending.take().expect("checked snapshot job");
        if let Stage::Abandon(target) = job.stage {
            let exact = matches!(&completion.result, Ok(Response::Abandoned(session))
                if valid_manual(session,job.stamp.app.id) && session.id==target.id
                && session.before.id==target.baseline && session.state==ManualSnapshotState::Abandoned
                && session.revision==target.revision.saturating_add(1));
            self.abandon_receipt = Some((
                job.stamp.generation,
                if exact {
                    "Отказ от ожидания второго снимка записан; сохранённые графы не удалены."
                } else if completion.rejected_before_store {
                    "Запрос не передан на запись отказа; сессия этим запросом не изменена."
                } else if completion.lost_after_submit {
                    "Результат сохранения отказа неизвестен. Перечитайте сессии, не повторяйте автоматически."
                } else if matches!(&completion.result, Err(Failure::Cancelled)) {
                    "Локальное изменение отменено до записи; перечитайте сессии."
                } else {
                    "Изменение не подтверждено и могло завершиться. Перечитайте сессии перед новым запросом."
                },
            ));
        }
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
                    sessions,
                } = *response;
                if restarted {
                    self.clear_choices();
                    self.notice = Some(
                        "История изменилась; прежние выборы отброшены, получена первая страница.",
                    )
                }
                self.page = Some(page);
                self.manual_index = self
                    .manual_index
                    .min(sessions.entries.len().saturating_sub(1));
                self.sessions = Some(sessions);
                self.abandon_review = None;
                self.trail = trail;
                self.candidate = None;
                self.choice_scroll = UniformListScrollHandle::default();
                self.choice_horizontal = ScrollHandle::new();
            }
            Ok(Response::Compare(report))
                if job.stage == Stage::Compare
                    && self.a == Some(report.a)
                    && self.b == Some(report.b) =>
            {
                self.clear_report();
                self.report = Some(Arc::from(report));
                self.rebuild();
            }
            Ok(Response::Abandoned(session)) if matches!(job.stage, Stage::Abandon(_)) => {
                let Some(entry) = self.sessions.as_mut().and_then(|sessions| {
                    sessions
                        .entries
                        .iter_mut()
                        .find(|entry| entry.id == session.id)
                }) else {
                    self.clear_choices();
                    self.error = Some(Failure::Changed.label());
                    return;
                };
                if !matches!(job.stage, Stage::Abandon(target) if entry.target()==target)
                    || entry.before != session.before
                    || entry.application_id != session.application_id
                {
                    self.clear_choices();
                    self.error = Some(Failure::Changed.label());
                    return;
                }
                *entry = *session;
                self.abandon_review = None;
            }
            Err(error) => {
                self.clear_report();
                if matches!(error, Failure::Owner | Failure::Scope) {
                    self.invalidate();
                } else if job.stage == Stage::History
                    || matches!(job.stage, Stage::Abandon(_))
                    || error == Failure::Changed
                {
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
    fn rebuild(&mut self) {
        self.visible = self.report.as_ref().map_or_else(Vec::new, |report| {
            report
                .entries
                .iter()
                .enumerate()
                .filter_map(|(index, entry)| {
                    self.filter.matches(entry.disposition).then_some(index)
                })
                .collect()
        });
        self.focused_diff = None;
        self.inspected = None;
        self.diff_scroll = UniformListScrollHandle::default();
    }
    pub fn set_filter(&mut self, generation: u64, filter: SnapshotFilter) {
        if self.current(generation) && self.report.is_some() {
            self.generation = self.generation.wrapping_add(1);
            self.filter = filter;
            self.rebuild();
        }
    }
    pub fn inspect_diff(&mut self, generation: u64, index: usize) -> bool {
        if !self.current(generation) || self.report.is_none() || !self.visible.contains(&index) {
            return false;
        }
        self.focused_diff = Some(index);
        self.inspected = Some(index);
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn step(&mut self, down: bool) -> Option<usize> {
        if !self.current(self.generation) || self.inspected.is_some() || self.manual_open {
            return None;
        }
        if self.report.is_some() {
            if self.visible.is_empty() {
                return None;
            }
            let current = self
                .focused_diff
                .and_then(|id| self.visible.iter().position(|index| *index == id));
            let index = position(current, self.visible.len(), down);
            self.focused_diff = self.visible.get(index).copied();
            Some(index)
        } else {
            let page = self.page.as_ref()?;
            if page.entries.is_empty() {
                return None;
            }
            let current = self
                .candidate
                .and_then(|id| page.entries.iter().position(|entry| *entry == id));
            let index = position(current, page.entries.len(), down);
            self.candidate = page.entries.get(index).copied();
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
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn manual_session(&self) -> Option<&ManualSnapshotSession> {
        self.sessions.as_ref()?.entries.get(self.manual_index)
    }
    pub fn open_manual(&mut self, generation: u64) -> bool {
        if !self.current(generation)
            || self.report.is_some()
            || self.sessions.is_none()
            || self.manual_open
        {
            return false;
        }
        self.manual_open = true;
        self.manual_index = 0;
        self.abandon_review = None;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn close_manual(&mut self, generation: u64) -> bool {
        if !self.current(generation) || !self.manual_open {
            return false;
        }
        if self.abandon_review.take().is_none() {
            self.manual_open = false;
        }
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn step_manual(&mut self, generation: u64, next: bool) -> bool {
        if !self.current(generation) || !self.manual_open || self.abandon_review.is_some() {
            return false;
        }
        let Some(sessions) = &self.sessions else {
            return false;
        };
        let index = if next {
            (self.manual_index + 1).min(sessions.entries.len().saturating_sub(1))
        } else {
            self.manual_index.saturating_sub(1)
        };
        if index == self.manual_index {
            return false;
        }
        self.manual_index = index;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn can_capture(&self, generation: u64, purpose: ManualSnapshotPurpose) -> bool {
        if !self.current(generation)
            || self.report.is_some()
            || self.abandon_review.is_some()
            || self.sessions.is_none()
            || self.abandon_receipt.is_some()
        {
            return false;
        }
        match purpose {
            ManualSnapshotPurpose::Standalone => !self.manual_open,
            ManualSnapshotPurpose::Begin => {
                self.manual_open
                    && self.sessions.as_ref().is_some_and(|sessions| {
                        sessions.entries.len() < 128
                            && !sessions
                                .entries
                                .iter()
                                .any(|session| session.state == ManualSnapshotState::Active)
                    })
            }
            ManualSnapshotPurpose::Finish(target) => {
                self.manual_open
                    && self.manual_session().is_some_and(|session| {
                        session.state == ManualSnapshotState::Active && session.target() == target
                    })
            }
        }
    }
    pub fn prepare_abandon(&mut self, generation: u64, target: ManualSnapshotTarget) -> bool {
        if !self.current(generation)
            || !self.manual_open
            || self.abandon_review.is_some()
            || self.abandon_receipt.is_some()
            || self.manual_session().is_none_or(|session| {
                session.state != ManualSnapshotState::Active || session.target() != target
            })
        {
            return false;
        }
        self.abandon_review = Some(target);
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn abandon(
        &mut self,
        generation: u64,
        target: ManualSnapshotTarget,
    ) -> Option<SnapshotJob> {
        if !self.current(generation)
            || !self.manual_open
            || self.abandon_review != Some(target)
            || self.abandon_receipt.is_some()
            || self.manual_session().is_none_or(|session| {
                session.state != ManualSnapshotState::Active || session.target() != target
            })
        {
            return None;
        }
        self.abandon_review = None;
        self.issue(Request::Abandon(target), Stage::Abandon(target))
    }
    pub fn acknowledge_abandon(&mut self, generation: u64) -> bool {
        if self
            .abandon_receipt
            .is_none_or(|(actual, _)| actual != generation)
        {
            return false;
        }
        self.abandon_receipt = None;
        true
    }
    pub fn abandoning(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| matches!(p.stage, Stage::Abandon(_)))
    }
    pub fn select_manual_pair(&mut self, generation: u64, target: ManualSnapshotTarget) -> bool {
        if !self.current(generation) || !self.manual_open || self.abandon_review.is_some() {
            return false;
        }
        let Some(session) = self
            .manual_session()
            .filter(|s| s.state == ManualSnapshotState::Finished && s.target() == target)
        else {
            return false;
        };
        let before = session.before;
        let Some(after) = session.after else {
            return false;
        };
        self.a = Some(before);
        self.b = Some(after);
        self.candidate = None;
        self.clear_report();
        self.manual_open = false;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    /// Only actual accepted rows can surface the acknowledged new graph.
    /// No automatic A/B selection or compare.
    pub fn select_manual_readback(
        &mut self,
        id: EvidenceScanId,
        purpose: ManualSnapshotPurpose,
    ) -> bool {
        if self.busy() || !self.active || self.target.is_none() || self.report.is_some() {
            return false;
        }
        match purpose {
            ManualSnapshotPurpose::Standalone => {
                let Some(choice) = self
                    .page
                    .as_ref()
                    .and_then(|page| page.entries.iter().find(|entry| entry.id == id))
                    .copied()
                else {
                    return false;
                };
                self.candidate = Some(choice);
                true
            }
            _ => {
                let Some(index) = self.sessions.as_ref().and_then(|sessions| {
                    sessions.entries.iter().position(|session| match purpose {
                        ManualSnapshotPurpose::Begin => session.before.id == id,
                        ManualSnapshotPurpose::Finish(target) => {
                            session.id == target.id
                                && session.before.id == target.baseline
                                && session.state == ManualSnapshotState::Finished
                                && session.after.is_some_and(|after| after.id == id)
                        }
                        ManualSnapshotPurpose::Standalone => false,
                    })
                }) else {
                    return false;
                };
                self.manual_open = true;
                self.manual_index = index;
                true
            }
        }
    }
}
fn valid_manual(session: &ManualSnapshotSession, app: ApplicationId) -> bool {
    use rustyclear_domain::{EvidenceFileScope, EvidenceScanMode};
    let choice = |row: &SnapshotChoice| {
        row.application_id == app
            && row.mode == Some(EvidenceScanMode::Quick)
            && row.file_scope == Some(EvidenceFileScope::InstallTreeOnly)
            && row.started_at <= row.finished_at
            && row.row_count <= 5_000
    };
    session.application_id == app
        && choice(&session.before)
        && session.before.finished_at <= session.started_at
        && session
            .terminal_at
            .is_none_or(|end| end >= session.started_at)
        && match (
            session.state,
            session.revision,
            session.terminal_at,
            session.after,
        ) {
            (ManualSnapshotState::Active, 1, None, None) => true,
            (ManualSnapshotState::Abandoned, 2, Some(_), None) => true,
            (ManualSnapshotState::Finished, 2, Some(terminal), Some(after)) => {
                choice(&after)
                    && after.id != session.before.id
                    && after.primary == session.before.primary
                    && after.started_at >= session.started_at
                    && after.started_at > session.before.finished_at
                    && after.finished_at <= terminal
            }
            _ => false,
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
impl Drop for SnapshotState {
    fn drop(&mut self) {
        self.leave()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        EvidenceFileScope, EvidenceScanMode, PlanId, PlanRevision, SnapshotObservedPrimary,
        TimestampMs,
    };
    use rustyclear_storage::PlanVersion;

    #[test]
    fn distinct_visible_choices_and_cancelled_ack() {
        let app = SnapshotAppKey {
            id: ApplicationId::new(),
            catalog_generation: 1,
        };
        let now = TimestampMs::new(1).unwrap();
        let a = SnapshotChoice {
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
        let later = TimestampMs::new(2).unwrap();
        let b = SnapshotChoice {
            id: EvidenceScanId::new(),
            observed_at: later,
            started_at: later,
            finished_at: later,
            ..a
        };
        let mut state = SnapshotState::default();
        let job = state
            .enter(Some(SnapshotApp {
                key: app,
                name: "Fixture".into(),
            }))
            .unwrap();
        state.accept(SnapshotCompletion {
            stamp: job.stamp,
            result: Ok(Response::History(Box::new(HistoryResponse {
                page: SnapshotHistoryPage {
                    application_id: app.id,
                    examined: 2,
                    entries: vec![a, b],
                    next: None,
                },
                trail: Trail::default(),
                restarted: false,
                sessions: ManualSnapshotSessions {
                    application_id: app.id,
                    entries: vec![
                        ManualSnapshotSession {
                            id: rustyclear_domain::ManualSnapshotSessionId::new(),
                            application_id: app.id,
                            revision: 2,
                            state: ManualSnapshotState::Finished,
                            started_at: now,
                            terminal_at: Some(later),
                            before: a,
                            after: Some(b),
                        },
                        ManualSnapshotSession {
                            id: rustyclear_domain::ManualSnapshotSessionId::new(),
                            application_id: app.id,
                            revision: 1,
                            state: ManualSnapshotState::Active,
                            started_at: now,
                            terminal_at: None,
                            before: SnapshotChoice {
                                id: EvidenceScanId::new(),
                                ..a
                            },
                            after: None,
                        },
                    ],
                },
            }))),
            lost_after_submit: false,
            rejected_before_store: false,
        });
        assert!(!state.can_compare());
        let initial = state.generation();
        assert!(state.inspect_choice(initial, a.id));
        assert!(state.choose(initial, a.id, SnapshotSide::A));
        assert!(!state.choose(state.generation(), a.id, SnapshotSide::B));
        assert!(state.inspect_choice(state.generation(), b.id));
        assert!(state.choose(state.generation(), b.id, SnapshotSide::B));
        assert!(state.compare(initial, a.id, b.id).is_none());
        let job = state.compare(state.generation(), a.id, b.id).unwrap();
        state.cancel(state.generation());
        state.accept(SnapshotCompletion::failed(job.stamp, false));
        assert!(!state.busy());
        assert!(state.report.is_none());
        assert!(state.error.is_none());
        assert!(state.open_manual(state.generation()));
        assert!(!state.can_capture(state.generation(), ManualSnapshotPurpose::Begin));
        let session = state.manual_session().unwrap();
        assert!(!valid_manual(
            &ManualSnapshotSession {
                after: Some(SnapshotChoice {
                    started_at: now,
                    ..b
                }),
                ..*session
            },
            app.id
        ));
        assert!(!valid_manual(
            &ManualSnapshotSession {
                before: SnapshotChoice {
                    row_count: 5_001,
                    ..a
                },
                ..*session
            },
            app.id
        ));
        let target = session.target();
        assert!(state.select_manual_pair(state.generation(), target));
        assert!(state.report.is_none() && state.a == Some(a) && state.b == Some(b));
        assert!(state.open_manual(state.generation()));
        assert!(state.step_manual(state.generation(), true));
        let target = state.manual_session().unwrap().target();
        assert!(!state.prepare_abandon(
            state.generation(),
            ManualSnapshotTarget {
                revision: 2,
                ..target
            }
        ));
        assert!(state.prepare_abandon(state.generation(), target));
        let job = state.abandon(state.generation(), target).unwrap();
        state.leave();
        state.accept(SnapshotCompletion::failed(job.stamp, true));
        assert!(!state.busy() && state.abandon_receipt.is_some());
        assert!(state.acknowledge_abandon(job.stamp.generation));
        state.invalidate();
        assert!(state.a.is_none() && state.b.is_none());
    }
}
