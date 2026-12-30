//! Explicit RAM-only local SCM catalogue. No startup query, storage or action.
use gpui::{ScrollHandle, UniformListScrollHandle};
use rustyclear_domain::{
    EvidenceServiceState, ServiceCatalogueReport, ServiceCatalogueRow, ServiceCatalogueStatus,
    ServiceConfigReport, ServiceConfigStatus, ServiceKind,
};
use rustyclear_engine::services::{ServiceCatalogueAttempt, ServiceCatalogueSession};
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceFilter {
    All,
    Running,
    Stopped,
    Paused,
    Transitioning,
    OwnProcess,
    SharedProcess,
}
impl ServiceFilter {
    pub const ALL: [Self; 7] = [
        Self::All,
        Self::Running,
        Self::Stopped,
        Self::Paused,
        Self::Transitioning,
        Self::OwnProcess,
        Self::SharedProcess,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::Running => "Работают",
            Self::Stopped => "Остановлены",
            Self::Paused => "На паузе",
            Self::Transitioning => "Переходное состояние",
            Self::OwnProcess => "Отдельный процесс",
            Self::SharedProcess => "Общий процесс",
        }
    }
    fn matches(self, row: &ServiceCatalogueRow) -> bool {
        use EvidenceServiceState as S;
        match self {
            Self::All => true,
            Self::Running => row.state == S::Running,
            Self::Stopped => row.state == S::Stopped,
            Self::Paused => row.state == S::Paused,
            Self::Transitioning => matches!(
                row.state,
                S::StartPending | S::StopPending | S::ContinuePending | S::PausePending
            ),
            Self::OwnProcess => row.kind == ServiceKind::OwnProcess,
            Self::SharedProcess => row.kind == ServiceKind::SharedProcess,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServicePage {
    List,
    CatalogueConsent,
    Detail(u32),
    ConfigConsent(u32),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Catalogue,
    Config(u32),
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    generation: u64,
    mode: Mode,
}
struct Pending {
    stamp: Stamp,
    cancel: Arc<AtomicBool>,
}
enum Request {
    Catalogue,
    Config {
        session: Arc<ServiceCatalogueSession>,
        index: u32,
        key: String,
    },
}
pub(crate) struct ServiceJob {
    stamp: Stamp,
    request: Request,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct ServiceCompletion {
    stamp: Stamp,
    response: Response,
}
impl ServiceCompletion {
    pub fn is_catalogue(&self) -> bool {
        self.stamp.mode == Mode::Catalogue
    }
}
enum Response {
    Catalogue(ServiceCatalogueAttempt),
    Config(ServiceConfigReport),
}
impl ServiceJob {
    pub fn run(self) -> ServiceCompletion {
        let response = match self.request {
            Request::Catalogue => Response::Catalogue(
                rustyclear_engine::services::inspect_service_catalogue(&self.cancel),
            ),
            Request::Config {
                session,
                index,
                key,
            } => Response::Config(rustyclear_engine::services::inspect_service_config(
                &session,
                index,
                &key,
                &self.cancel,
            )),
        };
        ServiceCompletion {
            stamp: self.stamp,
            response,
        }
    }
}
pub(crate) struct ServiceView {
    active: bool,
    generation: u64,
    pub page: ServicePage,
    pub report: Option<Arc<ServiceCatalogueReport>>,
    session: Option<Arc<ServiceCatalogueSession>>,
    pub configuration: Option<ServiceConfigReport>,
    pub filter: ServiceFilter,
    pub query: String,
    pub visible: Vec<u32>,
    pub focused: Option<u32>,
    pub notice: Option<&'static str>,
    pub scroll: UniformListScrollHandle,
    pub horizontal: ScrollHandle,
    pending: Option<Pending>,
}
impl Default for ServiceView {
    fn default() -> Self {
        Self {
            active: false,
            generation: 0,
            page: ServicePage::List,
            report: None,
            session: None,
            configuration: None,
            filter: ServiceFilter::All,
            query: String::new(),
            visible: Vec::new(),
            focused: None,
            notice: None,
            scroll: UniformListScrollHandle::default(),
            horizontal: ScrollHandle::new(),
            pending: None,
        }
    }
}
impl ServiceView {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn cancel_requested(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.cancel.load(Ordering::Acquire))
    }
    pub fn session_current(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.is_current())
    }
    pub fn pending_label(&self) -> Option<&'static str> {
        if self.cancel_requested() {
            return Some("Отмена запрошена; ждём завершения ограниченного вызова SCM.");
        }
        Some(match self.pending.as_ref()?.stamp.mode {
            Mode::Catalogue => "Читаем ограниченный каталог служб. Процент не измеряется.",
            Mode::Config(_) => {
                "Читаем конфигурацию только ранее выбранной службы; запуск не выполняется."
            }
        })
    }
    fn bump(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }
    fn current(&self, generation: u64) -> bool {
        self.active && self.generation == generation && !self.busy()
    }
    fn clear(&mut self) {
        self.report = None;
        self.session = None;
        self.configuration = None;
        self.visible.clear();
        self.focused = None;
        self.scroll = UniformListScrollHandle::default();
        self.horizontal = ScrollHandle::new();
    }
    pub fn leave(&mut self) {
        if let Some(p) = &self.pending {
            p.cancel.store(true, Ordering::Release);
        }
        self.bump();
        self.active = false;
        self.page = ServicePage::List;
        self.clear();
        self.query.clear();
        self.filter = ServiceFilter::All;
        self.notice = None;
    }
    pub fn enter(&mut self) {
        self.active = true;
        self.page = ServicePage::List;
    }
    pub fn catalogue_consent(&mut self, generation: u64) -> bool {
        if !self.current(generation) || self.page != ServicePage::List {
            return false;
        }
        self.bump();
        self.page = ServicePage::CatalogueConsent;
        self.notice = None;
        true
    }
    fn issue(&mut self, mode: Mode, request: Request) -> ServiceJob {
        self.bump();
        let stamp = Stamp {
            generation: self.generation,
            mode,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            stamp,
            cancel: cancel.clone(),
        });
        ServiceJob {
            stamp,
            request,
            cancel,
        }
    }
    pub fn start_catalogue(&mut self, generation: u64) -> Option<ServiceJob> {
        if !self.current(generation) || self.page != ServicePage::CatalogueConsent {
            return None;
        }
        self.clear();
        self.page = ServicePage::List;
        self.notice = None;
        Some(self.issue(Mode::Catalogue, Request::Catalogue))
    }
    pub fn row(&self, index: u32) -> Option<&ServiceCatalogueRow> {
        self.report
            .as_ref()
            .filter(|r| r.status.usable())?
            .rows
            .get(index as usize)
    }
    pub fn inspect(&mut self, generation: u64, index: u32, expected_key: &str) -> bool {
        if !self.current(generation)
            || self.page != ServicePage::List
            || !self.visible.contains(&index)
            || self.row(index).is_none_or(|r| r.key != expected_key)
        {
            return false;
        }
        self.bump();
        self.focused = Some(index);
        self.configuration = None;
        self.page = ServicePage::Detail(index);
        true
    }
    pub fn config_consent(&mut self, generation: u64, index: u32) -> bool {
        if !self.current(generation)
            || self.page != ServicePage::Detail(index)
            || self.row(index).is_none()
            || !self.session_current()
        {
            return false;
        }
        self.bump();
        self.configuration = None;
        self.page = ServicePage::ConfigConsent(index);
        true
    }
    pub fn start_config(&mut self, generation: u64, index: u32) -> Option<ServiceJob> {
        if !self.current(generation)
            || self.page != ServicePage::ConfigConsent(index)
            || !self.session_current()
        {
            return None;
        }
        let session = self.session.as_ref()?.clone();
        let key = self.row(index)?.key.clone();
        self.configuration = None;
        self.notice = None;
        self.page = ServicePage::Detail(index);
        Some(self.issue(
            Mode::Config(index),
            Request::Config {
                session,
                index,
                key,
            },
        ))
    }
    pub fn cancel(&mut self, generation: u64) -> bool {
        if !self.active || self.generation != generation || self.cancel_requested() {
            return false;
        }
        let Some(p) = &self.pending else { return false };
        p.cancel.store(true, Ordering::Release);
        self.bump();
        self.clear();
        self.page = ServicePage::List;
        self.notice =
            Some("Запрос отменён; прежние данные скрыты. Поздний результат не будет показан.");
        true
    }
    pub fn accept(&mut self, completion: ServiceCompletion) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|p| p.stamp != completion.stamp)
        {
            return false;
        }
        let pending = self.pending.take().expect("checked service request");
        if !self.active
            || self.generation != pending.stamp.generation
            || pending.cancel.load(Ordering::Acquire)
        {
            return true;
        }
        match (pending.stamp.mode, completion.response) {
            (Mode::Catalogue, Response::Catalogue(attempt)) => {
                let valid = attempt.report.validate().is_ok()
                    && match (attempt.report.status.usable(), attempt.session.as_ref()) {
                        (true, Some(session)) => {
                            std::ptr::eq(session.report(), attempt.report.as_ref())
                        }
                        (false, None) => true,
                        _ => false,
                    };
                self.clear();
                if valid {
                    self.report = Some(attempt.report);
                    self.session = attempt.session.filter(|s| s.is_current());
                    self.rebuild();
                } else {
                    self.report = Some(Arc::new(ServiceCatalogueReport::unobserved(
                        ServiceCatalogueStatus::InvalidMetadata,
                    )));
                }
            }
            (Mode::Config(index), Response::Config(mut report))
                if self.page == ServicePage::Detail(index) =>
            {
                let valid = self.row(index).is_some_and(|row| {
                    report.validate().is_ok()
                        && report
                            .key
                            .as_deref()
                            .is_none_or(|key| key == row.key.as_str())
                        && report.observation.as_ref().is_none_or(|obs| {
                            obs.kind == row.kind && report.key.as_deref() == Some(row.key.as_str())
                        })
                });
                if !valid
                    || matches!(
                        report.status,
                        ServiceConfigStatus::OwnerChanged
                            | ServiceConfigStatus::Cancelled
                            | ServiceConfigStatus::InvalidMetadata
                    )
                {
                    self.clear();
                    self.page = ServicePage::List;
                    self.notice = Some(match (valid, report.status) {
                        (true, ServiceConfigStatus::OwnerChanged) => {
                            "Текущий пользователь не подтверждён; прежний каталог скрыт."
                        }
                        (true, ServiceConfigStatus::Cancelled) => {
                            "Запрос конфигурации отменён; прежний каталог скрыт."
                        }
                        (true, ServiceConfigStatus::InvalidMetadata) => {
                            "Несогласованные сведения конфигурации; прежний каталог скрыт. Запросите новый список."
                        }
                        _ => "Результат не принят; прежний каталог скрыт. Запросите новый список.",
                    });
                } else {
                    if report.status == ServiceConfigStatus::Observed && !self.session_current() {
                        report.discard(ServiceConfigStatus::Stale);
                    }
                    if matches!(
                        report.status,
                        ServiceConfigStatus::Changed
                            | ServiceConfigStatus::NotFound
                            | ServiceConfigStatus::Stale
                    ) {
                        self.session = None;
                    }
                    self.configuration = Some(report);
                }
            }
            _ => {
                self.clear();
                self.page = ServicePage::List;
                self.notice = Some("Получен несогласованный ответ. Запросите новый список.");
            }
        }
        true
    }
    pub fn expiry_anchor(&self) -> Option<Weak<ServiceCatalogueSession>> {
        self.session.as_ref().map(Arc::downgrade)
    }
    pub fn matches_expiry(&self, anchor: &Weak<ServiceCatalogueSession>) -> bool {
        self.active
            && self
                .session
                .as_ref()
                .is_some_and(|session| Weak::ptr_eq(&Arc::downgrade(session), anchor))
    }
    pub fn expire(&mut self) -> bool {
        if self.session.as_ref().is_some_and(|s| !s.is_current()) {
            self.session = None;
            if self.busy() {
                return true;
            }
            self.bump();
            if let ServicePage::ConfigConsent(index) = self.page {
                self.page = ServicePage::Detail(index);
            }
            true
        } else {
            false
        }
    }
    pub fn set_query(&mut self, query: String) {
        if self.active && !self.busy() && self.page == ServicePage::List && self.query != query {
            self.query = query;
            self.bump();
            self.rebuild();
        }
    }
    pub fn set_filter(&mut self, generation: u64, filter: ServiceFilter) {
        if self.current(generation) && self.page == ServicePage::List && self.filter != filter {
            self.filter = filter;
            self.bump();
            self.rebuild();
        }
    }
    fn rebuild(&mut self) {
        let query = self.query.to_lowercase();
        self.visible = self
            .report
            .as_ref()
            .filter(|r| r.status.usable())
            .map_or_else(Vec::new, |report| {
                report
                    .rows
                    .iter()
                    .enumerate()
                    .filter_map(|(index, row)| {
                        (self.filter.matches(row)
                            && (query.is_empty()
                                || row.key.to_lowercase().contains(&query)
                                || row
                                    .display_name
                                    .as_ref()
                                    .is_some_and(|name| name.to_lowercase().contains(&query))))
                        .then_some(index as u32)
                    })
                    .collect()
            });
        self.focused = None;
        self.scroll = UniformListScrollHandle::default();
        self.horizontal = ScrollHandle::new();
    }
    pub fn step(&mut self, down: bool) -> Option<usize> {
        if !self.current(self.generation)
            || self.page != ServicePage::List
            || self.visible.is_empty()
        {
            return None;
        }
        let current = self
            .focused
            .and_then(|id| self.visible.iter().position(|v| *v == id));
        let pos = match current {
            Some(i) if down => (i + 1).min(self.visible.len() - 1),
            Some(i) => i.saturating_sub(1),
            None if down => 0,
            None => self.visible.len() - 1,
        };
        self.focused = self.visible.get(pos).copied();
        Some(pos)
    }
    pub fn back(&mut self, generation: u64) -> bool {
        if !self.current(generation) {
            return false;
        }
        self.page = match self.page {
            ServicePage::CatalogueConsent | ServicePage::Detail(_) => ServicePage::List,
            ServicePage::ConfigConsent(index) => ServicePage::Detail(index),
            ServicePage::List => return false,
        };
        self.configuration = None;
        self.bump();
        true
    }
}
impl Drop for ServiceView {
    fn drop(&mut self) {
        self.leave()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{ServiceCatalogueCoverage, TimestampMs};
    #[test]
    fn explicit_consent_and_actual_session_required_and_cancel_drops_late_ack() {
        let mut view = ServiceView::default();
        view.enter();
        assert!(view.start_catalogue(view.generation()).is_none());
        let old = view.generation();
        assert!(view.catalogue_consent(old));
        assert!(view.start_catalogue(old).is_none());
        let job = view.start_catalogue(view.generation()).unwrap();
        let now = TimestampMs::new(1).unwrap();
        let report = ServiceCatalogueReport {
            status: ServiceCatalogueStatus::Complete,
            coverage: ServiceCatalogueCoverage {
                enum_calls: 1,
                exhausted: true,
                ..Default::default()
            },
            rows: Vec::new(),
            started_at: Some(now),
            finished_at: Some(now),
        };
        assert!(report.validate().is_ok());
        assert!(view.accept(ServiceCompletion {
            stamp: job.stamp,
            response: Response::Catalogue(ServiceCatalogueAttempt {
                report: Arc::new(report),
                session: None
            })
        }));
        assert_eq!(
            view.report.as_ref().unwrap().status,
            ServiceCatalogueStatus::InvalidMetadata
        );
        assert!(!view.session_current());
        assert!(view.catalogue_consent(view.generation()));
        let job = view.start_catalogue(view.generation()).unwrap();
        assert!(view.cancel(view.generation()));
        assert!(view.accept(ServiceCompletion {
            stamp: job.stamp,
            response: Response::Catalogue(ServiceCatalogueAttempt {
                report: Arc::new(ServiceCatalogueReport::unobserved(
                    ServiceCatalogueStatus::Unavailable
                )),
                session: None
            })
        }));
        assert!(!view.busy());
        assert!(view.report.is_none());
    }
}
