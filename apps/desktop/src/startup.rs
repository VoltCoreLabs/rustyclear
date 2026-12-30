//! Explicit RAM-only metadata from the current user's fixed Run/RunOnce keys.
use gpui::{ScrollHandle, UniformListScrollHandle};
use rustyclear_domain::{
    StartupCatalogueReport, StartupCatalogueRow, StartupCatalogueStatus, StartupSource,
    StartupValueName,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupFilter {
    All,
    Run,
    RunOnce,
}
impl StartupFilter {
    pub const ALL: [Self; 3] = [Self::All, Self::Run, Self::RunOnce];
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::Run => "Run",
            Self::RunOnce => "RunOnce",
        }
    }
    fn matches(self, source: StartupSource) -> bool {
        match self {
            Self::All => true,
            Self::Run => source == StartupSource::Run,
            Self::RunOnce => source == StartupSource::RunOnce,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupPage {
    List,
    Consent,
    Detail(u16),
}
struct Pending {
    generation: u64,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct StartupJob {
    generation: u64,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct StartupCompletion {
    generation: u64,
    report: StartupCatalogueReport,
}
impl StartupJob {
    pub fn run(self) -> StartupCompletion {
        StartupCompletion {
            generation: self.generation,
            report: rustyclear_engine::startup::inspect_startup_catalogue(&self.cancel),
        }
    }
}
pub(crate) struct StartupView {
    active: bool,
    generation: u64,
    pub page: StartupPage,
    pub report: Option<StartupCatalogueReport>,
    pub filter: StartupFilter,
    pub query: String,
    pub visible: Vec<u16>,
    pub focused: Option<u16>,
    pub notice: Option<&'static str>,
    pub scroll: UniformListScrollHandle,
    pub horizontal: ScrollHandle,
    pending: Option<Pending>,
}
impl Default for StartupView {
    fn default() -> Self {
        Self {
            active: false,
            generation: 0,
            page: StartupPage::List,
            report: None,
            filter: StartupFilter::All,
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
impl StartupView {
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
    fn bump(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }
    fn current(&self, generation: u64) -> bool {
        self.active && self.generation == generation && !self.busy()
    }
    fn reset_rows(&mut self) {
        self.report = None;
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
        self.page = StartupPage::List;
        self.reset_rows();
        self.query.clear();
        self.filter = StartupFilter::All;
        self.notice = None;
    }
    pub fn enter(&mut self) {
        self.active = true;
        self.page = StartupPage::List;
    }
    pub fn consent(&mut self, generation: u64) -> bool {
        if !self.current(generation) || self.page != StartupPage::List {
            return false;
        }
        self.bump();
        self.page = StartupPage::Consent;
        true
    }
    pub fn start(&mut self, generation: u64) -> Option<StartupJob> {
        if !self.current(generation) || self.page != StartupPage::Consent {
            return None;
        }
        self.reset_rows();
        self.page = StartupPage::List;
        self.notice = None;
        self.bump();
        let cancel = Arc::new(AtomicBool::new(false));
        let generation = self.generation;
        self.pending = Some(Pending {
            generation,
            cancel: cancel.clone(),
        });
        Some(StartupJob { generation, cancel })
    }
    pub fn cancel(&mut self, generation: u64) -> bool {
        if !self.active || self.generation != generation || self.cancel_requested() {
            return false;
        }
        let Some(p) = &self.pending else {
            return false;
        };
        p.cancel.store(true, Ordering::Release);
        self.bump();
        self.reset_rows();
        self.page = StartupPage::List;
        self.notice =
            Some("Отмена запрошена; прежние строки скрыты, поздний результат не будет показан.");
        true
    }
    pub fn accept(&mut self, completion: StartupCompletion) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|p| p.generation != completion.generation)
        {
            return false;
        }
        let pending = self.pending.take().expect("checked startup request");
        if !self.active
            || self.generation != pending.generation
            || pending.cancel.load(Ordering::Acquire)
        {
            return true;
        }
        self.reset_rows();
        if completion.report.validate().is_ok() {
            self.report = Some(completion.report);
            self.rebuild();
        } else {
            self.notice =
                Some("Получен несогласованный ответ. Строки скрыты; запросите новый список.");
        }
        true
    }
    pub fn row(&self, index: u16) -> Option<&StartupCatalogueRow> {
        self.report
            .as_ref()
            .filter(|r| r.status == StartupCatalogueStatus::Observed)?
            .rows
            .get(usize::from(index))
    }
    pub fn inspect(
        &mut self,
        generation: u64,
        index: u16,
        source: StartupSource,
        ordinal: u16,
    ) -> bool {
        if !self.current(generation)
            || self.page != StartupPage::List
            || !self.visible.contains(&index)
            || self
                .row(index)
                .is_none_or(|row| row.source != source || row.ordinal != ordinal)
        {
            return false;
        }
        self.bump();
        self.focused = Some(index);
        self.page = StartupPage::Detail(index);
        true
    }
    pub fn back(&mut self, generation: u64) -> bool {
        if !self.current(generation) || self.page == StartupPage::List {
            return false;
        }
        self.bump();
        self.page = StartupPage::List;
        true
    }
    pub fn set_query(&mut self, query: String) {
        if self.active && !self.busy() && self.page == StartupPage::List && self.query != query {
            self.query = query;
            self.bump();
            self.rebuild();
        }
    }
    pub fn set_filter(&mut self, generation: u64, filter: StartupFilter) {
        if self.current(generation) && self.page == StartupPage::List && self.filter != filter {
            self.filter = filter;
            self.bump();
            self.rebuild();
        }
    }
    fn rebuild(&mut self) {
        let query = self.query.to_ascii_lowercase();
        self.visible = self
            .report
            .as_ref()
            .filter(|r| r.status == StartupCatalogueStatus::Observed)
            .map_or_else(Vec::new, |report| {
                report
                    .rows
                    .iter()
                    .enumerate()
                    .filter_map(|(index, row)| {
                        let matches_name = match &row.name {
                            StartupValueName::Named(name) => {
                                name.to_ascii_lowercase().contains(&query)
                            }
                            _ => false,
                        };
                        (self.filter.matches(row.source) && (query.is_empty() || matches_name))
                            .then_some(index as u16)
                    })
                    .collect()
            });
        self.focused = None;
        self.scroll = UniformListScrollHandle::default();
        self.horizontal = ScrollHandle::new();
    }
    pub fn step(&mut self, down: bool) -> Option<usize> {
        if !self.current(self.generation)
            || self.page != StartupPage::List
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
}
impl Drop for StartupView {
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        StartupCoverage, StartupSourceReport, StartupSourceStatus, TimestampMs,
    };
    #[test]
    fn current_consent_selection_and_late_cancel_are_exact() {
        let mut state = StartupView::default();
        state.enter();
        let g = state.generation();
        assert!(state.start(g).is_none());
        assert!(state.consent(g));
        assert!(state.start(g).is_none());
        let job = state.start(state.generation()).unwrap();
        let now = TimestampMs::new(1).unwrap();
        let report = StartupCatalogueReport {
            status: StartupCatalogueStatus::Observed,
            sources: [
                StartupSourceReport {
                    source: StartupSource::Run,
                    status: StartupSourceStatus::Complete,
                    coverage: StartupCoverage {
                        enum_calls: 3,
                        examined: 2,
                        emitted: 2,
                        withheld: 1,
                        exhausted: true,
                        stable_value_count: Some(2),
                        ..StartupCoverage::default()
                    },
                },
                StartupSourceReport::unobserved(
                    StartupSource::RunOnce,
                    StartupSourceStatus::Absent,
                ),
            ],
            rows: vec![
                StartupCatalogueRow {
                    source: StartupSource::Run,
                    ordinal: 0,
                    name: StartupValueName::Named("Fixture".into()),
                    value_type: 1,
                    byte_count: 8,
                },
                StartupCatalogueRow {
                    source: StartupSource::Run,
                    ordinal: 1,
                    name: StartupValueName::NamedWithheld,
                    value_type: 1,
                    byte_count: 8,
                },
            ],
            started_at: Some(now),
            finished_at: Some(now),
        };
        assert!(report.validate().is_ok());
        assert!(state.accept(StartupCompletion {
            generation: job.generation,
            report: report.clone()
        }));
        assert_eq!(state.visible, vec![0, 1]);
        let g = state.generation();
        assert!(!state.inspect(g, 0, StartupSource::RunOnce, 0));
        state.set_query("fixture".into());
        assert_eq!(state.visible, vec![0]);
        assert!(!state.inspect(g, 0, StartupSource::Run, 0));
        assert!(state.inspect(state.generation(), 0, StartupSource::Run, 0));
        assert!(state.back(state.generation()));
        assert!(state.consent(state.generation()));
        let job = state.start(state.generation()).unwrap();
        assert!(state.cancel(state.generation()));
        state.leave();
        state.enter();
        assert!(state.busy() && state.report.is_none());
        assert!(state.accept(StartupCompletion {
            generation: job.generation,
            report
        }));
        assert!(!state.busy() && state.report.is_none());
    }
}
