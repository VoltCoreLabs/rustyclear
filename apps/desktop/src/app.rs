use std::time::{Duration, Instant};

use gpui::{
    AppContext, Context, Entity, FocusHandle, Focusable, Font, IntoElement, Render, ScrollStrategy,
    Subscription, Window, actions,
};
use rustyclear_domain::ApplicationId;
use rustyclear_ui::{
    components::{
        programs::{ProgramColumn, ProgramRowEvent},
        search::{SearchChanged, SearchInput, SearchPasteError},
    },
    theme::{Palette, ThemeMode, font_for_ui},
};
use rustyclear_windows::{HostStatus, probe_host};

use crate::{
    inventory::{Inventory, ScanPhase, query::Filter},
    review::{ReviewContent, ReviewState},
    storage_worker::{StorageState, ThemeState},
    views,
};

actions!(
    rustyclear,
    [
        FocusNext,
        FocusPrevious,
        Activate,
        Refresh,
        ListNext,
        ListPrevious,
        ListExtendNext,
        ListExtendPrevious,
        ListToggle,
        ListOpen,
        ListSelectAll,
        FocusSearch,
        CloseDetails
    ]
);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Overview,
    Programs,
    History,
    Settings,
}

#[derive(Clone, Copy)]
pub(super) enum Command {
    Open(Page),
    SetTheme(ThemeMode),
    Refresh,
    CancelScan,
    CycleFilter(Filter),
    ClearSelection,
    ToggleCoverage,
    CycleSort,
    StartReview,
    RecheckReview,
    CloseReview,
}

pub(super) struct Desktop {
    pub page: Page,
    pub theme: ThemeMode,
    pub font: Font,
    pub has_local_font: bool,
    pub found_host: Option<HostStatus>,
    pub probe_error: Option<String>,
    pub probing: bool,
    pub storage: StorageState,
    pub inventory: Inventory,
    pub review: ReviewState,
    pub review_open_focus: FocusHandle,
    pub review_back_focus: FocusHandle,
    pub review_recheck_focus: FocusHandle,
    pub search: Entity<SearchInput>,
    search_palette: Palette,
    pub programs_focus: FocusHandle,
    pub table_focus: FocusHandle,
    pub details_focus: FocusHandle,
    pub filter_focus: [FocusHandle; 5],
    pub cancel_focus: FocusHandle,
    pub selection_focus: FocusHandle,
    pub coverage_focus: FocusHandle,
    pub sort_focus: FocusHandle,
    pub overview_programs_focus: FocusHandle,
    _search: Subscription,
    pub overview_focus: FocusHandle,
    pub history_focus: FocusHandle,
    pub settings_focus: FocusHandle,
    pub refresh_focus: FocusHandle,
    pub theme_focus: [FocusHandle; 3],
    pub closing_since: Option<Instant>,
    _appearance: Subscription,
}

impl Desktop {
    pub fn new(window: &mut Window, cx: &mut Context<Self>, has_local_font: bool) -> Self {
        let appearance = cx.observe_window_appearance(window, |_, _, cx| cx.notify());
        let search_palette = Palette::for_appearance(ThemeMode::System, window.appearance());
        let search = cx.new(|cx| {
            let mut input = SearchInput::new(search_palette, cx);
            input.set_paste_reader(
                || rustyclear_windows::read_query_clipboard_text().map_err(|_| SearchPasteError),
                cx,
            );
            input
        });
        let search_subscription = cx.subscribe_in(
            &search,
            window,
            |this, _, event: &SearchChanged, window, cx| {
                this.inventory.set_text(event.query.to_string());
                this.queue_query(window, cx);
                cx.notify();
            },
        );
        let mut desktop = Self {
            page: Page::Overview,
            theme: ThemeMode::System,
            font: font_for_ui(has_local_font),
            has_local_font,
            found_host: None,
            probe_error: None,
            probing: false,
            storage: StorageState::new(),
            inventory: Inventory::new(),
            review: ReviewState::default(),
            review_open_focus: cx.focus_handle().tab_index(17).tab_stop(true),
            review_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            review_recheck_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            search,
            search_palette,
            programs_focus: cx.focus_handle().tab_index(2).tab_stop(true),
            table_focus: cx.focus_handle().tab_index(13).tab_stop(true),
            details_focus: cx.focus_handle().tab_index(14).tab_stop(true),
            filter_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(7 + i as isize).tab_stop(true)
            }),
            cancel_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            selection_focus: cx.focus_handle().tab_index(12).tab_stop(true),
            coverage_focus: cx.focus_handle().tab_index(15).tab_stop(true),
            sort_focus: cx.focus_handle().tab_index(16).tab_stop(true),
            overview_programs_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            _search: search_subscription,
            overview_focus: cx.focus_handle().tab_index(1).tab_stop(true),
            history_focus: cx.focus_handle().tab_index(3).tab_stop(true),
            settings_focus: cx.focus_handle().tab_index(4).tab_stop(true),
            refresh_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            theme_focus: [
                cx.focus_handle().tab_index(5).tab_stop(true),
                cx.focus_handle().tab_index(6).tab_stop(true),
                cx.focus_handle().tab_index(7).tab_stop(true),
            ],
            closing_since: None,
            _appearance: appearance,
        };
        let view = cx.weak_entity();
        // Never block the native close callback on SQLite. Briefly defer exit
        // while a requested theme write is pending, then close after its ack.
        window.on_window_should_close(cx, move |_, cx| {
            let Some(view) = view.upgrade() else {
                return true;
            };
            view.update(cx, |this, cx| {
                if !this.storage.saving() && this.inventory.phase != ScanPhase::Saving {
                    return true;
                }
                if this
                    .closing_since
                    .is_some_and(|start| start.elapsed() >= Duration::from_secs(5))
                {
                    return true;
                }
                this.closing_since.get_or_insert_with(Instant::now);
                cx.notify();
                false
            })
        });
        window.focus(&desktop.overview_focus);
        desktop.refresh_host(cx);
        desktop.storage.refresh();
        desktop.poll_storage(window, cx);
        desktop
    }

    pub(super) fn dispatch(
        &mut self,
        command: Command,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match command {
            Command::Open(page) => {
                self.review.close();
                self.page = page;
                if page == Page::History {
                    self.storage.refresh();
                }
            }
            Command::SetTheme(mode) => {
                if self.theme != mode || !matches!(self.storage.theme, ThemeState::Saved) {
                    self.theme = mode;
                    self.storage.select_theme(mode);
                }
            }
            Command::Refresh => {
                if self.page == Page::Programs {
                    if self.review.active.is_some() {
                        let current = self.inventory.review_target();
                        if !self.review.invalidated()
                            && current.as_ref().is_some_and(|target| {
                                self.review.eligible(target) && self.review.current(Some(target))
                            })
                        {
                            self.start_review(true, window, cx);
                        } else {
                            // Explicit Refresh on an invalid preview refreshes the
                            // actual inventory, rather than retrying stale evidence.
                            self.review.close();
                            window.focus(&self.refresh_focus);
                            self.start_inventory(window, cx);
                        }
                    } else {
                        self.start_inventory(window, cx);
                    }
                } else {
                    if self.page == Page::Overview {
                        self.refresh_host(cx);
                    }
                    self.storage.refresh();
                }
            }
            Command::CancelScan => self.inventory.cancel(),
            Command::CycleFilter(filter) => {
                self.inventory.filter(filter);
                self.queue_query(window, cx);
            }
            Command::ClearSelection => {
                self.inventory.selection.clear();
                self.validate_review_target();
            }
            Command::ToggleCoverage => self.inventory.show_coverage = !self.inventory.show_coverage,
            Command::CycleSort => {
                let sort = self.inventory.query.sort;
                let column = if sort.descending {
                    let index = ProgramColumn::ALL
                        .iter()
                        .position(|column| *column == sort.column)
                        .unwrap_or(0);
                    ProgramColumn::ALL[(index + 1) % ProgramColumn::ALL.len()]
                } else {
                    sort.column
                };
                self.sort_programs(column, window, cx);
            }
            Command::StartReview => self.start_review(false, window, cx),
            Command::RecheckReview => self.start_review(true, window, cx),
            Command::CloseReview => self.close_review(window, cx),
        }
        self.poll_storage(window, cx);
        cx.notify();
    }

    fn poll_storage(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.storage.polling || !self.storage.busy() {
            return;
        }
        self.storage.polling = true;
        let timer = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                timer.timer(Duration::from_millis(40)).await;
                let result = view.update_in(cx, |this, window, cx| {
                    let changed = this.storage.poll(&mut this.theme);
                    this.accept_inventory_commit(window, cx);
                    this.accept_review_result(window, cx);
                    let busy = this.storage.busy();
                    if !busy {
                        this.storage.polling = false;
                    }
                    if this.closing_since.is_some()
                        && !this.storage.saving()
                        && this.inventory.phase != ScanPhase::Saving
                    {
                        this.closing_since = None;
                        if !matches!(this.storage.theme, ThemeState::Error(_))
                            && this.inventory.error.is_none()
                        {
                            window.remove_window();
                            return false;
                        }
                    }
                    if changed {
                        cx.notify();
                    }
                    busy
                });
                if !matches!(result, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn start_inventory(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.inventory.busy() {
            return;
        }
        self.review
            .invalidate("Список программ обновляется. Прежняя проверка недействительна.");
        self.inventory.start();
        if !self.inventory.scanning() {
            return;
        }
        let timer = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                timer.timer(Duration::from_millis(30)).await;
                let update = view.update_in(cx, |this, window, cx| {
                    let (changed, commit) = this.inventory.poll_scan();
                    if let Some(commit) = commit {
                        this.storage.queue_inventory(commit);
                        this.accept_inventory_commit(window, cx);
                        this.accept_review_result(window, cx);
                        this.poll_storage(window, cx);
                    }
                    if changed {
                        cx.notify();
                    }
                    this.inventory.scanning()
                });
                if !matches!(update, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn accept_inventory_commit(&mut self, window: &Window, cx: &mut Context<Self>) {
        if let Some(result) = self.storage.inventory_result.take()
            && self.inventory.accept_commit(result)
        {
            self.queue_query(window, cx);
        }
    }

    pub(crate) fn sort_programs(
        &mut self,
        column: ProgramColumn,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.inventory.sort(column);
        self.queue_query(window, cx);
        cx.notify();
    }

    fn queue_query(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.inventory.query_running {
            return;
        }
        self.inventory.query_running = true;
        let executor = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                executor.timer(Duration::from_millis(180)).await;
                let Ok((revision, catalog, query)) =
                    view.update_in(cx, |this, _, _| this.inventory.query_job())
                else {
                    break;
                };
                let visible = executor
                    .spawn(async move { query.evaluate(&catalog) })
                    .await;
                let applied = view.update_in(cx, |this, window, cx| {
                    if this.inventory.apply_query(revision, visible) {
                        this.inventory.query_running = false;
                        this.validate_review_target();
                        if this.inventory.selection.inspector.is_none()
                            && this.details_focus.is_focused(window)
                        {
                            window.focus(&this.table_focus);
                        }
                        cx.notify();
                        true
                    } else {
                        false
                    }
                });
                if !matches!(applied, Ok(false)) {
                    break;
                }
            }
        })
        .detach();
    }

    pub(crate) fn program_row(
        &mut self,
        id: ApplicationId,
        event: ProgramRowEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.inventory.row_event(id, event);
        self.validate_review_target();
        if matches!(
            event,
            ProgramRowEvent::Details
                | ProgramRowEvent::Click {
                    double_click: true,
                    ..
                }
        ) {
            window.focus(&self.details_focus);
        } else {
            window.focus(&self.table_focus);
        }
        cx.notify();
    }

    pub(crate) fn list_step(&mut self, down: bool, extend: bool, cx: &mut Context<Self>) {
        if let Some(index) = self.inventory.step(down, extend) {
            self.inventory
                .scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }

    pub(crate) fn open_focused(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.inventory.open_focused();
        self.validate_review_target();
        if self.inventory.selection.inspector.is_some() {
            window.focus(&self.details_focus);
        }
        cx.notify();
    }

    pub(crate) fn close_details(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.inventory.selection.inspector.take().is_some() {
            self.validate_review_target();
            window.focus(&self.table_focus);
            cx.notify();
        }
    }

    pub(crate) fn focus_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.inventory.selection.inspector = None;
        self.validate_review_target();
        cx.notify();
        window.focus(&self.search.read(cx).focus_handle(cx));
    }

    fn start_review(&mut self, recheck: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.review.loading() {
            return;
        }
        let Some(target) = self.inventory.review_target() else {
            self.review.invalidate("Выбранная запись больше не подтверждена текущим каталогом. Вернитесь к списку программ.");
            cx.notify();
            return;
        };
        if recheck && (self.review.invalidated() || !self.review.current(Some(&target))) {
            self.review
                .invalidate("Наблюдение устарело или изменилось. Обновите список программ.");
            cx.notify();
            return;
        }
        let Some(request) = self.review.begin(target, recheck) else {
            cx.notify();
            return;
        };
        self.storage.queue_review(request);
        self.accept_review_result(window, cx);
        self.poll_storage(window, cx);
        window.focus(&self.review_back_focus);
        cx.notify();
    }

    fn validate_review_target(&mut self) {
        if self.review.active.is_some()
            && !self.review.current(self.inventory.review_target().as_ref())
        {
            self.review.invalidate(
                "Выбранное приложение или наблюдение изменилось. Прежняя проверка недействительна.",
            );
        }
    }

    fn accept_review_result(&mut self, window: &Window, cx: &mut Context<Self>) {
        let Some(result) = self.storage.review_result.take() else {
            return;
        };
        self.validate_review_target();
        let sequence = result.sequence;
        if !self.review.accept(result) {
            return;
        }
        cx.notify();
        if !self
            .review
            .active
            .as_ref()
            .is_some_and(|session| matches!(session.content, ReviewContent::Ready(_)))
        {
            return;
        }
        let timer = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                timer.timer(Duration::from_millis(500)).await;
                let update = view.update_in(cx, |this, _, cx| {
                    let fresh = this.review.check_expiry(sequence);
                    if !fresh {
                        cx.notify();
                    }
                    fresh
                });
                if !matches!(update, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn close_review(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.review.close();
        if self
            .inventory
            .review_target()
            .is_some_and(|target| self.review.eligible(&target))
        {
            window.focus(&self.review_open_focus);
        } else if self.inventory.inspected().is_some() {
            window.focus(&self.details_focus);
        } else {
            window.focus(&self.table_focus);
        }
        cx.notify();
    }

    fn refresh_host(&mut self, cx: &mut Context<Self>) {
        if self.probing {
            return;
        }
        self.probing = true;
        self.probe_error = None;
        let worker = cx.background_executor().spawn(async { probe_host() });
        cx.spawn(async move |view, cx| {
            let result = worker.await;
            let _ = view.update(cx, |this, cx| {
                this.probing = false;
                match result {
                    Ok(host) => this.found_host = Some(host),
                    Err(error) => this.probe_error = Some(error.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for Desktop {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = Palette::for_appearance(self.theme, window.appearance());
        if self.search_palette != palette {
            self.search_palette = palette;
            self.search
                .update(cx, |search, cx| search.set_palette(palette, cx));
        }
        views::render(self, window, cx)
    }
}
