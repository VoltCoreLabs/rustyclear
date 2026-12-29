use std::time::{Duration, Instant};

use gpui::{
    AppContext, ClipboardItem, Context, Entity, FocusHandle, Focusable, Font, IntoElement, Pixels,
    Point, Render, ScrollHandle, ScrollStrategy, Subscription, Window, actions, point, px,
};
use rustyclear_domain::{ApplicationId, OperationId};
use rustyclear_ui::{
    components::{
        HistoryErrorLocation,
        navigation::SidebarPreference,
        programs::{
            ProgramColumn, ProgramIcon, ProgramInspectorResizeEvent, ProgramMenuAction,
            ProgramResizeEvent, ProgramRowEvent,
        },
        search::{SearchChanged, SearchInput, SearchPasteError},
    },
    theme::{Density, Palette, ThemeMode, font_for_ui},
};
use rustyclear_windows::{HostStatus, probe_host};

use crate::{
    helper_diagnostics::HelperDiagnostics,
    history_state::{HistoryRequest, HistoryView},
    inventory::{
        Inventory, ScanPhase,
        icons::Icons,
        path_actions::{PathAction, PathActions, perform},
        query::Filter,
    },
    loaded_scope::{LoadedScope, ScopeConfirmation},
    navigation::SidebarGroup,
    program_menu::ProgramMenu,
    review::{ReviewContent, ReviewState},
    shell::{self, ShellView},
    storage_worker::{LayoutState, ShellState, StorageState, ThemeState},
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
        CloseDetails,
        OpenProgramMenu,
        CloseProgramMenu,
        MenuNext,
        MenuPrevious,
        CopyProgramPath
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
    ToggleColumn(ProgramColumn),
    ToggleDensity,
    ToggleColumns,
    ResetLayout,
    RetryLayoutSave,
    EnterLoadedScope,
    ListLoadedProfiles(u64),
    ScanLoadedProfile(ScopeConfirmation),
    CancelLoadedScope,
    LeaveLoadedScope,
    SetSidebarPreference(SidebarPreference),
    ToggleSidebarCompact,
    ToggleSidebarGroup(SidebarGroup),
    RetryShellSave,
    HistoryRefresh(u64),
    HistoryListMove(u64, bool),
    HistoryStepMove(u64, bool),
    HistoryAuditMove(u64, bool),
    HistoryBack(u64),
    CheckProtectedHelper(u64),
    CancelProtectedHelper(u64),
}

pub(super) struct Desktop {
    pub page: Page,
    pub theme: ThemeMode,
    pub font: Font,
    pub has_local_font: bool,
    pub found_host: Option<HostStatus>,
    pub probe_error: Option<String>,
    pub probing: bool,
    pub helper_diagnostics: HelperDiagnostics,
    pub helper_check_focus: FocusHandle,
    pub helper_cancel_focus: FocusHandle,
    pub storage: StorageState,
    pub shell: ShellView,
    pub sidebar_preference: SidebarPreference,
    pub sidebar_groups: [bool; 3],
    pub sidebar_group_focus: [FocusHandle; 3],
    pub sidebar_toggle_focus: FocusHandle,
    pub sidebar_preference_focus: [FocusHandle; 3],
    pub shell_retry_focus: FocusHandle,
    effective_sidebar_compact: bool,
    shell_save_running: bool,
    pub inventory: Inventory,
    pub loaded_scope: LoadedScope,
    pub loaded_scope_open_focus: FocusHandle,
    pub loaded_scope_list_focus: FocusHandle,
    pub loaded_scope_scan_focus: FocusHandle,
    pub loaded_scope_cancel_focus: FocusHandle,
    pub loaded_scope_return_focus: FocusHandle,
    pub icons: Icons,
    pub program_menu: Option<ProgramMenu>,
    pub menu_focus: [FocusHandle; 4],
    pub path_actions: PathActions,
    #[cfg(test)]
    fixture_mode: bool,
    pub review: ReviewState,
    pub review_open_focus: FocusHandle,
    pub review_back_focus: FocusHandle,
    pub review_recheck_focus: FocusHandle,
    pub columns_focus: FocusHandle,
    pub column_focus: [FocusHandle; 6],
    pub density_focus: FocusHandle,
    pub reset_layout_focus: FocusHandle,
    pub retry_layout_focus: FocusHandle,
    pub search: Entity<SearchInput>,
    search_palette: Palette,
    inspector_overlay: bool,
    pub programs_focus: FocusHandle,
    pub table_focus: FocusHandle,
    pub details_focus: FocusHandle,
    pub filter_focus: [FocusHandle; 6],
    pub cancel_focus: FocusHandle,
    pub selection_focus: FocusHandle,
    pub coverage_focus: FocusHandle,
    pub sort_focus: FocusHandle,
    pub overview_programs_focus: FocusHandle,
    _search: Subscription,
    pub overview_focus: FocusHandle,
    pub history_focus: FocusHandle,
    pub history: HistoryView,
    pub history_row_focus: Vec<FocusHandle>,
    pub history_row_scroll: ScrollHandle,
    pub history_detail_scroll: ScrollHandle,
    history_row_subscriptions: Vec<Subscription>,
    pub history_copy_focus: Vec<(HistoryErrorLocation, FocusHandle)>,
    pub history_back_focus: FocusHandle,
    pub history_refresh_focus: FocusHandle,
    pub history_list_prev_focus: FocusHandle,
    pub history_list_next_focus: FocusHandle,
    pub history_step_prev_focus: FocusHandle,
    pub history_step_next_focus: FocusHandle,
    pub history_audit_prev_focus: FocusHandle,
    pub history_audit_next_focus: FocusHandle,
    pub settings_focus: FocusHandle,
    pub refresh_focus: FocusHandle,
    pub theme_focus: [FocusHandle; 3],
    pub closing_since: Option<Instant>,
    _appearance: Subscription,
    _activation: Subscription,
    _table_blur: Subscription,
    _bounds: Subscription,
}

impl Desktop {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        has_local_font: bool,
        storage: StorageState,
        initial_theme: ThemeMode,
        initial_shell: Option<rustyclear_storage::ShellPreferences>,
    ) -> Self {
        // Synchronous startup lifecycle only; normal GPUI creation remains
        // visible and no asynchronous preference result may reposition it.
        let restore_feedback = shell::restore_once(
            window,
            initial_shell.and_then(|preferences| preferences.window),
        );
        let shell = ShellView::new(initial_shell, shell::capture(window), restore_feedback);
        let initial_navigation = initial_shell.unwrap_or_default();
        let sidebar_preference = shell::ui_sidebar(initial_navigation.sidebar);
        let effective_sidebar_compact = sidebar_preference.compact(window.viewport_size().width);
        let bounds = cx.observe_window_bounds(window, |this, window, cx| {
            this.capture_shell_bounds(window, cx);
            this.sync_sidebar_focus(window);
            this.schedule_shell_save(window, cx);
        });
        let appearance = cx.observe_window_appearance(window, |_, _, cx| cx.notify());
        let activation = cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() {
                this.inventory.layout.cancel(&mut this.inventory.columns);
                if this.program_menu.take().is_some() {
                    window.focus(&this.table_focus)
                }
                this.path_actions.cancel();
                cx.notify();
            }
        });
        let table_focus = cx.focus_handle().tab_index(13).tab_stop(true);
        let table_blur = cx.on_blur(&table_focus, window, |this, window, cx| {
            if !this.table_focus.is_focused(window) && this.path_actions.busy() {
                this.path_actions.cancel();
                cx.notify();
            }
        });
        let search_palette = Palette::for_appearance(initial_theme, window.appearance());
        let search = cx.new(|cx| {
            let mut input = SearchInput::new(search_palette, cx);
            #[cfg(test)]
            input.set_clipboard_writes_enabled(false, cx);
            input.set_paste_reader(
                || {
                    #[cfg(test)]
                    {
                        Err(SearchPasteError)
                    }
                    #[cfg(not(test))]
                    {
                        rustyclear_windows::read_query_clipboard_text()
                            .map_err(|_| SearchPasteError)
                    }
                },
                cx,
            );
            input
        });
        let search_subscription = cx.subscribe_in(
            &search,
            window,
            |this, _, event: &SearchChanged, window, cx| {
                if this.loaded_scope.active {
                    return;
                }
                this.inventory.set_text(event.query.to_string());
                this.queue_query(window, cx);
                cx.notify();
            },
        );
        let mut desktop = Self {
            page: Page::Overview,
            theme: initial_theme,
            font: font_for_ui(has_local_font),
            has_local_font,
            found_host: None,
            probe_error: None,
            probing: false,
            helper_diagnostics: HelperDiagnostics::default(),
            helper_check_focus: cx.focus_handle().tab_index(12).tab_stop(true),
            helper_cancel_focus: cx.focus_handle().tab_index(13).tab_stop(true),
            storage,
            shell,
            sidebar_preference,
            sidebar_groups: initial_navigation.groups_expanded,
            sidebar_group_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index([-7, -4, -3][i]).tab_stop(true)
            }),
            sidebar_toggle_focus: cx.focus_handle().tab_index(-8).tab_stop(true),
            sidebar_preference_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(8 + i as isize).tab_stop(true)
            }),
            shell_retry_focus: cx.focus_handle().tab_index(11).tab_stop(true),
            effective_sidebar_compact,
            shell_save_running: false,
            inventory: Inventory::new(),
            loaded_scope: LoadedScope::default(),
            loaded_scope_open_focus: cx.focus_handle().tab_index(32).tab_stop(true),
            loaded_scope_list_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            loaded_scope_scan_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            loaded_scope_cancel_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            loaded_scope_return_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            icons: Icons::default(),
            program_menu: None,
            menu_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(28 + i as isize).tab_stop(true)
            }),
            path_actions: PathActions::default(),
            #[cfg(test)]
            fixture_mode: false,
            review: ReviewState::default(),
            review_open_focus: cx.focus_handle().tab_index(17).tab_stop(true),
            review_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            review_recheck_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            columns_focus: cx.focus_handle().tab_index(18).tab_stop(true),
            column_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(19 + i as isize).tab_stop(true)
            }),
            density_focus: cx.focus_handle().tab_index(25).tab_stop(true),
            reset_layout_focus: cx.focus_handle().tab_index(26).tab_stop(true),
            retry_layout_focus: cx.focus_handle().tab_index(27).tab_stop(true),
            search,
            search_palette,
            inspector_overlay: window.viewport_size().width
                < gpui::px(rustyclear_ui::theme::geometry::INSPECTOR_OVERLAY_THRESHOLD),
            programs_focus: cx.focus_handle().tab_index(-5).tab_stop(true),
            table_focus,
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
            overview_focus: cx.focus_handle().tab_index(-6).tab_stop(true),
            history_focus: cx.focus_handle().tab_index(-2).tab_stop(true),
            history: HistoryView::default(),
            history_row_focus: Vec::new(),
            history_row_scroll: ScrollHandle::new(),
            history_detail_scroll: ScrollHandle::new(),
            history_row_subscriptions: Vec::new(),
            history_copy_focus: Vec::new(),
            history_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            history_refresh_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            history_list_prev_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            history_list_next_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            history_step_prev_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            history_step_next_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            history_audit_prev_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            history_audit_next_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            settings_focus: cx.focus_handle().tab_index(-1).tab_stop(true),
            refresh_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            theme_focus: [
                cx.focus_handle().tab_index(5).tab_stop(true),
                cx.focus_handle().tab_index(6).tab_stop(true),
                cx.focus_handle().tab_index(7).tab_stop(true),
            ],
            closing_since: None,
            _appearance: appearance,
            _activation: activation,
            _table_blur: table_blur,
            _bounds: bounds,
        };
        let view = cx.weak_entity();
        // Never block the native close callback on SQLite. Flush the newest
        // shell/theme/table writes and defer exit while acknowledgement is pending.
        window.on_window_should_close(cx, move |window, cx| {
            let Some(view) = view.upgrade() else {
                return true;
            };
            view.update(cx, |this, cx| {
                this.loaded_scope.leave();
                this.helper_diagnostics.leave();
                this.history.leave();
                this.history.active = this.page == Page::History;
                this.storage.cancel_history();
                this.history_row_focus.clear();
                this.history_row_subscriptions.clear();
                this.history_copy_focus.clear();
                // A final own-window sample includes movement immediately
                // before closing, even while the debounce timer is pending.
                this.capture_shell_bounds(window, cx);
                if this.shell.dirty() {
                    if this.shell.known {
                        this.save_shell_now(window, cx, false);
                    } else {
                        // A request behind another operation is coalesced by
                        // the same actor; never abandon dirty unknown fields.
                        this.storage.refresh();
                    }
                } else if this.closing_since.is_none()
                    && this.shell.edited
                    && this.shell.known
                    && matches!(this.storage.shell, ShellState::Error(_))
                {
                    // Retry a failed latest shell write once on explicit close.
                    this.save_shell_now(window, cx, true);
                }
                this.poll_storage(window, cx);
                if !this.shell_unconfirmed()
                    && !this.storage.saving()
                    && !this.storage.layout_saving()
                    && this.inventory.phase != ScanPhase::Saving
                {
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
        desktop.accept_loaded_layout(window, cx);
        desktop.refresh_host(cx);
        desktop.poll_storage(window, cx);
        desktop
    }

    pub(super) fn dispatch(
        &mut self,
        command: Command,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Loaded-profile mode has no current-catalogue commands or implicit
        // refresh. Even queued callbacks from the hidden page are ignored.
        if !self.loaded_scope.active
            && matches!(
                command,
                Command::ListLoadedProfiles(_)
                    | Command::ScanLoadedProfile(_)
                    | Command::CancelLoadedScope
                    | Command::LeaveLoadedScope
            )
        {
            return;
        }
        if self.loaded_scope.active
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::ListLoadedProfiles(_)
                    | Command::ScanLoadedProfile(_)
                    | Command::CancelLoadedScope
                    | Command::LeaveLoadedScope
            )
        {
            return;
        }
        match command {
            Command::Open(page) => {
                if page != self.page {
                    self.helper_diagnostics.leave();
                }
                if self.loaded_scope.active {
                    self.loaded_scope.leave();
                }
                self.review.close();
                self.program_menu = None;
                self.path_actions.cancel();
                self.inventory.layout.cancel(&mut self.inventory.columns);
                self.history.leave();
                self.history_row_focus.clear();
                self.history_row_subscriptions.clear();
                self.history_copy_focus.clear();
                self.storage.cancel_history();
                self.page = page;
                if page == Page::History {
                    let request = self.history.enter();
                    self.queue_history(request, window, cx);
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
                } else if self.page == Page::History {
                    self.refresh_history(window, cx);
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
                self.path_actions.cancel();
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
                    (1..=6)
                        .map(|offset| ProgramColumn::ALL[(index + offset) % 6])
                        .find(|c| self.inventory.columns.is_visible(*c))
                        .unwrap_or(ProgramColumn::Name)
                } else {
                    sort.column
                };
                self.sort_programs(column, window, cx);
            }
            Command::StartReview => self.start_review(false, window, cx),
            Command::RecheckReview => self.start_review(true, window, cx),
            Command::CloseReview => self.close_review(window, cx),
            Command::ToggleColumn(c) => self.toggle_column(c, window, cx),
            Command::ToggleDensity => self.toggle_density(window, cx),
            Command::ToggleColumns => {
                self.inventory.layout.show_columns = !self.inventory.layout.show_columns
            }
            Command::ResetLayout => self.reset_layout(window, cx),
            Command::RetryLayoutSave => self.save_layout(window, cx),
            Command::SetSidebarPreference(preference) => {
                self.set_sidebar_preference(preference, window, cx)
            }
            Command::ToggleSidebarCompact => {
                let selected = if self
                    .sidebar_preference
                    .compact(window.viewport_size().width)
                {
                    SidebarPreference::Wide
                } else {
                    SidebarPreference::Compact
                };
                self.set_sidebar_preference(selected, window, cx);
            }
            Command::ToggleSidebarGroup(group) => {
                if !self
                    .sidebar_preference
                    .compact(window.viewport_size().width)
                {
                    let index = group.index();
                    self.sidebar_groups[index] = !self.sidebar_groups[index];
                    self.shell.mark_group(index, Instant::now());
                    self.sync_sidebar_focus(window);
                    self.schedule_shell_save(window, cx);
                }
            }
            Command::HistoryRefresh(generation) => {
                if self.history_current(generation) {
                    self.refresh_history(window, cx);
                }
            }
            Command::HistoryListMove(generation, next) => {
                if self.history_current(generation)
                    && let Some(request) = self.history.list_move(next)
                {
                    self.queue_history(request, window, cx);
                }
            }
            Command::HistoryStepMove(generation, next) => {
                if self.history_current(generation)
                    && let Some(request) = self.history.step_move(next)
                {
                    self.queue_history(request, window, cx);
                }
            }
            Command::HistoryAuditMove(generation, next) => {
                if self.history_current(generation)
                    && let Some(request) = self.history.audit_move(next)
                {
                    self.queue_history(request, window, cx);
                }
            }
            Command::HistoryBack(generation) => {
                if self.history_current(generation)
                    && let Some(request) = self.history.back()
                {
                    window.focus(&self.history_refresh_focus);
                    self.queue_history(request, window, cx);
                }
            }
            Command::CheckProtectedHelper(generation) => {
                self.check_protected_helper(generation, window, cx)
            }
            Command::CancelProtectedHelper(generation) => {
                if self.page == Page::Settings && self.helper_diagnostics.cancel(generation) {
                    window.focus(&self.settings_focus);
                }
            }
            Command::RetryShellSave => {
                if self.shell.known {
                    self.save_shell_now(window, cx, true);
                } else {
                    self.storage.refresh();
                }
            }
            Command::EnterLoadedScope => self.enter_loaded_scope(window),
            Command::ListLoadedProfiles(generation) => {
                self.list_loaded_profiles(generation, window, cx)
            }
            Command::ScanLoadedProfile(confirmation) => {
                self.scan_loaded_profile(confirmation, window, cx)
            }
            Command::CancelLoadedScope => {
                self.loaded_scope.cancel();
                window.focus(&self.loaded_scope_return_focus);
            }
            Command::LeaveLoadedScope => {
                self.loaded_scope.leave();
                window.focus(&self.loaded_scope_open_focus);
            }
        }
        self.poll_storage(window, cx);
        cx.notify();
    }

    fn enter_loaded_scope(&mut self, window: &mut Window) {
        if self.page != Page::Programs || self.inventory.busy() || self.loaded_scope.active {
            return;
        }
        self.review.close();
        self.program_menu = None;
        self.path_actions.cancel();
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.loaded_scope.enter();
        window.focus(&self.loaded_scope_return_focus);
    }

    fn list_loaded_profiles(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Programs
            || !self.native_scan_available()
            || self.loaded_scope.generation() != generation
        {
            return;
        }
        let Some((generation, cancelled)) = self.loaded_scope.begin_listing() else {
            return;
        };
        window.focus(&self.loaded_scope_return_focus);
        let task = cx
            .background_executor()
            .spawn(async move { rustyclear_windows::discovery::list_loaded_profiles(&cancelled) });
        cx.spawn_in(window, async move |view, cx| {
            let listing = task.await;
            let _ = view.update_in(cx, |this, _, cx| {
                this.loaded_scope
                    .finish_listing(generation, listing, |count| {
                        (0..count)
                            .map(|i| cx.focus_handle().tab_index(9 + i as isize).tab_stop(true))
                            .collect()
                    });
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn choose_loaded_profile(
        &mut self,
        generation: u64,
        index: usize,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Programs && self.loaded_scope.choose(generation, index) {
            // Focus remains on the choice: a held Enter cannot trigger the
            // separate confirmation button through automatic focus movement.
            cx.notify();
        }
    }

    fn scan_loaded_profile(
        &mut self,
        confirmation: ScopeConfirmation,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Programs || !self.native_scan_available() {
            return;
        }
        let Some(job) = self.loaded_scope.begin_scan(confirmation) else {
            return;
        };
        let generation = job.generation;
        window.focus(&self.loaded_scope_return_focus);
        let task = cx.background_executor().spawn(async move { job.run() });
        cx.spawn_in(window, async move |view, cx| {
            let completed = task.await;
            let _ = view.update_in(cx, |this, _, cx| {
                this.loaded_scope.finish_scan(generation, completed);
                cx.notify();
            });
        })
        .detach();
    }

    fn set_sidebar_preference(
        &mut self,
        preference: SidebarPreference,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.sidebar_preference != preference {
            self.sidebar_preference = preference;
            self.shell.mark_sidebar(Instant::now());
            self.sync_sidebar_focus(window);
            self.schedule_shell_save(window, cx);
        }
    }

    fn sync_sidebar_focus(&mut self, window: &mut Window) {
        let compact = self
            .sidebar_preference
            .compact(window.viewport_size().width);
        if compact
            && compact != self.effective_sidebar_compact
            && self
                .sidebar_group_focus
                .iter()
                .any(|handle| handle.is_focused(window))
        {
            window.focus(&self.sidebar_toggle_focus);
        } else if !compact {
            // A late preference load or a rail-to-wide transition can hide
            // an inactive route that still owns keyboard focus. The active
            // route is always visible; move hidden route focus to its header.
            let applications = SidebarGroup::Applications.index();
            let tools = SidebarGroup::Tools.index();
            if !self.sidebar_groups[applications]
                && ((self.page != Page::Overview && self.overview_focus.is_focused(window))
                    || (self.page != Page::Programs && self.programs_focus.is_focused(window)))
            {
                window.focus(&self.sidebar_group_focus[applications]);
            } else if !self.sidebar_groups[tools]
                && self.page != Page::History
                && self.history_focus.is_focused(window)
            {
                window.focus(&self.sidebar_group_focus[tools]);
            }
        }
        self.effective_sidebar_compact = compact;
    }

    fn capture_shell_bounds(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self
            .shell
            .record_normal(shell::capture(window), Instant::now())
        {
            cx.notify();
        }
    }

    fn accept_loaded_shell(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(loaded) = self.storage.loaded_shell.take() {
            self.shell.merge_loaded(
                loaded,
                &mut self.sidebar_preference,
                &mut self.sidebar_groups,
            );
            self.sync_sidebar_focus(window);
            if self.closing_since.is_some() && self.shell.dirty() {
                self.save_shell_now(window, cx, false);
            } else {
                self.schedule_shell_save(window, cx);
            }
            cx.notify();
        }
    }

    fn shell_unconfirmed(&self) -> bool {
        self.shell.dirty()
            || self.storage.shell_saving()
            || (self.shell.edited && matches!(self.storage.shell, ShellState::Error(_)))
    }

    fn schedule_shell_save(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.shell_save_running || !self.shell.known || !self.shell.dirty() {
            return;
        }
        self.shell_save_running = true;
        let timer = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                timer.timer(Duration::from_millis(100)).await;
                let step = view.update_in(cx, |this, window, cx| {
                    if this.shell.due(Instant::now()) {
                        this.save_shell_now(window, cx, false);
                    }
                    let waiting = this.shell.known && this.shell.dirty();
                    if !waiting {
                        this.shell_save_running = false;
                    }
                    waiting
                });
                if !matches!(step, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn save_shell_now(&mut self, window: &Window, cx: &mut Context<Self>, force: bool) {
        if let Some(preferences) =
            self.shell
                .take_save(self.sidebar_preference, self.sidebar_groups, force)
        {
            self.storage.save_shell(preferences);
            self.poll_storage(window, cx);
            cx.notify();
        }
    }

    fn history_current(&self, generation: u64) -> bool {
        self.page == Page::History && self.history.active && self.history.generation() == generation
    }

    fn refresh_history(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.page == Page::History
            && let Some(request) = self.history.refresh()
        {
            self.queue_history(request, window, cx);
        }
    }

    fn queue_history(
        &mut self,
        request: HistoryRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.history_copy_focus.clear();
        self.history_row_subscriptions.clear();
        if self.history.detail_id.is_some() {
            self.history_detail_scroll.set_offset(point(px(0.), px(0.)));
        } else {
            if self.history.return_focus.is_none() {
                self.history_row_scroll.set_offset(point(px(0.), px(0.)));
            }
            if self
                .history_row_focus
                .iter()
                .any(|focus| focus.is_focused(window))
                || self.history_list_prev_focus.is_focused(window)
                || self.history_list_next_focus.is_focused(window)
            {
                window.focus(&self.history_refresh_focus);
            }
        }
        if self.history.detail_id.is_some()
            && !self.history_back_focus.is_focused(window)
            && !self.history_refresh_focus.is_focused(window)
        {
            window.focus(&self.history_back_focus);
        }
        self.storage.queue_history(request);
        self.accept_history_result(window, cx);
        self.poll_storage(window, cx);
        cx.notify();
    }

    pub(crate) fn open_history_detail(
        &mut self,
        generation: u64,
        index: usize,
        operation: OperationId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.history_current(generation) {
            return;
        }
        if let Some(request) = self.history.open(generation, index, operation) {
            window.focus(&self.history_back_focus);
            self.queue_history(request, window, cx);
        }
    }

    fn accept_history_result(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(result) = self.storage.history_result.take() else {
            return;
        };
        if self.page != Page::History || !self.history.accept(result) {
            return;
        }
        self.history_copy_focus.clear();
        if self.history.ready() {
            if let Some(detail) = &self.history.detail {
                if self.native_scan_available() {
                    let mut keys = vec![HistoryErrorLocation::Operation];
                    keys.extend(
                        detail
                            .steps
                            .rows
                            .iter()
                            .map(|step| HistoryErrorLocation::Step(step.intent.key.step_index)),
                    );
                    keys.extend(
                        detail
                            .audit
                            .rows
                            .iter()
                            .map(|event| HistoryErrorLocation::Audit(event.sequence.get())),
                    );
                    let generation = self.history.generation();
                    let id = detail.entry.operation_id;
                    self.history_copy_focus = keys
                        .into_iter()
                        .filter(|key| self.history.error_code(generation, id, *key).is_some())
                        .enumerate()
                        .map(|(index, key)| {
                            (
                                key,
                                cx.focus_handle()
                                    .tab_index(11 + index as isize)
                                    .tab_stop(true),
                            )
                        })
                        .collect();
                }
            } else if let Some(page) = &self.history.page {
                self.history_row_focus = (0..page.rows.len())
                    .map(|index| {
                        cx.focus_handle()
                            .tab_index(9 + index as isize)
                            .tab_stop(true)
                    })
                    .collect();
                let generation = self.history.generation();
                self.history_row_subscriptions = self
                    .history_row_focus
                    .iter()
                    .enumerate()
                    .map(|(index, focus)| {
                        cx.on_focus_in(focus, window, move |this, window, cx| {
                            if this.history_current(generation)
                                && this.history.ready()
                                && this.history.detail_id.is_none()
                                && this
                                    .history_row_focus
                                    .get(index)
                                    .is_some_and(|focus| focus.is_focused(window))
                            {
                                this.history_row_scroll.scroll_to_item(index);
                                cx.notify();
                            }
                        })
                    })
                    .collect();
                if let Some(operation) = self.history.return_focus.take()
                    && self.history_refresh_focus.is_focused(window)
                {
                    if let Some(index) = page
                        .rows
                        .iter()
                        .position(|row| row.operation_id == operation)
                    {
                        self.history_row_scroll.scroll_to_item(index);
                        window.focus(&self.history_row_focus[index]);
                    } else {
                        window.focus(&self.history_refresh_focus);
                    }
                }
            }
        }
        cx.notify();
    }

    pub(crate) fn copy_history_code(
        &mut self,
        generation: u64,
        operation: OperationId,
        location: HistoryErrorLocation,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.native_scan_available()
            || !self.history_current(generation)
            || !window.is_window_active()
            || !self
                .history_copy_focus
                .iter()
                .any(|(key, focus)| *key == location && focus.is_focused(window))
        {
            return;
        }
        if let Some(code) = self.history.error_code(generation, operation, location) {
            cx.write_to_clipboard(ClipboardItem::new_string(code.to_string()));
            self.history.copy_feedback = Some("Код ошибки передан буферу обмена.");
            cx.notify();
        }
    }

    fn check_protected_helper(
        &mut self,
        rendered_generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Only this explicit Settings control may request the fixed-path
        // diagnostic. Synthetic fixtures, startup and all other pages do not.
        if self.page != Page::Settings
            || !self.native_scan_available()
            || !window.is_window_active()
        {
            return;
        }
        let Some((generation, cancelled)) = self.helper_diagnostics.begin(rendered_generation)
        else {
            return;
        };
        let task = cx
            .background_executor()
            .spawn(async move { rustyclear_windows::helper::check_protected_helper(&cancelled) });
        cx.spawn_in(window, async move |view, cx| {
            let result = task.await;
            let _ = view.update_in(cx, |this, _, cx| {
                if this.helper_diagnostics.finish(generation, result) {
                    cx.notify();
                }
            });
        })
        .detach();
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
                    this.accept_loaded_layout(window, cx);
                    this.accept_loaded_shell(window, cx);
                    this.accept_inventory_commit(window, cx);
                    this.accept_review_result(window, cx);
                    this.accept_history_result(window, cx);
                    let busy = this.storage.busy();
                    if !busy {
                        this.storage.polling = false;
                    }
                    if this.closing_since.is_some()
                        && !this.shell_unconfirmed()
                        && !this.storage.saving()
                        && !this.storage.layout_saving()
                        && this.inventory.phase != ScanPhase::Saving
                        && !matches!(this.storage.theme, ThemeState::Error(_))
                        && !matches!(this.storage.layout, LayoutState::Error(_))
                        && this.inventory.error.is_none()
                    {
                        this.closing_since = None;
                        window.remove_window();
                        return false;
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

    #[cfg(test)]
    pub(crate) fn seed_fixture(
        &mut self,
        catalog: crate::inventory::Catalog,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.fixture_mode = true;
        self.inventory.seed_fixture(catalog);
        self.page = Page::Programs;
        self.queue_query(window, cx);
        window.focus(&self.programs_focus);
        cx.notify()
    }
    pub(crate) fn native_scan_available(&self) -> bool {
        #[cfg(test)]
        {
            !self.fixture_mode
        }
        #[cfg(not(test))]
        {
            true
        }
    }
    fn start_inventory(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active || !self.native_scan_available() {
            return;
        }
        if self.inventory.busy() {
            return;
        }
        self.review
            .invalidate("Список программ обновляется. Прежняя проверка недействительна.");
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.program_menu = None;
        self.path_actions.cancel();
        self.inventory.start();
        self.icons.reset(self.inventory.generation());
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
                        this.accept_loaded_layout(window, cx);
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
        if self.loaded_scope.active
            || matches!(self.storage.layout, LayoutState::Loading)
            || !self.inventory.columns.is_visible(column)
        {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.inventory.sort(column);
        self.queue_query(window, cx);
        self.save_layout(window, cx);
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
                        this.validate_path_target();
                        if this
                            .program_menu
                            .as_ref()
                            .is_some_and(|m| this.inventory.current_row(m.id).is_none())
                        {
                            this.close_program_menu(window, cx);
                        }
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
        if self.loaded_scope.active {
            return;
        }
        self.inventory.row_event(id, event);
        self.validate_review_target();
        self.validate_path_target();
        if let ProgramRowEvent::ContextMenu { at } = event {
            self.open_program_menu(id, at, window, cx);
            return;
        }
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
        if self.loaded_scope.active {
            return;
        }
        if let Some(index) = self.inventory.step(down, extend) {
            self.validate_path_target();
            self.inventory
                .scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }

    pub(crate) fn open_focused(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        self.inventory.open_focused();
        self.validate_path_target();
        self.validate_review_target();
        if self.inventory.selection.inspector.is_some() {
            window.focus(&self.details_focus);
        }
        cx.notify();
    }

    pub(crate) fn close_details(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        if self.inventory.selection.inspector.take().is_some() {
            self.path_actions.cancel();
            self.inventory.layout.cancel(&mut self.inventory.columns);
            self.validate_review_target();
            window.focus(&self.table_focus);
            cx.notify();
        }
    }

    pub(crate) fn focus_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        self.inventory.selection.inspector = None;
        self.path_actions.cancel();
        self.validate_review_target();
        cx.notify();
        window.focus(&self.search.read(cx).focus_handle(cx));
    }

    fn start_review(&mut self, recheck: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.path_actions.cancel();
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

    fn accept_loaded_layout(&mut self, window: &Window, cx: &mut Context<Self>) {
        if let Some(p) = self.storage.loaded_layout.take() {
            let sort = self.inventory.layout.apply(&mut self.inventory.columns, p);
            if self.inventory.query.sort != sort {
                self.inventory.query.sort = sort;
                self.inventory.invalidate_query();
                self.queue_query(window, cx);
            }
            cx.notify();
        }
    }
    fn save_layout(&mut self, window: &Window, cx: &mut Context<Self>) {
        if matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        if self.inventory.layout.dragging() {
            self.inventory.layout.cancel(&mut self.inventory.columns);
        }
        self.storage.save_layout(
            self.inventory
                .layout
                .preferences(&self.inventory.columns, self.inventory.query.sort),
        );
        self.poll_storage(window, cx);
        cx.notify();
    }
    pub(crate) fn resize_column(
        &mut self,
        e: ProgramResizeEvent,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active || matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        if self
            .inventory
            .layout
            .column_event(&mut self.inventory.columns, e)
        {
            self.save_layout(window, cx)
        }
        cx.notify();
    }
    pub(crate) fn resize_inspector(
        &mut self,
        e: ProgramInspectorResizeEvent,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active || matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        if self
            .inventory
            .layout
            .inspector_event(&mut self.inventory.columns, e)
        {
            self.save_layout(window, cx)
        }
        cx.notify();
    }
    fn toggle_column(&mut self, c: ProgramColumn, window: &Window, cx: &mut Context<Self>) {
        if c == ProgramColumn::Name || matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        let v = !self.inventory.columns.is_visible(c);
        self.inventory.columns.set_visible(c, v);
        if !v && self.inventory.query.sort.column == c {
            self.inventory.query.sort = Default::default();
            self.inventory.invalidate_query();
            self.queue_query(window, cx);
        }
        self.save_layout(window, cx)
    }
    fn toggle_density(&mut self, window: &Window, cx: &mut Context<Self>) {
        if matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.inventory.layout.density = if self.inventory.layout.density == Density::Standard {
            Density::Compact
        } else {
            Density::Standard
        };
        if let Some(i) = self.inventory.focused_position() {
            self.inventory.scroll.scroll_to_item(i, ScrollStrategy::Top);
        }
        self.save_layout(window, cx)
    }
    fn reset_layout(&mut self, window: &Window, cx: &mut Context<Self>) {
        if matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        let sort = self.inventory.layout.apply(
            &mut self.inventory.columns,
            rustyclear_storage::ProgramTablePreferences::default(),
        );
        if self.inventory.query.sort != sort {
            self.inventory.query.sort = sort;
            self.inventory.invalidate_query();
            self.queue_query(window, cx);
        }
        self.save_layout(window, cx)
    }
    pub(crate) fn program_icon(
        &mut self,
        index: usize,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> ProgramIcon {
        if self.loaded_scope.active || !self.native_scan_available() {
            return ProgramIcon::Unavailable;
        }
        let Some(row) = self.inventory.row(index) else {
            return ProgramIcon::Unavailable;
        };
        if self.inventory.phase != ScanPhase::Ready {
            return self.icons.peek(row.application.id);
        }
        let icon = self.icons.request(row, self.inventory.generation());
        if self.icons.busy() && !self.icons.polling {
            self.icons.polling = true;
            let timer = cx.background_executor().clone();
            cx.spawn_in(window, async move |view, cx| {
                loop {
                    timer.timer(Duration::from_millis(40)).await;
                    let r = view.update_in(cx, |this, _, cx| {
                        let changed = this.icons.poll();
                        let busy = this.icons.busy();
                        if !busy {
                            this.icons.polling = false
                        }
                        if changed {
                            cx.notify()
                        }
                        busy
                    });
                    if !matches!(r, Ok(true)) {
                        break;
                    }
                }
            })
            .detach();
        }
        icon
    }
    pub(crate) fn escape_programs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        if self.path_actions.busy() {
            self.path_actions.cancel();
            cx.notify();
            return;
        }
        if self.program_menu.is_some() {
            self.close_program_menu(window, cx)
        } else if self.inventory.layout.cancel(&mut self.inventory.columns) {
            cx.notify()
        } else if self.inventory.selection.inspector.is_some() {
            self.close_details(window, cx)
        } else {
            self.inventory.selection.clear();
            self.validate_review_target();
            cx.notify()
        }
    }
    pub(crate) fn open_focused_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.inventory.selection.focused {
            let v = window.viewport_size();
            self.open_program_menu(id, point(v.width / 2., v.height / 2.), window, cx)
        }
    }
    fn open_program_menu(
        &mut self,
        id: ApplicationId,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active || self.inventory.current_row(id).is_none() {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.inventory.selection.focused = Some(id);
        self.validate_path_target();
        let path = self.native_scan_available()
            && self.inventory.path_target(id).is_some()
            && !self.path_actions.busy();
        let review = self
            .inventory
            .review_target_for(id)
            .is_some_and(|t| self.review.eligible(&t));
        self.program_menu = Some(ProgramMenu {
            id,
            at,
            enabled: [true, path, path, review],
        });
        window.focus(&self.menu_focus[0]);
        cx.notify()
    }
    pub(crate) fn close_program_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.program_menu.take().is_some() {
            window.focus(&self.table_focus);
            cx.notify()
        }
    }
    pub(crate) fn menu_step(&self, forward: bool, window: &mut Window) {
        let Some(m) = &self.program_menu else { return };
        let start = self
            .menu_focus
            .iter()
            .position(|f| f.is_focused(window))
            .unwrap_or(if forward { 3 } else { 0 });
        for n in 1..=4 {
            let i = if forward {
                (start + n) % 4
            } else {
                (start + 4 - n) % 4
            };
            if m.enabled[i] {
                window.focus(&self.menu_focus[i]);
                break;
            }
        }
    }
    pub(crate) fn menu_action(
        &mut self,
        a: ProgramMenuAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(m) = self.program_menu.take() else {
            return;
        };
        window.focus(&self.table_focus);
        if !m.enabled(a) || self.inventory.current_row(m.id).is_none() {
            cx.notify();
            return;
        }
        match a {
            ProgramMenuAction::Details => {
                self.program_row(m.id, ProgramRowEvent::Details, window, cx)
            }
            ProgramMenuAction::Review => {
                self.inventory.row_event(m.id, ProgramRowEvent::Details);
                self.start_review(false, window, cx)
            }
            ProgramMenuAction::CopyPath => {
                self.start_path_action(m.id, PathAction::Copy, window, cx)
            }
            ProgramMenuAction::OpenFolder => {
                self.start_path_action(m.id, PathAction::Open, window, cx)
            }
        }
        cx.notify();
    }
    pub(crate) fn copy_focused_path(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.inventory.selection.focused {
            self.start_path_action(id, PathAction::Copy, window, cx)
        }
    }
    fn validate_path_target(&mut self) {
        if self.path_actions.busy()
            && !self.inventory.selection.focused.is_some_and(|id| {
                self.inventory.path_target(id).is_some()
                    && self.path_actions.matches(id, self.inventory.generation())
            })
        {
            self.path_actions.cancel();
        }
    }
    fn start_path_action(
        &mut self,
        id: ApplicationId,
        action: PathAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active
            || !self.native_scan_available()
            || !window.is_window_active()
            || !self.table_focus.is_focused(window)
            || self.inventory.selection.focused != Some(id)
            || self.path_actions.busy()
        {
            return;
        }
        let Some(row) = self.inventory.path_target(id) else {
            self.path_actions.message = Some("Нет актуальной известной папки.");
            cx.notify();
            return;
        };
        let application = row.application.clone();
        let g = self.inventory.generation();
        let Some((seq, cancel)) = self.path_actions.begin(id, g, action) else {
            return;
        };
        let task = cx
            .background_executor()
            .spawn(async move { perform(application, action, cancel) });
        cx.spawn_in(window, async move |view, cx| {
            let r = task.await;
            let _ = view.update_in(cx, |this, window, cx| {
                let current = this.page == Page::Programs
                    && this.inventory.generation() == g
                    && this.inventory.selection.focused == Some(id)
                    && this.inventory.path_target(id).is_some()
                    && (action == PathAction::Open
                        || (window.is_window_active() && this.table_focus.is_focused(window)));
                if let Some(text) = this.path_actions.finish(seq, current, r) {
                    cx.write_to_clipboard(ClipboardItem::new_string(text))
                }
                cx.notify();
            });
        })
        .detach();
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
        let overlay = window.viewport_size().width
            < gpui::px(rustyclear_ui::theme::geometry::INSPECTOR_OVERLAY_THRESHOLD);
        if overlay != self.inspector_overlay {
            self.inspector_overlay = overlay;
            self.inventory.layout.cancel(&mut self.inventory.columns);
        }
        let palette = Palette::for_appearance(self.theme, window.appearance());
        if self.search_palette != palette {
            self.search_palette = palette;
            self.search
                .update(cx, |search, cx| search.set_palette(palette, cx));
        }
        views::render(self, window, cx)
    }
}
