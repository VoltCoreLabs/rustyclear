use std::time::{Duration, Instant};

use gpui::{Context, FocusHandle, Font, IntoElement, Render, Subscription, Window, actions};
use rustyclear_ui::theme::{ThemeMode, font_for_ui};
use rustyclear_windows::{HostStatus, probe_host};

use crate::{
    storage_worker::{StorageState, ThemeState},
    views,
};

actions!(rustyclear, [FocusNext, FocusPrevious, Activate, Refresh]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Overview,
    History,
    Settings,
}

#[derive(Clone, Copy)]
pub(super) enum Command {
    Open(Page),
    SetTheme(ThemeMode),
    Refresh,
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
        let mut desktop = Self {
            page: Page::Overview,
            theme: ThemeMode::System,
            font: font_for_ui(has_local_font),
            has_local_font,
            found_host: None,
            probe_error: None,
            probing: false,
            storage: StorageState::new(),
            overview_focus: cx.focus_handle().tab_index(1).tab_stop(true),
            history_focus: cx.focus_handle().tab_index(2).tab_stop(true),
            settings_focus: cx.focus_handle().tab_index(3).tab_stop(true),
            refresh_focus: cx.focus_handle().tab_index(4).tab_stop(true),
            theme_focus: [
                cx.focus_handle().tab_index(4).tab_stop(true),
                cx.focus_handle().tab_index(5).tab_stop(true),
                cx.focus_handle().tab_index(6).tab_stop(true),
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
                if !this.storage.saving() {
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
                if self.page == Page::Overview {
                    self.refresh_host(cx);
                }
                self.storage.refresh();
            }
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
                    let busy = this.storage.busy();
                    if !busy {
                        this.storage.polling = false;
                    }
                    if this.closing_since.is_some() && !this.storage.saving() {
                        this.closing_since = None;
                        if matches!(this.storage.theme, ThemeState::Saved) {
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
        views::render(self, window, cx)
    }
}
