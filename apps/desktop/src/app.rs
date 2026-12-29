use gpui::{Context, FocusHandle, Font, IntoElement, Render, Subscription, Window, actions};
use rustyclear_ui::theme::{ThemeMode, font_for_ui};
use rustyclear_windows::{HostStatus, probe_host};

use crate::views;

actions!(rustyclear, [FocusNext, FocusPrevious, Activate, Refresh]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Overview,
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
    pub overview_focus: FocusHandle,
    pub settings_focus: FocusHandle,
    pub refresh_focus: FocusHandle,
    pub theme_focus: [FocusHandle; 3],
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
            overview_focus: cx.focus_handle().tab_index(1).tab_stop(true),
            settings_focus: cx.focus_handle().tab_index(2).tab_stop(true),
            refresh_focus: cx.focus_handle().tab_index(3).tab_stop(true),
            theme_focus: [
                cx.focus_handle().tab_index(3).tab_stop(true),
                cx.focus_handle().tab_index(4).tab_stop(true),
                cx.focus_handle().tab_index(5).tab_stop(true),
            ],
            _appearance: appearance,
        };
        window.focus(&desktop.overview_focus);
        desktop.refresh(cx);
        desktop
    }

    pub(super) fn dispatch(&mut self, command: Command, cx: &mut Context<Self>) {
        match command {
            Command::Open(page) => {
                self.page = page;
                cx.notify();
            }
            Command::SetTheme(mode) => {
                self.theme = mode;
                cx.notify();
            }
            Command::Refresh => self.refresh(cx),
        }
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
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
