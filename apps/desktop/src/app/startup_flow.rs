//! Own-user startup catalogue query only after separate rendered consent.
use super::{Desktop, Page};
use crate::startup::{StartupJob, StartupPage};
use gpui::{Context, ScrollStrategy, Window};
use rustyclear_domain::StartupSource;
impl Desktop {
    pub(super) fn startup_consent(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Startup
            && self.native_scan_available()
            && self.startup.consent(generation)
        {
            window.focus(&self.startup_back_focus);
            cx.notify();
        }
    }
    pub(super) fn startup_start(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Startup
            && self.native_scan_available()
            && window.is_window_active()
            && let Some(job) = self.startup.start(generation)
        {
            window.focus(&self.startup_focus);
            self.run_startup(job, window, cx);
        }
    }
    fn run_startup(&mut self, job: StartupJob, window: &Window, cx: &mut Context<Self>) {
        let task = cx.background_executor().spawn(async move { job.run() });
        cx.spawn_in(window, async move |view, cx| {
            let completion = task.await;
            let _ = view.update_in(cx, |this, _, cx| {
                if this.startup.accept(completion) {
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }
    pub(crate) fn startup_inspect(
        &mut self,
        generation: u64,
        index: u16,
        key: (StartupSource, u16),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Startup && self.startup.inspect(generation, index, key.0, key.1) {
            window.focus(&self.startup_back_focus);
            cx.notify();
        }
    }
    pub(crate) fn startup_step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.page == Page::Startup
            && let Some(index) = self.startup.step(down)
        {
            self.startup
                .scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
    pub(crate) fn startup_open_focused(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.page != Page::Startup {
            return;
        }
        let Some(index) = self.startup.focused else {
            return;
        };
        let Some(key) = self.startup.row(index).map(|row| (row.source, row.ordinal)) else {
            return;
        };
        self.startup_inspect(self.startup.generation(), index, key, window, cx);
    }
    pub(super) fn startup_back(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Startup && self.startup.back(generation) {
            window.focus(
                if self.startup.page == StartupPage::List && !self.startup.visible.is_empty() {
                    &self.startup_list_focus
                } else {
                    &self.startup_consent_focus
                },
            );
            cx.notify();
        }
    }
    pub(super) fn startup_cancel(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Startup && self.startup.cancel(generation) {
            window.focus(&self.startup_focus);
            cx.notify();
        }
    }
}
