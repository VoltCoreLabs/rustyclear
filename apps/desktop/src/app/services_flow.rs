//! SCM reads occur only after a separate current rendered explicit consent.
use super::{Desktop, Page};
use crate::services::{ServiceJob, ServicePage};
use gpui::{Context, ScrollStrategy, Window};
use std::time::Duration;
impl Desktop {
    pub(super) fn service_consent(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Services
            && self.native_scan_available()
            && self.services.catalogue_consent(generation)
        {
            window.focus(&self.services_back_focus);
            cx.notify();
        }
    }
    pub(super) fn service_start(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Services
            && self.native_scan_available()
            && window.is_window_active()
            && let Some(job) = self.services.start_catalogue(generation)
        {
            window.focus(&self.services_focus);
            self.run_service(job, window, cx);
        }
    }
    pub(super) fn service_config_consent(
        &mut self,
        generation: u64,
        index: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Services
            && self.native_scan_available()
            && self.services.config_consent(generation, index)
        {
            window.focus(&self.services_back_focus);
            cx.notify();
        }
    }
    pub(super) fn service_config_start(
        &mut self,
        generation: u64,
        index: u32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Services && self.native_scan_available() && window.is_window_active()
        {
            if let Some(job) = self.services.start_config(generation, index) {
                window.focus(&self.services_focus);
                self.run_service(job, window, cx);
            } else if self.services.expire() {
                cx.notify();
            }
        }
    }
    pub(crate) fn service_inspect(
        &mut self,
        generation: u64,
        index: u32,
        key: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Services && self.services.inspect(generation, index, key) {
            window.focus(&self.services_back_focus);
            cx.notify();
        }
    }
    pub(crate) fn service_step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.page == Page::Services
            && let Some(index) = self.services.step(down)
        {
            self.services
                .scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
    pub(crate) fn service_open_focused(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.page != Page::Services {
            return;
        }
        let Some(index) = self.services.focused else {
            return;
        };
        let Some(key) = self.services.row(index).map(|row| row.key.clone()) else {
            return;
        };
        self.service_inspect(self.services.generation(), index, &key, window, cx);
    }
    pub(super) fn service_back(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Services && self.services.back(generation) {
            window.focus(if self.services.page == ServicePage::List {
                if self.services.visible.is_empty() {
                    &self.services_consent_focus
                } else {
                    &self.services_list_focus
                }
            } else {
                &self.services_back_focus
            });
            cx.notify();
        }
    }
    pub(super) fn service_cancel(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Services && self.services.cancel(generation) {
            window.focus(&self.services_focus);
            cx.notify();
        }
    }
    fn run_service(&mut self, job: ServiceJob, window: &Window, cx: &mut Context<Self>) {
        let task = cx.background_executor().spawn(async move { job.run() });
        cx.spawn_in(window, async move |view, cx| {
            let completion = task.await;
            let catalogue = completion.is_catalogue();
            let _ = view.update_in(cx, |this, window, cx| {
                if this.services.accept(completion) {
                    if catalogue && this.page == Page::Services {
                        this.watch_service_expiry(window, cx);
                    }
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }
    fn watch_service_expiry(&mut self, window: &Window, cx: &mut Context<Self>) {
        let Some(anchor) = self.services.expiry_anchor() else {
            return;
        };
        let executor = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                executor.timer(Duration::from_secs(1)).await;
                let update = view.update_in(cx, |this, _, cx| {
                    if this.page != Page::Services || !this.services.matches_expiry(&anchor) {
                        return false;
                    }
                    if this.services.expire() {
                        cx.notify();
                        return false;
                    }
                    true
                });
                if !matches!(update, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }
}
