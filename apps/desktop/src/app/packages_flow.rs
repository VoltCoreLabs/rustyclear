use super::{Desktop, Page};
use crate::packages::{PackagePage, PackageStorageJob};
use gpui::{Context, ScrollStrategy, Window};
use rustyclear_domain::RegisteredPackageId;
impl Desktop {
    pub(super) fn packages_start(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Packages
            || !window.is_window_active()
            || !self.native_scan_available()
        {
            return;
        }
        let Some(job) = self.packages.start(generation) else {
            return;
        };
        window.focus(&self.packages_back_focus);
        let task = cx.background_executor().spawn(async move { job.run() });
        cx.spawn_in(window, async move |view, cx| {
            let completion = task.await;
            let _ = view.update_in(cx, |this, window, cx| {
                let current = this.packages.generation() == completion.generation;
                if let Some(job) = this.packages.accept_native(completion) {
                    this.queue_packages(job, window, cx)
                }
                if current
                    && this.page == Page::Packages
                    && !this.packages.busy()
                    && window.is_window_active()
                {
                    this.packages_focus_current(window)
                }
                cx.notify();
            });
        })
        .detach();
    }
    pub(super) fn queue_packages(
        &mut self,
        job: PackageStorageJob,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.storage.queue_packages(job);
        if let Some(completion) = self.storage.packages_result.take() {
            self.packages.accept_storage(completion);
            cx.notify()
        }
        self.poll_storage(window, cx);
    }
    pub(super) fn accept_packages_storage(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(completion) = self.storage.packages_result.take() {
            let current = self.packages.generation() == completion.generation;
            self.packages.accept_storage(completion);
            if current && self.page == Page::Packages && window.is_window_active() {
                self.packages_focus_current(window)
            }
            cx.notify();
        }
    }
    pub(super) fn packages_focus_current(&self, window: &mut Window) {
        if self.packages.busy() {
            return;
        }
        let focus = match self.packages.page {
            PackagePage::List if !self.packages.visible.is_empty() => &self.packages_list_focus,
            PackagePage::List => &self.packages_reload_focus,
            _ => &self.packages_back_focus,
        };
        window.focus(focus);
    }
    pub(crate) fn packages_inspect(
        &mut self,
        generation: u64,
        id: RegisteredPackageId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Packages && self.packages.inspect(generation, id) {
            window.focus(&self.packages_back_focus);
            // Reading an existing historical report is a bounded local Store
            // request, never native dependency enumeration.
            if let Some(target) = self.packages.dependency_target()
                && let Some(job) = self
                    .packages
                    .dependency_load(self.packages.generation(), target)
            {
                self.queue_packages(job, window, cx);
            }
            cx.notify();
        }
    }
    pub(crate) fn packages_step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.page == Page::Packages
            && let Some(index) = self.packages.step(down)
        {
            self.packages
                .scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
}
