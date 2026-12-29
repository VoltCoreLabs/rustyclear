use super::{Desktop, Page};
use crate::quarantine::{
    CopyCheckMode, QuarantineNativeJob, QuarantinePage, QuarantineStorageJob, RecordStamp,
};
use gpui::{Context, ScrollStrategy, Window};
use rustyclear_domain::StepKey;

impl Desktop {
    pub(super) fn queue_quarantine(
        &mut self,
        job: QuarantineStorageJob,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.storage.queue_quarantine(job);
        self.accept_quarantine_storage(window, cx);
        self.poll_storage(window, cx);
    }
    pub(super) fn quarantine_start_verify(
        &mut self,
        generation: u64,
        stamp: RecordStamp,
        mode: CopyCheckMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Quarantine
            || !window.is_window_active()
            || !self.native_scan_available()
        {
            return;
        }
        if let Some(job) = self.quarantine.start_verify(generation, stamp, mode) {
            window.focus(&self.quarantine_back_focus);
            self.queue_quarantine(job, window, cx);
        }
    }
    pub(super) fn accept_quarantine_storage(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(completion) = self.storage.quarantine_result.take() {
            let current = self.quarantine.generation() == completion.generation;
            if let Some(job) = self.quarantine.accept_storage(completion) {
                if self.page == Page::Quarantine
                    && window.is_window_active()
                    && self.native_scan_available()
                {
                    self.run_quarantine_verify(job, window, cx);
                } else {
                    self.quarantine.abandon_unstarted_native(job.generation);
                }
            }
            if current
                && self.page == Page::Quarantine
                && !self.quarantine.busy()
                && window.is_window_active()
            {
                self.quarantine_focus_current(window);
            }
            cx.notify();
        }
    }
    fn run_quarantine_verify(
        &mut self,
        job: QuarantineNativeJob,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        // Native sees only the exact persisted backup receipt and its bound owner. No original
        // location enters this worker; no vault file is created or changed.
        let task = cx.background_executor().spawn(async move { job.run() });
        cx.spawn_in(window, async move |view, cx| {
            let completion = task.await;
            let _ = view.update_in(cx, |this, window, cx| {
                let current = this.quarantine.generation() == completion.generation;
                if let Some(job) = this.quarantine.accept_native(completion) {
                    this.queue_quarantine(job, window, cx);
                }
                if current
                    && this.page == Page::Quarantine
                    && !this.quarantine.busy()
                    && window.is_window_active()
                {
                    this.quarantine_focus_current(window);
                }
                cx.notify();
            });
        })
        .detach();
    }
    pub(super) fn quarantine_focus_current(&self, window: &mut Window) {
        if self.quarantine.busy() {
            return;
        }
        let focus = match self.quarantine.page {
            QuarantinePage::RecoveryList => {
                if self
                    .quarantine
                    .recovery
                    .page
                    .as_ref()
                    .is_some_and(|page| !page.rows.is_empty())
                {
                    &self.quarantine_list_focus
                } else {
                    &self.quarantine_back_focus
                }
            }
            QuarantinePage::Catalog => {
                if self
                    .quarantine
                    .catalog
                    .as_ref()
                    .is_some_and(|catalog| !catalog.rows.is_empty())
                {
                    &self.quarantine_list_focus
                } else {
                    &self.quarantine_refresh_focus
                }
            }
            _ => &self.quarantine_back_focus,
        };
        window.focus(focus);
    }
    pub(crate) fn quarantine_inspect(
        &mut self,
        generation: u64,
        stamp: RecordStamp,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Quarantine
            && let Some(job) = self.quarantine.inspect(generation, stamp)
        {
            window.focus(&self.quarantine_back_focus);
            self.queue_quarantine(job, window, cx);
            cx.notify();
        }
    }
    pub(crate) fn quarantine_step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.page == Page::Quarantine
            && let Some(index) = self.quarantine.step(down)
        {
            self.quarantine
                .scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
    pub(crate) fn recovery_inspect(
        &mut self,
        generation: u64,
        key: StepKey,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Quarantine && self.quarantine.recovery_inspect(generation, key) {
            window.focus(&self.quarantine_back_focus);
            cx.notify();
        }
    }
    pub(crate) fn recovery_step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.page == Page::Quarantine
            && let Some(index) = self.quarantine.recovery_step(down)
        {
            self.quarantine
                .recovery
                .scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
    pub(crate) fn recovery_open_focused(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.page == Page::Quarantine && self.quarantine.recovery_open_focused() {
            window.focus(&self.quarantine_back_focus);
            cx.notify();
        }
    }
    pub(crate) fn quarantine_inspect_focused(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Quarantine
            && let Some(job) = self.quarantine.inspect_focused()
        {
            window.focus(&self.quarantine_back_focus);
            self.queue_quarantine(job, window, cx);
            cx.notify();
        }
    }
}
