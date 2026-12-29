use super::{Desktop, Page};
use crate::portable::{EntryStamp, PortablePage, PortableStorageJob};
use gpui::{Context, ScrollStrategy, Window};
use rustyclear_domain::PortableTargetKind;

impl Desktop {
    pub(super) fn portable_choose(
        &mut self,
        generation: u64,
        kind: PortableTargetKind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Portable
            || !window.is_window_active()
            || !self.native_scan_available()
        {
            return;
        }
        let Some(hwnd) = crate::shell::own_hwnd(window) else {
            return;
        };
        let Some((generation, cancel)) = self.portable.begin_picker(generation, kind) else {
            return;
        };
        // The native STA dialog runs as a foreground task with no outstanding
        // mutable AppCell/Entity borrow across its nested Windows modal loop.
        let task = cx.foreground_executor().spawn(async move {
            if cancel.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(None);
            }
            rustyclear_windows::portable::choose_portable_target(hwnd, kind)
                .map_err(|error| error.to_string())
        });
        cx.spawn_in(window, async move |view, cx| {
            let result = task.await;
            let _ = view.update_in(cx, |this, window, cx| {
                let current = this.portable.generation() == generation;
                this.portable.accept_picker(generation, kind, result);
                if current && this.page == Page::Portable && window.is_window_active() {
                    this.portable_focus_current(window);
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn portable_start(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Portable
            || !window.is_window_active()
            || !self.native_scan_available()
        {
            return;
        }
        let Some(job) = self.portable.start(generation) else {
            return;
        };
        window.focus(&self.portable_back_focus);
        let task = cx.background_executor().spawn(async move { job.run() });
        cx.spawn_in(window, async move |view, cx| {
            let result = task.await;
            let _ = view.update_in(cx, |this, window, cx| {
                let current = this.portable.generation() == result.generation;
                if let Some(job) = this.portable.accept_native(result) {
                    this.queue_portable(job, window, cx);
                }
                if current
                    && this.page == Page::Portable
                    && !this.portable.busy()
                    && window.is_window_active()
                {
                    this.portable_focus_current(window);
                }
                if current && let PortablePage::Preview { deadline, .. } = this.portable.page {
                    let generation = this.portable.generation();
                    let timer = cx.background_executor().clone();
                    cx.spawn_in(window, async move |view, cx| {
                        timer
                            .timer(deadline.saturating_duration_since(std::time::Instant::now()))
                            .await;
                        let _ = view.update_in(cx, |this, window, cx| {
                            if this.page == Page::Portable
                                && this.portable.generation() == generation
                            {
                                if this.portable_save_focus.is_focused(window) {
                                    window.focus(&this.portable_back_focus);
                                }
                                cx.notify();
                            }
                        });
                    })
                    .detach();
                }
                cx.notify();
            });
        })
        .detach();
    }
    pub(super) fn queue_portable(
        &mut self,
        job: PortableStorageJob,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.storage.queue_portable(job);
        // worker start can fail synchronously
        if let Some(completion) = self.storage.portable_result.take() {
            self.portable.accept_storage(completion);
            cx.notify();
        }
        self.poll_storage(window, cx);
    }
    pub(super) fn accept_portable_storage(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(completion) = self.storage.portable_result.take() {
            let current = self.portable.generation() == completion.generation;
            self.portable.accept_storage(completion);
            if current && self.page == Page::Portable && window.is_window_active() {
                self.portable_focus_current(window);
            }
            cx.notify();
        }
    }
    pub(super) fn portable_focus_current(&self, window: &mut Window) {
        if self.portable.busy() {
            return;
        }
        let focus = match self.portable.page {
            PortablePage::Catalog => {
                if self.portable.loaded && !self.portable.entries.is_empty() {
                    &self.portable_list_focus
                } else {
                    &self.portable_refresh_focus
                }
            }
            _ => &self.portable_back_focus,
        };
        window.focus(focus);
    }
    pub(crate) fn portable_inspect(
        &mut self,
        generation: u64,
        stamp: EntryStamp,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Portable && self.portable.inspect(generation, stamp) {
            window.focus(&self.portable_back_focus);
            cx.notify();
        }
    }
    pub(crate) fn portable_step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.page == Page::Portable
            && let Some(index) = self.portable.step(down)
        {
            self.portable
                .scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
    pub(crate) fn portable_inspect_focused(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.page == Page::Portable && self.portable.inspect_focused() {
            window.focus(&self.portable_back_focus);
            cx.notify();
        }
    }
}
