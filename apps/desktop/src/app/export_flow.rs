//! Explicit redacted preview, owned native choice and one-shot local Save.
use super::{Desktop, Page};
use crate::{
    snapshot_export::{ExportBinding, ExportCompletion, ExportJob},
    storage_worker::EvidenceStorageJob,
};
use gpui::{Context, Window};
use rustyclear_domain::{EvidenceScanId, SnapshotExportFormat};
use std::{sync::atomic::Ordering, time::Duration};
impl Desktop {
    pub(crate) fn snapshot_export_binding(&self) -> Option<ExportBinding> {
        if self.page != Page::Snapshots || !self.snapshots.active || self.snapshots.busy() {
            return None;
        }
        let app = self.snapshots.target.as_ref()?.key;
        if self
            .snapshot_selected()
            .is_none_or(|current| current.key != app)
        {
            return None;
        }
        let report = self.snapshots.report.as_ref()?;
        if self.snapshots.a != Some(report.a)
            || self.snapshots.b != Some(report.b)
            || report.a.id == report.b.id
        {
            return None;
        }
        Some(ExportBinding {
            app,
            comparison_generation: self.snapshots.generation(),
            a: report.a,
            b: report.b,
        })
    }
    pub(super) fn validate_snapshot_export(&mut self) {
        let current = self.snapshot_export_binding();
        self.snapshot_export.retain_current(current);
    }
    pub(super) fn export_open(
        &mut self,
        generation: u64,
        a: EvidenceScanId,
        b: EvidenceScanId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active()
            || !self.native_scan_available()
            || self.closing_since.is_some()
        {
            return;
        }
        self.validate_snapshot_export();
        let Some(binding) = self.snapshot_export_binding().filter(|binding| {
            binding.comparison_generation == generation && binding.a.id == a && binding.b.id == b
        }) else {
            return;
        };
        if self.snapshot_export.open(binding) {
            window.focus(&self.export_back_focus);
            cx.notify();
        }
    }
    pub(super) fn export_select_format(
        &mut self,
        generation: u64,
        format: SnapshotExportFormat,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active()
            || !self.native_scan_available()
            || self.closing_since.is_some()
        {
            return;
        }
        self.validate_snapshot_export();
        if self.snapshot_export.select_format(generation, format) {
            let index = match format {
                SnapshotExportFormat::Json => 0,
                SnapshotExportFormat::Csv => 1,
                SnapshotExportFormat::Html => 2,
            };
            window.focus(&self.export_format_focus[index]);
            cx.notify();
        }
    }
    pub(super) fn export_prepare(
        &mut self,
        generation: u64,
        format: SnapshotExportFormat,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active()
            || !self.native_scan_available()
            || self.closing_since.is_some()
        {
            return;
        }
        self.validate_snapshot_export();
        let Some(binding) = self.snapshot_export_binding() else {
            return;
        };
        if self.snapshot_export.binding != Some(binding) {
            return;
        }
        let Some(report) = self.snapshots.report.as_ref().cloned() else {
            return;
        };
        let Some(job) = self.snapshot_export.prepare(generation, format, report) else {
            return;
        };
        window.focus(&self.snapshot_focus);
        self.queue_export(job, window, cx);
    }
    pub(super) fn export_choose(
        &mut self,
        generation: u64,
        format: SnapshotExportFormat,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active()
            || !self.native_scan_available()
            || self.closing_since.is_some()
        {
            return;
        }
        self.validate_snapshot_export();
        if self.snapshot_export.expire() {
            cx.notify();
            return;
        }
        let Some(hwnd) = crate::shell::own_hwnd(window) else {
            return;
        };
        let Some((stamp, cancel)) = self.snapshot_export.begin_picker(generation, format) else {
            return;
        };
        // Match Portable's verified owned STA modal lifecycle: no outstanding
        // mutable AppCell/Entity borrow across native Show.
        let task = cx.foreground_executor().spawn(async move {
            if cancel.load(Ordering::Acquire) {
                return Ok(None);
            }
            rustyclear_windows::snapshot_export::choose_snapshot_export_target(hwnd, stamp.format)
        });
        cx.spawn_in(window, async move |view, cx| {
            let result = task.await;
            let _ = view.update_in(cx, |this, window, cx| {
                this.validate_snapshot_export();
                let current = this.snapshot_export_binding();
                this.snapshot_export.accept_picker(stamp, result, current);
                if this.page == Page::Snapshots
                    && this.snapshot_export.visible()
                    && window.is_window_active()
                {
                    window.focus(&this.export_back_focus);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    pub(super) fn export_save(
        &mut self,
        generation: u64,
        format: SnapshotExportFormat,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active()
            || !self.native_scan_available()
            || self.closing_since.is_some()
        {
            return;
        }
        self.validate_snapshot_export();
        if self.snapshot_export.expire() {
            cx.notify();
            return;
        }
        let Some(job) = self.snapshot_export.begin_write(generation, format) else {
            return;
        };
        window.focus(&self.snapshot_focus);
        self.queue_export(job, window, cx);
    }
    pub(super) fn export_back(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Snapshots
            && self.snapshot_export.visible()
            && self.snapshot_export.generation() == generation
        {
            self.snapshot_export.leave();
            window.focus(&self.snapshot_focus);
            cx.notify();
        }
    }
    pub(super) fn export_cancel(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.snapshot_export.cancel(generation) {
            window.focus(&self.sidebar_toggle_focus);
            cx.notify();
        }
    }
    pub(super) fn export_ack(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.snapshot_export.acknowledge(generation) {
            window.focus(&self.sidebar_toggle_focus);
            cx.notify();
        }
    }
    fn queue_export(&mut self, job: ExportJob, window: &Window, cx: &mut Context<Self>) {
        self.storage
            .queue_evidence(EvidenceStorageJob::Export(Box::new(job)));
        self.accept_evidence_storage(window, cx);
        self.poll_storage(window, cx);
        cx.notify();
    }
    pub(super) fn accept_export(
        &mut self,
        completion: ExportCompletion,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.validate_snapshot_export();
        let current = self.snapshot_export_binding();
        if self.snapshot_export.accept(completion, current) {
            self.snapshots.invalidate();
            self.snapshot_export.retain_current(None);
        }
        if let Some(anchor) = self.snapshot_export.expiry_anchor() {
            self.watch_export_expiry(anchor, window, cx);
        }
    }
    fn watch_export_expiry(&mut self, anchor: u64, window: &Window, cx: &mut Context<Self>) {
        let executor = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                executor.timer(Duration::from_secs(1)).await;
                let update = view.update_in(cx, |this, _, cx| {
                    if this.page != Page::Snapshots
                        || this.snapshot_export.expiry_anchor() != Some(anchor)
                    {
                        return false;
                    }
                    if this.snapshot_export.expire() {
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
