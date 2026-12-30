//! Saved disk analysis uses the same exact current-owned app and local Store
//! actor as snapshot comparison. No source path, registry or native scan.
use super::{Desktop, Page};
use crate::{
    disk_analysis::{DiskCompletion, DiskJob},
    snapshots::SnapshotApp,
    storage_worker::EvidenceStorageJob,
};
use gpui::{Context, ScrollStrategy, Window};
use rustyclear_domain::EvidenceScanId;
impl Desktop {
    pub(super) fn disk_route_target(&self) -> Option<SnapshotApp> {
        if self.page == Page::Programs
            && self.review.active.is_none()
            && self.evidence.active.is_none()
            && self.rules.active.is_none()
        {
            self.snapshot_selected()
        } else if self.page == Page::Disk {
            let current = self.snapshot_selected()?;
            (self.disk.target.as_ref()?.key == current.key).then_some(current)
        } else {
            None
        }
    }
    pub(super) fn disk_current(&mut self) -> bool {
        if self.page != Page::Disk {
            return false;
        }
        let actual = self.snapshot_selected().map(|app| app.key);
        if self
            .disk
            .target
            .as_ref()
            .is_some_and(|app| Some(app.key) != actual)
        {
            self.disk.invalidate();
        }
        self.disk.active && self.disk.target.is_some()
    }
    pub(super) fn queue_disk(&mut self, job: DiskJob, window: &Window, cx: &mut Context<Self>) {
        self.storage
            .queue_evidence(EvidenceStorageJob::Disk(Box::new(job)));
        self.accept_evidence_storage(window, cx);
        self.poll_storage(window, cx);
    }
    pub(super) fn accept_disk(&mut self, completion: DiskCompletion) {
        self.disk_current();
        self.disk.accept(completion);
    }
    pub(crate) fn disk_select(
        &mut self,
        generation: u64,
        id: EvidenceScanId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.disk_current() && self.disk.select(generation, id) {
            window.focus(&self.disk_list_focus);
            cx.notify();
        }
    }
    pub(crate) fn disk_inspect(
        &mut self,
        generation: u64,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.disk_current() && self.disk.inspect(generation, index) {
            window.focus(&self.disk_back_focus);
            cx.notify();
        }
    }
    pub(crate) fn disk_step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.disk_current()
            && let Some(index) = self.disk.step(down)
        {
            let scroll = if self.disk.report.is_some() {
                &self.disk.row_scroll
            } else {
                &self.disk.choice_scroll
            };
            scroll.scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
    pub(crate) fn disk_open_focused(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.disk_current() {
            if self.disk.report.is_some() {
                if let Some(index) = self.disk.focused {
                    self.disk_inspect(self.disk.generation(), index, window, cx);
                }
            } else if self.disk.choice.is_some() && !self.disk.busy() {
                window.focus(&self.disk_analyze_focus);
                cx.notify();
            }
        }
    }
}
