use super::{Desktop, Page};
use crate::{
    snapshots::{SnapshotApp, SnapshotAppKey, SnapshotCompletion, SnapshotJob},
    storage_worker::EvidenceStorageJob,
};
use gpui::{Context, ScrollStrategy, Window};
use rustyclear_domain::{ApplicationScope, EvidenceScanId};
impl Desktop {
    pub(crate) fn snapshot_selected(&self) -> Option<SnapshotApp> {
        if self.loaded_scope.active {
            return None;
        }
        let current = self.inventory.review_target()?;
        if !matches!(current.scope, ApplicationScope::User(_)) {
            return None;
        }
        Some(SnapshotApp {
            key: SnapshotAppKey {
                id: current.application_id,
                catalog_generation: current.catalog_generation,
            },
            name: current.name,
        })
    }
    pub(super) fn snapshot_route_target(&self) -> Option<SnapshotApp> {
        if self.page == Page::Programs
            && self.review.active.is_none()
            && self.evidence.active.is_none()
            && self.rules.active.is_none()
        {
            self.snapshot_selected()
        } else if self.page == Page::Snapshots {
            let current = self.snapshot_selected()?;
            (self.snapshots.target.as_ref()?.key == current.key).then_some(current)
        } else {
            None
        }
    }
    pub(super) fn snapshot_current(&mut self) -> bool {
        if self.page != Page::Snapshots {
            return false;
        }
        let actual = self.snapshot_selected().map(|app| app.key);
        if self
            .snapshots
            .target
            .as_ref()
            .is_some_and(|app| Some(app.key) != actual)
        {
            self.snapshots.invalidate();
        }
        self.snapshots.active && self.snapshots.target.is_some()
    }
    pub(super) fn queue_snapshot(
        &mut self,
        job: SnapshotJob,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        self.storage
            .queue_evidence(EvidenceStorageJob::Snapshots(Box::new(job)));
        self.accept_evidence_storage(window, cx);
        self.poll_storage(window, cx);
    }
    pub(super) fn accept_snapshot(&mut self, completion: SnapshotCompletion) {
        self.snapshot_current();
        self.snapshots.accept(completion);
        self.manual_readback();
    }
    pub(crate) fn snapshot_inspect_choice(
        &mut self,
        generation: u64,
        id: EvidenceScanId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.snapshot_current() && self.snapshots.inspect_choice(generation, id) {
            window.focus(&self.snapshot_list_focus);
            cx.notify()
        }
    }
    pub(crate) fn snapshot_inspect_diff(
        &mut self,
        generation: u64,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.snapshot_current() && self.snapshots.inspect_diff(generation, index) {
            window.focus(&self.snapshot_back_focus);
            cx.notify()
        }
    }
    pub(crate) fn snapshot_step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.snapshot_current()
            && let Some(index) = self.snapshots.step(down)
        {
            let scroll = if self.snapshots.report.is_some() {
                &self.snapshots.diff_scroll
            } else {
                &self.snapshots.choice_scroll
            };
            scroll.scroll_to_item(index, ScrollStrategy::Top);
            cx.notify()
        }
    }
    pub(crate) fn snapshot_open_focused(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.snapshot_current()
            && self.snapshots.report.is_some()
            && let Some(index) = self.snapshots.focused_diff
        {
            self.snapshot_inspect_diff(self.snapshots.generation(), index, window, cx);
        }
    }
}
