//! Intentional Snapshots → existing sealed Review → explicit F05 capture.
//! No native source query until the actual existing Start action is pressed.
use super::{Desktop, Page};
use crate::manual_snapshot::Readback;
use gpui::{Context, Window};
use rustyclear_domain::{ApplicationScope, IdentityKey};
use rustyclear_storage::{ManualSnapshotPurpose, ManualSnapshotTarget};
impl Desktop {
    pub(crate) fn manual_capture_available(&self) -> bool {
        self.page == Page::Snapshots
            && self.manual_capture.can_start()
            && !self.evidence.busy()
            && !self.standard.busy()
            && !self.rules.busy()
            && !self.snapshot_export.busy()
            && self.snapshot_export.receipt.is_none()
            && self.native_scan_available()
            && self.inventory.review_target().is_some_and(|target| {
                matches!(target.scope, ApplicationScope::User(_))
                    && matches!(
                        target.identity,
                        IdentityKey::Arp { .. } | IdentityKey::Msi { .. }
                    )
                    && self.review.eligible(&target)
                    && self.snapshots.target.as_ref().is_some_and(|app| {
                        app.key.id == target.application_id
                            && app.key.catalog_generation == target.catalog_generation
                    })
            })
    }
    pub(super) fn manual_capture_open(
        &mut self,
        generation: u64,
        purpose: ManualSnapshotPurpose,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active()
            || !self.snapshot_current()
            || !self.manual_capture_available()
            || !self.snapshots.can_capture(generation, purpose)
        {
            return;
        }
        let Some(target) = self.inventory.review_target() else {
            return;
        };
        // Set the context only AFTER the ordinary route cleans up all old views.
        self.open_page(Page::Programs, None, window, cx);
        if self.inventory.review_target().as_ref() != Some(&target)
            || !self.manual_capture.begin(target, purpose)
        {
            return;
        }
        self.start_review(false, window, cx);
        self.validate_manual_capture();
        cx.notify();
    }
    pub(super) fn validate_manual_capture(&mut self) {
        if let Some(intent) = self.manual_capture.intent.as_ref()
            && (self.page != Page::Programs
                || self.inventory.review_target().as_ref() != Some(&intent.target)
                || self
                    .review
                    .active
                    .as_ref()
                    .is_none_or(|review| review.target != intent.target)
                || self.evidence.active.as_ref().is_some_and(|session| {
                    session.binding.target != intent.target
                        || session.manual_purpose != Some(intent.purpose)
                }))
        {
            self.manual_capture.leave();
            self.evidence.invalidate();
            self.review.invalidate("Точная выбранная регистрация ручного снимка изменилась. Выберите программу заново.");
        }
    }
    pub(super) fn manual_return(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.manual_capture.active() {
            return;
        }
        // Leaving does not abandon a durable session or undo an accepted
        // commit. A readback is requested only for the actual accepted graph.
        let readback = self.manual_capture.take_readback();
        self.evidence.leave();
        self.rules.leave();
        self.review.close();
        self.manual_capture.leave();
        // Queue the expectation before entering; current actor completion can
        // be synchronous when admission fails, so source must match first.
        self.manual_snapshot_return = readback;
        self.open_page(Page::Snapshots, None, window, cx);
        window.focus(&self.snapshot_focus);
        cx.notify();
    }
    pub(super) fn manual_abandon(
        &mut self,
        generation: u64,
        target: ManualSnapshotTarget,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.snapshot_current()
            && window.is_window_active()
            && let Some(job) = self.snapshots.abandon(generation, target)
        {
            window.focus(&self.snapshot_focus);
            self.queue_snapshot(job, window, cx);
        }
    }
    pub(super) fn manual_readback(&mut self) {
        let Some(Readback {
            app,
            purpose,
            graph,
        }) = self.manual_snapshot_return
        else {
            return;
        };
        if self.page != Page::Snapshots
            || self.snapshots.target.as_ref().map(|target| target.key) != Some(app)
        {
            self.manual_snapshot_return = None;
            return;
        }
        if self.snapshots.busy() {
            return;
        }
        self.manual_snapshot_return = None;
        if self.snapshots.select_manual_readback(graph, purpose) {
            self.snapshots.notice =
                Some("Найдена фактически сохранённая запись нового снимка. Сравнение не запущено.");
        } else {
            self.snapshots.notice = Some(
                "Новая запись не найдена в принятой странице или списке сессий; привязка не показана. Перечитайте фактические данные.",
            );
        }
    }
}
