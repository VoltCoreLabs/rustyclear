//! Selected, explicit, read-only standard-provider image proof. Production
//! has no execution command, confirmation token, or operation-creation action.
use super::{Desktop, Page};
use crate::{
    review::standard::{StandardCompletion, StandardSelection},
    storage_worker::EvidenceStorageJob,
};
use gpui::{Context, Window};
use rustyclear_domain::{ApplicationScope, IdentityKey, RegistryHive, RegistryView};

impl Desktop {
    pub(crate) fn standard_selection(&self) -> Option<(StandardSelection, &str)> {
        if self.page != Page::Programs || self.loaded_scope.active || !self.native_scan_available()
        {
            return None;
        }
        let session = self.review.active.as_ref()?;
        let (
            ApplicationScope::User(scope),
            IdentityKey::Arp {
                hive: RegistryHive::User(hive),
                view: RegistryView::Shared,
                ..
            },
        ) = (&session.target.scope, &session.target.identity)
        else {
            return None;
        };
        if hive != scope {
            return None;
        }
        let (target, object, endpoint) = session.provider.standard_endpoint()?;
        if self.provider_target() != Some(target) {
            return None;
        }
        Some((
            StandardSelection {
                sequence: session.sequence,
                provider_generation: session.provider.generation(),
                target,
                object,
            },
            endpoint,
        ))
    }
    pub(super) fn validate_standard_target(&mut self) {
        if self.standard.visible() {
            let valid = self
                .standard_selection()
                .is_some_and(|(selection, endpoint)| {
                    Some(selection) == self.standard.selection
                        && self.standard.endpoint.as_deref() == Some(endpoint)
                });
            if !valid {
                self.standard.close()
            }
        }
    }
    pub(super) fn open_standard(
        &mut self,
        selection: StandardSelection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active() || !self.review.check_expiry(selection.sequence) {
            return;
        }
        let Some((actual, endpoint)) = self.standard_selection() else {
            return;
        };
        if actual != selection {
            return;
        }
        let endpoint = endpoint.to_owned();
        if self.standard.open(selection, endpoint) {
            window.focus(&self.standard_back_focus);
            cx.notify()
        }
    }
    pub(super) fn start_standard(
        &mut self,
        generation: u64,
        selection: StandardSelection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active() || !self.review.check_expiry(selection.sequence) {
            self.validate_standard_target();
            cx.notify();
            return;
        }
        if self.standard_selection().is_none_or(|(actual, endpoint)| {
            actual != selection || self.standard.endpoint.as_deref() != Some(endpoint)
        }) {
            self.validate_standard_target();
            cx.notify();
            return;
        }
        let Some(request) = self.provider_request(selection.target) else {
            self.standard.close();
            cx.notify();
            return;
        };
        let Some(job) = self.standard.begin(generation, selection, request) else {
            return;
        };
        window.focus(&self.standard_back_focus);
        self.storage
            .queue_evidence(EvidenceStorageJob::Standard(Box::new(job)));
        self.accept_evidence_storage(window, cx);
        self.poll_storage(window, cx);
        cx.notify();
    }
    pub(super) fn close_standard(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.standard.generation() != generation || !self.standard.visible() {
            return;
        }
        self.standard.close();
        window.focus(&self.provider_back_focus);
        cx.notify();
    }
    pub(super) fn cancel_standard(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.standard.cancel(generation) {
            window.focus(&self.standard_back_focus);
            cx.notify();
        }
    }
    pub(super) fn accept_standard(&mut self, completion: StandardCompletion) {
        let current = self.standard_selection().map(|(selection, _)| selection);
        self.validate_standard_target();
        if self.standard.accept(completion, current) && self.standard.binding_lost() {
            self.standard.close();
            self.review.invalidate("Текущая регистрация, владелец или связанный образ изменились. Прежняя проверка недействительна; обновите список программ.");
        }
    }
}
