//! Passive sidecar of a genuine common operation. No synthetic package row,
//! current-source recheck, or execution control is derived from history.
use super::utc_label;
use crate::screens::packages::removal::sample;
use gpui::{Div, SharedString};
use rustyclear_domain as d;
use rustyclear_ui::{components::packages as u, theme::Palette};
fn utc(t: d::TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(t.get())).into()
}
fn reason(value: d::PackageRemovalNoDispatchReason) -> u::PackageRemovalNoDispatchReason {
    use d::PackageRemovalNoDispatchReason as D;
    use u::PackageRemovalNoDispatchReason as U;
    match value {
        D::Cancelled => U::Cancelled,
        D::Expired => U::Expired,
        D::Changed => U::Changed,
        D::Unavailable => U::Unavailable,
        D::GateUnavailable => U::GateUnavailable,
    }
}
fn dispatch(value: d::PackageRemovalDispatch) -> u::PackageRemovalDispatch {
    use d::PackageRemovalDispatch as D;
    use u::PackageRemovalDispatch as U;
    match value {
        D::NotAttempted(value) => U::NotAttempted(reason(value)),
        D::CallRejected { hresult } => U::CallRejected { hresult },
        D::Completed { extended_error } => U::Completed { extended_error },
        D::AsyncError {
            hresult,
            extended_error,
        } => U::AsyncError {
            hresult,
            extended_error,
        },
        D::AsyncCancelled => U::AsyncCancelled,
        D::WaitCancelled => U::WaitCancelled,
        D::TimedOut => U::TimedOut,
        D::Unknown => U::Unknown,
    }
}
fn post_state(value: d::PackageRemovalPostState) -> u::PackageRemovalPostState {
    use d::PackageRemovalPostState as D;
    use u::PackageRemovalPostState as U;
    match value {
        D::NotChecked => U::NotChecked,
        D::ExactPresent => U::ExactPresent,
        D::ExactAbsent => U::ExactAbsent,
        D::Changed => U::Changed,
        D::Unavailable => U::Unavailable,
    }
}
pub(super) fn panel(record: &d::PackageRemovalAttemptRecord, palette: Palette) -> Div {
    let origin = &record.origin;
    let data = u::PackageRemovalAttemptData {
        name: origin.proof.identity.name.clone().into(),
        full_name: origin.proof.identity.full_name.clone().into(),
        family_name: origin.proof.identity.family_name.clone().into(),
        step: origin.key.step_index,
        attempt: origin.key.attempt.get(),
        proof_started_at: utc(origin.proof.started_at),
        proof_finished_at: utc(origin.proof.finished_at),
        confirmed_at: utc(origin.confirmed_at),
        effects: u::PackageRemovalEffectsData {
            data_loss: origin.effects.data_loss,
            dependency_removal: origin.effects.dependency_removal,
            app_shutdown: origin.effects.app_shutdown,
            noncancelable_request: origin.effects.noncancelable_request,
        },
        samples: origin.proof.samples.each_ref().map(sample),
        observation: record
            .observation
            .map(|value| u::PackageRemovalExecutionData {
                started_at: value.started_at.map(utc),
                finished_at: value.finished_at.map(utc),
                dispatch: dispatch(value.dispatch),
                api_attempts: value.api_attempts,
                post_state: post_state(value.post_state),
                post_attempts: value.post_attempts,
            }),
        reconciliation_required: record.reconciliation_required,
    };
    u::package_removal_attempt_panel(&data, palette)
}
