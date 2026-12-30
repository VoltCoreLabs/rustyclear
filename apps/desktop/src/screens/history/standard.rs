//! Passive display of an actual selected operation's durable standard-provider
//! sidecar, read in the same history transaction. No action or source read.
use super::utc_label;
use gpui::{Div, SharedString};
use rustyclear_domain as d;
use rustyclear_ui::{components::standard_uninstall as u, theme::Palette};
fn utc(t: d::TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(t.get())).into()
}
fn blocker(value: d::StandardPrelaunchBlocker) -> u::StandardPrelaunchBlocker {
    use d::StandardPrelaunchBlocker as D;
    use u::StandardPrelaunchBlocker as U;
    match value {
        D::Cancelled => U::Cancelled,
        D::Changed => U::Changed,
        D::Unqualified => U::Unqualified,
        D::UnsafeToken => U::UnsafeToken,
        D::Unavailable => U::Unavailable,
    }
}
fn uncertain(value: d::StandardUncertainReason) -> u::StandardUncertainReason {
    use d::StandardUncertainReason as D;
    use u::StandardUncertainReason as U;
    match value {
        D::ResumeUncertain => U::ResumeUncertain,
        D::SuspendedStopUncertain => U::SuspendedStopUncertain,
        D::WaitFailed => U::WaitFailed,
        D::WaitLimit => U::WaitLimit,
        D::WaitCancelled => U::WaitCancelled,
        D::ExitUnavailable => U::ExitUnavailable,
    }
}
fn process(value: d::StandardProcessOutcome) -> u::StandardProcessOutcome {
    use d::StandardProcessOutcome as D;
    use u::StandardProcessOutcome as U;
    match value {
        D::NotAttempted(reason) => U::NotAttempted(blocker(reason)),
        D::CreateFailed(error) => U::CreateFailed(error.to_string().into()),
        D::StoppedBeforeResume(reason) => U::StoppedBeforeResume(blocker(reason)),
        D::Exited { code } => U::Exited { code },
        D::Uncertain { reason, error } => U::Uncertain {
            reason: uncertain(reason),
            error: error.map(|code| code.to_string().into()),
        },
    }
}
fn registration(value: d::StandardRegistrationState) -> u::StandardRegistrationObservation {
    use d::StandardRegistrationState as D;
    use u::StandardRegistrationObservation as U;
    match value {
        D::NotChecked => U::NotChecked,
        D::Present => U::Present,
        D::Absent => U::Absent,
        D::Unavailable => U::Unavailable,
    }
}
pub(super) fn panel(record: &d::StandardAttemptRecord, palette: Palette) -> Div {
    let origin = record.origin;
    let data = u::StandardAttemptData {
        review_plan_id: origin.review_plan_id.to_string().into(),
        review_revision: origin.review_revision.get().to_string().into(),
        graph_id: origin.graph_id.to_string().into(),
        matched_object: origin.matched_object.to_string().into(),
        step: origin.key.step_index,
        attempt: origin.key.attempt.get(),
        proof_at: utc(origin.proof_at),
        confirmed_at: utc(origin.confirmed_at),
        observation: record
            .observation
            .map(|observation| u::StandardExecutionData {
                process: process(observation.process),
                registration: registration(observation.registration),
                started_at: observation.started_at.map(utc),
                finished_at: observation.finished_at.map(utc),
            }),
        reconciliation_required: record.reconciliation_required,
    };
    u::standard_uninstall_attempt_panel(&data, palette)
}
