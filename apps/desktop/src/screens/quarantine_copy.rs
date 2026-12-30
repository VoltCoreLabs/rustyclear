//! Shared passive projection of the exact selected copy proof/actual durable
//! BackupOnly attempt. No native operations, source locator, or raw digest.
use super::{
    history::utc_label,
    quarantine::{quota, retention},
};
use gpui::{Div, SharedString};
use rustyclear_domain as d;
use rustyclear_storage::QuarantineCopyReviewReport;
use rustyclear_ui::{components::quarantine as u, theme::Palette};

fn utc(time: d::TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(time.get())).into()
}
fn settings(value: d::QuarantineSettings) -> u::QuarantineCopySettingsData {
    u::QuarantineCopySettingsData {
        revision: value.revision,
        retention: retention(value.retention),
        quota: quota(value.quota),
    }
}
fn review_status(value: d::QuarantineCopyReviewStatus) -> u::QuarantineCopyReviewStatus {
    use d::QuarantineCopyReviewStatus as D;
    use u::QuarantineCopyReviewStatus as U;
    match value {
        D::QualifiedMetadata => U::QualifiedMetadata,
        D::Changed => U::Changed,
        D::UnsafeOrUnavailable => U::UnsafeOrUnavailable,
        D::AccessDenied => U::AccessDenied,
        D::Limit => U::Limit,
        D::Cancelled => U::Cancelled,
        D::OwnerChanged => U::OwnerChanged,
        D::Unsupported => U::Unsupported,
    }
}
fn vault_status(value: d::QuarantineCopyVaultStatus) -> u::QuarantineCopyVaultStatus {
    use d::QuarantineCopyVaultStatus as D;
    use u::QuarantineCopyVaultStatus as U;
    match value {
        D::ExistingQualified => U::ExistingQualified,
        D::Absent => U::Absent,
    }
}
pub(super) fn review_panel(report: &QuarantineCopyReviewReport, palette: Palette) -> Div {
    u::quarantine_copy_review_panel(
        &u::QuarantineCopyReviewData {
            source_label: report.source_label.clone().into(),
            expected_bytes: report.expected_bytes,
            settings: settings(report.settings),
            reserved_bytes: report.reserved_bytes,
            status: review_status(report.review.status),
            started_at: report.review.started_at.map(utc),
            finished_at: report.review.finished_at.map(utc),
            vault: report.review.vault.map(vault_status),
            launch_qualified: report.launch_qualified,
        },
        palette,
    )
}
fn vault_effect(value: d::QuarantineCopyVaultEffect) -> u::QuarantineCopyVaultEffect {
    use d::QuarantineCopyVaultEffect as D;
    use u::QuarantineCopyVaultEffect as U;
    match value {
        D::NotAttempted => U::NotAttempted,
        D::ExistingQualified => U::ExistingQualified,
        D::CollisionNoWrite => U::CollisionNoWrite,
        D::CreationUnconfirmed => U::CreationUnconfirmed,
        D::Created => U::Created,
    }
}
fn payload_effect(value: d::QuarantineCopyPayloadEffect) -> u::QuarantineCopyPayloadEffect {
    use d::QuarantineCopyPayloadEffect as D;
    use u::QuarantineCopyPayloadEffect as U;
    match value {
        D::NotAttempted => U::NotAttempted,
        D::CollisionNoWrite => U::CollisionNoWrite,
        D::CreationUnconfirmed => U::CreationUnconfirmed,
        D::Created => U::Created,
    }
}
pub(super) fn disposition(value: d::QuarantineCopyDisposition) -> u::QuarantineCopyDisposition {
    use d::QuarantineCopyDisposition as D;
    use u::QuarantineCopyDisposition as U;
    match value {
        D::NotAttempted => U::NotAttempted,
        D::CollisionNoWrite => U::CollisionNoWrite,
        D::NoOutput => U::NoOutput,
        D::CreationUnconfirmed => U::CreationUnconfirmed,
        D::CreatedUnverified => U::CreatedUnverified,
        D::Verified => U::Verified,
    }
}
fn reason(value: d::QuarantineCopyReason) -> u::QuarantineCopyReason {
    use d::QuarantineCopyReason as D;
    use u::QuarantineCopyReason as U;
    match value {
        D::Cancelled => U::Cancelled,
        D::Expired => U::Expired,
        D::Changed => U::Changed,
        D::UnsafeOrUnavailable => U::UnsafeOrUnavailable,
        D::Io => U::Io,
        D::Collision => U::Collision,
        D::Limit => U::Limit,
        D::GateUnavailable => U::GateUnavailable,
    }
}
fn observation(value: &d::QuarantineCopyObservation) -> u::QuarantineCopyObservationData {
    u::QuarantineCopyObservationData {
        started_at: value.started_at.map(utc),
        finished_at: value.finished_at.map(utc),
        vault_effect: vault_effect(value.vault_effect),
        payload_effect: payload_effect(value.payload_effect),
        disposition: disposition(value.disposition),
        reason: value.reason.map(reason),
        io: u::QuarantineCopyIoData {
            source_requested: value.io.source_requested,
            source_read: value.io.source_read,
            payload_write_requested: value.io.payload_write_requested,
            payload_written: value.io.payload_written,
            payload_read_requested: value.io.payload_read_requested,
            payload_read: value.io.payload_read,
        },
    }
}
pub(super) fn valid_attempt(record: &d::QuarantineCopyAttemptRecord) -> bool {
    record.origin.validate().is_ok()
        && record
            .observation
            .as_ref()
            .is_none_or(|value| value.validate(record.origin.expected_bytes).is_ok())
}
pub(super) fn attempt_panel(record: &d::QuarantineCopyAttemptRecord, palette: Palette) -> Div {
    let origin = &record.origin;
    u::quarantine_copy_attempt_panel(
        &u::QuarantineCopyAttemptData {
            step: origin.key.step_index,
            attempt: origin.key.attempt.get(),
            plan_revision: origin.plan_revision.get(),
            proof_at: utc(origin.proof_at),
            confirmed_at: utc(origin.confirmed_at),
            settings: settings(origin.settings),
            reserved_before: origin.reserved_before,
            expected_bytes: origin.expected_bytes,
            content_copy_consent: origin.content_copy_consent,
            observation: record.observation.as_ref().map(observation),
            reconciliation_required: record.reconciliation_required,
        },
        palette,
    )
}
