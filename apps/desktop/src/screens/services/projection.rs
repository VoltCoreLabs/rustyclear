//! Safe sampled SCM projections only; never raw path/command/PID or owner.
use super::super::history::utc_label;
use gpui::{ElementId, SharedString};
use rustyclear_domain as d;
use rustyclear_ui::components::services as u;
fn utc(t: d::TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(t.get())).into()
}
fn kind(value: d::ServiceKind) -> u::ServiceKind {
    match value {
        d::ServiceKind::OwnProcess => u::ServiceKind::OwnProcess,
        d::ServiceKind::SharedProcess => u::ServiceKind::SharedProcess,
    }
}
fn state(value: d::EvidenceServiceState) -> u::ServiceState {
    use d::EvidenceServiceState as D;
    use u::ServiceState as U;
    match value {
        D::Stopped => U::Stopped,
        D::StartPending => U::StartPending,
        D::StopPending => U::StopPending,
        D::Running => U::Running,
        D::ContinuePending => U::ContinuePending,
        D::PausePending => U::PausePending,
        D::Paused => U::Paused,
    }
}
pub(super) fn row(row: &d::ServiceCatalogueRow, index: u32) -> u::ServiceRowData {
    u::ServiceRowData {
        key: ElementId::Integer(u64::from(index)),
        service_key: row.key.clone().into(),
        display_name: row.display_name.clone().map(Into::into),
        kind: kind(row.kind),
        state: state(row.state),
    }
}
macro_rules! mapped {($value:expr,$name:ident,$($variant:ident),+ $(,)?)=>{match $value{$(d::$name::$variant=>u::$name::$variant),+}}}
pub(super) fn coverage(report: &d::ServiceCatalogueReport) -> u::ServiceCatalogueData {
    let c = report.coverage;
    u::ServiceCatalogueData {
        status: mapped!(
            report.status,
            ServiceCatalogueStatus,
            Complete,
            Partial,
            Truncated,
            Unavailable,
            AccessDenied,
            Cancelled,
            OwnerChanged,
            Unsupported,
            InvalidMetadata,
            Limit
        ),
        started_at: report.started_at.map(utc),
        finished_at: report.finished_at.map(utc),
        enum_calls: c.enum_calls,
        examined: c.examined,
        emitted: c.emitted,
        skipped: c.skipped,
        ambiguous: c.ambiguous,
        discarded: c.discarded,
        display_unavailable: c.display_unavailable,
        issues: c.issues,
        exhausted: c.exhausted,
    }
}
fn startup(value: d::EvidenceServiceStart) -> u::ServiceStartup {
    match value {
        d::EvidenceServiceStart::Automatic => u::ServiceStartup::Automatic,
        d::EvidenceServiceStart::Demand => u::ServiceStartup::Demand,
        d::EvidenceServiceStart::Disabled => u::ServiceStartup::Disabled,
    }
}
fn account(value: d::EvidenceServiceAccount) -> u::ServiceAccount {
    match value {
        d::EvidenceServiceAccount::LocalSystem => u::ServiceAccount::LocalSystem,
        d::EvidenceServiceAccount::LocalService => u::ServiceAccount::LocalService,
        d::EvidenceServiceAccount::NetworkService => u::ServiceAccount::NetworkService,
        d::EvidenceServiceAccount::Other => u::ServiceAccount::Other,
    }
}
pub(super) fn config(report: &d::ServiceConfigReport) -> u::ServiceConfigData {
    u::ServiceConfigData {
        key: report.key.clone().map(Into::into),
        status: mapped!(
            report.status,
            ServiceConfigStatus,
            Observed,
            Changed,
            NotFound,
            Unavailable,
            AccessDenied,
            Unsupported,
            Cancelled,
            Limit,
            OwnerChanged,
            InvalidMetadata,
            Stale
        ),
        started_at: report.started_at.map(utc),
        finished_at: report.finished_at.map(utc),
        status_calls: report.status_calls,
        config_calls: report.config_calls,
        observation: report
            .observation
            .as_ref()
            .map(|obs| u::ServiceConfigObservationData {
                kind: kind(obs.kind),
                state_before: state(obs.state_before),
                state_after: state(obs.state_after),
                startup: obs.startup.map(startup),
                account: obs.account.map(account),
                dependency_count: obs.dependency_count,
                binary_leaf: obs.binary_leaf.clone().map(Into::into),
                arguments_present: obs.arguments_present,
            }),
    }
}
