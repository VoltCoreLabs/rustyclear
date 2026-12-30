//! Closed projection of sampled metadata. No value data or owner identity.
use super::super::history::utc_label;
use gpui::{ElementId, SharedString};
use rustyclear_domain as d;
use rustyclear_ui::components::startup as u;
fn utc(t: d::TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(t.get())).into()
}
macro_rules! mapped {($value:expr,$name:ident,$($variant:ident),+ $(,)?)=>{match $value{$(d::$name::$variant=>u::$name::$variant),+}}}
pub(super) fn row(row: &d::StartupCatalogueRow, index: u16) -> u::StartupRowData {
    u::StartupRowData {
        key: ElementId::Integer(u64::from(index)),
        source: mapped!(row.source, StartupSource, Run, RunOnce),
        ordinal: row.ordinal,
        name: match &row.name {
            d::StartupValueName::Default => u::StartupValueName::Default,
            d::StartupValueName::Named(name) if d::startup_label_safe(name) => {
                u::StartupValueName::Named(name.clone().into())
            }
            _ => u::StartupValueName::NamedWithheld,
        },
        value_type: row.value_type,
        byte_count: row.byte_count,
    }
}
fn source(report: &d::StartupSourceReport) -> u::StartupCoverageData {
    let c = &report.coverage;
    u::StartupCoverageData {
        source: mapped!(report.source, StartupSource, Run, RunOnce),
        status: mapped!(
            report.status,
            StartupSourceStatus,
            Complete,
            Absent,
            Partial,
            Truncated,
            Unavailable,
            AccessDenied,
            UnsafeOrUnavailable,
            Changed,
            NotRunLimit,
            InvalidMetadata,
            Cancelled,
            OwnerChanged,
            NotRun,
            Limit
        ),
        enum_calls: c.enum_calls,
        examined: c.examined,
        emitted: c.emitted,
        ambiguous: c.ambiguous,
        skipped: c.skipped,
        discarded: c.discarded,
        withheld: c.withheld,
        overflow: c.overflow,
        failed_calls: c.failed_calls,
        exhausted: c.exhausted,
        stable_value_count: c.stable_value_count,
    }
}
pub(super) fn report(report: &d::StartupCatalogueReport) -> u::StartupReportData {
    u::StartupReportData {
        status: mapped!(
            report.status,
            StartupCatalogueStatus,
            Observed,
            Unavailable,
            Cancelled,
            OwnerChanged,
            Unsupported,
            InvalidMetadata,
            Limit
        ),
        started_at: report.started_at.map(utc),
        finished_at: report.finished_at.map(utc),
        coverage: report.sources.each_ref().map(source),
    }
}
