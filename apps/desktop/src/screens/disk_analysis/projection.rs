//! Safe already-recorded labels and exact aggregate metadata only.
use super::super::evidence::file_origin_label;
use gpui::{ElementId, SharedString};
use rustyclear_domain as d;
use rustyclear_ui::components::disk_analysis as u;
fn label(value: &Option<String>) -> Option<SharedString> {
    value
        .as_ref()
        .filter(|value| d::snapshot_label_safe(value))
        .map(|value| value.clone().into())
}
fn metric(value: d::DiskMetric) -> u::DiskMetricData {
    u::DiskMetricData {
        known_ids: value.known_ids,
        unknown_ids: value.unknown_ids,
        known_bytes: value.known_bytes,
    }
}
fn totals(value: d::DiskTotals) -> u::DiskTotalsData {
    u::DiskTotalsData {
        file_rows: value.file_rows,
        physical_ids: value.physical_ids,
        multi_link_ids: value.multi_link_ids,
        logical: metric(value.logical),
        allocated: metric(value.allocated),
    }
}
pub(super) fn counts(value: d::DiskRowCounts) -> u::DiskRowCountsData {
    u::DiskRowCountsData {
        file_rows: value.file_rows,
        directory_rows: value.directory_rows,
        excluded_registry: value.excluded_registry,
        excluded_shortcut: value.excluded_shortcut,
        excluded_unsupported: value.excluded_unsupported,
    }
}
pub(super) fn branch(row: &d::DiskBranch) -> u::DiskBranchData {
    u::DiskBranchData {
        key: ElementId::Integer(u64::from(row.directory_ordinal)),
        label: label(&row.label),
        totals: totals(row.totals),
    }
}
pub(super) fn file(row: &d::DiskFile, observation: &d::DiskObservation) -> u::DiskFileData {
    let branch = match row.branch_ordinal {
        None => "Непосредственно в корне".into(),
        Some(ordinal) => observation
            .branches
            .iter()
            .find(|branch| branch.directory_ordinal == ordinal)
            .and_then(|branch| label(&branch.label))
            .unwrap_or_else(|| "Метка ветви не отображается".into()),
    };
    u::DiskFileData {
        key: ElementId::Integer(u64::from(row.ordinal)),
        label: label(&row.label),
        branch,
        logical_bytes: row.logical_bytes,
        allocated_bytes: row.allocated_bytes,
        link_count: row.link_count,
    }
}
pub(super) fn observation(value: &d::DiskObservation) -> u::DiskObservationData {
    u::DiskObservationData {
        root_label: label(&value.root_label),
        origin: file_origin_label(value.origin).into(),
        totals: totals(value.totals),
        root_files: totals(value.root_files),
        branches: value.branches.iter().map(branch).collect(),
        ambiguous: totals(value.ambiguous),
        unclassified: totals(value.unclassified),
        outside_qualified_scope: totals(value.outside_qualified_scope),
    }
}
pub(super) fn reason(value: d::DiskAnalysisUnavailable) -> u::DiskUnavailableReason {
    match value {
        d::DiskAnalysisUnavailable::NoOrdinaryRows => u::DiskUnavailableReason::NoOrdinaryRows,
        d::DiskAnalysisUnavailable::RootUnavailable => u::DiskUnavailableReason::RootUnavailable,
    }
}
