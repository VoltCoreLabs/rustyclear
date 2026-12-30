use super::super::{
    evidence::{
        coverage_row, file_coverage_row, file_origin_label, origin_coverage_row, origin_label,
    },
    history::utc_label,
};
use gpui::{ElementId, SharedString};
use rustyclear_domain as d;
use rustyclear_storage::{SnapshotChoice, SnapshotCoverage};
use rustyclear_ui::components::{evidence::EvidenceCoverageRow, snapshots as u};
macro_rules! mapped {($value:expr,$name:ident,$($variant:ident),+ $(,)?)=>{match $value{$(d::$name::$variant=>u::$name::$variant),+}}}
fn utc(value: d::TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(value.get())).into()
}
pub(in crate::screens) fn header(row: &SnapshotChoice) -> u::SnapshotHeaderData {
    u::SnapshotHeaderData {
        key: ElementId::Uuid(row.id.as_uuid()),
        title: row.id.to_string().into(),
        observed_at: utc(row.observed_at),
        started_at: utc(row.started_at),
        finished_at: utc(row.finished_at),
        primary: match row.primary {
            d::SnapshotObservedPrimary::Arp => "ARP",
            d::SnapshotObservedPrimary::Msi => "MSI",
        }
        .into(),
        mode: row.mode.map(|value| {
            match value {
                d::EvidenceScanMode::Quick => "Быстрый",
                d::EvidenceScanMode::ExpandedRegistry => "Расширенный реестр",
            }
            .into()
        }),
        file_scope: row.file_scope.map(|value| {
            match value {
                d::EvidenceFileScope::InstallTreeOnly => "Заявленный каталог",
                d::EvidenceFileScope::ExpandedVerifiedFiles => "Дополнительные области",
            }
            .into()
        }),
        plan_revision: format!("{} / {}", row.version.id, row.version.revision.get()).into(),
        row_count: row.row_count as usize,
    }
}
pub(in crate::screens) fn coverage(data: &SnapshotCoverage) -> Vec<EvidenceCoverageRow> {
    let mut rows = Vec::new();
    for row in &data.sources {
        let mut item = coverage_row(row);
        item.source = format!("Источник · {}", item.source).into();
        rows.push(item);
    }
    for row in &data.origins {
        let mut item = origin_coverage_row(row);
        item.source = format!("Происхождение · {}", item.source).into();
        rows.push(item);
    }
    for row in &data.file_origins {
        let mut item = file_coverage_row(row);
        item.source = format!("Файловая область · {}", item.source).into();
        rows.push(item);
    }
    rows
}
fn safe(value: &Option<String>) -> Option<SharedString> {
    value
        .as_ref()
        .filter(|v| d::snapshot_label_safe(v))
        .map(|v| v.clone().into())
}
fn label(row: &d::SnapshotRecordedRow) -> Option<SharedString> {
    match &row.label {
        d::SnapshotLocationLabel::File { path } => safe(path),
        d::SnapshotLocationLabel::RegistryKey { key, .. }
        | d::SnapshotLocationLabel::RegistryValue { key, .. } => safe(key),
    }
}
fn origin(row: &d::SnapshotRecordedRow) -> SharedString {
    match row.origin {
        d::SnapshotCapturedOrigin::File(origin) => file_origin_label(origin),
        d::SnapshotCapturedOrigin::Registry(origin) => origin_label(origin),
    }
    .into()
}
fn kind(value: d::EvidenceObjectKind) -> &'static str {
    match value {
        d::EvidenceObjectKind::File => "Файл",
        d::EvidenceObjectKind::Directory => "Каталог",
        d::EvidenceObjectKind::RegistryKey => "Ключ реестра",
        d::EvidenceObjectKind::RegistryValue => "Значение реестра",
    }
}
fn view(value: d::RegistryView) -> SharedString {
    match value {
        d::RegistryView::View32 => "32-bit",
        d::RegistryView::View64 => "64-bit",
        d::RegistryView::Shared => "Shared",
    }
    .into()
}
fn disposition(value: d::SnapshotDiffDisposition) -> u::SnapshotDiffDisposition {
    use d::SnapshotDiffDisposition as D;
    match value {
        D::NotComparable(reason) => u::SnapshotDiffDisposition::NotComparable(match reason {
            d::SnapshotIncomparableReason::RootUnavailable => {
                u::SnapshotDiffReason::RootUnavailable
            }
            d::SnapshotIncomparableReason::RootDifferent => u::SnapshotDiffReason::RootDifferent,
            d::SnapshotIncomparableReason::OriginDifferent => {
                u::SnapshotDiffReason::OriginDifferent
            }
            d::SnapshotIncomparableReason::AmbiguousLogicalKey => {
                u::SnapshotDiffReason::AmbiguousLogicalKey
            }
            d::SnapshotIncomparableReason::AmbiguousPhysicalIdentity => {
                u::SnapshotDiffReason::AmbiguousPhysicalIdentity
            }
            d::SnapshotIncomparableReason::InvalidLiteralPath => {
                u::SnapshotDiffReason::InvalidLiteralPath
            }
        }),
        D::SameRecordedMetadata => u::SnapshotDiffDisposition::SameRecordedMetadata,
        D::RecordedMetadataDifferent => u::SnapshotDiffDisposition::RecordedMetadataDifferent,
        D::DifferentPhysicalIdentityAtRecordedPath => {
            u::SnapshotDiffDisposition::DifferentPhysicalIdentityAtRecordedPath
        }
        D::OnlyObservedA => u::SnapshotDiffDisposition::OnlyObservedA,
        D::OnlyObservedB => u::SnapshotDiffDisposition::OnlyObservedB,
    }
}
pub(super) fn row(entry: &d::SnapshotDiffEntry, index: usize) -> u::SnapshotDiffRowData {
    let observed = entry.a.as_ref().or(entry.b.as_ref());
    u::SnapshotDiffRowData {
        key: ElementId::Integer(index as u64),
        label: observed
            .and_then(label)
            .unwrap_or_else(|| "Записанная метка не отображается".into()),
        kind: observed
            .map_or("Неизвестно", |row| kind(row.metadata.kind))
            .into(),
        origin: observed.map_or_else(|| "Неизвестно".into(), origin),
        disposition: disposition(entry.disposition),
    }
}
fn recorded(row: &d::SnapshotRecordedRow) -> u::SnapshotRecordedData {
    let (registry_view, registry_value) = match &row.label {
        d::SnapshotLocationLabel::File { .. } => (None, None),
        d::SnapshotLocationLabel::RegistryKey { view: registry, .. } => {
            (Some(view(*registry)), None)
        }
        d::SnapshotLocationLabel::RegistryValue {
            view: registry,
            value,
            ..
        } => (
            Some(view(*registry)),
            Some(match value {
                d::SnapshotValueLabel::Default => u::SnapshotRegistryValueName::Default,
                d::SnapshotValueLabel::Named(name) => {
                    u::SnapshotRegistryValueName::Named(safe(name))
                }
            }),
        ),
    };
    let m = row.metadata;
    u::SnapshotRecordedData {
        kind: match m.kind {
            d::EvidenceObjectKind::File => u::SnapshotRecordedKind::File,
            d::EvidenceObjectKind::Directory => u::SnapshotRecordedKind::Directory,
            d::EvidenceObjectKind::RegistryKey => u::SnapshotRecordedKind::RegistryKey,
            d::EvidenceObjectKind::RegistryValue => u::SnapshotRecordedKind::RegistryValue,
        },
        origin: origin(row),
        label: label(row),
        registry_view,
        registry_value,
        logical_bytes: m.logical_bytes,
        allocated_bytes: m.allocated_bytes,
        link_count: m.link_count,
        registry_type: m.registry_type,
        owner: match m.owner {
            d::SnapshotOwnerMetadata::KnownCurrentUser => {
                u::SnapshotRecordedOwner::KnownCurrentUser
            }
            d::SnapshotOwnerMetadata::Unknown => u::SnapshotRecordedOwner::Unknown,
            d::SnapshotOwnerMetadata::NotApplicable => u::SnapshotRecordedOwner::NotApplicable,
        },
        value_read: m.value_read.map(|value| {
            match value {
                d::EvidenceValueRead::MetadataOnly => "Только метаданные",
                d::EvidenceValueRead::RawBytesValidated => {
                    "В прежнем наблюдении сверялись байты ссылки"
                }
            }
            .into()
        }),
    }
}
pub(super) fn detail(entry: &d::SnapshotDiffEntry) -> u::SnapshotDiffDetailData {
    u::SnapshotDiffDetailData {
        disposition: disposition(entry.disposition),
        a: entry.a.as_ref().map(recorded),
        b: entry.b.as_ref().map(recorded),
    }
}
pub(super) fn counts(value: d::SnapshotDiffCounts) -> u::SnapshotDiffCountsData {
    u::SnapshotDiffCountsData {
        same_recorded_metadata: value.same_recorded_metadata,
        different_recorded_metadata: value.different_recorded_metadata,
        different_physical_identity: value.different_physical_identity,
        only_a: value.only_a,
        only_b: value.only_b,
        not_comparable_a: value.not_comparable_a,
        not_comparable_b: value.not_comparable_b,
        excluded_shortcut_a: value.excluded_shortcut_a,
        excluded_shortcut_b: value.excluded_shortcut_b,
        excluded_unsupported_a: value.excluded_unsupported_a,
        excluded_unsupported_b: value.excluded_unsupported_b,
    }
}
pub(super) fn comparability(value: d::SnapshotFileComparability) -> u::SnapshotFileComparability {
    mapped!(
        value,
        SnapshotFileComparability,
        SameRecordedRoot,
        NoOrdinaryRows,
        RootUnavailable,
        RootDifferent,
        OriginDifferent
    )
}
