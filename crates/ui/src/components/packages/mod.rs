//! Read-only current-user AppX/MSIX registration metadata. A registration is
//! not proof of acquisition, ownership, a verified signature or authority to
//! access package files or deploy/remove packages.

mod coverage;
mod data;
mod dependencies;
mod details;
mod removal;
mod table;

pub use coverage::package_coverage_panel;
pub use data::{
    PackageDataCategory, PackageDataCategoryData, PackageDataCategoryOutcome,
    PackageDataReportData, package_data_consent_panel, package_data_report_panel,
};
pub use dependencies::{
    PackageDependencyKnownData, PackageDependencyReportData, package_dependency_consent_panel,
    package_dependency_report_panel,
};
pub use details::{package_consent_panel, package_detail_panel};
pub use removal::{
    PackageRemovalAttemptData, PackageRemovalDispatch, PackageRemovalEffectsData,
    PackageRemovalExecutionData, PackageRemovalFactsData, PackageRemovalNoDispatchReason,
    PackageRemovalPostState, PackageRemovalRegistration, PackageRemovalReviewData,
    PackageRemovalSampleData, PackageRemovalSignature, PackageRemovalStatus,
    package_removal_attempt_panel, package_removal_consent_panel, package_removal_review_panel,
};
pub use table::{package_row, package_table};

use gpui::{Div, ElementId, ParentElement, SharedString, Styled, div};

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

pub const PACKAGE_ROW_LIMIT: usize = 5000;

#[derive(Clone)]
pub struct PackageRowData {
    /// Stable registered package ID, never a user SID or file location.
    pub key: ElementId,
    pub name: SharedString,
    pub version: SharedString,
    pub architecture: SharedString,
    pub publisher: Option<SharedString>,
    /// True for protected registration metadata; false means unknown protection.
    pub protected: bool,
    pub framework: Option<bool>,
    pub resource: Option<bool>,
    pub bundle: Option<bool>,
    pub optional: Option<bool>,
    pub development: Option<bool>,
    pub status_ok: Option<bool>,
}

impl PackageRowData {
    fn flags(&self) -> [(&'static str, Option<bool>); 5] {
        [
            ("Framework", self.framework),
            ("Resource", self.resource),
            ("Bundle", self.bundle),
            ("Optional", self.optional),
            ("Development", self.development),
        ]
    }

    fn flag_summary(&self) -> SharedString {
        let flags = self.flags();
        let names: Vec<_> = flags
            .iter()
            .filter_map(|(label, value)| (*value == Some(true)).then_some(*label))
            .collect();
        let unknown = flags.iter().any(|(_, value)| value.is_none());
        if names.is_empty() {
            if unknown {
                "Признаки не установлены".into()
            } else {
                "Спецпризнаки не отмечены".into()
            }
        } else if unknown {
            format!("{} · часть неизвестна", names.join(" · ")).into()
        } else {
            names.join(" · ").into()
        }
    }

    const fn protection_label(&self) -> &'static str {
        if self.protected {
            "Защищён"
        } else {
            "Защита неизвестна"
        }
    }
}

#[derive(Clone)]
pub struct PackageDetailData {
    pub row: PackageRowData,
    pub full_name: SharedString,
    pub family_name: SharedString,
    pub signature: SharedString,
    pub status_ok: Option<bool>,
    /// Only actual safe current-session API metadata; never persisted or an
    /// authority to read/open the location. None for historical snapshots.
    pub location: Option<SharedString>,
    pub location_status: SharedString,
    pub observed_at: SharedString,
}

#[derive(Clone)]
pub struct PackageCoverageData {
    /// Owner projection of actual typed scan status, no native error text.
    pub status: SharedString,
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
    pub examined: u32,
    pub emitted: u32,
    pub duplicates: u32,
    pub conflicting_observations: u32,
    pub skipped: u32,
    pub issues: u32,
    pub unknown_fields: u32,
}

fn status_label(status: Option<bool>) -> &'static str {
    match status {
        Some(true) => "API: OK при наблюдении",
        Some(false) => "API: не OK при наблюдении",
        None => "Состояние не получено",
    }
}

fn status_role(status: Option<bool>) -> C {
    match status {
        Some(true) => C::Info,
        Some(false) => C::Warning,
        None => C::TextSecondary,
    }
}

fn notice(
    title: &'static str,
    detail: impl Into<SharedString>,
    warning: bool,
    palette: Palette,
) -> Div {
    let (symbol, fg, bg) = if warning {
        (IconName::Warning, C::Warning, C::WarningSoft)
    } else {
        (IconName::Info, C::Info, C::InfoSoft)
    };
    div()
        .min_w_0()
        .flex()
        .items_start()
        .gap(Spacing::S8.px())
        .rounded(Radius::Panel.px())
        .p(Spacing::S12.px())
        .bg(palette.color(bg))
        .child(icon(symbol, IconSize::Toolbar, palette.color(fg)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(title)))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail.into()))),
        )
}

fn section(label: &'static str, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(C::Surface))
        .border_1()
        .border_color(palette.color(C::Border))
        .child(TextStyle::SectionTitle.apply(div().whitespace_normal().child(label)))
}

fn fact(label: &'static str, value: impl Into<SharedString>, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(C::TextSecondary))
                    .whitespace_normal()
                    .child(label),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(value.into())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_package_flags_never_infer_main_or_unprotected() {
        let mut row = PackageRowData {
            key: ElementId::Name("synthetic-package".into()),
            name: "Synthetic.App".into(),
            version: "Не получена".into(),
            architecture: "Не определена".into(),
            publisher: None,
            protected: false,
            framework: None,
            resource: Some(false),
            bundle: Some(false),
            optional: Some(false),
            development: Some(false),
            status_ok: None,
        };
        assert_eq!(row.flag_summary().to_string(), "Признаки не установлены");
        assert_eq!(row.protection_label(), "Защита неизвестна");
        row.framework = Some(false);
        assert_eq!(row.flag_summary().to_string(), "Спецпризнаки не отмечены");
        row.framework = Some(true);
        assert_eq!(row.flag_summary().to_string(), "Framework");
    }
}
