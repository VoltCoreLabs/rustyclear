//! Explicit identity-bound preflight of a selected registered package.
//! None of these controls dispatches an actual Windows deployment operation.
use super::{action, panel, utc};
use crate::app::{Command, Desktop};
use gpui::{Context, Div, SharedString, div, prelude::*};
use rustyclear_domain as d;
use rustyclear_storage::PackageRemovalReviewReport;
use rustyclear_ui::{
    components::{ButtonVariant, packages as u},
    theme::{ColorRole, Palette, Spacing, TextStyle},
};

fn status(value: d::PackageRemovalReviewStatus) -> u::PackageRemovalStatus {
    use d::PackageRemovalReviewStatus as D;
    use u::PackageRemovalStatus as U;
    match value {
        D::StandaloneObserved => U::StandaloneObserved,
        D::NotRegistered => U::NotRegistered,
        D::ProtectedOrUnknown => U::ProtectedOrUnknown,
        D::FamilyNotUnique => U::FamilyNotUnique,
        D::RelatedPackages => U::RelatedPackages,
        D::Changed => U::Changed,
        D::Unavailable => U::Unavailable,
        D::AccessDenied => U::AccessDenied,
        D::InvalidMetadata => U::InvalidMetadata,
        D::Limit => U::Limit,
        D::Cancelled => U::Cancelled,
        D::OwnerChanged => U::OwnerChanged,
        D::Unsupported => U::Unsupported,
    }
}
fn registration(value: d::PackageRemovalRegistration) -> u::PackageRemovalRegistration {
    use d::PackageRemovalRegistration as D;
    use u::PackageRemovalRegistration as U;
    match value {
        D::NotChecked => U::NotChecked,
        D::ExactPresent => U::ExactPresent,
        D::ExactAbsent => U::ExactAbsent,
        D::Unavailable => U::Unavailable,
        D::Changed => U::Changed,
    }
}
fn architecture(value: d::PackageArchitecture) -> Option<SharedString> {
    use d::PackageArchitecture as A;
    Some(
        match value {
            A::X86 => "x86",
            A::X64 => "x64",
            A::Arm => "ARM",
            A::Arm64 => "ARM64",
            A::Neutral => "Neutral",
            A::X86OnArm64 => "x86 on ARM64",
            A::Unknown => return None,
        }
        .into(),
    )
}
fn signature(value: d::PackageSignatureKind) -> u::PackageRemovalSignature {
    use d::PackageSignatureKind as D;
    use u::PackageRemovalSignature as U;
    match value {
        D::Unknown => U::Unknown,
        D::None => U::None,
        D::Developer => U::Developer,
        D::Enterprise => U::Enterprise,
        D::Store => U::Store,
        D::System => U::System,
    }
}
fn facts(value: &d::PackageRemovalFacts) -> u::PackageRemovalFactsData {
    u::PackageRemovalFactsData {
        version: value
            .version
            .map(|v| format!("{}.{}.{}.{}", v.major, v.minor, v.build, v.revision).into()),
        architecture: architecture(value.architecture),
        framework: value.framework,
        resource: value.resource,
        bundle: value.bundle,
        optional: value.optional,
        development: value.development,
        stub: value.stub,
        partially_staged: value.partially_staged,
        deployment_in_progress: value.deployment_in_progress,
        servicing: value.servicing,
        status_ok: value.status_ok,
        signature: signature(value.signature),
    }
}
pub(in crate::screens) fn sample(value: &d::PackageRemovalSample) -> u::PackageRemovalSampleData {
    u::PackageRemovalSampleData {
        registration: registration(value.registration),
        facts: value.facts.as_ref().map(facts),
        family_examined: value.family_examined,
        family_complete: value.family_complete,
        graph_examined: value.graph_examined,
        graph_complete: value.graph_complete,
        head_flags: value.head_flags,
    }
}
fn report_data(report: &PackageRemovalReviewReport) -> u::PackageRemovalReviewData {
    u::PackageRemovalReviewData {
        name: report.identity.name.clone().into(),
        full_name: report.identity.full_name.clone().into(),
        family_name: report.identity.family_name.clone().into(),
        status: status(report.review.status),
        started_at: report.review.started_at.map(utc),
        finished_at: report.review.finished_at.map(utc),
        samples: report.review.samples.each_ref().map(sample),
        launch_qualified: report.launch_qualified,
    }
}
pub(super) fn detail(
    desktop: &Desktop,
    palette: Palette,
    cx: &Context<Desktop>,
    screen: Div,
) -> Div {
    let state = &desktop.packages;
    let generation = state.generation();
    let data = &state.removal;
    let enabled = !state.busy();
    let ui = (palette, cx);
    let target = state.removal_target();
    let mut actions = div().flex().flex_wrap().gap(Spacing::S8.px()).child(action(
        "package-removal-back",
        "Назад",
        ButtonVariant::Secondary,
        enabled,
        &desktop.packages_back_focus,
        Command::PackagesBack(generation),
        ui,
    ));
    if data.consent
        && let Some(target) = target
    {
        actions = actions.child(action(
            "package-removal-start",
            "Начать проверку · только чтение",
            ButtonVariant::Primary,
            enabled && desktop.native_scan_available(),
            &desktop.package_removal_start_focus,
            Command::PackagesRemovalStart(generation, target),
            ui,
        ));
    }
    if state.busy() && !state.cancel_requested() {
        actions = actions.child(action(
            "package-removal-cancel",
            "Отменить проверку",
            ButtonVariant::Secondary,
            true,
            &desktop.packages_focus,
            Command::PackagesCancel(generation),
            ui,
        ));
    }
    let body = if data.consent {
        target
            .and_then(|target| state.detail(target.selected_id))
            .map_or_else(
                || panel(palette).child("Выбранная собственная регистрация не подтверждена."),
                |entry| {
                    let identity = &entry.metadata.identity;
                    u::package_removal_consent_panel(
                        identity.name.clone().into(),
                        identity.full_name.clone().into(),
                        identity.family_name.clone().into(),
                        palette,
                    )
                },
            )
    } else {
        div().flex().flex_col().gap(Spacing::S8.px())
            .when_some(data.error, |this, error| {
                this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error)))
            })
            .when_some(data.report.as_deref().filter(|report| {
                target == Some(report.target)
                    && state.detail(report.target.selected_id).is_some_and(|entry| entry.metadata.identity == report.identity)
            }), |this, report| this.child(u::package_removal_review_panel(&report_data(report), palette)))
            .when(data.report.is_none() && data.error.is_none(), |this| {
                this.child(TextStyle::Caption.apply(div().whitespace_normal().child("Новая предварительная проверка ещё не принята.")))
            })
            .child(TextStyle::Caption.apply(div().whitespace_normal().child(
                "Запуск удаления недоступен. Эта проверка не отправляет запрос развертывания Windows и не создаёт операцию в журнале."
            )))
    };
    screen
        .child(TextStyle::PanelTitle.apply(div().child("Предварительная проверка удаления MSIX")))
        .child(actions)
        .child(
            div()
                .id("package-removal-review-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(body),
        )
}
