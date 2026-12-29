//! Actual selected family-data subpane, explicit closed four-category consent
//! and typed historical aggregate. No filesystem operation in UI.
use super::{action, panel, utc};
use crate::{
    app::{Command, Desktop},
    packages::PackageState,
};
use gpui::{Context, Div, SharedString, div, prelude::*};
use rustyclear_domain::{
    PackageDataCategory as Category, PackageDataCategoryObservation,
    PackageDataCategoryOutcome as Outcome, PackageDataReport, PackageDataScope,
    PackageDataStatus as Status, PortableCoverage, PortableCoverageStatus as CoverageStatus,
};
use rustyclear_ui::{
    components::{
        ButtonVariant,
        packages::{
            PackageDataCategory as UiCategory, PackageDataCategoryData,
            PackageDataCategoryOutcome as UiOutcome, PackageDataReportData,
            package_data_consent_panel, package_data_report_panel,
        },
        portable_catalog::{PortableCoverageData, PortableCoverageStatus},
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
fn label(category: Category) -> &'static str {
    match category {
        Category::LocalState => "LocalState",
        Category::LocalCache => "LocalCache",
        Category::RoamingState => "RoamingState",
        Category::TempState => "TempState",
    }
}
fn status_label(status: Status) -> &'static str {
    match status {
        Status::Observed => "Наблюдение получено",
        Status::RootAbsent => "Корень семейства отсутствовал в проверке; размер не определён",
        Status::NotRegistered => "Выбранная регистрация не подтверждена",
        Status::Changed => "Регистрация или привязка изменились",
        Status::OwnerChanged => "Учётная запись не подтверждена",
        Status::Unavailable => "Источник недоступен",
        Status::Unsupported => "Не поддерживается",
        Status::Cancelled => "Отменено",
        Status::Limit => "Достигнут предел проверки",
        Status::InvalidMetadata => "Несогласованные метаданные",
        Status::ProtectedOrUnknown => "Допустимость выбранной регистрации не подтверждена",
    }
}
fn coverage(value: PortableCoverage) -> PortableCoverageData {
    PortableCoverageData {
        status: match value.status {
            CoverageStatus::Complete => PortableCoverageStatus::Complete,
            CoverageStatus::Partial => PortableCoverageStatus::Partial,
            CoverageStatus::Truncated => PortableCoverageStatus::Truncated,
        },
        entries_seen: value.entries_seen,
        files: value.files,
        directories: value.directories,
        skipped: value.skipped,
        unique_files: value.unique_files,
        hardlinked_entries: value.hardlinked_entries,
        unknown_size_files: value.unknown_size_files,
        issues: value.issues,
        logical_bytes: value.logical_bytes,
        allocated_bytes: value.allocated_bytes,
    }
}
fn category(value: PackageDataCategoryObservation) -> PackageDataCategoryData {
    PackageDataCategoryData {
        category: match value.category {
            Category::LocalState => UiCategory::LocalState,
            Category::LocalCache => UiCategory::LocalCache,
            Category::RoamingState => UiCategory::RoamingState,
            Category::TempState => UiCategory::TempState,
        },
        outcome: match value.outcome {
            Outcome::NotRequested => UiOutcome::NotRequested,
            Outcome::NotRunLimit => UiOutcome::NotRunLimit,
            Outcome::Absent => UiOutcome::Absent,
            Outcome::Unavailable => UiOutcome::Unavailable,
            Outcome::Unsafe => UiOutcome::Unsafe,
            Outcome::Changed => UiOutcome::Changed,
            Outcome::Sampled(value) => UiOutcome::Sampled(coverage(value)),
        },
    }
}
fn report_data(state: &PackageState, report: &PackageDataReport) -> Option<PackageDataReportData> {
    let target = state.family_data_target()?;
    let snapshot = state.snapshot.as_ref()?;
    report.validate_for_view(target, snapshot).ok()?;
    Some(PackageDataReportData {
        source_full_name: report.source_identity.full_name.clone().into(),
        source_family_name: report.source_identity.family_name.clone().into(),
        revision: report.revision,
        started_at: utc(report.started_at),
        finished_at: utc(report.finished_at),
        categories: report.categories.map(category),
        source_is_selected: report.source == target,
    })
}
fn selected_labels(scope: PackageDataScope) -> String {
    Category::ALL
        .into_iter()
        .filter(|category| scope.requested(*category))
        .map(label)
        .collect::<Vec<_>>()
        .join(", ")
}
pub(super) fn detail(
    desktop: &Desktop,
    palette: Palette,
    cx: &Context<Desktop>,
    screen: Div,
) -> Div {
    let state = &desktop.packages;
    let generation = state.generation();
    let data = &state.family_data;
    let ui = (palette, cx);
    let enabled = !state.busy();
    let Some(target) = state.family_data_target() else {
        return screen
            .child(action(
                "family-data-back",
                "Назад",
                ButtonVariant::Secondary,
                enabled,
                &desktop.packages_back_focus,
                Command::PackagesBack(generation),
                ui,
            ))
            .child(
                panel(palette).child(
                    "Допустимость выбранной регистрации не подтверждена. Вернитесь к списку.",
                ),
            );
    };
    let Some(entry) = state.detail(target.selected_id) else {
        return screen
            .child(action(
                "family-data-back",
                "Назад",
                ButtonVariant::Secondary,
                enabled,
                &desktop.packages_back_focus,
                Command::PackagesBack(generation),
                ui,
            ))
            .child(panel(palette).child("Выбранная регистрация не подтверждена."));
    };
    if data.consent {
        return screen.child(div().flex().flex_wrap().gap(Spacing::S8.px())
            .child(action("family-data-consent-back","Назад",ButtonVariant::Secondary,enabled,&desktop.packages_back_focus,Command::PackagesBack(generation),ui))
            .child(action("family-data-start","Начать наблюдение",ButtonVariant::Primary,enabled&&!data.scope.is_empty()&&desktop.native_scan_available(),&desktop.package_family_start_focus,Command::PackagesFamilyStart(generation,target,data.scope),ui)))
            .child(div().flex().flex_wrap().gap(Spacing::S4.px()).children(Category::ALL.into_iter().enumerate().map(|(index,category)|{
                let selected=data.scope.requested(category);
                action(["family-data-local-state","family-data-local-cache","family-data-roaming-state","family-data-temp-state"][index],
                    format!("{} · {}",label(category),if selected{"выбрано"}else{"не выбрано"}),
                    if selected{ButtonVariant::Primary}else{ButtonVariant::Secondary},enabled,&desktop.package_family_category_focus[index],Command::PackagesFamilyToggle(generation,target,category),ui)
            })))
            .child(TextStyle::Caption.apply(div().whitespace_normal().child(if data.scope.is_empty(){"Ни одна категория не выбрана.".to_string()}else{format!("Согласуемая область: {}",selected_labels(data.scope))})))
            .child(div().id("family-data-consent-scroll").flex_1().min_h_0().overflow_y_scroll()
                .child(package_data_consent_panel(entry.metadata.identity.full_name.clone().into(),entry.metadata.identity.family_name.clone().into(),palette))
                .when_some(data.report.as_ref(),|this,report|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Предыдущая ревизия отчёта семейства: {}. Только принятый новый отчёт заменит её целиком.",report.revision))))));
    }
    let body=div().flex().flex_col().gap(Spacing::S8.px())
        .child(TextStyle::PanelTitle.apply(div().child("Данные семейства · локальный исторический отчёт")))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Выбранная регистрация: {}",entry.metadata.identity.full_name))))
        .when_some(data.error,|this,error|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error))))
        .when_some(data.notice,|this,notice|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(notice))))
        .when_some(data.attempt.filter(|_|!data.current_session),|this,attempt|{
            let date=|value:Option<rustyclear_domain::TimestampMs>|->SharedString{value.map_or_else(||"не зафиксировано".into(),utc)};
            this.child(panel(palette)
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!("Последняя попытка, новая запись не подтверждена: {}",status_label(attempt.status)))))
                .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Выбранные категории: {}",selected_labels(attempt.scope)))))
                .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Начало: {} · Окончание: {}",date(attempt.started_at),date(attempt.finished_at))))))
        })
        .child(match data.report.as_ref(){
            Some(report)=>div().flex().flex_col().gap(Spacing::S4.px())
                .child(TextStyle::Caption.apply(div().whitespace_normal().child(if data.current_session{"Принятый отчёт этой сессии, не непрерывное наблюдение."}else{"Предыдущий сохранённый отчёт семейства; текущее состояние не подтверждено."})))
                .child(report_data(state,report).map_or_else(||panel(palette).child("Сохранённый отчёт не относится к текущему снимку семейства; перечитайте локальный каталог."),|data|package_data_report_panel(&data,palette))),
            None=>panel(palette).child(if data.loaded{"Сохранённого отчёта нет. Размер и наличие данных не установлены."}else{"Сохранённый отчёт не получен или не подтверждён."}),
        })
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Settings не поддерживается. Ни источники, ни содержимое, ни права на удаление не подтверждаются этими сведениями.")));
    screen
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(Spacing::S8.px())
                .child(action(
                    "family-data-back",
                    "Назад",
                    ButtonVariant::Secondary,
                    enabled,
                    &desktop.packages_back_focus,
                    Command::PackagesBack(generation),
                    ui,
                ))
                .child(action(
                    "family-data-load",
                    "Перечитать локальный отчёт",
                    ButtonVariant::Secondary,
                    enabled,
                    &desktop.package_family_load_focus,
                    Command::PackagesFamilyLoad(generation, target),
                    ui,
                ))
                .child(action(
                    "family-data-review",
                    "Выбрать категории наблюдения",
                    ButtonVariant::Primary,
                    enabled && data.loaded && !data.invalidated && desktop.native_scan_available(),
                    &desktop.package_family_review_focus,
                    Command::PackagesFamilyReview(generation, target),
                    ui,
                ))
                .when(state.busy() && !state.cancel_requested(), |this| {
                    this.child(action(
                        "family-data-cancel",
                        "Отменить запрос",
                        ButtonVariant::Secondary,
                        true,
                        &desktop.packages_back_focus,
                        Command::PackagesCancel(generation),
                        ui,
                    ))
                }),
        )
        .child(
            div()
                .id("family-data-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(body),
        )
}
