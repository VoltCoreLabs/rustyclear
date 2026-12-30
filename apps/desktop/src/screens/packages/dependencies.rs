//! Selected exact package's direct dependency observation and immutable
//! local report. No native peer lookup, actions or unknown identity display.
use super::{action, detail_data, panel, utc};
use crate::{
    app::{Command, Desktop},
    packages::PackageState,
};
use gpui::{Context, Div, SharedString, div, prelude::*};
use rustyclear_domain::{
    PackageDependencyReport, PackageDependencyStatus as Status, RegisteredPackageId,
};
use rustyclear_ui::{
    components::{
        ButtonVariant,
        packages::{
            PackageDependencyKnownData, PackageDependencyReportData,
            package_dependency_consent_panel, package_dependency_report_panel,
            package_detail_panel,
        },
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
use std::collections::HashMap;

fn status_label(value: Status) -> &'static str {
    match value {
        Status::Complete => "Две выборки согласованы",
        Status::Cancelled => "Отменено",
        Status::Unavailable => "Источник недоступен",
        Status::Unsupported => "Не поддерживается",
        Status::OwnerChanged => "Учётная запись не подтверждена",
        Status::Changed => "Граф или выбранная регистрация изменились",
        Status::Limit => "Достигнут предел проверки",
        Status::NotRegistered => "Выбранная регистрация не подтверждена",
        Status::InvalidMetadata => "Несогласованные метаданные",
    }
}
fn report_data(
    state: &PackageState,
    report: &PackageDependencyReport,
) -> Option<PackageDependencyReportData> {
    let snapshot = state.snapshot.as_ref()?;
    if state.dependency_target() != Some(report.target)
        || report.validate_for_snapshot(snapshot).is_err()
    {
        return None;
    }
    let by_id: HashMap<_, _> = snapshot
        .rows
        .iter()
        .map(|entry| (entry.id, &entry.metadata.identity))
        .collect();
    let mut known = Vec::with_capacity(report.known.len());
    for id in &report.known {
        let identity = by_id.get(id)?;
        known.push(PackageDependencyKnownData {
            name: identity.name.clone().into(),
            full_name: identity.full_name.clone().into(),
        });
    }
    Some(PackageDependencyReportData {
        revision: report.revision,
        started_at: utc(report.started_at),
        finished_at: utc(report.finished_at),
        first_examined: report.first_examined,
        second_examined: report.second_examined,
        first_duplicates: report.first_duplicates,
        second_duplicates: report.second_duplicates,
        unmatched: report.unmatched,
        known,
    })
}
pub(super) fn detail(
    desktop: &Desktop,
    id: RegisteredPackageId,
    palette: Palette,
    cx: &Context<Desktop>,
    screen: Div,
) -> Div {
    let state = &desktop.packages;
    let generation = state.generation();
    let deps = &state.dependencies;
    let ui = (palette, cx);
    let enabled = !state.busy();
    let Some(target) = state.dependency_target() else {
        return screen
            .child(action(
                "packages-detail-back",
                "Назад",
                ButtonVariant::Secondary,
                enabled,
                &desktop.packages_back_focus,
                Command::PackagesBack(generation),
                ui,
            ))
            .child(panel(palette).child("Выбранная строка не подтверждена. Вернитесь к списку."));
    };
    let Some(entry) = state.detail(id) else {
        return screen
            .child(action(
                "packages-detail-back",
                "Назад",
                ButtonVariant::Secondary,
                enabled,
                &desktop.packages_back_focus,
                Command::PackagesBack(generation),
                ui,
            ))
            .child(panel(palette).child("Выбранная строка не подтверждена. Вернитесь к списку."));
    };
    if deps.consent {
        return screen.child(div().flex().flex_wrap().gap(Spacing::S8.px())
            .child(action("packages-dependency-consent-back","Назад",ButtonVariant::Secondary,enabled,&desktop.packages_back_focus,Command::PackagesBack(generation),ui))
            .child(action("packages-dependency-start","Начать проверку зависимостей",ButtonVariant::Primary,enabled&&desktop.native_scan_available(),&desktop.package_dependency_start_focus,Command::PackagesDependencyStart(generation,target),ui)))
            .child(div().id("packages-dependency-consent-scroll").flex_1().min_h_0().overflow_y_scroll()
                .child(package_dependency_consent_panel(entry.metadata.identity.full_name.clone().into(),palette))
                .when_some(deps.report.as_ref(),|this,report|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Прежняя ревизия отчёта: {}. Только новый принятый отчёт заменит её.",report.revision))))));
    }
    let body=div().flex().flex_col().gap(Spacing::S8.px())
        .child(TextStyle::PanelTitle.apply(div().child("Прямые зависимости выбранной регистрации")))
        .when_some(deps.error,|this,error|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error))))
        .when_some(deps.notice,|this,notice|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(notice))))
        .when_some(deps.attempt.filter(|_|!deps.current_session),|this,attempt|{
            let date=|value:Option<rustyclear_domain::TimestampMs>|->SharedString{value.map_or_else(||"не зафиксировано".into(),utc)};
            this.child(panel(palette)
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!("Последняя попытка, новая запись не подтверждена: {}",status_label(attempt.status)))))
                .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Начало: {} · Окончание: {}",date(attempt.started_at),date(attempt.finished_at)))))
                .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Просмотрено в выборках: {} / {} · повторов: {} / {}. Эти счётчики не доказывают полный граф.",attempt.first_examined,attempt.second_examined,attempt.first_duplicates,attempt.second_duplicates)))))
        })
        .child(match deps.report.as_ref() {
            Some(report)=>div().flex().flex_col().gap(Spacing::S4.px())
                .child(TextStyle::Caption.apply(div().whitespace_normal().child(if deps.current_session{"Принятый отчёт этой сессии, не непрерывное наблюдение."}else{"Предыдущий сохранённый отчёт; текущий граф не подтверждён."})))
                .child(report_data(state,report).map_or_else(||panel(palette).child("Сохранённый отчёт не относится к точному текущему снимку; перечитайте локальный каталог."),|data|package_dependency_report_panel(&data,palette))),
            None=>panel(palette).child(if deps.loaded{"Сохранённого отчёта пока нет. Это не означает отсутствие зависимостей."}else{"Сохранённый отчёт не получен или не подтверждён."}),
        })
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(if state.family_data_target().is_none(){"Наблюдение данных семейства недоступно: допустимость по сохранённым признакам пакета не подтверждена."}else if deps.invalidated{"Наблюдение данных семейства требует обновления регистрации."}else{"Данные семейства доступны в отдельной области; до явного выбора категорий файлы не читаются."})))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(if state.removal_target().is_none() {
            "Проверка удаления недоступна: сохранённые признаки выбранной собственной регистрации не удовлетворяют ограниченной области."
        } else if deps.invalidated {
            "Для проверки удаления обновите регистрации Windows."
        } else {
            "Отдельная предварительная проверка удаления только читает регистрацию и выборки. Запуск удаления недоступен."
        })))
        .child(package_detail_panel(&detail_data(desktop,entry),palette));
    screen
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(Spacing::S8.px())
                .child(action(
                    "packages-detail-back",
                    "Назад",
                    ButtonVariant::Secondary,
                    enabled,
                    &desktop.packages_back_focus,
                    Command::PackagesBack(generation),
                    ui,
                ))
                .child(action(
                    "packages-dependency-load",
                    "Перечитать локальный отчёт",
                    ButtonVariant::Secondary,
                    enabled,
                    &desktop.package_dependency_load_focus,
                    Command::PackagesDependencyLoad(generation, target),
                    ui,
                ))
                .child(action(
                    "packages-dependency-review",
                    "Проверить прямые зависимости",
                    ButtonVariant::Primary,
                    enabled && deps.loaded && !deps.invalidated && desktop.native_scan_available(),
                    &desktop.package_dependency_review_focus,
                    Command::PackagesDependencyReview(generation, target),
                    ui,
                ))
                .when_some(state.family_data_target(), |this, target| {
                    this.child(action(
                        "packages-family-open",
                        "Данные семейства",
                        ButtonVariant::Secondary,
                        enabled && !deps.invalidated,
                        &desktop.package_family_open_focus,
                        Command::PackagesFamilyOpen(generation, target),
                        ui,
                    ))
                })
                .when_some(state.removal_target(), |this, target| {
                    this.child(action(
                        "packages-removal-open",
                        "Предварительная проверка удаления",
                        ButtonVariant::Secondary,
                        enabled && !deps.invalidated && desktop.native_scan_available(),
                        &desktop.package_removal_open_focus,
                        Command::PackagesRemovalOpen(generation, target),
                        ui,
                    ))
                })
                .when(state.busy() && !state.cancel_requested(), |this| {
                    this.child(action(
                        "packages-dependency-cancel",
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
                .id("packages-detail-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(body),
        )
}
