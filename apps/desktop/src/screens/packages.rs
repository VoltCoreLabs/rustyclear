//! Read-only registered packages for the current ordinary Windows owner.
use super::{history::utc_label, page_title, panel};
use crate::{
    app::{CloseDetails, Command, Desktop, ListNext, ListOpen, ListPrevious},
    packages::{PackageFilter, PackagePage},
    views::control,
};
use gpui::{Context, Div, ElementId, FocusHandle, SharedString, Stateful, div, prelude::*, px};
use rustyclear_domain::{
    PackageArchitecture as Arch, PackageCatalogEntry, PackageLocationStatus as Location,
    PackageScanStatus as Status, PackageScanSummary, PackageSignatureKind as Signature, Protection,
    TimestampMs,
};
use rustyclear_ui::{
    components::{
        ButtonState, ButtonVariant, button,
        packages::{
            PackageCoverageData, PackageDetailData, PackageRowData, package_consent_panel,
            package_coverage_panel, package_detail_panel, package_row, package_table,
        },
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
fn status(value: Status) -> &'static str {
    match value {
        Status::Complete => "Обход завершён в заявленной области",
        Status::Partial => "Частичный результат",
        Status::Truncated => "Достигнут предел обхода",
        Status::Cancelled => "Отменено",
        Status::Unavailable => "Недоступно",
        Status::Unsupported => "Не поддерживается",
        Status::OwnerChanged => "Учётная запись не подтверждена",
    }
}
fn utc(value: TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(value.get())).into()
}
fn coverage(summary: &PackageScanSummary) -> PackageCoverageData {
    PackageCoverageData {
        status: status(summary.status).into(),
        started_at: summary.started_at.map(utc),
        finished_at: summary.finished_at.map(utc),
        examined: summary.examined,
        emitted: summary.emitted,
        duplicates: summary.duplicates,
        conflicting_observations: summary.conflicting_observations,
        skipped: summary.skipped,
        issues: summary.issues,
        unknown_fields: summary.unknown_fields,
    }
}
fn row_data(entry: &PackageCatalogEntry) -> PackageRowData {
    let m = &entry.metadata;
    PackageRowData {
        key: ElementId::Uuid(entry.id.as_uuid()),
        name: m.identity.name.clone().into(),
        version: m.version.map_or_else(
            || "Неизвестна".into(),
            |v| format!("{}.{}.{}.{}", v.major, v.minor, v.build, v.revision).into(),
        ),
        architecture: match m.architecture {
            Arch::X86 => "x86",
            Arch::X64 => "x64",
            Arch::Arm => "ARM",
            Arch::Arm64 => "ARM64",
            Arch::Neutral => "Neutral",
            Arch::X86OnArm64 => "x86 on ARM64",
            Arch::Unknown => "Неизвестна",
        }
        .into(),
        publisher: m.publisher.clone().map(Into::into),
        protected: m.protection() == Protection::Protected,
        framework: m.framework,
        resource: m.resource,
        bundle: m.bundle,
        optional: m.optional,
        development: m.development,
        status_ok: m.status_ok,
    }
}
fn detail_data(desktop: &Desktop, entry: &PackageCatalogEntry) -> PackageDetailData {
    let m = &entry.metadata;
    let location = desktop
        .packages
        .path(entry.id)
        .filter(|path| rustyclear_domain::package_location_displayable(path))
        .and_then(|path| String::from_utf16(path.as_wide()).ok())
        .map(Into::into);
    let location_status = match m.location {
        Location::ReportedAtScan if location.is_some() => {
            "Путь сообщён API при последнем наблюдении; не проверен"
        }
        Location::ReportedAtScan => "Путь сообщался API ранее; строка не сохраняется",
        Location::Unavailable => "Не получен",
        Location::NotRequested => "Не запрашивался",
    };
    PackageDetailData {
        row: row_data(entry),
        full_name: m.identity.full_name.clone().into(),
        family_name: m.identity.family_name.clone().into(),
        signature: match m.signature {
            Signature::Unknown => "Неизвестна",
            Signature::None => "None (значение API)",
            Signature::Developer => "Developer",
            Signature::Enterprise => "Enterprise",
            Signature::Store => "Store",
            Signature::System => "System",
        }
        .into(),
        status_ok: m.status_ok,
        location,
        location_status: location_status.into(),
        observed_at: desktop
            .packages
            .snapshot
            .as_ref()
            .and_then(|s| s.summary.finished_at)
            .map_or_else(|| "Время не получено".into(), utc),
    }
}
fn action(
    id: &'static str,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    enabled: bool,
    focus: &FocusHandle,
    command: Command,
    ui: (Palette, &Context<Desktop>),
) -> Stateful<Div> {
    let (palette, cx) = ui;
    let element = button(
        id,
        label,
        variant,
        if enabled {
            ButtonState::Enabled
        } else {
            ButtonState::Disabled
        },
        palette,
    );
    if enabled {
        control(element, focus, command, cx)
    } else {
        element
    }
}
pub(crate) fn packages(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let state = &desktop.packages;
    let generation = state.generation();
    let enabled = !state.busy();
    let ui = (palette, cx);
    let mut screen=div().key_context("RustyClearPackages").flex().flex_col().flex_1().min_h_0().min_w_0().gap(Spacing::S8.px())
       .on_action(cx.listener(|this,_:&CloseDetails,window,cx|{
           let generation=this.packages.generation();
           this.dispatch(if this.packages.busy(){Command::PackagesCancel(generation)}else{Command::PackagesBack(generation)},window,cx);cx.stop_propagation();
       }))
       .child(page_title("Microsoft Store / MSIX","Зарегистрированные пакеты только текущего пользователя; не сведения о покупке или установке из Microsoft Store.",palette))
       .when_some(state.error,|this,error|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error))))
       .when_some(state.notice,|this,notice|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(notice))))
       .when_some(state.pending_label(),|this,label|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(label))));
    if state.page == PackagePage::Consent {
        return screen
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(Spacing::S8.px())
                    .child(action(
                        "packages-consent-back",
                        "Назад",
                        ButtonVariant::Secondary,
                        enabled,
                        &desktop.packages_back_focus,
                        Command::PackagesBack(generation),
                        ui,
                    ))
                    .child(action(
                        "packages-consent-start",
                        "Начать чтение регистраций",
                        ButtonVariant::Primary,
                        enabled && desktop.native_scan_available(),
                        &desktop.packages_scan_focus,
                        Command::PackagesStart(generation),
                        ui,
                    )),
            )
            .child(
                div()
                    .id("packages-consent-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(package_consent_panel(palette)),
            );
    }
    if let PackagePage::Detail(id) = state.page {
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
            .child(
                div()
                    .id("packages-detail-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(state.detail(id).map_or_else(
                        || {
                            panel(palette)
                                .child("Выбранная строка не подтверждена. Вернитесь к списку.")
                        },
                        |entry| package_detail_panel(&detail_data(desktop, entry), palette),
                    )),
            );
    }
    screen = screen.child(
        div()
            .flex()
            .flex_wrap()
            .gap(Spacing::S8.px())
            .child(action(
                "packages-reload",
                "Перечитать локальный снимок",
                ButtonVariant::Secondary,
                enabled,
                &desktop.packages_reload_focus,
                Command::PackagesReload(generation),
                ui,
            ))
            .child(action(
                "packages-consent",
                if state.snapshot.is_some() {
                    "Обновить регистрации Windows"
                } else {
                    "Получить регистрации Windows"
                },
                ButtonVariant::Primary,
                enabled && state.loaded && desktop.native_scan_available(),
                &desktop.packages_scan_focus,
                Command::PackagesConsent(generation),
                ui,
            ))
            .when(state.busy() && !state.cancel_requested(), |this| {
                this.child(action(
                    "packages-cancel",
                    "Отменить запрос",
                    ButtonVariant::Secondary,
                    true,
                    &desktop.packages_back_focus,
                    Command::PackagesCancel(generation),
                    ui,
                ))
            }),
    );
    let mut summaries = div().flex().flex_col().gap(Spacing::S4.px());
    if let Some(snapshot) = &state.snapshot {
        summaries = summaries
            .child(TextStyle::Caption.apply(div().whitespace_normal().child(
                if state.current_session {
                    "Принятый снимок этой сессии, не непрерывное наблюдение."
                } else {
                    "Предыдущий сохранённый снимок; текущие регистрации не подтверждены."
                },
            )))
            .child(package_coverage_panel(
                &coverage(&snapshot.summary),
                palette,
            ));
    } else {
        summaries = summaries.child(TextStyle::Caption.apply(div().whitespace_normal().child(
            if state.loaded {
                "Сохранённого снимка ещё нет. Это не означает, что пакетов нет."
            } else {
                "Сохранённый снимок не получен."
            },
        )));
    }
    if let Some(attempt) = state.last_attempt.as_ref().filter(|attempt| {
        state
            .snapshot
            .as_ref()
            .is_none_or(|snapshot| snapshot.summary.id != attempt.id)
    }) {
        summaries=summaries.child(TextStyle::Caption.apply(div().whitespace_normal().child("Последняя попытка отдельно от принятого снимка; её строки не подтверждены локальной базой.")))
            .child(package_coverage_panel(&coverage(attempt),palette));
    }
    screen = screen.child(
        div()
            .id("packages-summary-scroll")
            .max_h(px(150.))
            .overflow_y_scroll()
            .child(summaries),
    );
    if state.snapshot.is_none() {
        return screen;
    }
    if enabled {
        screen = screen.child(desktop.packages_search.clone()).child(
            div().flex().flex_wrap().gap(Spacing::S4.px()).children(
                PackageFilter::ALL
                    .into_iter()
                    .enumerate()
                    .map(|(index, filter)| {
                        action(
                            [
                                "packages-filter-all",
                                "packages-filter-protected",
                                "packages-filter-unknown",
                                "packages-filter-framework",
                                "packages-filter-resource",
                                "packages-filter-system",
                            ][index],
                            filter.label(),
                            if state.filter == filter {
                                ButtonVariant::Primary
                            } else {
                                ButtonVariant::Secondary
                            },
                            true,
                            &desktop.packages_filter_focus[index],
                            Command::PackagesFilter(generation, filter),
                            ui,
                        )
                    }),
            ),
        ).child(TextStyle::Caption.apply(div().whitespace_normal().child("Main и Provisioned не определяются этим источником. System — значение API, не проверка подписи.")));
    }
    screen = screen.child(TextStyle::Caption.apply(div().child(format!(
        "Строк по текущему фильтру: {} из {}",
        state.visible.len(),
        state.snapshot.as_ref().map_or(0, |s| s.rows.len())
    ))));
    if state.visible.is_empty() {
        return screen.child(TextStyle::Body.apply(div().whitespace_normal().child(
            if state.snapshot.as_ref().is_some_and(|s| s.rows.is_empty()) {
                "В принятом снимке нет строк; проверьте статус и покрытие."
            } else {
                "Нет совпадений по текущему поиску и фильтру."
            },
        )));
    }
    let table = package_table(
        state.visible.len(),
        state.scroll.clone(),
        state.horizontal.clone(),
        cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
            let state = &this.packages;
            if state.generation() != generation || state.page != PackagePage::List {
                return Vec::new();
            }
            range
                .filter_map(|index| {
                    let entry = state.row(index)?;
                    let id = entry.id;
                    let selected = state.selected == Some(id);
                    let view = cx.weak_entity();
                    Some(package_row(
                        &row_data(entry),
                        index,
                        selected && this.packages_list_focus.is_focused(window),
                        selected,
                        palette,
                        !state.busy(),
                        move |clicked, window, cx| {
                            if clicked == index
                                && let Some(view) = view.upgrade()
                            {
                                view.update(cx, |this, cx| {
                                    this.packages_inspect(generation, id, window, cx)
                                });
                            }
                        },
                    ))
                })
                .collect()
        }),
        palette,
    );
    screen.child(
        div()
            .id("packages-list-focus")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex()
            .flex_col()
            .border_1()
            .border_color(palette.color(ColorRole::Border))
            .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
            .track_focus(&desktop.packages_list_focus)
            .tab_stop(enabled)
            .key_context("RustyClearPackagesList")
            .on_action(cx.listener(|this, _: &ListNext, _, cx| {
                this.packages_step(true, cx);
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
                this.packages_step(false, cx);
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
                if let Some(id) = this.packages.selected {
                    this.packages_inspect(this.packages.generation(), id, window, cx)
                }
                cx.stop_propagation();
            }))
            .child(table),
    )
}
