//! Separate user-added portable catalog. No installed-inventory or cleanup
//! actions; all native observations require a fresh exact displayed selection.
use super::{history::utc_label, page_title, panel};
use crate::{
    app::{CloseDetails, Command, Desktop, ListNext, ListOpen, ListPrevious},
    portable::{EntryStamp, PortablePage, exact_path},
    views::control,
};
use gpui::{Context, Div, ElementId, FocusHandle, SharedString, Stateful, div, prelude::*};
use rustyclear_domain::{
    Architecture, PortableCoverage, PortableCoverageStatus as Status, PortableObservation,
    PortableObserveError as Error, PortablePeStatus as Pe, PortableTargetKind as Kind,
};
use rustyclear_ui::{
    components::{
        ButtonState, ButtonVariant, button,
        portable_catalog::{
            PortableArchitecture, PortableCatalogRowData, PortableCoverageData,
            PortableCoverageStatus, PortableLatestAttempt, PortableObservationData,
            PortableObservationView, PortableObserveError, PortablePeStatus, PortableSelectionData,
            PortableTargetKind, portable_catalog_row, portable_catalog_table,
            portable_observation_panel, portable_selection_panel,
        },
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};

fn kind(value: Kind) -> PortableTargetKind {
    match value {
        Kind::Folder => PortableTargetKind::Folder,
        Kind::Executable => PortableTargetKind::Executable,
    }
}
fn coverage(value: PortableCoverage) -> PortableCoverageData {
    PortableCoverageData {
        status: match value.status {
            Status::Complete => PortableCoverageStatus::Complete,
            Status::Partial => PortableCoverageStatus::Partial,
            Status::Truncated => PortableCoverageStatus::Truncated,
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
fn pe(value: Pe) -> PortablePeStatus {
    match value {
        Pe::NotRequested => PortablePeStatus::NotRequested,
        Pe::Unavailable => PortablePeStatus::Unavailable,
        Pe::NotPe => PortablePeStatus::NotPe,
        Pe::UnsupportedMachine => PortablePeStatus::UnsupportedMachine,
        Pe::Observed(value) => PortablePeStatus::Observed(match value {
            Architecture::X86 => PortableArchitecture::X86,
            Architecture::X64 => PortableArchitecture::X64,
            Architecture::Arm => PortableArchitecture::Arm,
            Architecture::Arm64 => PortableArchitecture::Arm64,
            Architecture::Neutral => PortableArchitecture::Neutral,
            Architecture::Unknown => PortableArchitecture::Unknown,
        }),
    }
}
fn latest(error: Option<Error>) -> PortableLatestAttempt {
    match error {
        None => PortableLatestAttempt::LastCheckSucceeded,
        Some(error) => PortableLatestAttempt::Failed(match error {
            Error::InvalidPath => PortableObserveError::InvalidPath,
            Error::ProtectedOrForeign => PortableObserveError::ProtectedOrForeign,
            Error::UnsafePath => PortableObserveError::UnsafePath,
            Error::AccessDeniedOrUnavailable => PortableObserveError::AccessDeniedOrUnavailable,
            Error::Missing => PortableObserveError::Missing,
            Error::Changed => PortableObserveError::Changed,
            Error::Cancelled => PortableObserveError::Cancelled,
            Error::Limit => PortableObserveError::Limit,
            Error::Unsupported => PortableObserveError::Unsupported,
        }),
    }
}
fn path_label(path: &rustyclear_domain::WindowsText) -> String {
    exact_path(path).unwrap_or_else(|| {
        "Точный путь нельзя безопасно показать; повторное наблюдение недоступно.".into()
    })
}
fn drive(path: &rustyclear_domain::WindowsText) -> SharedString {
    let path = rustyclear_domain::portable_path_units(path).unwrap_or_default();
    match path {
        [letter, 58, ..] if (65..=90).contains(letter) || (97..=122).contains(letter) => {
            format!("{}:", char::from_u32(u32::from(*letter)).unwrap_or('?')).into()
        }
        _ => "Не отображается".into(),
    }
}
fn utc(time: rustyclear_domain::TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(time.get())).into()
}
fn last_write(value: u64) -> SharedString {
    value
        .checked_sub(116_444_736_000_000_000)
        .and_then(|ticks| i64::try_from(ticks / 10_000).ok())
        .filter(|millis| *millis <= 253_402_300_799_999)
        .map_or_else(
            || "Метка не отображается как дата".into(),
            |millis| format!("{} UTC", utc_label(millis)).into(),
        )
}
fn observation_data(
    observation: &PortableObservation,
    checked: rustyclear_domain::TimestampMs,
    error: Option<Error>,
) -> PortableObservationData {
    PortableObservationData{
        path:path_label(&observation.selection.path).into(),
        kind:kind(observation.selection.kind),drive:drive(&observation.selection.path),
        physical_identity:"Физическая идентичность зафиксирована при последнем успешном наблюдении; не подтверждение текущего объекта".into(),
        last_write:last_write(observation.last_write),coverage:coverage(observation.coverage),pe:pe(observation.pe),
        observed_at:utc(observation.observed_at),last_checked:utc(checked),latest:latest(error)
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

pub(crate) fn portable(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let state = &desktop.portable;
    let generation = state.generation();
    let enabled = !state.busy();
    let native = enabled && desktop.native_scan_available();
    let ui = (palette, cx);
    let mut screen=div().key_context("RustyClearPortable").flex().flex_col().flex_1().min_h_0().min_w_0().gap(Spacing::S8.px())
        .on_action(cx.listener(|this,_:&CloseDetails,window,cx|{
            let generation=this.portable.generation();
            let command=if this.portable.busy(){Command::PortableCancel(generation)}else{Command::PortableBack(generation)};
            this.dispatch(command,window,cx);cx.stop_propagation();
        }))
        .child(page_title("Portable","Локальный каталог записей, которые вы добавили сами. Не список установленных программ.",palette))
        .when_some(state.error.as_ref(),|this,error|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error.clone()))))
        .when_some(state.notice.as_ref(),|this,notice|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(notice.clone()))))
        .when(state.busy(),|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(
            if state.writing(){"Подтверждённое обновление передано базе. Оно может завершиться после выхода; файлы не изменяются."}
            else if state.picker_open(){"Открыт системный выбор. Сканирование не начнётся автоматически."}
            else{"Предыдущий запрос выполняется или завершается. Поздние устаревшие сведения не будут показаны."}
        ))));
    if matches!(state.page, PortablePage::Catalog) {
        screen=screen.child(div().flex().flex_wrap().gap(Spacing::S8.px())
            .child(action("portable-add-folder","Добавить папку",ButtonVariant::Primary,native&&state.loaded,&desktop.portable_choose_focus[0],Command::PortableChoose(generation,Kind::Folder),ui))
            .child(action("portable-add-exe","Добавить EXE",ButtonVariant::Secondary,native&&state.loaded,&desktop.portable_choose_focus[1],Command::PortableChoose(generation,Kind::Executable),ui))
            .child(action("portable-list-refresh","Обновить список",ButtonVariant::Secondary,enabled,&desktop.portable_refresh_focus,Command::PortableCatalog(generation),ui)))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Вы выбираете объект в системном диалоге (Windows показывает элементы только для выбора). RustyClear не проверяет его до отдельного согласия; список обновляет только локальные записи, не их файлы.")));
        if state.busy() && !state.picker_open() && !state.cancel_requested() {
            screen = screen.child(action(
                "portable-cancel-list",
                "Отменить запрос",
                ButtonVariant::Secondary,
                true,
                &desktop.portable_back_focus,
                Command::PortableCancel(generation),
                ui,
            ));
        }
        if !state.loaded {
            return screen
                .child(TextStyle::Body.apply(div().child("Сохранённый список пока не получен.")));
        }
        if state.entries.is_empty() {
            return screen.child(
                TextStyle::Body.apply(div().child("В локальном каталоге нет сохранённых записей.")),
            );
        }
        let table = portable_catalog_table(
            state.entries.len(),
            state.scroll.clone(),
            state.horizontal.clone(),
            cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
                let state = &this.portable;
                if state.generation() != generation
                    || !state.loaded
                    || !matches!(state.page, PortablePage::Catalog)
                {
                    return Vec::new();
                }
                range
                    .filter_map(|index| {
                        let entry = state.entries.get(index)?;
                        let stamp = EntryStamp {
                            id: entry.id,
                            revision: entry.revision,
                        };
                        let selected = state.selected == Some(entry.id);
                        let data = PortableCatalogRowData {
                            key: ElementId::Uuid(entry.id.as_uuid()),
                            path: path_label(&entry.observation.selection.path).into(),
                            kind: kind(entry.observation.selection.kind),
                            drive: drive(&entry.observation.selection.path),
                            coverage: coverage(entry.observation.coverage),
                            observed_at: utc(entry.observation.observed_at),
                            last_checked: utc(entry.last_checked_at),
                            latest: latest(entry.latest_failure),
                        };
                        let view = cx.weak_entity();
                        Some(portable_catalog_row(
                            &data,
                            index,
                            selected && this.portable_list_focus.is_focused(window),
                            selected,
                            palette,
                            !state.busy(),
                            move |clicked, window, cx| {
                                if clicked == index
                                    && let Some(view) = view.upgrade()
                                {
                                    view.update(cx, |this, cx| {
                                        this.portable_inspect(generation, stamp, window, cx)
                                    });
                                }
                            },
                        ))
                    })
                    .collect()
            }),
            palette,
        );
        return screen.child(
            div()
                .id("portable-list-focus")
                .flex_1()
                .min_h_0()
                .min_w_0()
                .flex()
                .flex_col()
                .border_1()
                .border_color(palette.color(ColorRole::Border))
                .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
                .track_focus(&desktop.portable_list_focus)
                .tab_stop(!state.busy())
                .key_context("RustyClearPortableList")
                .on_action(cx.listener(|this, _: &ListNext, _, cx| {
                    this.portable_step(true, cx);
                    cx.stop_propagation();
                }))
                .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
                    this.portable_step(false, cx);
                    cx.stop_propagation();
                }))
                .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
                    this.portable_inspect_focused(window, cx);
                    cx.stop_propagation();
                }))
                .child(table),
        );
    }
    screen = screen.child(action(
        "portable-back",
        if state.busy() {
            "Отменить запрос"
        } else {
            "Назад"
        },
        ButtonVariant::Secondary,
        true,
        &desktop.portable_back_focus,
        if state.busy() {
            Command::PortableCancel(generation)
        } else {
            Command::PortableBack(generation)
        },
        ui,
    ));
    let body = match &state.page {
        PortablePage::Consent { selection, refresh } => {
            let mut view=panel(palette)
                .child(portable_selection_panel(&PortableSelectionData{path:path_label(&selection.path).into(),kind:kind(selection.kind),inspect_pe:selection.inspect_pe,refresh:refresh.is_some()},palette))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(if refresh.is_some(){
                    "Повторная проверка изменит только эту локальную запись после ответа, с проверкой прежнего физического ID и версии. При недоступности или подмене сохраняются прежние сведения с отдельным отрицательным результатом; новый объект не принимается."
                }else{
                    "Сначала будет получено несохранённое наблюдение. Только отдельное подтверждение «Сохранить запись» добавит точный путь и метаданные в локальную базу. Ни файлы, ни приложения не изменяются."
                })))
                .child(TextStyle::Caption.apply(div().whitespace_normal().child("Допустим только точный локальный объект приложения в безопасной подтверждённой области текущего пользователя. Для исключения защищённых и личных областей сопоставляются стандартные адреса папок Windows, без их обхода. Проверяются физические метаданные и владелец/ACL; имена прямых дочерних элементов используются временно только при проверке папки. Сетевые/съёмные тома, личные, чужие, защищённые, общие и переадресованные области недоступны. Метаданные не доказывают принадлежность или возможность удаления. Ограничение работы до 20 секунд, отмена кооперативная между вызовами; это не гарантия длительности отдельного системного вызова.")));
            if selection.kind == Kind::Executable {
                view=view.child(TextStyle::Caption.apply(div().whitespace_normal().child("Дополнительное чтение только необходимых заголовков DOS/PE/COFF и таблицы секций выбранного обычного EXE размером до 512 МиБ для определения архитектуры; ресурсы, подпись, версия и исполняемое содержимое не читаются. Заголовок не читается без вашего текущего выбора.")));
                view = view.child(action(
                    "portable-pe",
                    if selection.inspect_pe {
                        "☑ Читать ограниченный PE-заголовок EXE"
                    } else {
                        "☐ Читать ограниченный PE-заголовок EXE"
                    },
                    ButtonVariant::Secondary,
                    native,
                    &desktop.portable_pe_focus,
                    Command::PortableTogglePe(generation),
                    ui,
                ));
            }
            view.child(action(
                "portable-start",
                "Начать проверку точной области",
                ButtonVariant::Primary,
                native,
                &desktop.portable_start_focus,
                Command::PortableStart(generation),
                ui,
            ))
        }
        PortablePage::Preview {
            observation,
            deadline,
        } => panel(palette)
            .child(portable_observation_panel(
                &observation_data(observation, observation.observed_at, None),
                PortableObservationView::Preview,
                palette,
            ))
            .child(TextStyle::Caption.apply(div().whitespace_normal().child(if std::time::Instant::now()<*deadline {
                "Сохранение допустимо в пределах пяти минут от завершения наблюдения; это метаданные на момент проверки."
            } else {
                "Срок предпросмотра истёк. Вернитесь к списку и создайте новое наблюдение."
            })))
            .child(action(
                "portable-save",
                "Сохранить запись",
                ButtonVariant::Primary,
                enabled&&std::time::Instant::now()<*deadline,
                &desktop.portable_save_focus,
                Command::PortableSave(generation),
                ui,
            )),
        PortablePage::Detail(stamp) => {
            if let Some(entry) = state.entry(*stamp) {
                panel(palette)
                    .child(TextStyle::Caption.apply(
                        div().child(format!("Локальная запись · версия {}", entry.revision)),
                    ))
                    .child(portable_observation_panel(
                        &observation_data(
                            &entry.observation,
                            entry.last_checked_at,
                            entry.latest_failure,
                        ),
                        PortableObservationView::Saved,
                        palette,
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(Spacing::S8.px())
                            .child(action(
                                "portable-refresh-entry",
                                "Повторно проверить",
                                ButtonVariant::Primary,
                                native && exact_path(&entry.observation.selection.path).is_some(),
                                &desktop.portable_start_focus,
                                Command::PortableRefresh(generation, *stamp),
                                ui,
                            ))
                            .child(action(
                                "portable-forget-review",
                                "Забыть запись",
                                ButtonVariant::Secondary,
                                enabled,
                                &desktop.portable_forget_focus,
                                Command::PortableReviewForget(generation, *stamp),
                                ui,
                            )),
                    )
            } else {
                panel(palette).child("Версия записи больше недоступна. Обновите список.")
            }
        }
        PortablePage::Forget(stamp) => {
            if let Some(entry) = state.entry(*stamp) {
                panel(palette)
                .child(TextStyle::SectionTitle.apply(div().child("Забыть локальную запись?")))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(path_label(&entry.observation.selection.path))))
                .child(TextStyle::Caption.apply(div().child(format!("Запись {} · версия {}. Будет удалена только запись RustyClear; папка и файлы останутся.",entry.id,entry.revision))))
                .child(action("portable-forget-confirm","Подтвердить удаление только записи",ButtonVariant::Primary,enabled,&desktop.portable_forget_focus,Command::PortableForget(generation,*stamp),ui))
            } else {
                panel(palette).child("Версия записи больше недоступна. Обновите список.")
            }
        }
        PortablePage::Catalog => div(),
    };
    screen.child(
        div()
            .id("portable-detail-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(body),
    )
}
