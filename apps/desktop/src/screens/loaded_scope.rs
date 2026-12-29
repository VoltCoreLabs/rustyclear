//! A separate explicit read-only screen. It has no application actions or
//! current catalogue handlers and never sends its memory-only rows to storage.
use super::{banner, page_title};
use crate::{
    app::{CloseDetails, Command, Desktop},
    loaded_scope::{DisplayScan, ScopePhase},
    views::control,
};
use gpui::{Div, Window, div, prelude::*};
use rustyclear_engine::inventory::{DiscoveryStatus, SourceStatus};
use rustyclear_ui::{
    assets::IconName,
    components::{
        ButtonState, ButtonVariant, button,
        loaded_scope::{
            LoadedProfileRow, LoadedScopeState, loaded_registration_row,
            loaded_registrations_table, loaded_scope_banner, loaded_scope_panel,
        },
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
use rustyclear_windows::discovery::LoadedProfileStatus;

pub(crate) fn loaded_scope(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let scope = &desktop.loaded_scope;
    let native_allowed = desktop.native_scan_available();
    let busy = scope.busy();
    let list_enabled = native_allowed && !busy;
    let list_label = if scope.phase == ScopePhase::Consent {
        "Разрешить чтение списка SID"
    } else {
        "Сбросить и запросить список SID"
    };
    let list = button(
        "loaded-profile-list",
        list_label,
        ButtonVariant::Secondary,
        if list_enabled {
            ButtonState::Enabled
        } else {
            ButtonState::Disabled
        },
        palette,
    );
    let list = if list_enabled {
        control(
            list,
            &desktop.loaded_scope_list_focus,
            Command::ListLoadedProfiles(scope.generation()),
            cx,
        )
    } else {
        list
    };
    let scan_enabled = native_allowed && scope.can_scan();
    let scan_label = if scope.result.is_some() {
        "Повторить чтение выбранного SID"
    } else {
        "Подтвердить чтение программ SID"
    };
    let scan = button(
        "loaded-profile-scan",
        scan_label,
        ButtonVariant::Primary,
        if scan_enabled {
            ButtonState::Enabled
        } else {
            ButtonState::Disabled
        },
        palette,
    );
    let scan = if scan_enabled {
        control(
            scan,
            &desktop.loaded_scope_scan_focus,
            Command::ScanLoadedProfile(scope.confirmation()),
            cx,
        )
    } else {
        scan
    };
    let mut content = div()
        .key_context("RustyClearLoadedScope")
        .on_action(cx.listener(|this, _: &CloseDetails, window, cx| {
            this.dispatch(Command::CancelLoadedScope, window, cx);
            cx.stop_propagation();
        }))
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .child(page_title(
            "Другой загруженный профиль",
            "Отдельный каталог · только чтение явного выбранного SID · без сохранения.",
            palette,
        ))
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(Spacing::S8.px())
                .child(control(
                    button(
                        "loaded-profile-return",
                        "К своему каталогу",
                        ButtonVariant::Secondary,
                        ButtonState::Enabled,
                        palette,
                    ),
                    &desktop.loaded_scope_return_focus,
                    Command::LeaveLoadedScope,
                    cx,
                ))
                .child(list)
                .when(scope.sid().is_some(), |this| this.child(scan))
                .when(
                    !matches!(scope.phase, ScopePhase::Consent | ScopePhase::Cancelled),
                    |this| {
                        this.child(control(
                            button(
                                "loaded-profile-cancel",
                                "Отменить и очистить",
                                ButtonVariant::Ghost,
                                ButtonState::Enabled,
                                palette,
                            ),
                            &desktop.loaded_scope_cancel_focus,
                            Command::CancelLoadedScope,
                            cx,
                        ))
                    },
                ),
        );
    if let Some(sid) = scope.sid() {
        content = content.child(loaded_scope_banner(Some(sid.as_str()), palette));
    } else {
        content = content.child(banner(
            "Два отдельных действия",
            "Сначала разрешите чтение только SID уже загруженных профилей (без поиска имён). Затем выберите конкретный SID и отдельно подтвердите чтение его регистраций программ. Выбор действует не более 10 минут. Сведения остаются только в памяти RustyClear; возврат, отмена или новый выбор очищают их. MSI API, файлы, команды, иконки и удаление здесь не используются.",
            IconName::Info, ColorRole::Info, ColorRole::InfoSoft, palette,
        ));
    }
    if !native_allowed {
        return content.child(banner(
            "Проверочный режим",
            "Чтение SID и программ других пользователей отключено в синтетической проверке.",
            IconName::Info,
            ColorRole::TextSecondary,
            ColorRole::SurfaceSubtle,
            palette,
        ));
    }
    if busy && matches!(scope.phase, ScopePhase::Consent | ScopePhase::Cancelled) {
        return content.child(banner("Ожидаем отмену", "Сведения уже очищены из экрана. Текущий системный вызов может завершиться; его устаревший результат не будет показан. Новый запрос станет доступен после завершения.", IconName::Info, ColorRole::Info, ColorRole::InfoSoft, palette));
    }
    match scope.phase {
        ScopePhase::Scanning => content.child(banner("Читаем регистрации выбранного SID", "Только доступный загруженный HKU и Uninstall этого профиля. Другие профили, MSI API и файлы не читаются. Можно отменить запрос.", IconName::Info, ColorRole::Info, ColorRole::InfoSoft, palette)),
        ScopePhase::Cancelled => content.child(banner("Запрос отменён", "Сведения выбранной области очищены. Для нового чтения требуется снова явно запросить список SID.", IconName::Info, ColorRole::TextSecondary, ColorRole::SurfaceSubtle, palette)),
        ScopePhase::Ready | ScopePhase::Error if scope.result.is_some() => {
            let Some(result) = &scope.result else { return content; };
            content.child(scan_result(result, scope.scroll.clone(), palette))
        }
        ScopePhase::Error if scope.listing.is_none() => content.child(banner("Результат не принят", "Не подтверждена точная выбранная область. Запросите список SID заново; возвращать записи текущего каталога вместо неё нельзя.", IconName::Warning, ColorRole::Danger, ColorRole::DangerSoft, palette)),
        _ => {
            let rows = scope.listing.as_ref().map_or_else(Vec::new, |listing| {
                listing.choices.iter().zip(&scope.choice_focus).enumerate().map(|(index, (choice, focus))| LoadedProfileRow { sid: choice.sid().as_str().to_owned().into(), selected: scope.selected == Some(index), focus: focus.clone() }).collect()
            });
            let state = match scope.phase {
                ScopePhase::Listing => LoadedScopeState::Listing,
                ScopePhase::Choose => LoadedScopeState::Ready { rows: &rows, partial: scope.listing.as_ref().is_some_and(|listing| listing.status != LoadedProfileStatus::Complete) },
                ScopePhase::Error => LoadedScopeState::Error { detail: "Не удалось получить разрешённый список SID. Никакие программы другого профиля не читались." },
                _ => LoadedScopeState::Idle,
            };
            let generation = scope.generation();
            let weak = cx.weak_entity();
            content = content.when_some(scope.listing.as_ref(), |this, listing| {
                this.child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child(format!("Список: {} · проверено ключей {} · замечаний {}", listing_status(listing.status), listing.observed, listing.issue_count))))
            });
            content.child(div().id("loaded-profile-list-scroll").flex_1().min_h_0().overflow_y_scroll().child(loaded_scope_panel(state, palette, move |index, window: &mut Window, cx| {
                if let Some(view) = weak.upgrade() {
                    view.update(cx, |this, cx| this.choose_loaded_profile(generation, index, window, cx));
                }
            })))
        }
    }
}

fn scan_result(
    result: &DisplayScan,
    scroll: gpui::UniformListScrollHandle,
    palette: Palette,
) -> Div {
    let mut content = div().flex_1().min_h_0().flex().flex_col().gap(Spacing::S8.px())
        .child(TextStyle::BodyEmphasis.apply(div().child(format!("Регистрации: {} · {} · только память", result.rows.len(), discovery_status(result.status)))))
        .children(result.coverage.iter().map(|coverage| TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child(format!("HKU · Uninstall выбранного SID: {} · проверено {} · получено {} · пропущено {} · замечаний {}", source_status(coverage.status), coverage.observed, coverage.emitted, coverage.skipped, coverage.issue_count)))))
        .child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child(format!("Без имени: {} · некорректных: {} · сверх лимита: {} · неоднозначных: {} · конфликтов: {}", result.omissions.unnamed, result.omissions.invalid, result.omissions.limited, result.ambiguous, result.conflicts))));
    if !result.usable {
        return content.child(banner("Доступных регистраций не получено", "Невозможно подтвердить пригодные сведения выбранного источника. Это не отсутствие установленных программ. Запросите список SID заново (выбор действует не более 10 минут); текущий каталог не подменяет этот результат.", IconName::Warning, ColorRole::Warning, ColorRole::WarningSoft, palette));
    }
    if result.rows.is_empty() {
        return content.child(banner("Нет отображаемых регистраций", "В доступных данных выбранного Uninstall нет отображаемых регистраций. Другие источники и наличие программ не проверены.", IconName::Info, ColorRole::TextSecondary, ColorRole::SurfaceSubtle, palette));
    }
    if result.status != DiscoveryStatus::Complete
        || result.omissions.total() != 0
        || result.ambiguous != 0
        || result.conflicts != 0
    {
        content = content.child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child("Неполные или неоднозначные сведения; количество не подтверждает полный состав установленных программ.")));
    }
    let rows = result.rows.clone();
    content.child(loaded_registrations_table(
        rows.len(),
        scroll,
        move |range, _, _| {
            range
                .filter_map(|index| rows.get(index))
                .map(|row| loaded_registration_row(&row.ui_row(), palette))
                .collect()
        },
        palette,
    ))
}

fn listing_status(status: LoadedProfileStatus) -> &'static str {
    match status {
        LoadedProfileStatus::Complete => "Готово",
        LoadedProfileStatus::Partial => "Частично",
        LoadedProfileStatus::Unavailable => "Недоступен",
        LoadedProfileStatus::Cancelled => "Отменён",
        LoadedProfileStatus::Truncated => "Ограничен",
        LoadedProfileStatus::Unsupported => "Не поддерживается",
    }
}
fn discovery_status(status: DiscoveryStatus) -> &'static str {
    match status {
        DiscoveryStatus::Complete => "Обход источника завершён",
        DiscoveryStatus::Partial => "Частично",
        DiscoveryStatus::Cancelled => "Отменено",
        DiscoveryStatus::Truncated => "Ограничено",
        DiscoveryStatus::Unsupported => "Не поддерживается",
    }
}
fn source_status(status: SourceStatus) -> &'static str {
    match status {
        SourceStatus::Complete => "Готово",
        SourceStatus::Partial => "Частично",
        SourceStatus::Unavailable => "Недоступен",
        SourceStatus::Cancelled => "Отменён",
        SourceStatus::Truncated => "Ограничен",
        SourceStatus::AliasSatisfied => "Учтён другим источником",
        SourceStatus::NotRun => "Не проверен",
    }
}
