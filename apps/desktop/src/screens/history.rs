use gpui::{Div, div, prelude::*};
use rustyclear_domain::OperationStatus;
use rustyclear_storage::HistoryEntry;
use rustyclear_ui::{
    assets::IconName,
    components::{
        ButtonState, ButtonVariant, HISTORY_PAGE_LIMIT, HistoryRowData, HistoryState, HistoryTone,
        button, history_panel,
    },
    theme::{ColorRole, Palette, Spacing},
};

use crate::{
    app::{Command, Desktop},
    storage_worker::ReadState,
    views::control,
};

use super::{banner, page_layout, page_title};

pub(crate) fn history(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let state = match &desktop.storage.read {
        ReadState::Loading => HistoryState::Loading,
        ReadState::Ready => HistoryState::Ready,
        ReadState::Error(error) => HistoryState::Error(error),
    };
    let rows = desktop
        .storage
        .snapshot
        .as_ref()
        .map_or_else(Vec::new, |snapshot| {
            snapshot
                .history
                .iter()
                .take(HISTORY_PAGE_LIMIT)
                .map(history_row)
                .collect()
        });
    let loading = matches!(state, HistoryState::Loading);
    let refresh = button(
        "refresh-history",
        "Обновить",
        ButtonVariant::Primary,
        if loading {
            ButtonState::Loading
        } else {
            ButtonState::Enabled
        },
        palette,
    );
    let refresh = if loading {
        refresh.track_focus(&desktop.refresh_focus).tab_stop(true)
    } else {
        control(refresh, &desktop.refresh_focus, Command::Refresh, cx)
    };
    let mut page = page_layout().child(
        div()
            .flex()
            .items_start()
            .justify_between()
            .gap(Spacing::S16.px())
            .child(page_title(
                "История",
                "Сохранённые операции. Время последнего изменения указано в UTC.",
                palette,
            ))
            .child(refresh.flex_shrink_0()),
    );
    if let Some(snapshot) = &desktop.storage.snapshot {
        if snapshot.unresolved_steps != 0 {
            page = page.child(banner(
                "Требуется сверка журнала",
                format!("Незавершённых записей о шагах: {}. Автоматическое повторение или восстановление пока не подключены.", snapshot.unresolved_steps),
                IconName::Warning, ColorRole::Warning, ColorRole::WarningSoft, palette,
            ));
        }
        if snapshot.history_truncated {
            page = page.child(banner(
                "Показаны только последние операции",
                format!("Выборка ограничена {HISTORY_PAGE_LIMIT} записями. Более ранние операции остаются в локальной базе."),
                IconName::Info, ColorRole::Info, ColorRole::InfoSoft, palette,
            ));
        }
    }
    page.child(history_panel(&rows, state, palette))
}

fn history_row(entry: &HistoryEntry) -> HistoryRowData {
    use OperationStatus as S;
    let (status, tone, result) = match entry.status {
        S::Pending => ("Ожидание", HistoryTone::Neutral, "Итог пока не записан"),
        S::Preparing => ("Подготовка", HistoryTone::Info, "Итог пока не записан"),
        S::Scanning => ("Сканирование", HistoryTone::Info, "Итог пока не записан"),
        S::AwaitingConfirmation => (
            "Ожидает подтверждения",
            HistoryTone::Info,
            "Итог пока не записан",
        ),
        S::BackingUp => ("Резервирование", HistoryTone::Info, "Итог пока не записан"),
        S::Uninstalling => ("Удаление", HistoryTone::Info, "Итог пока не записан"),
        S::Cleaning => ("Очистка", HistoryTone::Info, "Итог пока не записан"),
        S::Verifying => ("Проверка", HistoryTone::Info, "Итог пока не записан"),
        S::Completed => ("Завершено", HistoryTone::Success, "Записано завершение"),
        S::PartiallyCompleted => (
            "Частично",
            HistoryTone::Warning,
            "Записано частичное завершение",
        ),
        S::Cancelled => ("Отменено", HistoryTone::Neutral, "Записана отмена"),
        S::Failed => ("Ошибка", HistoryTone::Danger, "Записана ошибка"),
        S::RebootRequired => (
            "Нужна перезагрузка",
            HistoryTone::Warning,
            "Требуется перезагрузка",
        ),
    };
    HistoryRowData {
        when: utc_label(entry.updated_at.get()).into(),
        application: entry.application_id.to_string().into(),
        operation: format!("{} · ревизия {}", entry.operation_id, entry.revision.get()).into(),
        status: status.into(),
        result: if entry.unresolved_steps == 0 {
            result.into()
        } else {
            format!(
                "{result}. Неподтверждённых шагов: {}",
                entry.unresolved_steps
            )
            .into()
        },
        tone,
        requires_reconciliation: entry.unresolved_steps != 0,
    }
}

/// Unix milliseconds to an unambiguous UTC calendar label, without probing OS
/// locale/timezone or pulling in another date/runtime dependency.
pub(super) fn utc_label(milliseconds: i64) -> String {
    let seconds = milliseconds.div_euclid(1_000);
    let day = seconds.div_euclid(86_400) + 719_468;
    let era = day.div_euclid(146_097);
    let doe = day - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dom = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let clock = seconds.rem_euclid(86_400);
    format!(
        "{dom:02}.{month:02}.{year} {:02}:{:02}:{:02}",
        clock / 3_600,
        clock / 60 % 60,
        clock % 60
    )
}

#[cfg(test)]
mod tests {
    use super::utc_label;

    #[test]
    fn displays_utc_epoch_and_leap_day() {
        assert_eq!(utc_label(0), "01.01.1970 00:00:00");
        assert_eq!(utc_label(1_709_210_096_000), "29.02.2024 12:34:56");
    }
}
