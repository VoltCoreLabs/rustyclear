//! Separate selected own-file metadata review. No execution control exists.
use crate::{
    app::{CloseDetails, Command, Desktop},
    backup_copy::BackupPhase,
    screens::{page_title, quarantine_copy::review_panel},
    views::control,
};
use gpui::{Context, Div, Window, div, prelude::*};
use rustyclear_ui::{
    components::{
        ButtonState, ButtonVariant, button, quarantine::quarantine_copy_review_consent_panel,
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
pub(super) fn screen(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let state = &desktop.backup_copy;
    let generation = state.generation();
    let mut actions = div()
        .flex()
        .flex_wrap()
        .gap(Spacing::S8.px())
        .child(control(
            button(
                "backup-copy-back",
                "К выбранному объекту",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.backup_copy_back_focus,
            Command::CloseBackupCopy(generation),
            cx,
        ));
    if matches!(state.phase, BackupPhase::Consent)
        && let Some(selection) = state.selection
        && !state.busy()
        && desktop.native_scan_available()
        && desktop
            .backup_copy_selection()
            .is_some_and(|(current, label)| {
                current == selection && state.label.as_deref() == Some(label.as_str())
            })
    {
        actions = actions.child(control(
            button(
                "backup-copy-start",
                "Проверить метаданные",
                ButtonVariant::Primary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.backup_copy_start_focus,
            Command::StartBackupCopy(generation, selection),
            cx,
        ));
    }
    if matches!(state.phase, BackupPhase::Checking) && state.busy() && !state.cancelling() {
        actions = actions.child(control(
            button(
                "backup-copy-cancel",
                "Отменить проверку",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.backup_copy_cancel_focus,
            Command::CancelBackupCopy(generation),
            cx,
        ));
    }
    let body=match &state.phase {
        BackupPhase::Consent=>state.selection.zip(state.label.as_deref()).map_or_else(
            ||div().child("Точный выбранный объект не подтверждён."),
            |(selection,label)|quarantine_copy_review_consent_panel(label.to_owned().into(),selection.bytes,palette),
        ),
        BackupPhase::Checking=>TextStyle::Body.apply(div().whitespace_normal().child("Выполняется ограниченная перепроверка метаданных выбранного файла и состояния локального хранилища. Содержимое файла не читается. Остановка кооперативная; другие локальные запросы могут ждать.")),
        BackupPhase::Result(report)=>review_panel(report,palette),
        BackupPhase::Error(error)=>TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error.label())),
        BackupPhase::Idle=>div(),
    };
    div().key_context("RustyClearEvidence").flex().flex_col().flex_1().min_h_0().min_w_0().gap(Spacing::S8.px())
        .on_action(cx.listener(|this,_:&CloseDetails,window:&mut Window,cx|{
            this.dispatch(Command::CloseBackupCopy(this.backup_copy.generation()),window,cx);
            cx.stop_propagation();
        }))
        .child(page_title("Резервная копия выбранного файла", "Предварительная проверка только метаданных. Создание копии и изменение оригинала не выполняются.",palette))
        .child(actions)
        .when(state.cancelling(), |this| this.child(TextStyle::Caption.apply(div().whitespace_normal().child("Ожидаем завершения отменённого вызова."))))
        .child(div().id("backup-copy-review-scroll").flex_1().min_h_0().overflow_y_scroll().child(body))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Создание резервной копии сейчас недоступно: необходима отдельная квалификация выполнения. Проверка не создаёт манифест или операцию, не подтверждает возможность удаления объекта.")))
}
