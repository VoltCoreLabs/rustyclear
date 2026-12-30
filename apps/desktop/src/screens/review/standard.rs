//! The ordinary action-specific proof panel is strictly read-only. No button
//! or command can start a vendor executable in this unqualified release.
use super::{super::page_title, utc_label, visual_text};
use crate::{
    app::{CloseDetails, Command, Desktop},
    review::{ReviewSession, standard::StandardPhase},
    views::control,
};
use gpui::{Context, Div, SharedString, Window, div, prelude::*};
use rustyclear_domain as d;
use rustyclear_storage::StandardUninstallReviewReport;
use rustyclear_ui::{
    components::{ButtonState, ButtonVariant, button, standard_uninstall as u},
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
fn utc(t: d::TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(t.get())).into()
}
fn data(report: &StandardUninstallReviewReport) -> u::StandardUninstallReviewData {
    use d::StandardPreparationStatus as D;
    use u::StandardPreparationStatus as U;
    u::StandardUninstallReviewData {
        status: match report.review.status {
            D::VerifiedImage => U::VerifiedImage,
            D::Ineligible => U::Ineligible,
            D::Changed => U::Changed,
            D::OwnerChanged => U::OwnerChanged,
            D::Unavailable => U::Unavailable,
            D::Unsupported => U::Unsupported,
            D::Cancelled => U::Cancelled,
            D::Limit => U::Limit,
            D::SignatureUnavailable => U::SignatureUnavailable,
            D::UnsafeToken => U::UnsafeToken,
            D::InvalidMetadata => U::InvalidMetadata,
        },
        image: report
            .review
            .image
            .as_ref()
            .map(|image| u::StandardImageData {
                endpoint: image.endpoint.clone().into(),
                signer: image.signer.clone().into(),
                started_at: utc(image.started_at),
                finished_at: utc(image.finished_at),
            }),
        launch_qualified: report.launch_qualified,
    }
}
pub(super) fn screen(
    desktop: &Desktop,
    session: &ReviewSession,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let view = &desktop.standard;
    let generation = view.generation();
    let (Some(selection), Some(endpoint)) = (view.selection, view.endpoint.as_ref()) else {
        return div();
    };
    let mut actions = div()
        .flex()
        .flex_wrap()
        .gap(Spacing::S8.px())
        .child(control(
            button(
                "standard-back",
                "Назад",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.standard_back_focus,
            Command::CloseStandard(generation),
            cx,
        ));
    if matches!(view.phase, StandardPhase::Consent)
        && !view.busy()
        && desktop
            .standard_selection()
            .is_some_and(|(current, path)| current == selection && path == endpoint)
    {
        actions = actions.child(control(
            button(
                "standard-start",
                "Проверить образ и подпись",
                ButtonVariant::Primary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.standard_start_focus,
            Command::StartStandard(generation, selection),
            cx,
        ));
    }
    if matches!(view.phase, StandardPhase::Working) && !view.cancelling() {
        actions = actions.child(control(
            button(
                "standard-cancel",
                "Отменить проверку",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.standard_cancel_focus,
            Command::CancelStandard(generation),
            cx,
        ));
    }
    let body = div().flex().flex_col().gap(Spacing::S8.px())
        .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!("Локальный Dry-run · {} / {}", selection.target.version.id, selection.target.version.revision.get()))))
        .child(match &view.phase {
            StandardPhase::Consent => u::standard_uninstall_consent_panel(visual_text(&session.target.name).into(),endpoint.clone().into(),palette),
            StandardPhase::Working => TextStyle::Body.apply(div().whitespace_normal().child("Читаем только ранее выбранный образ и проверяем его подпись. Вызовы Windows кооперативны, другие запросы локального хранилища могут ждать. Запуска или удаления нет.")),
            StandardPhase::Result(report) => u::standard_uninstall_report_panel(&data(report),palette),
            StandardPhase::Error(error) => TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error.label())),
            StandardPhase::Idle => div(),
        })
        .when(view.cancelling(), |this| this.child(TextStyle::Caption.apply(div().whitespace_normal().child("Отмена запрошена; ждём завершения локального чтения. Поздний результат не будет показан."))))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("Запуск штатного деинсталлятора недоступен: независимая квалификация выполнения ещё не подтверждена. Ни операция, ни намерение удаления не создаются.")));
    div()
        .key_context("RustyClearPrograms")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .gap(Spacing::S12.px())
        .on_action(
            cx.listener(|this, _: &CloseDetails, window: &mut Window, cx| {
                this.dispatch(
                    Command::CloseStandard(this.standard.generation()),
                    window,
                    cx,
                );
                cx.stop_propagation();
            }),
        )
        .child(page_title(
            "Штатное удаление · проверка образа",
            "Только чтение выбранной регистрации текущего пользователя и одного EXE. Запуска нет.",
            palette,
        ))
        .child(actions)
        .child(
            div()
                .id("standard-uninstall-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(body),
        )
}
