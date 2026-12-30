//! Actual bounded manual session browsing, explicit capture/abandon/compare
//! actions. No native reads here; capture routes into ordinary sealed F05.
use super::{action, projection};
use crate::{
    app::{Command, Desktop},
    views::control,
};
use gpui::{Context, Div, SharedString, div, prelude::*};
use rustyclear_storage::{ManualSnapshotPurpose, ManualSnapshotSession, ManualSnapshotState};
use rustyclear_ui::{
    components::{ButtonState, ButtonVariant, button, manual_snapshot as u},
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
fn utc(value: rustyclear_domain::TimestampMs) -> SharedString {
    format!("{} UTC", super::super::history::utc_label(value.get())).into()
}
fn data(session: &ManualSnapshotSession) -> u::ManualSnapshotSessionData {
    u::ManualSnapshotSessionData {
        state: match session.state {
            ManualSnapshotState::Active => u::ManualSnapshotState::Active,
            ManualSnapshotState::Finished => u::ManualSnapshotState::Finished,
            ManualSnapshotState::Abandoned => u::ManualSnapshotState::Abandoned,
        },
        revision: session.revision,
        started_at: utc(session.started_at),
        terminal_at: session.terminal_at.map(utc),
        before: projection::header(&session.before),
        after: session.after.as_ref().map(projection::header),
    }
}
pub(super) fn screen(
    desktop: &Desktop,
    palette: Palette,
    cx: &Context<Desktop>,
    screen: Div,
) -> Div {
    let state = &desktop.snapshots;
    let generation = state.generation();
    let enabled = !state.busy();
    let ui = (palette, cx);
    let mut actions = div().flex().flex_wrap().gap(Spacing::S4.px()).child(action(
        "manual-back",
        "Назад",
        ButtonVariant::Secondary,
        enabled,
        &desktop.snapshot_back_focus,
        Command::ManualSessionsBack(generation),
        ui,
    ));
    if state.abandon_review.is_none() {
        actions = actions
            .child(action(
                "manual-refresh",
                "Перечитать сессии",
                ButtonVariant::Secondary,
                enabled,
                &desktop.snapshot_refresh_focus,
                Command::SnapshotRefresh(generation),
                ui,
            ))
            .child(action(
                "manual-begin",
                "Создать снимок «До»",
                ButtonVariant::Primary,
                enabled
                    && desktop.manual_capture_available()
                    && state.can_capture(generation, ManualSnapshotPurpose::Begin),
                &desktop.manual_begin_focus,
                Command::ManualCaptureOpen(generation, ManualSnapshotPurpose::Begin),
                ui,
            ));
        if let Some(sessions) = &state.sessions {
            actions = actions
                .child(action(
                    "manual-prev",
                    "Предыдущая сессия",
                    ButtonVariant::Secondary,
                    enabled && state.manual_index > 0,
                    &desktop.snapshot_prev_focus,
                    Command::ManualSessionsStep(generation, false),
                    ui,
                ))
                .child(action(
                    "manual-next",
                    "Следующая сессия",
                    ButtonVariant::Secondary,
                    enabled && state.manual_index + 1 < sessions.entries.len(),
                    &desktop.snapshot_next_focus,
                    Command::ManualSessionsStep(generation, true),
                    ui,
                ));
        }
    }
    if state.busy() && !state.cancel_requested() {
        actions = actions.child(action(
            "manual-cancel",
            "Отменить запрос",
            ButtonVariant::Secondary,
            true,
            &desktop.snapshot_compare_focus,
            Command::SnapshotCancel(generation),
            ui,
        ));
    }
    let mut body = div().flex().flex_col().gap(Spacing::S8.px());
    if let Some(sessions) = &state.sessions {
        body = body.child(u::manual_snapshot_sessions_panel(
            sessions.entries.len(),
            palette,
        ));
    } else {
        body =
            body.child(TextStyle::Caption.apply(
                div().whitespace_normal().child(
                    "Сохранённые сессии ещё не подтверждены. Перечитайте локальную историю.",
                ),
            ));
    }
    if let Some(session) = state.manual_session() {
        let target = session.target();
        if state.abandon_review == Some(target) && session.state == ManualSnapshotState::Active {
            actions = actions.child(action(
                "manual-abandon-confirm",
                "Подтвердить отказ от ожидания",
                ButtonVariant::Primary,
                enabled && state.abandon_receipt.is_none(),
                &desktop.manual_abandon_focus,
                Command::ManualAbandon(generation, target),
                ui,
            ));
            body = body.child(u::manual_snapshot_abandon_consent_panel(
                &data(session),
                palette,
            ));
        } else if state.abandon_review.is_none() {
            if session.state == ManualSnapshotState::Active {
                actions = actions
                    .child(action(
                        "manual-finish",
                        "Создать снимок «После»",
                        ButtonVariant::Primary,
                        enabled
                            && desktop.manual_capture_available()
                            && state.can_capture(generation, ManualSnapshotPurpose::Finish(target)),
                        &desktop.manual_finish_focus,
                        Command::ManualCaptureOpen(
                            generation,
                            ManualSnapshotPurpose::Finish(target),
                        ),
                        ui,
                    ))
                    .child(action(
                        "manual-abandon",
                        "Отказаться от ожидания «После»",
                        ButtonVariant::Secondary,
                        enabled && state.abandon_receipt.is_none(),
                        &desktop.manual_abandon_focus,
                        Command::ManualAbandonReview(generation, target),
                        ui,
                    ));
            } else if session.state == ManualSnapshotState::Finished && session.after.is_some() {
                actions = actions.child(action(
                    "manual-pair",
                    "Выбрать фактическую пару A/B",
                    ButtonVariant::Primary,
                    enabled,
                    &desktop.manual_pair_focus,
                    Command::ManualChoosePair(generation, target),
                    ui,
                ));
            }
            body = body
                .child(TextStyle::Caption.apply(div().child(format!(
                    "Сессия {} из {}",
                    state.manual_index + 1,
                    state.sessions.as_ref().map_or(0, |list| list.entries.len())
                ))))
                .child(u::manual_snapshot_session_panel(&data(session), palette));
        }
    }
    screen.child(actions).child(
        div()
            .id("manual-snapshot-sessions-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(body),
    )
}
pub(crate) fn manual_status(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let mut panel = div()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .p(Spacing::S8.px())
        .border_t_1()
        .border_color(palette.color(ColorRole::Border))
        .bg(palette.color(ColorRole::Surface));
    if desktop.manual_capture.writing() {
        panel=panel.child(TextStyle::Caption.apply(div().whitespace_normal().child("Сохраняем ручной снимок и предусмотренную связь локально. После передачи результат может быть записан даже при выходе; ожидаем фактическое подтверждение.")));
    }
    if desktop.snapshots.abandoning() {
        panel = panel.child(TextStyle::Caption.apply(div().whitespace_normal().child(
            "Ожидаем фактический ответ изменения локальной сессии. Сохранённые графы не удаляются.",
        )));
    }
    if let Some((generation, result)) = desktop.manual_capture.receipt {
        panel = panel
            .child(TextStyle::Body.apply(div().whitespace_normal().child(result.label())))
            .child(control(
                button(
                    "manual-capture-ack",
                    "Понятно",
                    ButtonVariant::Secondary,
                    ButtonState::Enabled,
                    palette,
                ),
                &desktop.manual_ack_focus,
                Command::ManualCaptureAck(generation),
                cx,
            ));
    }
    if let Some((generation, result)) = desktop.snapshots.abandon_receipt {
        panel = panel
            .child(TextStyle::Body.apply(div().whitespace_normal().child(result)))
            .child(control(
                button(
                    "manual-abandon-ack",
                    "Понятно",
                    ButtonVariant::Secondary,
                    ButtonState::Enabled,
                    palette,
                ),
                &desktop.manual_abandon_ack_focus,
                Command::ManualAbandonAck(generation),
                cx,
            ));
    }
    panel
}
