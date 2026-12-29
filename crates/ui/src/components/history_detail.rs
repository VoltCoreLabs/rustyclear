//! Read-only operation details: actual persisted journal records, never replay.
//! Only copying a displayed native error code is delegated to the owning screen.

use gpui::{
    App, Div, ElementId, FocusHandle, InteractiveElement, KeyBinding, ParentElement, SharedString,
    Stateful, StatefulInteractiveElement, Styled, Window, actions, div,
};
use std::rc::Rc;

use super::{
    ButtonState, ButtonVariant, HistoryTone, button,
    history::{notice, tone_roles},
};
use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

pub const HISTORY_DETAIL_PAGE_LIMIT: usize = 100;
const COPY_KEY_CONTEXT: &str = "RustyClearHistoryCodeCopy";
actions!(rustyclear_history_copy, [CopyHistoryCode]);

pub(super) fn bind_history_copy_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("enter", CopyHistoryCode, Some(COPY_KEY_CONTEXT)),
        KeyBinding::new("space", CopyHistoryCode, Some(COPY_KEY_CONTEXT)),
    ]);
}

/// The owner resolves only a displayed current detail's typed numeric native
/// error by this location. This is not a generic clipboard value or command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HistoryErrorLocation {
    Operation,
    Step(u32),
    Audit(i64),
}

#[derive(Clone)]
pub struct HistoryCopyControl {
    pub key: HistoryErrorLocation,
    pub focus: FocusHandle,
}

#[derive(Clone)]
pub struct HistoryFailureData {
    pub kind: SharedString,
    pub stage: SharedString,
    pub code: Option<SharedString>,
    pub copy: Option<HistoryCopyControl>,
}

#[derive(Clone)]
pub struct HistoryOutcomeData {
    pub when: SharedString,
    pub result: SharedString,
    pub change: SharedString,
    pub reason: Option<SharedString>,
    pub failure: Option<HistoryFailureData>,
    pub tone: HistoryTone,
}

#[derive(Clone)]
pub struct HistoryStepData {
    pub number: SharedString,
    pub action: SharedString,
    pub attempt: SharedString,
    pub intent_at: SharedString,
    pub outcome: Option<HistoryOutcomeData>,
    pub requires_reconciliation: bool,
}

#[derive(Clone)]
pub struct HistoryTransitionData {
    pub previous: SharedString,
    pub next: SharedString,
}

#[derive(Clone)]
pub struct HistoryAuditData {
    pub sequence: SharedString,
    pub when: SharedString,
    pub event: SharedString,
    pub detail: SharedString,
    /// Absent for legacy phase transitions without recorded old/new values.
    pub transition: Option<HistoryTransitionData>,
    pub failure: Option<HistoryFailureData>,
    pub tone: HistoryTone,
}

#[derive(Clone)]
pub struct HistoryDetailData {
    pub application: SharedString,
    pub application_provenance: SharedString,
    pub operation_id: SharedString,
    pub plan_id: SharedString,
    pub revision: SharedString,
    pub mode: SharedString,
    pub scope: SharedString,
    pub created: SharedString,
    pub updated: SharedString,
    pub status: SharedString,
    pub result: SharedString,
    pub tone: HistoryTone,
    pub operation_failure: Option<HistoryFailureData>,
    pub planned_steps: u32,
    pub recorded_steps: u32,
    pub audit_events: u32,
    pub legacy_phase_events: u32,
    pub unresolved_steps: u32,
    pub steps: Vec<HistoryStepData>,
    pub audit: Vec<HistoryAuditData>,
    pub steps_has_more: bool,
    pub audit_has_more: bool,
}

#[derive(Clone, Copy)]
pub enum HistoryDetailState<'a> {
    Loading,
    Ready(&'a HistoryDetailData),
    Error(&'a str),
}

/// No mutation, replay, delete or operation execution controls. Navigation and
/// actual pagination are owned by the screen, as is verified error-code copy.
pub fn history_detail_panel(
    state: HistoryDetailState<'_>,
    palette: Palette,
    on_copy: impl Fn(HistoryErrorLocation, &mut Window, &mut App) + 'static,
) -> Div {
    let panel = section("Сведения об операции", palette);
    match state {
        HistoryDetailState::Loading => panel.child(notice(
            "Читаем сведения операции",
            "Получаем сохранённые записи журнала.",
            HistoryTone::Info,
            palette,
        )),
        HistoryDetailState::Error(detail) => panel.child(notice(
            "Не удалось прочитать сведения операции",
            detail.to_owned(),
            HistoryTone::Danger,
            palette,
        )),
        HistoryDetailState::Ready(data) => {
            panel.child(detail_body(data, palette, Rc::new(on_copy)))
        }
    }
}

fn detail_body(
    data: &HistoryDetailData,
    palette: Palette,
    on_copy: Rc<impl Fn(HistoryErrorLocation, &mut Window, &mut App) + 'static>,
) -> Div {
    let mut body = div()
        .flex()
        .flex_col()
        .gap(Spacing::S16.px())
        .child(
            TextStyle::PageTitle.apply(div().whitespace_normal().child(data.application.clone())),
        )
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(data.application_provenance.clone()),
            ),
        )
        .child(status_notice(
            &data.status,
            &data.result,
            data.tone,
            palette,
        ))
        .child(
            section("Запись и план", palette)
                .child(fact("ID операции", data.operation_id.clone(), palette))
                .child(fact("ID плана", data.plan_id.clone(), palette))
                .child(fact("Ревизия плана", data.revision.clone(), palette))
                .child(fact("Режим", data.mode.clone(), palette))
                .child(fact("Область", data.scope.clone(), palette))
                .child(fact("Создано", data.created.clone(), palette))
                .child(fact("Последнее изменение", data.updated.clone(), palette)),
        )
        .child(
            section("Сохранённые сведения", palette)
                .child(fact(
                    "Запланировано шагов",
                    data.planned_steps.to_string(),
                    palette,
                ))
                .child(fact(
                    "Записано шагов",
                    data.recorded_steps.to_string(),
                    palette,
                ))
                .child(fact(
                    "Событий журнала",
                    data.audit_events.to_string(),
                    palette,
                ))
                .child(fact(
                    "Шагов требуют сверки",
                    data.unresolved_steps.to_string(),
                    palette,
                )),
        );

    if data.unresolved_steps > 0 {
        body = body.child(notice(
            "Требуется сверка состояния",
            "Неподтверждённые или незавершённые шаги не означают, что действие можно повторить. Журнал доступен только для чтения.",
            HistoryTone::Warning,
            palette,
        ));
    }
    if data.legacy_phase_events > 0 {
        body = body.child(notice(
            "Старые сведения о переходах неполны",
            format!("Записей переходов без сохранённых исходной и конечной фаз: {}. Недостающие фазы не восстанавливаются догадками.", data.legacy_phase_events),
            HistoryTone::Warning,
            palette,
        ));
    }

    let operation = section("Ошибка уровня операции", palette);
    body.child(if let Some(failure) = &data.operation_failure {
        operation.child(failure_box(failure, palette, on_copy.clone()))
    } else {
        operation.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary))
            .child("Отдельная ошибка уровня операции не записана. Ошибки шагов отображаются отдельно.")))
    })
    .child(steps_section(data, palette, on_copy.clone()))
    .child(audit_section(data, palette, on_copy))
}

fn steps_section(
    data: &HistoryDetailData,
    palette: Palette,
    on_copy: Rc<impl Fn(HistoryErrorLocation, &mut Window, &mut App) + 'static>,
) -> Div {
    let shown = data.steps.len().min(HISTORY_DETAIL_PAGE_LIMIT);
    let block = section("Записанные шаги", palette).child(page_caption(
        shown,
        data.recorded_steps,
        data.steps_has_more || data.steps.len() > shown,
        palette,
    ));
    if shown == 0 {
        return block.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(if data.recorded_steps == 0 {
                        "Намерения и исходы шагов не записаны."
                    } else {
                        "На этой странице нет записей шагов."
                    }),
            ),
        );
    }
    block.children(data.steps.iter().take(shown).map(|step| {
        let mut row = record_card(palette)
            .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!("Шаг {} · {}",step.number,step.action))))
            .child(fact("Попытка",step.attempt.clone(),palette))
            .child(fact("Намерение записано",step.intent_at.clone(),palette));
        if let Some(outcome) = &step.outcome {
            row = row.child(status_notice(&outcome.result,&outcome.change,outcome.tone,palette))
                .child(fact("Исход записан", outcome.when.clone(), palette));
            if let Some(reason) = &outcome.reason {
                row = row.child(fact("Причина", reason.clone(), palette));
            }
            if let Some(failure) = &outcome.failure {
                row = row.child(failure_box(failure,palette,on_copy.clone()));
            }
        } else {
            row = row.child(notice(
                "Исход не записан",
                "Из записи намерения нельзя определить, было ли действие выполнено. Требуется сверка.",
                HistoryTone::Warning,
                palette,
            ));
        }
        if step.requires_reconciliation && step.outcome.is_some() {
            row = row.child(notice(
                "Требуется сверка",
                "Сохранённый исход не подтверждает окончательное состояние. Автоматический повтор недоступен.",
                HistoryTone::Warning,
                palette,
            ));
        }
        row
    }))
}

fn audit_section(
    data: &HistoryDetailData,
    palette: Palette,
    on_copy: Rc<impl Fn(HistoryErrorLocation, &mut Window, &mut App) + 'static>,
) -> Div {
    let shown = data.audit.len().min(HISTORY_DETAIL_PAGE_LIMIT);
    let block = section("Хронология записанных событий", palette).child(page_caption(
        shown,
        data.audit_events,
        data.audit_has_more || data.audit.len() > shown,
        palette,
    ));
    if shown == 0 {
        return block.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(if data.audit_events == 0 {
                        "События журнала не записаны."
                    } else {
                        "На этой странице нет событий журнала."
                    }),
            ),
        );
    }
    // Preserve the actual durable order supplied by storage; do not infer
    // transitions or re-sort by displayed timestamps.
    block.children(data.audit.iter().take(shown).map(|event| {
        let mut row = record_card(palette)
            .child(fact("Номер записи", event.sequence.clone(), palette))
            .child(fact("Время записи", event.when.clone(), palette))
            .child(status_notice(
                &event.event,
                &event.detail,
                event.tone,
                palette,
            ));
        if let Some(transition) = &event.transition {
            row = row
                .child(fact("Исходная фаза", transition.previous.clone(), palette))
                .child(fact("Следующая фаза", transition.next.clone(), palette));
        }
        if let Some(failure) = &event.failure {
            row = row.child(failure_box(failure, palette, on_copy.clone()));
        }
        row
    }))
}

fn page_caption(shown: usize, total: u32, more: bool, palette: Palette) -> Div {
    TextStyle::Caption.apply(
        div()
            .whitespace_normal()
            .text_color(palette.color(C::TextSecondary))
            .child(format!(
                "На странице: {shown}. Записано всего: {total}.{}",
                if more {
                    " Есть ещё сохранённые записи."
                } else {
                    ""
                }
            )),
    )
}

fn failure_box(
    failure: &HistoryFailureData,
    palette: Palette,
    on_copy: Rc<impl Fn(HistoryErrorLocation, &mut Window, &mut App) + 'static>,
) -> Div {
    let mut row = div()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .p(Spacing::S8.px())
        .rounded(Radius::Control.px())
        .bg(palette.color(C::DangerSoft))
        .child(
            TextStyle::BodyEmphasis.apply(
                div()
                    .flex()
                    .items_start()
                    .gap(Spacing::S8.px())
                    .child(icon(
                        IconName::Warning,
                        IconSize::Small,
                        palette.color(C::Danger),
                    ))
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .whitespace_normal()
                            .child("Сохранённые сведения об ошибке"),
                    ),
            ),
        )
        .child(fact("Тип ошибки", failure.kind.clone(), palette))
        .child(fact("Стадия", failure.stage.clone(), palette));
    if let Some(code) = &failure.code {
        row = row.child(fact("Нативный код", code.clone(), palette));
        if let Some(control) = &failure.copy {
            row = row.child(
                div()
                    .flex()
                    .items_center()
                    .child(copy_button(control, palette, on_copy)),
            );
        }
    } else {
        row = row.child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child("Нативный код не записан."),
            ),
        );
    }
    row
}

fn copy_button(
    control: &HistoryCopyControl,
    palette: Palette,
    handler: Rc<impl Fn(HistoryErrorLocation, &mut Window, &mut App) + 'static>,
) -> Stateful<Div> {
    let key = control.key;
    let id = match key {
        HistoryErrorLocation::Operation => ElementId::Name("history-copy-operation".into()),
        HistoryErrorLocation::Step(index) => {
            ElementId::NamedInteger("history-copy-step".into(), u64::from(index))
        }
        HistoryErrorLocation::Audit(sequence) => {
            ElementId::NamedInteger("history-copy-audit".into(), sequence as u64)
        }
    };
    let keyboard = handler.clone();
    let click_focus = control.focus.clone();
    let key_focus = control.focus.clone();
    button(
        id,
        "Копировать код",
        ButtonVariant::Secondary,
        ButtonState::Enabled,
        palette,
    )
    .track_focus(&control.focus)
    .tab_stop(true)
    .key_context(COPY_KEY_CONTEXT)
    .on_click(move |_, window, cx| {
        cx.stop_propagation();
        window.focus(&click_focus);
        handler(key, window, cx);
    })
    .on_action(move |_: &CopyHistoryCode, window, cx| {
        if key_focus.is_focused(window) {
            cx.stop_propagation();
            keyboard(key, window, cx);
        }
    })
}

fn section(label: &'static str, palette: Palette) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .border_1()
        .border_color(palette.color(C::Border))
        .bg(palette.color(C::Surface))
        .child(TextStyle::SectionTitle.apply(div().whitespace_normal().child(label)))
}

fn record_card(palette: Palette) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Control.px())
        .border_1()
        .border_color(palette.color(C::Border))
}

fn fact(label: &'static str, value: impl Into<SharedString>, palette: Palette) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(label),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(value.into())))
}

fn status_notice(
    label: &SharedString,
    detail: &SharedString,
    tone: HistoryTone,
    palette: Palette,
) -> Div {
    let (symbol, color, background) = tone_roles(tone);
    div()
        .flex()
        .items_start()
        .gap(Spacing::S8.px())
        .p(Spacing::S8.px())
        .rounded(Radius::Control.px())
        .bg(palette.color(background))
        .child(icon(symbol, IconSize::Small, palette.color(color)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(
                    TextStyle::BodyEmphasis.apply(
                        div()
                            .whitespace_normal()
                            .text_color(palette.color(color))
                            .child(label.clone()),
                    ),
                )
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail.clone()))),
        )
}
