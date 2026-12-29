//! Local inert rule catalog and explicit immutable revision workflow.
mod projection;
use super::{history::utc_label, page_title, panel};
use crate::{
    app::{CloseDetails, Command, Desktop, ListNext, ListOpen, ListPrevious},
    local_rules::{Requirement, RulePage, RuleSession},
    views::control,
};
use gpui::{Context, Div, FocusHandle, SharedString, Stateful, Window, div, prelude::*};
pub(super) use projection::evaluation_panel;
use rustyclear_domain::RuleEffect;
use rustyclear_ui::{
    components::{
        ButtonState, ButtonVariant, button,
        local_rules::{
            local_rule_history_panel, local_rule_review_panel, local_rule_row, local_rules_table,
        },
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};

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

pub(crate) fn rules_screen(
    desktop: &Desktop,
    _window: &Window,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let Some(session) = desktop.rules.active.as_ref() else {
        return div();
    };
    let generation = desktop.rules.generation();
    let enabled = !desktop.rules.busy();
    let mut screen=div().key_context("RustyClearRules").flex_1().min_h_0().min_w_0().flex().flex_col().gap(Spacing::S8.px())
        .on_action(cx.listener(|this,_:&CloseDetails,window,cx|{
            let generation=this.rules.generation();
            let command=if this.rules.busy(){Command::CloseRules(generation)}else{Command::BackRules(generation)};
            this.dispatch(command,window,cx);cx.stop_propagation();
        }))
        .child(page_title("Локальные правила","Только отметки исключения или ручной проверки. Никаких действий над объектами.",palette))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).items_center()
            .child(action("rules-close",if session.origin.target().is_some(){"К объекту"}else{"К настройкам"},ButtonVariant::Secondary,true,&desktop.rules_close_focus,Command::CloseRules(generation),(palette,cx)))
            .when(!matches!(session.page,RulePage::Catalog|RulePage::Invalidated),|this|this.child(action("rules-back","Назад",ButtonVariant::Secondary,enabled,&desktop.rules_back_focus,Command::BackRules(generation),(palette,cx))))
            .when(!matches!(session.page,RulePage::Invalidated),|this|this.child(action("rules-refresh","Обновить список",ButtonVariant::Secondary,enabled,&desktop.rules_refresh_focus,Command::RefreshRules(generation),(palette,cx))))
            .when(session.origin.target().is_some() && matches!(session.page,RulePage::Catalog|RulePage::Detail),|this|this.child(action("rules-evaluation","Оценка текущего сканирования",ButtonVariant::Secondary,enabled,&desktop.rules_evaluation_focus,Command::RulesEvaluation(generation),(palette,cx)))))
        .when_some(session.origin.target(),|this,target|this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(format!("Текущий объект: {} · {} · {}",target.application,target.kind,target.location)))))
        .when_some(session.origin.target().and_then(|target| crate::local_rules::identity_label(&target.binding.target.identity)),|this,identity|this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(identity))))
        .when(desktop.rules.busy(),|this|this.child(TextStyle::Body.apply(div().whitespace_normal().child(if desktop.rules.writing(){"Подтверждённое изменение передано локальной базе. Оно может завершиться после выхода; никаких системных объектов не изменяем."}else{"Загружаем или проверяем локальную запись. Изменения ещё не подтверждены."}))))
        .when_some(session.notice.as_ref(),|this,message|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(message.clone()))))
        .when_some(session.error.as_ref(),|this,error|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error.clone()))));
    if matches!(session.page, RulePage::Catalog) {
        if let Some(target) = session.origin.target() {
            screen = screen.child(action(
                "rules-create",
                "Подготовить правило текущего объекта",
                ButtonVariant::Primary,
                enabled && !target.location.is_empty(),
                &desktop.rules_create_focus,
                Command::RulesConfigure(generation, false),
                (palette, cx),
            ));
        }
        let Some(catalog) = &session.catalog else {
            return screen.child(
                TextStyle::Caption.apply(div().child("Список локальных правил ещё не получен.")),
            );
        };
        screen = screen.child(TextStyle::Caption.apply(div().child(format!(
            "Правил: {} · поколение {}",
            catalog.rules.len(),
            catalog.generation
        ))));
        if catalog.rules.is_empty() {
            return screen
                .child(TextStyle::Body.apply(div().child("Сохранённых локальных правил нет.")));
        }
        let table = local_rules_table(
            catalog.rules.len(),
            session.scroll.clone(),
            session.horizontal.clone(),
            cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
                let Some(session) = this.rules.active.as_ref().filter(|session| {
                    matches!(session.page, RulePage::Catalog)
                        && this.rules.generation() == generation
                }) else {
                    return Vec::new();
                };
                let Some(catalog) = session.catalog.as_ref() else {
                    return Vec::new();
                };
                range
                    .filter_map(|index| {
                        let summary = catalog.rules.get(index)?;
                        let id = summary.latest.version.id;
                        let data = projection::row_data(this, summary);
                        let focused = session.focused == Some(index)
                            && this.rules_list_focus.is_focused(window);
                        let selected = session
                            .detail
                            .as_ref()
                            .is_some_and(|detail| detail.id == id);
                        let view = cx.weak_entity();
                        Some(local_rule_row(
                            &data,
                            index,
                            focused,
                            selected,
                            palette,
                            move |clicked, window, cx| {
                                if let Some(view) = view.upgrade() {
                                    view.update(cx, |this, cx| {
                                        this.dispatch(
                                            Command::RulesInspect(generation, clicked, id),
                                            window,
                                            cx,
                                        )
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
                .id("rules-list-focus")
                .flex_1()
                .min_h_0()
                .min_w_0()
                .flex()
                .flex_col()
                .border_1()
                .border_color(palette.color(ColorRole::Border))
                .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
                .track_focus(&desktop.rules_list_focus)
                .tab_stop(true)
                .key_context("RustyClearRulesList")
                .on_action(cx.listener(|this, _: &ListNext, _, cx| {
                    this.step_rules(true, cx);
                    cx.stop_propagation();
                }))
                .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
                    this.step_rules(false, cx);
                    cx.stop_propagation();
                }))
                .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
                    this.inspect_focused_rule(window, cx);
                    cx.stop_propagation();
                }))
                .child(table),
        );
    }
    let body=match &session.page {
        RulePage::Detail=>detail_panel(desktop,session,generation,enabled,palette,cx),
        RulePage::Evaluation=>evaluation_panel(&session.evaluation,desktop.evidence.active.as_ref().and_then(|e|e.result.as_ref()),palette),
        RulePage::Configure(edit)=>panel(palette)
            .child(TextStyle::SectionTitle.apply(div().child(if edit.is_some(){"Подготовка новой ревизии"}else{"Подготовка локального правила"})))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Селектор получается только из точного текущего наблюдения. Здесь меняются только тип отметки и дополнительные требования. Ни пути, ни команды не редактируются.")))
            .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children([RuleEffect::RequireReview,RuleEffect::Exclude].into_iter().zip(&desktop.rules_effect_focus).enumerate().map(|(index,(effect,focus))|action(
                ["rules-effect-review","rules-effect-exclude"][index],projection::effect_label(effect),
                if session.effect==effect{ButtonVariant::Primary}else{ButtonVariant::Secondary},enabled,focus,Command::RulesEffect(generation,effect),(palette,cx)))))
            .child(TextStyle::BodyEmphasis.apply(div().child(format!("Выбрано: {}",projection::effect_label(session.effect)))))
            .child(TextStyle::Caption.apply(div().whitespace_normal().child("Дополнительные условия только ужесточают совпадение. Отсутствие других наблюдавшихся владельцев не доказывает исключительную принадлежность.")))
            .children(Requirement::ALL.into_iter().zip(&desktop.rules_requirement_focus).enumerate().map(|(index,(requirement,focus))|action(
                ["rules-require-complete","rules-require-link","rules-require-owner"][index],
                format!("{} · {}",requirement.label(),if requirement.enabled(session.requirements){"да"}else{"нет"}),
                if requirement.enabled(session.requirements){ButtonVariant::Primary}else{ButtonVariant::Secondary},
                enabled&&(requirement!=Requirement::SingleLink||session.origin.target().is_some_and(|target|target.is_file)),
                focus,Command::RulesRequirement(generation,requirement),(palette,cx))))
            .child(action("rules-prepare","Проверить и показать черновик",ButtonVariant::Primary,enabled,&desktop.rules_prepare_focus,Command::RulesPrepareDraft(generation),(palette,cx))),
        RulePage::Draft(draft)=>div().flex().flex_col().gap(Spacing::S8.px())
            .child(TextStyle::BodyEmphasis.apply(div().child(format!("Не сохранённый черновик · поколение правил {}",draft.generation()))))
            .child(local_rule_review_panel(&projection::revision_data(desktop,draft.definition()),palette))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Сохранятся точный локальный селектор и неизменяемая ревизия. Если активировать её, правило будет давать только указанную отметку при точном совпадении. Ни файлы, ни реестр, ни область чтения не меняются.")))
            .child(div().flex().flex_wrap().gap(Spacing::S8.px())
                .child(action("rules-save-inactive","Сохранить без активации",ButtonVariant::Secondary,enabled,&desktop.rules_keep_focus,Command::RulesSaveDraft(generation,false),(palette,cx)))
                .child(action("rules-save-active","Сохранить и активировать проверенную ревизию",ButtonVariant::Primary,enabled,&desktop.rules_activate_focus,Command::RulesSaveDraft(generation,true),(palette,cx)))),
        RulePage::Activation(request)=>{
            let mut view=div().flex().flex_col().gap(Spacing::S8.px())
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!("Проверено совпадение с текущим объектом. Активной станет ревизия {}; ожидаемая текущая версия: {}.",request.rule.revision,request.expected_active.map_or_else(||"не активировано".into(),|value|value.to_string())))));
            if let Some(definition)=session.detail.as_ref().and_then(|detail|detail.revisions.iter().find(|row|row.version==request.rule)){
                view=view.child(local_rule_review_panel(&projection::revision_data(desktop,definition),palette))
                    .child(TextStyle::Caption.apply(div().whitespace_normal().child("Активация или откат указывает на уже сохранённую неизменяемую ревизию. Прежние версии и журнал остаются. Никаких системных действий.")))
                    .child(action("rules-activate-confirm","Подтвердить активацию этой ревизии",ButtonVariant::Primary,enabled,&desktop.rules_confirm_focus,Command::RulesActivate(generation),(palette,cx)));
            }
            view
        }
        RulePage::Deactivation(request)=>{
            let mut view=div().flex().flex_col().gap(Spacing::S8.px())
                .child(TextStyle::BodyEmphasis.apply(div().child(format!("Выключить активную ревизию {}",request.active))));
            if let Some(definition)=session.detail.as_ref().and_then(|detail|detail.revisions.iter().find(|row|row.version.revision==request.active)){
                view=view.child(local_rule_review_panel(&projection::revision_data(desktop,definition),palette))
                    .child(TextStyle::Body.apply(div().whitespace_normal().child("Снимается только активная отметка этого правила. Само правило, прежние ревизии и журнал сохраняются. Системные объекты не затрагиваются.")))
                    .child(action("rules-deactivate-confirm","Подтвердить выключение",ButtonVariant::Primary,enabled,&desktop.rules_confirm_focus,Command::RulesDeactivate(generation),(palette,cx)));
            }
            view
        }
        RulePage::Invalidated=>panel(palette).child(TextStyle::Body.apply(div().whitespace_normal().child("Исходное наблюдение устарело; создание, изменение и активация правил здесь недоступны. Историю и выключение можно открыть в настройках."))),
        RulePage::Catalog=>div(),
    };
    screen.child(
        div()
            .id("rules-detail-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(body),
    )
}

fn detail_panel(
    desktop: &Desktop,
    session: &RuleSession,
    generation: u64,
    enabled: bool,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let Some(detail) = session.detail.as_ref() else {
        return div().child("Сведения о правиле ещё не получены.");
    };
    let revisions = detail
        .revisions
        .iter()
        .map(|definition| projection::revision_data(desktop, definition))
        .collect::<Vec<_>>();
    let changes = detail
        .changes
        .iter()
        .map(projection::change_data)
        .collect::<Vec<_>>();
    let mut body = div()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .child(TextStyle::BodyEmphasis.apply(div().child(format!(
                    "Локальное правило · последняя ревизия {} · активная {}",
                    detail.latest_revision,
                    detail
                        .active_revision
                        .map_or_else(|| "нет".into(), |value| value.to_string())
                ))))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(
            detail.revisions.iter().filter_map(|definition| {
                let revision = definition.version.revision;
                let focus = desktop
                    .rules_revision_focus
                    .get(revision.checked_sub(1)? as usize)?;
                // Each rendered revision has a unique stable tuple ID.
                let element = button(
                    gpui::ElementId::NamedInteger("rules-revision".into(), u64::from(revision)),
                    format!("Ревизия {revision}"),
                    if session.selected_revision == Some(revision) {
                        ButtonVariant::Primary
                    } else {
                        ButtonVariant::Secondary
                    },
                    if enabled {
                        ButtonState::Enabled
                    } else {
                        ButtonState::Disabled
                    },
                    palette,
                );
                Some(if enabled {
                    control(
                        element,
                        focus,
                        Command::RulesSelectRevision(generation, revision),
                        cx,
                    )
                } else {
                    element
                })
            }),
        ))
        .when_some(session.selected_definition(), |this, definition| {
            this.child(local_rule_review_panel(
                &projection::revision_data(desktop, definition),
                palette,
            ))
        })
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(Spacing::S8.px())
                .when(session.origin.target().is_some(), |this| {
                    this.child(action(
                        "rules-revise",
                        "Проверить новую ревизию для этого объекта",
                        ButtonVariant::Secondary,
                        enabled && session.can_edit_current(),
                        &desktop.rules_revise_focus,
                        Command::RulesConfigure(generation, true),
                        (palette, cx),
                    ))
                    .child(action(
                        "rules-activate-review",
                        "Проверить активацию / откат выбранной ревизии",
                        ButtonVariant::Secondary,
                        enabled && session.selected_can_activate(),
                        &desktop.rules_activate_focus,
                        Command::RulesPrepareActivation(generation),
                        (palette, cx),
                    ))
                })
                .when(detail.active_revision.is_some(), |this| {
                    this.child(action(
                        "rules-deactivate",
                        "Выключить активную версию…",
                        ButtonVariant::Secondary,
                        enabled,
                        &desktop.rules_deactivate_focus,
                        Command::RulesReviewDeactivate(generation),
                        (palette, cx),
                    ))
                }),
        );
    if session.origin.target().is_none() {
        body=body.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("В настройках доступна история и выключение. Создание, изменение, активация и откат требуют точного текущего наблюдения выбранного объекта.")));
    }
    body.child(local_rule_history_panel(
        &revisions,
        &changes,
        detail.changes_truncated,
        detail.active_revision,
        palette,
    ))
}
