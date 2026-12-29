//! Typed context menu. The screen owns anchor position, dismissal and focus restore.

use super::{ActivateMenu, MENU_KEY_CONTEXT};
use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};
use gpui::{App, Div, FocusHandle, SharedString, Window, div, prelude::*, px};
use std::rc::Rc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramMenuAction {
    Details,
    CopyPath,
    OpenFolder,
    Review,
}

#[derive(Clone)]
pub struct ProgramMenuItem {
    pub action: ProgramMenuAction,
    pub label: SharedString,
    pub enabled: bool,
    pub disabled_reason: Option<SharedString>,
    pub focus: Option<FocusHandle>,
}

pub fn program_context_menu(
    items: &[ProgramMenuItem],
    palette: Palette,
    on_action: impl Fn(ProgramMenuAction, &mut Window, &mut App) + 'static,
) -> Div {
    let handler = Rc::new(on_action);
    let clear = palette.color(C::Window).opacity(0.);
    let focus = palette.color(C::Focus);
    let hover = palette.color(C::SurfaceHover);
    div()
        .min_w(px(180.))
        .max_w(px(320.))
        .flex()
        .flex_col()
        .p(Spacing::S4.px())
        .border_1()
        .rounded(Radius::Panel.px())
        .border_color(palette.color(C::TextMuted))
        .bg(palette.color(C::Surface))
        .children(items.iter().map(|item| {
            let action = item.action;
            let symbol = match action {
                ProgramMenuAction::Details => IconName::Info,
                ProgramMenuAction::CopyPath => IconName::ContextMenu,
                ProgramMenuAction::OpenFolder => IconName::Portable,
                ProgramMenuAction::Review => IconName::Protected,
            };
            let color = palette.color(if item.enabled {
                C::Text
            } else {
                C::TextDisabled
            });
            let row = TextStyle::Table.apply(
                div()
                    .id(("menu-action", action as usize))
                    .min_h(px(32.))
                    .flex()
                    .items_center()
                    .gap(Spacing::S8.px())
                    .px(Spacing::S8.px())
                    .rounded(Radius::Small.px())
                    .border_2()
                    .border_color(clear)
                    .text_color(color)
                    .child(icon(symbol, IconSize::Small, color))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(div().whitespace_normal().child(item.label.clone()))
                            .when_some(item.disabled_reason.clone(), |row, reason| {
                                row.child(
                                    TextStyle::Caption.apply(
                                        div()
                                            .whitespace_normal()
                                            .text_color(palette.color(C::TextSecondary))
                                            .child(reason),
                                    ),
                                )
                            }),
                    ),
            );
            if !item.enabled {
                return row;
            }
            let click = handler.clone();
            let keyboard = handler.clone();
            let row = row
                .key_context(MENU_KEY_CONTEXT)
                .cursor_pointer()
                .focus(move |style| style.border_color(focus))
                .hover(move |style| style.bg(hover))
                .on_click(move |_, window, cx| {
                    cx.stop_propagation();
                    click(action, window, cx);
                })
                .on_action(move |_: &ActivateMenu, window, cx| {
                    cx.stop_propagation();
                    keyboard(action, window, cx);
                });
            if let Some(handle) = &item.focus {
                row.track_focus(handle).tab_stop(true)
            } else {
                row.focusable().tab_stop(true)
            }
        }))
}
