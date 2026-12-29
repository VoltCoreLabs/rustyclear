//! Stable button chrome. Action availability is supplied by the owning view.

use gpui::{
    Div, ElementId, InteractiveElement, ParentElement, SharedString, Stateful,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::theme::{ColorRole, Palette, Radius, Spacing, TextStyle, geometry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonState {
    Enabled,
    Disabled,
    Loading,
}

impl ButtonState {
    pub const fn accepts_input(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ButtonSize {
    Small = 32,
    #[default]
    Medium = 36,
    Large = 40,
}

/// Default 36px button. The caller registers input actions only while enabled.
pub fn button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    state: ButtonState,
    palette: Palette,
) -> Stateful<Div> {
    button_sized(id, label, variant, ButtonSize::Medium, state, palette)
}

/// Shared button style; keep the label unchanged while loading to preserve its width.
/// A disabled or loading action must not get a click handler or a keyboard binding.
pub fn button_sized(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    size: ButtonSize,
    state: ButtonState,
    palette: Palette,
) -> Stateful<Div> {
    use ColorRole as C;

    const BUTTON_GROUP: &str = "rustyclear-button";
    let enabled = state.accepts_input();
    let (fill, text_role, hover, pressed, border) = match variant {
        ButtonVariant::Primary => (
            Some(C::Accent),
            C::OnAccent,
            C::AccentHover,
            C::AccentPressed,
            None,
        ),
        ButtonVariant::Secondary => (
            Some(C::Surface),
            C::Text,
            C::SurfaceHover,
            C::SurfacePressed,
            // BorderStrong is below 3:1 against Surface in both spec palettes.
            // TextMuted is an existing neutral token that meets boundary contrast
            // against the idle, hover and pressed surfaces without changing HEX.
            Some(if enabled {
                C::TextMuted
            } else {
                C::BorderStrong
            }),
        ),
        ButtonVariant::Ghost => (None, C::Text, C::SurfaceHover, C::SurfacePressed, None),
        ButtonVariant::Danger => (
            Some(C::DangerButton),
            C::OnDanger,
            C::DangerSoft,
            C::DangerSoft,
            None,
        ),
    };
    let clear = palette.color(C::Window).opacity(0.);
    let fill = if enabled {
        fill.map_or(clear, |role| palette.color(role))
    } else {
        palette.color(C::SurfaceSubtle)
    };
    let text = palette.color(if enabled { text_role } else { C::TextDisabled });
    let border = border.map_or(clear, |role| palette.color(role));

    // The fill belongs to the inner surface only. A fixed outer ring and
    // transparent gap keep Focus visible even when Focus and Accent coincide.
    // The entire outer element remains the hit area, independent of style.
    let content = div()
        .id("button-fill")
        .h_full()
        .flex_grow()
        .flex()
        .items_center()
        .justify_center()
        .gap(Spacing::S8.px())
        .px(Spacing::S12.px())
        .rounded(Radius::Small.px())
        .border_1()
        .border_color(border)
        .bg(fill)
        .text_color(text)
        .child(label.into());
    let content = if enabled {
        let interactive_text = palette.color(if variant == ButtonVariant::Danger {
            C::Danger
        } else {
            text_role
        });
        let hover = palette.color(hover);
        let pressed = palette.color(pressed);
        content
            .group_hover(BUTTON_GROUP, move |style| {
                style.bg(hover).text_color(interactive_text)
            })
            .group_active(BUTTON_GROUP, move |style| {
                style.bg(pressed).text_color(interactive_text)
            })
    } else {
        content
    };

    let control = TextStyle::Button.apply(
        div()
            .id(id)
            .group(BUTTON_GROUP)
            .h(px(size as u8 as f32))
            .flex()
            .rounded(Radius::Control.px())
            .border_color(clear)
            .border(px(geometry::FOCUS_RING))
            .p(px(geometry::BORDER))
            .child(content),
    );
    if state == ButtonState::Disabled {
        return control;
    }
    // Loading can retain focus while actions are unavailable.
    let focus = palette.color(C::Focus);
    let control = control.focus(move |style| style.border_color(focus));
    if enabled {
        control.cursor_pointer()
    } else {
        control
    }
}
