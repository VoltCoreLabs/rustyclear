//! Shared native sidebar chrome. Routing and persisted preferences belong to the owning screen.

use gpui::{
    App, AppContext, Div, ElementId, Font, FontWeight, IntoElement, Pixels, SharedString, Stateful,
    Transformation, Window, div, prelude::*, px, radians,
};

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SidebarPreference {
    #[default]
    Auto,
    Wide,
    Compact,
}

impl SidebarPreference {
    /// Auto suggests the rail at narrow widths. A deliberate override remains
    /// effective even on a narrow window; it is not a disabled preference.
    pub fn compact(self, viewport_width: Pixels) -> bool {
        match self {
            Self::Auto => viewport_width < px(geometry::COMPACT_SIDEBAR_THRESHOLD),
            Self::Wide => false,
            Self::Compact => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidebarGroup {
    Applications,
    System,
    Tools,
}

impl SidebarGroup {
    pub const ALL: [Self; 3] = [Self::Applications, Self::System, Self::Tools];

    pub const fn index(self) -> usize {
        match self {
            Self::Applications => 0,
            Self::System => 1,
            Self::Tools => 2,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Applications => "Приложения",
            Self::System => "Система",
            Self::Tools => "Инструменты",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidebarRowState {
    Available,
    Selected,
    Unavailable,
}

/// Chrome only. The owner attaches actions and focus exclusively to real
/// available routes. Disabled future routes have a clear explanation.
pub fn sidebar_row(
    id: impl Into<ElementId>,
    label: &'static str,
    symbol: IconName,
    compact: bool,
    state: SidebarRowState,
    palette: Palette,
    font: Font,
) -> Stateful<Div> {
    let selected = state == SidebarRowState::Selected;
    let enabled = state != SidebarRowState::Unavailable;
    let color = palette.color(match state {
        SidebarRowState::Available => C::Text,
        SidebarRowState::Selected => C::AccentText,
        SidebarRowState::Unavailable => C::TextSecondary,
    });
    let focus = palette.color(C::Focus);
    let clear = palette.color(C::Window).opacity(0.);
    let hover = palette.color(if selected {
        C::AccentSoft
    } else {
        C::SurfaceHover
    });
    let pressed = palette.color(if selected {
        C::AccentSoft
    } else {
        C::SurfacePressed
    });
    let text = if !enabled {
        format!("{label} · раздел пока недоступен")
    } else if selected {
        format!("{label} · текущий раздел")
    } else {
        label.to_owned()
    };

    let row = TextStyle::Button.apply(
        div()
            .id(id)
            .relative()
            .w_full()
            .h(px(geometry::SIDEBAR_ROW_HEIGHT))
            .flex()
            .items_center()
            .gap(px(10.))
            .rounded(Radius::Control.px())
            .border_2()
            .border_color(clear)
            .text_color(color)
            .when(selected, |row| {
                row.bg(palette.color(C::AccentSoft))
                    // A distinct marker, not color alone, identifies selection.
                    .child(
                        div()
                            .absolute()
                            .top(Spacing::S8.px())
                            .left(px(1.))
                            .h(Spacing::S16.px())
                            .w(px(2.))
                            .bg(palette.color(C::Accent)),
                    )
            })
            .when(compact, |row| row.justify_center())
            .when(!compact, |row| row.px(Spacing::S8.px()))
            .child(icon(symbol, IconSize::Toolbar, color))
            .when(!compact, |row| {
                row.child(div().flex_1().min_w_0().truncate().child(label))
                    .when(!enabled, |row| row.child(div().flex_none().child("—")))
            })
            .tooltip(sidebar_tooltip(text.into(), palette, font)),
    );
    if enabled {
        row.cursor_pointer()
            .focus(move |style| style.border_color(focus))
            .hover(move |style| style.bg(hover))
            .active(move |style| style.bg(pressed))
    } else {
        row
    }
}

/// A real collapse/expand affordance; the screen supplies its toggle action.
/// A collapsed group may still contain the visibly retained active route.
pub fn sidebar_group_header(
    group: SidebarGroup,
    expanded: bool,
    contains_active: bool,
    palette: Palette,
    font: Font,
) -> Stateful<Div> {
    let clear = palette.color(C::Window).opacity(0.);
    let focus = palette.color(C::Focus);
    let hover = palette.color(C::SurfaceHover);
    let pressed = palette.color(C::SurfacePressed);
    let color = palette.color(if contains_active {
        C::AccentText
    } else {
        C::TextSecondary
    });
    let chevron = icon(IconName::ChevronDown, IconSize::Small, color);
    let chevron = if expanded {
        chevron
    } else {
        chevron.with_transformation(Transformation::rotate(radians(
            -std::f32::consts::FRAC_PI_2,
        )))
    };
    let explanation = format!(
        "{} группу «{}»{}",
        if expanded {
            "Свернуть"
        } else {
            "Развернуть"
        },
        group.label(),
        if contains_active {
            ". Текущий раздел остаётся видимым."
        } else {
            "."
        }
    );
    TextStyle::Caption
        .apply(
            div()
                .id(("sidebar-group", group.index()))
                .w_full()
                .h(px(geometry::SIDEBAR_ROW_HEIGHT))
                .flex()
                .items_center()
                .gap(Spacing::S8.px())
                .px(Spacing::S8.px())
                .rounded(Radius::Control.px())
                .border_2()
                .border_color(clear)
                .text_color(color)
                .cursor_pointer()
                .focus(move |style| style.border_color(focus))
                .hover(move |style| style.bg(hover))
                .active(move |style| style.bg(pressed))
                .child(div().flex_1().min_w_0().truncate().child(group.label()))
                .child(chevron)
                .tooltip(sidebar_tooltip(explanation.into(), palette, font)),
        )
        .font_weight(FontWeight::MEDIUM)
}

/// The owner changes the effective mode to an explicit Wide or Compact
/// preference. At narrow widths this remains a genuine, available action.
pub fn sidebar_toggle(compact: bool, narrow: bool, palette: Palette, font: Font) -> Stateful<Div> {
    let label = if compact && narrow {
        "Развернуть меню в узком окне"
    } else if compact {
        "Развернуть меню"
    } else {
        "Свернуть меню"
    };
    sidebar_row(
        "sidebar-mode-toggle",
        label,
        IconName::Sidebar,
        compact,
        SidebarRowState::Available,
        palette,
        font,
    )
}

fn sidebar_tooltip(
    label: SharedString,
    palette: Palette,
    font: Font,
) -> impl Fn(&mut Window, &mut App) -> gpui::AnyView + 'static {
    move |_, cx| {
        cx.new(|_| SidebarTooltip {
            label: label.clone(),
            palette,
            font: font.clone(),
        })
        .into()
    }
}

struct SidebarTooltip {
    label: SharedString,
    palette: Palette,
    font: Font,
}

impl Render for SidebarTooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        TextStyle::Caption.apply(
            div()
                .max_w(px(320.))
                .font(self.font.clone())
                .px(Spacing::S12.px())
                .py(Spacing::S8.px())
                .rounded(Radius::Control.px())
                .border_1()
                .border_color(self.palette.color(C::Border))
                .bg(self.palette.color(C::Surface))
                .text_color(self.palette.color(C::Text))
                .whitespace_normal()
                .child(self.label.clone()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sidebar_preference_is_responsive_only_in_auto() {
        assert!(SidebarPreference::Auto.compact(px(1119.)));
        assert!(!SidebarPreference::Auto.compact(px(1120.)));
        assert!(!SidebarPreference::Wide.compact(px(960.)));
        assert!(SidebarPreference::Compact.compact(px(1920.)));
        assert_eq!(SidebarGroup::ALL.map(SidebarGroup::index), [0, 1, 2]);
    }
}
