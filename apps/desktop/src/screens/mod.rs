mod overview;
mod settings;

use gpui::{Div, div, prelude::*, px};
use rustyclear_ui::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole, Palette, Radius, Spacing, TextStyle, geometry},
};

pub(super) use overview::overview;
pub(super) use settings::settings;

fn page_layout() -> Div {
    div().flex().flex_col().gap(Spacing::S20.px())
}

fn page_title(title: &'static str, detail: &'static str, palette: Palette) -> Div {
    div()
        .min_h(px(geometry::HEADER_MIN_HEIGHT))
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(TextStyle::PageTitle.apply(div().child(title)))
        .child(
            TextStyle::Body.apply(
                div()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child(detail),
            ),
        )
}

fn panel(palette: Palette) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .p(Spacing::S16.px())
        .rounded(Radius::Panel.px())
        .border_1()
        .border_color(palette.color(ColorRole::Border))
        .bg(palette.color(ColorRole::Surface))
}

fn fact(label: &'static str, value: impl Into<gpui::SharedString>, palette: Palette) -> Div {
    TextStyle::Body.apply(
        div()
            .flex()
            .items_start()
            .justify_between()
            .gap(Spacing::S12.px())
            .child(
                div()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child(label),
            )
            .child(TextStyle::BodyEmphasis.apply(div().child(value.into()))),
    )
}

fn banner(
    title: &'static str,
    detail: impl Into<gpui::SharedString>,
    symbol: IconName,
    accent: ColorRole,
    background: ColorRole,
    palette: Palette,
) -> Div {
    div()
        .flex()
        .items_start()
        .gap(Spacing::S12.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(background))
        .child(icon(symbol, IconSize::Toolbar, palette.color(accent)))
        .child(
            div()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().child(title)))
                .child(TextStyle::Body.apply(div().child(detail.into()))),
        )
}
