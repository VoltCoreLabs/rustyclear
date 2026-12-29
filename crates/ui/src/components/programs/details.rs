use gpui::{App, Div, FocusHandle, SharedString, Window, div, prelude::*, px};

use super::{
    ProgramIcon, ProgramInspectorResizeEvent, icons::program_icon, resize::inspector_grip,
};
use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};

#[derive(Clone, Debug)]
pub struct ProgramDetailField {
    pub label: SharedString,
    pub value: SharedString,
}

/// Real metadata only, in presentation form; missing or unverified values
/// have an explicit human-readable label from the owning catalog screen.
#[derive(Clone)]
pub struct ProgramDetailsData {
    pub name: SharedString,
    pub icon: ProgramIcon,
    pub publisher: Option<SharedString>,
    pub fields: Vec<ProgramDetailField>,
    pub protection_note: Option<SharedString>,
    pub availability_note: SharedString,
}

pub const DEFAULT_INSPECTOR_WIDTH: f32 = geometry::INSPECTOR_WIDTH;

pub fn clamp_inspector_width(width: f32) -> f32 {
    if width.is_finite() {
        width
            .round()
            .clamp(geometry::INSPECTOR_MIN_WIDTH, geometry::INSPECTOR_MAX_WIDTH)
    } else {
        DEFAULT_INSPECTOR_WIDTH
    }
}

pub fn program_details(
    data: &ProgramDetailsData,
    palette: Palette,
    width: f32,
    close_focus: &FocusHandle,
    on_close: impl Fn(&mut Window, &mut App) + 'static,
    on_resize: impl Fn(ProgramInspectorResizeEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let clear = palette.color(C::Window).opacity(0.);
    let focus = palette.color(C::Focus);
    let hover = palette.color(C::SurfaceHover);
    let body = div()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .p(Spacing::S16.px())
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(Spacing::S8.px())
                .child(TextStyle::SectionTitle.apply(div().child("Сведения")))
                .child(
                    div()
                        .id("close-program-details")
                        .size(px(32.))
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(Radius::Control.px())
                        .border_2()
                        .border_color(clear)
                        .track_focus(close_focus)
                        .tab_stop(true)
                        .cursor_pointer()
                        .focus(move |style| style.border_color(focus))
                        .hover(move |style| style.bg(hover))
                        .tooltip(super::table::tooltip_builder(
                            "Закрыть сведения".into(),
                            palette,
                        ))
                        .on_click(move |_, window, cx| on_close(window, cx))
                        .child(icon(
                            IconName::Close,
                            IconSize::Toolbar,
                            palette.color(C::Text),
                        )),
                ),
        )
        .child(
            div()
                .id("program-detail-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(Spacing::S16.px())
                .child(
                    div()
                        .flex()
                        .items_start()
                        .gap(Spacing::S12.px())
                        .child(program_icon(&data.icon, 48., palette))
                        .child(
                            div()
                                .min_w_0()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .gap(Spacing::S4.px())
                                .child(
                                    TextStyle::PanelTitle
                                        .apply(div().whitespace_normal().child(data.name.clone())),
                                )
                                .when_some(data.publisher.clone(), |content, publisher| {
                                    content.child(
                                        TextStyle::Body.apply(
                                            div()
                                                .whitespace_normal()
                                                .text_color(palette.color(C::TextSecondary))
                                                .child(publisher),
                                        ),
                                    )
                                }),
                        ),
                )
                .when_some(data.protection_note.clone(), |content, note| {
                    content.child(
                        div()
                            .flex()
                            .items_start()
                            .gap(Spacing::S8.px())
                            .rounded(Radius::Small.px())
                            .p(Spacing::S8.px())
                            .bg(palette.color(C::WarningSoft))
                            .text_color(palette.color(C::Warning))
                            .child(icon(
                                IconName::Warning,
                                IconSize::Small,
                                palette.color(C::Warning),
                            ))
                            .child(
                                TextStyle::Body.apply(
                                    div().min_w_0().flex_1().whitespace_normal().child(note),
                                ),
                            ),
                    )
                })
                .children(data.fields.iter().map(|field| {
                    div()
                        .flex()
                        .flex_col()
                        .gap(Spacing::S4.px())
                        .child(
                            TextStyle::Caption.apply(
                                div()
                                    .text_color(palette.color(C::TextSecondary))
                                    .whitespace_normal()
                                    .child(field.label.clone()),
                            ),
                        )
                        .child(
                            TextStyle::Body
                                .apply(div().whitespace_normal().child(field.value.clone())),
                        )
                })),
        )
        .child(
            div()
                .flex()
                .items_start()
                .gap(Spacing::S8.px())
                .p(Spacing::S8.px())
                .rounded(Radius::Control.px())
                .bg(palette.color(C::InfoSoft))
                .child(icon(
                    IconName::Info,
                    IconSize::Small,
                    palette.color(C::Info),
                ))
                .child(
                    TextStyle::Caption.apply(
                        div()
                            .min_w_0()
                            .flex_1()
                            .whitespace_normal()
                            .text_color(palette.color(C::Info))
                            .child(data.availability_note.clone()),
                    ),
                ),
        );

    div()
        .w(px(clamp_inspector_width(width)))
        .max_w_full()
        .h_full()
        .min_h_0()
        .flex_shrink_0()
        .flex()
        .border_1()
        .border_color(palette.color(C::Border))
        .rounded(Radius::Panel.px())
        .bg(palette.color(C::Surface))
        .child(inspector_grip(palette, on_resize))
        .child(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inspector_width_keeps_design_bounds() {
        assert_eq!(clamp_inspector_width(0.), 300.);
        assert_eq!(clamp_inspector_width(999.), 480.);
        assert_eq!(clamp_inspector_width(f32::NAN), DEFAULT_INSPECTOR_WIDTH);
        assert_eq!(clamp_inspector_width(372.4), 372.);
    }
}
