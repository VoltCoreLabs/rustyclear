use gpui::{
    App, Bounds, ContentMask, Element, ElementId, ElementInputHandler, Entity, GlobalElementId,
    IntoElement, LayoutId, Pixels, Point, ShapedLine, Style, TextRun, UnderlineStyle, Window, fill,
    point, px, relative, size,
};

use super::SearchInput;
use crate::theme::ColorRole as C;

/// Paints one native shaped line and supplies Windows' actual input handler.
/// No web surface or key-to-ASCII emulation is involved.
pub(super) struct SearchTextElement {
    pub input: Entity<SearchInput>,
}

pub(super) struct Prepared {
    line: ShapedLine,
    scroll: Pixels,
    origin: Point<Pixels>,
}

impl IntoElement for SearchTextElement {
    type Element = Self;

    fn into_element(self) -> Self {
        self
    }
}

impl Element for SearchTextElement {
    type RequestLayoutState = ();
    type PrepaintState = Prepared;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, ()) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) -> Prepared {
        let input = self.input.read(cx);
        let style = window.text_style();
        let palette = input.palette;
        let text = if input.content.is_empty() {
            "Имя, издатель или путь".into()
        } else {
            input.content.clone()
        };
        let run = TextRun {
            len: text.len(),
            font: style.font(),
            color: palette.color(if input.content.is_empty() {
                C::TextSecondary
            } else {
                C::Text
            }),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(mark) = &input.marked {
            vec![
                TextRun {
                    len: mark.start,
                    ..run.clone()
                },
                TextRun {
                    len: mark.end - mark.start,
                    underline: Some(UnderlineStyle {
                        color: Some(palette.color(C::Accent)),
                        thickness: px(1.),
                        wavy: false,
                    }),
                    ..run.clone()
                },
                TextRun {
                    len: text.len() - mark.end,
                    ..run
                },
            ]
            .into_iter()
            .filter(|run| run.len > 0)
            .collect()
        } else {
            vec![run]
        };
        let line = window.text_system().shape_line(
            text,
            style.font_size.to_pixels(window.rem_size()),
            &runs,
            None,
        );
        let caret = line.x_for_index(input.caret);
        let visible = (bounds.size.width - px(2.)).max(px(0.));
        let maximum = (line.width - visible).max(px(0.));
        let mut scroll = input.scroll_x.clamp(px(0.), maximum);
        if caret < scroll {
            scroll = caret;
        }
        if caret > scroll + visible {
            scroll = caret - visible;
        }
        scroll = scroll.clamp(px(0.), maximum);
        if input.content.is_empty() {
            scroll = px(0.);
        }
        let origin = point(bounds.left() - scroll, bounds.top());
        Prepared {
            line,
            scroll,
            origin,
        }
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        prepared: &mut Prepared,
        window: &mut Window,
        cx: &mut App,
    ) {
        let input = self.input.read(cx);
        let focus = input.focus.clone();
        let palette = input.palette;
        let selected = input.selected();
        let caret = input.caret;
        window.handle_input(
            &focus,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );

        window.with_content_mask(Some(ContentMask { bounds }), |window| {
            if !selected.is_empty() {
                let x1 = prepared.origin.x + prepared.line.x_for_index(selected.start);
                let x2 = prepared.origin.x + prepared.line.x_for_index(selected.end);
                window.paint_quad(fill(
                    Bounds::from_corners(
                        point(x1.min(x2), bounds.top()),
                        point(x1.max(x2), bounds.bottom()),
                    ),
                    palette.color(C::AccentSoft),
                ));
            }
            let _ = prepared
                .line
                .paint(prepared.origin, window.line_height(), window, cx);
            if focus.is_focused(window) && selected.is_empty() {
                let x = prepared.origin.x + prepared.line.x_for_index(caret);
                window.paint_quad(fill(
                    Bounds::new(point(x, bounds.top()), size(px(2.), bounds.size.height)),
                    palette.color(C::Focus),
                ));
            }
        });

        self.input.update(cx, |input, _| {
            input.last_line = Some(prepared.line.clone());
            input.last_bounds = Some(bounds);
            input.scroll_x = prepared.scroll;
        });
    }
}
