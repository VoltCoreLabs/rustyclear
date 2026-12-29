//! Native GPUI pointer-captured divider; data ownership stays in the screen.

use std::rc::Rc;

use gpui::{
    App, AppContext, CursorStyle, Div, MouseButton, Render, Stateful, Window, div, prelude::*, px,
};

use super::{
    ProgramColumn, ProgramInspectorResizeEvent, ProgramResizeEvent, RESIZE_KEY_CONTEXT,
    ResizeCancel, ResizeLeft, ResizeMax, ResizeReset, ResizeRight,
};
use crate::theme::{ColorRole as C, Palette, Radius, geometry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Column(ProgramColumn),
    Inspector,
}

#[derive(Clone, Copy)]
enum GripEvent {
    Begin(f32),
    Move(f32),
    Finish(f32),
    Cancel,
    Step(i16),
    Reset,
    Maximize,
}

#[derive(Clone, Copy)]
struct DividerDrag {
    target: Target,
}

struct DragPreview {
    palette: Palette,
}

impl Render for DragPreview {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .w(px(2.))
            .h(px(geometry::TABLE_HEADER_HEIGHT))
            .bg(self.palette.color(C::Focus))
    }
}

pub(super) fn column_grip(
    column: ProgramColumn,
    palette: Palette,
    handler: Rc<impl Fn(ProgramResizeEvent, &mut Window, &mut App) + 'static>,
) -> Stateful<Div> {
    resize_grip(Target::Column(column), palette, move |event, window, cx| {
        let event = match event {
            GripEvent::Begin(x) => ProgramResizeEvent::Begin { column, x },
            GripEvent::Move(x) => ProgramResizeEvent::Move { column, x },
            GripEvent::Finish(x) => ProgramResizeEvent::Finish { column, x },
            GripEvent::Cancel => ProgramResizeEvent::Cancel { column },
            GripEvent::Step(delta) => ProgramResizeEvent::Step { column, delta },
            GripEvent::Reset => ProgramResizeEvent::Reset { column },
            GripEvent::Maximize => ProgramResizeEvent::Maximize { column },
        };
        handler(event, window, cx);
    })
}

pub(super) fn inspector_grip(
    palette: Palette,
    handler: impl Fn(ProgramInspectorResizeEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    resize_grip(Target::Inspector, palette, move |event, window, cx| {
        let event = match event {
            GripEvent::Begin(x) => ProgramInspectorResizeEvent::Begin { x },
            GripEvent::Move(x) => ProgramInspectorResizeEvent::Move { x },
            GripEvent::Finish(x) => ProgramInspectorResizeEvent::Finish { x },
            GripEvent::Cancel => ProgramInspectorResizeEvent::Cancel,
            // The inspector grip is on its left edge.
            GripEvent::Step(delta) => ProgramInspectorResizeEvent::Step { delta: -delta },
            GripEvent::Reset => ProgramInspectorResizeEvent::Reset,
            GripEvent::Maximize => ProgramInspectorResizeEvent::Maximize,
        };
        handler(event, window, cx);
    })
}

fn resize_grip(
    target: Target,
    palette: Palette,
    handler: impl Fn(GripEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let handler = Rc::new(handler);
    let begun = handler.clone();
    let drag_started = handler.clone();
    let drag_moved = handler.clone();
    let finished = handler.clone();
    let finished_out = handler.clone();
    let left = handler.clone();
    let right = handler.clone();
    let reset = handler.clone();
    let max = handler.clone();
    let cancel = handler;
    let clear = palette.color(C::Window).opacity(0.);
    let focus = palette.color(C::Focus);
    let hover = palette.color(C::SurfaceHover);
    let tooltip = match target {
        Target::Column(column) => format!(
            "Ширина: {}. Перетащите границу или нажмите ←/→, Home/End.",
            column.label()
        ),
        Target::Inspector => {
            "Ширина панели сведений. Перетащите границу или нажмите ←/→, Home/End.".to_owned()
        }
    };

    div()
        .id("resize-divider")
        .w(px(12.))
        .h_full()
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .rounded(Radius::Small.px())
        .border_2()
        .border_color(clear)
        .cursor(CursorStyle::ResizeColumn)
        .focusable()
        .tab_stop(true)
        .key_context(RESIZE_KEY_CONTEXT)
        .focus(move |style| style.border_color(focus))
        .hover(move |style| style.bg(hover))
        .tooltip(super::tooltip_builder(tooltip.into(), palette))
        .child(div().w(px(1.)).h(px(18.)).bg(palette.color(C::TextMuted)))
        .on_mouse_down(MouseButton::Left, move |event, window, cx| {
            begun(GripEvent::Begin(f32::from(event.position.x)), window, cx);
        })
        .on_drag(DividerDrag { target }, move |_, _, window, cx| {
            // GPUI calls this only after the real pointer drag threshold.
            drag_started(
                GripEvent::Move(f32::from(window.mouse_position().x)),
                window,
                cx,
            );
            cx.new(|_| DragPreview { palette })
        })
        .on_drag_move::<DividerDrag>(move |event, window, cx| {
            // All grips listen to this type; never resize a different column.
            if event.drag(cx).target == target {
                if event.event.pressed_button == Some(MouseButton::Left)
                    && window.is_window_active()
                {
                    drag_moved(
                        GripEvent::Move(f32::from(event.event.position.x)),
                        window,
                        cx,
                    );
                } else {
                    drag_moved(GripEvent::Cancel, window, cx);
                }
            }
        })
        .on_mouse_up(MouseButton::Left, move |event, window, cx| {
            finished(GripEvent::Finish(f32::from(event.position.x)), window, cx);
        })
        .on_mouse_up_out(MouseButton::Left, move |event, window, cx| {
            finished_out(GripEvent::Finish(f32::from(event.position.x)), window, cx);
        })
        .on_action(move |_: &ResizeLeft, window, cx| {
            cx.stop_propagation();
            left(GripEvent::Step(-16), window, cx);
        })
        .on_action(move |_: &ResizeRight, window, cx| {
            cx.stop_propagation();
            right(GripEvent::Step(16), window, cx);
        })
        .on_action(move |_: &ResizeReset, window, cx| {
            cx.stop_propagation();
            reset(GripEvent::Reset, window, cx);
        })
        .on_action(move |_: &ResizeMax, window, cx| {
            cx.stop_propagation();
            max(GripEvent::Maximize, window, cx);
        })
        .on_action(move |_: &ResizeCancel, window, cx| {
            cx.stop_propagation();
            cancel(GripEvent::Cancel, window, cx);
        })
}
