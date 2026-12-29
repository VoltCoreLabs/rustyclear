//! Native single-line Unicode query input for the program catalog.

mod editor;
mod element;

use std::ops::Range;

use gpui::{
    App, ClipboardItem, Context, CursorStyle, EntityInputHandler, EventEmitter, FocusHandle,
    Focusable, KeyBinding, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, Pixels,
    Point, Render, ShapedLine, SharedString, Subscription, Window, actions, div, prelude::*, px,
};
use unicode_segmentation::UnicodeSegmentation;

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

use element::SearchTextElement;

pub const MAX_QUERY_BYTES: usize = 4096;
const KEY_CONTEXT: &str = "RustyClearSearch";

actions!(
    rustyclear_search,
    [
        MoveLeft,
        MoveRight,
        SelectLeft,
        SelectRight,
        Home,
        End,
        SelectHome,
        SelectEnd,
        Backspace,
        Delete,
        SelectAll,
        Copy,
        Cut,
        Paste,
        Clear
    ]
);

pub fn bind_search_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("left", MoveLeft, Some(KEY_CONTEXT)),
        KeyBinding::new("right", MoveRight, Some(KEY_CONTEXT)),
        KeyBinding::new("shift-left", SelectLeft, Some(KEY_CONTEXT)),
        KeyBinding::new("shift-right", SelectRight, Some(KEY_CONTEXT)),
        KeyBinding::new("home", Home, Some(KEY_CONTEXT)),
        KeyBinding::new("end", End, Some(KEY_CONTEXT)),
        KeyBinding::new("shift-home", SelectHome, Some(KEY_CONTEXT)),
        KeyBinding::new("shift-end", SelectEnd, Some(KEY_CONTEXT)),
        KeyBinding::new("backspace", Backspace, Some(KEY_CONTEXT)),
        KeyBinding::new("delete", Delete, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-a", SelectAll, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-c", Copy, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-x", Cut, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-v", Paste, Some(KEY_CONTEXT)),
        KeyBinding::new("escape", Clear, Some(KEY_CONTEXT)),
    ]);
}

#[derive(Clone)]
pub struct SearchChanged {
    pub query: SharedString,
}

/// Redacted native paste failure: no clipboard payload, path or native details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchPasteError;

pub type SearchPasteReader = fn() -> Result<Option<String>, SearchPasteError>;

pub struct SearchInput {
    focus: FocusHandle,
    palette: Palette,
    content: SharedString,
    emitted: SharedString,
    anchor: usize,
    caret: usize,
    marked: Option<Range<usize>>,
    selecting: bool,
    limited: bool,
    clipboard_writes_enabled: bool,
    paste_reader: Option<SearchPasteReader>,
    paste_pending: bool,
    paste_notice: Option<&'static str>,
    paste_watches: Option<(Subscription, Subscription)>,
    revision: u64,
    scroll_x: Pixels,
    last_line: Option<ShapedLine>,
    last_bounds: Option<gpui::Bounds<Pixels>>,
}

impl EventEmitter<SearchChanged> for SearchInput {}

impl SearchInput {
    pub fn new(palette: Palette, cx: &mut Context<Self>) -> Self {
        Self {
            focus: cx.focus_handle().tab_stop(true),
            palette,
            content: "".into(),
            emitted: "".into(),
            anchor: 0,
            caret: 0,
            marked: None,
            selecting: false,
            limited: false,
            clipboard_writes_enabled: true,
            paste_reader: None,
            paste_pending: false,
            paste_notice: None,
            paste_watches: None,
            revision: 0,
            scroll_x: px(0.),
            last_line: None,
            last_bounds: None,
        }
    }

    pub fn value(&self) -> &str {
        &self.content
    }

    pub fn set_palette(&mut self, palette: Palette, cx: &mut Context<Self>) {
        if self.palette != palette {
            self.palette = palette;
            cx.notify();
        }
    }

    /// Injects the platform's text-only, bounded reader. It is not invoked
    /// until a focused explicit paste. Never falls back to generic clipboard APIs.
    pub fn set_paste_reader(&mut self, reader: SearchPasteReader, cx: &mut Context<Self>) {
        self.paste_reader = Some(reader);
        cx.notify();
    }

    /// Allow the owning environment to deny external clipboard writes entirely.
    /// Synthetic native fixtures turn this off before any input is handled.
    pub fn set_clipboard_writes_enabled(&mut self, enabled: bool, cx: &mut Context<Self>) {
        self.clipboard_writes_enabled = enabled;
        cx.notify();
    }

    fn edit_changed(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.paste_notice = None;
    }

    // Retain observers for this mounted input. A loss and subsequent regain of
    // focus must invalidate a pending paste, even if the text did not change.
    fn watch_paste_focus(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.paste_watches.is_some() {
            return;
        }
        let blur = cx.on_focus_out(&self.focus, window, |this, _, _, cx| {
            this.invalidate_pending_paste(cx);
        });
        let activation = cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() {
                this.invalidate_pending_paste(cx);
            }
        });
        self.paste_watches = Some((blur, activation));
    }

    fn invalidate_pending_paste(&mut self, cx: &mut Context<Self>) {
        if self.paste_pending {
            self.edit_changed();
            cx.notify();
        }
    }

    pub fn clear(&mut self, cx: &mut Context<Self>) {
        self.edit_changed();
        self.content = "".into();
        self.anchor = 0;
        self.caret = 0;
        self.marked = None;
        self.selecting = false;
        self.limited = false;
        self.scroll_x = px(0.);
        self.last_line = None;
        self.last_bounds = None;
        self.publish(cx);
    }

    fn selected(&self) -> Range<usize> {
        self.anchor.min(self.caret)..self.anchor.max(self.caret)
    }

    fn publish(&mut self, cx: &mut Context<Self>) {
        if self.marked.is_none() && self.content != self.emitted {
            self.emitted = self.content.clone();
            cx.emit(SearchChanged {
                query: self.emitted.clone(),
            });
        }
        cx.notify();
    }

    fn move_caret(&mut self, target: usize, extend: bool, cx: &mut Context<Self>) {
        self.edit_changed();
        self.caret = editor::floor_boundary(&self.content, target);
        if !extend {
            self.anchor = self.caret;
        }
        cx.notify();
    }

    fn previous(&self) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(index, _)| (index < self.caret).then_some(index))
            .unwrap_or(0)
    }

    fn next(&self) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(index, _)| (index > self.caret).then_some(index))
            .unwrap_or(self.content.len())
    }

    fn move_left(&mut self, _: &MoveLeft, _: &mut Window, cx: &mut Context<Self>) {
        let selection = self.selected();
        let target = if selection.is_empty() {
            self.previous()
        } else {
            selection.start
        };
        self.move_caret(target, false, cx);
    }

    fn move_right(&mut self, _: &MoveRight, _: &mut Window, cx: &mut Context<Self>) {
        let selection = self.selected();
        let target = if selection.is_empty() {
            self.next()
        } else {
            selection.end
        };
        self.move_caret(target, false, cx);
    }

    fn select_left(&mut self, _: &SelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.move_caret(self.previous(), true, cx);
    }

    fn select_right(&mut self, _: &SelectRight, _: &mut Window, cx: &mut Context<Self>) {
        self.move_caret(self.next(), true, cx);
    }

    fn home(&mut self, _: &Home, _: &mut Window, cx: &mut Context<Self>) {
        self.move_caret(0, false, cx);
    }

    fn end(&mut self, _: &End, _: &mut Window, cx: &mut Context<Self>) {
        self.move_caret(self.content.len(), false, cx);
    }

    fn select_home(&mut self, _: &SelectHome, _: &mut Window, cx: &mut Context<Self>) {
        self.move_caret(0, true, cx);
    }

    fn select_end(&mut self, _: &SelectEnd, _: &mut Window, cx: &mut Context<Self>) {
        self.move_caret(self.content.len(), true, cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected().is_empty() {
            self.anchor = self.previous();
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected().is_empty() {
            self.anchor = self.next();
        }
        self.replace_text_in_range(None, "", window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.anchor = 0;
        self.move_caret(self.content.len(), true, cx);
    }

    fn copy(&mut self, _: &Copy, window: &mut Window, cx: &mut Context<Self>) {
        if !self.focus.is_focused(window) {
            return;
        }
        if !self.clipboard_writes_enabled {
            cx.stop_propagation();
            return;
        }
        let selection = self.selected();
        if !selection.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[selection].to_owned(),
            ));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.focus.is_focused(window) {
            return;
        }
        if !self.clipboard_writes_enabled {
            cx.stop_propagation();
            return;
        }
        let selection = self.selected();
        if !selection.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[selection].to_owned(),
            ));
            self.replace_text_in_range(None, "", window, cx);
        }
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if !window.is_window_active()
            || !self.focus.is_focused(window)
            || self.paste_pending
            || self.paste_watches.is_none()
        {
            return;
        }
        if self.marked.is_some() {
            self.paste_notice = Some("Завершите ввод перед вставкой");
            cx.notify();
            return;
        }
        let Some(reader) = self.paste_reader else {
            self.paste_notice = Some("Вставка недоступна");
            cx.notify();
            return;
        };
        // Delayed rendering may block in the native API. Keep that read off
        // the UI thread, never enqueue another until this request completes.
        self.paste_notice = None;
        self.paste_pending = true;
        let revision = self.revision;
        let worker = cx.background_executor().spawn(async move { reader() });
        cx.spawn_in(window, async move |view, cx| {
            let result = worker.await;
            let _ = view.update_in(cx, |this, window, cx| {
                this.paste_pending = false;
                if this.revision != revision
                    || !window.is_window_active()
                    || !this.focus.is_focused(window)
                {
                    cx.notify();
                    return;
                }
                match result {
                    Ok(Some(text)) => this.replace_text_in_range(None, &text, window, cx),
                    Ok(None) => this.paste_notice = Some("В буфере обмена нет текста"),
                    Err(_) => this.paste_notice = Some("Не удалось вставить текст"),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn mouse_index(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        match (&self.last_line, self.last_bounds) {
            (Some(line), Some(bounds)) => {
                let x = position.x - bounds.left() + self.scroll_x;
                let index = line.closest_index_for_x(x);
                editor::floor_boundary(&self.content, index)
            }
            _ => self.caret,
        }
    }

    fn mouse_down(&mut self, event: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus);
        self.selecting = true;
        self.move_caret(self.mouse_index(event.position), event.modifiers.shift, cx);
    }

    fn mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.selecting {
            self.move_caret(self.mouse_index(event.position), true, cx);
        }
    }

    fn mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) {
        self.selecting = false;
    }

    fn clear_action(&mut self, _: &Clear, _: &mut Window, cx: &mut Context<Self>) {
        self.clear(cx);
        cx.stop_propagation();
    }
}

impl Focusable for SearchInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for SearchInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.watch_paste_focus(window, cx);
        let palette = self.palette;
        let focus = palette.color(C::Focus);
        let hover = palette.color(C::SurfaceHover);
        let text = palette.color(C::Text);
        let has_value = !self.content.is_empty();
        TextStyle::Body.apply(
            div()
                .id("program-search")
                .h(px(36.))
                .w_full()
                .flex()
                .items_center()
                .gap(Spacing::S8.px())
                .px(Spacing::S8.px())
                .rounded(Radius::Control.px())
                .border_2()
                .border_color(palette.color(C::TextMuted))
                .bg(palette.color(C::Surface))
                .text_color(text)
                .track_focus(&self.focus)
                .tab_stop(true)
                .key_context(KEY_CONTEXT)
                .focus(move |style| style.border_color(focus))
                .on_action(cx.listener(Self::move_left))
                .on_action(cx.listener(Self::move_right))
                .on_action(cx.listener(Self::select_left))
                .on_action(cx.listener(Self::select_right))
                .on_action(cx.listener(Self::home))
                .on_action(cx.listener(Self::end))
                .on_action(cx.listener(Self::select_home))
                .on_action(cx.listener(Self::select_end))
                .on_action(cx.listener(Self::backspace))
                .on_action(cx.listener(Self::delete))
                .on_action(cx.listener(Self::select_all))
                .on_action(cx.listener(Self::copy))
                .on_action(cx.listener(Self::cut))
                .on_action(cx.listener(Self::paste))
                .on_action(cx.listener(Self::clear_action))
                .child(icon(
                    IconName::Search,
                    IconSize::Small,
                    palette.color(C::TextSecondary),
                ))
                .child(
                    TextStyle::Caption.apply(
                        div()
                            .flex_none()
                            .text_color(palette.color(C::TextSecondary))
                            .child("Поиск"),
                    ),
                )
                .child(
                    div()
                        .id("query-editor")
                        .flex_1()
                        .min_w_0()
                        .h_full()
                        .flex()
                        .items_center()
                        .cursor(CursorStyle::IBeam)
                        .on_mouse_down(MouseButton::Left, cx.listener(Self::mouse_down))
                        .on_mouse_move(cx.listener(Self::mouse_move))
                        .on_mouse_up(MouseButton::Left, cx.listener(Self::mouse_up))
                        .on_mouse_up_out(MouseButton::Left, cx.listener(Self::mouse_up))
                        .child(SearchTextElement { input: cx.entity() }),
                )
                .when(self.paste_pending, |field| {
                    field.child(
                        TextStyle::Caption.apply(
                            div()
                                .flex_none()
                                .text_color(palette.color(C::TextSecondary))
                                .child("Вставка…"),
                        ),
                    )
                })
                .when_some(self.paste_notice, |field, notice| {
                    field.child(
                        div()
                            .id("paste-notice")
                            .flex_none()
                            .flex()
                            .items_center()
                            .gap(Spacing::S4.px())
                            .tooltip(super::programs::tooltip_builder(notice.into(), palette))
                            .child(icon(
                                IconName::Warning,
                                IconSize::Small,
                                palette.color(C::Warning),
                            ))
                            .child(
                                TextStyle::Caption.apply(
                                    div()
                                        .text_color(palette.color(C::Warning))
                                        .child("Нет вставки"),
                                ),
                            ),
                    )
                })
                .when(self.limited, |field| {
                    field.child(
                        div()
                            .id("query-limit")
                            .flex_none()
                            .tooltip(super::programs::tooltip_builder(
                                "Достигнут предел длины поискового запроса".into(),
                                palette,
                            ))
                            .child(icon(
                                IconName::Warning,
                                IconSize::Small,
                                palette.color(C::Warning),
                            )),
                    )
                })
                .child(
                    div()
                        .id("clear-query")
                        .size(px(28.))
                        .flex_none()
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(Radius::Small.px())
                        .when(has_value, |button| {
                            button
                                .cursor_pointer()
                                .hover(move |style| style.bg(hover))
                                .tooltip(super::programs::tooltip_builder(
                                    "Очистить поиск (Esc)".into(),
                                    palette,
                                ))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    cx.stop_propagation();
                                    window.focus(&this.focus);
                                    this.clear(cx);
                                }))
                                .child(icon(
                                    IconName::Close,
                                    IconSize::Small,
                                    palette.color(C::TextSecondary),
                                ))
                        }),
                ),
        )
    }
}
