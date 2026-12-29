use std::ops::Range;

use gpui::{Bounds, Context, EntityInputHandler, Pixels, Point, UTF16Selection, Window, point};

use super::{MAX_QUERY_BYTES, SearchInput};

pub(super) fn floor_boundary(text: &str, index: usize) -> usize {
    let mut index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn from_utf16(text: &str, target: usize, ceil: bool) -> usize {
    let mut units = 0;
    for (byte, ch) in text.char_indices() {
        if units >= target {
            return byte;
        }
        let next = units + ch.len_utf16();
        if target < next {
            return if ceil { byte + ch.len_utf8() } else { byte };
        }
        units = next;
    }
    text.len()
}

fn to_utf16(text: &str, byte: usize) -> usize {
    text[..floor_boundary(text, byte)].encode_utf16().count()
}

fn utf8_range(text: &str, range: Range<usize>) -> Range<usize> {
    let start = range.start.min(range.end);
    let end = range.start.max(range.end);
    let start_byte = from_utf16(text, start, false);
    let end_byte = if start == end {
        start_byte
    } else {
        from_utf16(text, end, true)
    };
    start_byte..end_byte
}

fn utf16_range(text: &str, range: Range<usize>) -> Range<usize> {
    to_utf16(text, range.start)..to_utf16(text, range.end)
}

fn bounded_insert(text: &str, capacity: usize) -> (String, bool) {
    let mut output = String::with_capacity(capacity.min(text.len()));
    for (offset, ch) in text.char_indices() {
        // Bound processed input even when all characters are discarded.
        if offset + ch.len_utf8() > MAX_QUERY_BYTES * 4 {
            return (output, true);
        }
        let ch = match ch {
            '\r' | '\n' | '\t' => ' ',
            control if control.is_control() => continue,
            normal => normal,
        };
        if output.len() + ch.len_utf8() > capacity {
            return (output, true);
        }
        output.push(ch);
    }
    (output, false)
}

impl SearchInput {
    fn replace(&mut self, requested: Option<Range<usize>>, new_text: &str) -> Range<usize> {
        self.edit_changed();
        let range = requested
            .map(|range| utf8_range(&self.content, range))
            .or_else(|| self.marked.clone())
            .unwrap_or_else(|| self.selected());
        let remaining = self.content.len() - (range.end - range.start);
        let (insert, limited) = bounded_insert(new_text, MAX_QUERY_BYTES - remaining);
        let mut content = self.content.to_string();
        content.replace_range(range.clone(), &insert);
        self.content = content.into();
        self.limited = limited;
        let end = range.start + insert.len();
        self.anchor = end;
        self.caret = end;
        self.last_line = None;
        range.start..end
    }
}

impl EntityInputHandler for SearchInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let range = utf8_range(&self.content, range_utf16);
        *actual_range = Some(utf16_range(&self.content, range.clone()));
        Some(self.content[range].to_owned())
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: utf16_range(&self.content, self.selected()),
            reversed: self.caret < self.anchor,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked
            .clone()
            .map(|range| utf16_range(&self.content, range))
    }

    fn unmark_text(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        self.edit_changed();
        self.marked = None;
        self.publish(cx);
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.replace(range_utf16, new_text);
        self.marked = None;
        self.publish(cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        selected_utf16: Option<Range<usize>>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let inserted = self.replace(range_utf16, new_text);
        if let Some(selection) = selected_utf16 {
            // IME selection offsets are relative to the newly inserted text.
            let relative = utf8_range(&self.content[inserted.clone()], selection);
            self.anchor = inserted.start + relative.start;
            self.caret = inserted.start + relative.end;
        }
        self.marked = (!inserted.is_empty()).then_some(inserted);
        self.publish(cx);
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let line = self.last_line.as_ref()?;
        let range = utf8_range(&self.content, range_utf16);
        let origin = bounds.left() - self.scroll_x;
        let a = (origin + line.x_for_index(range.start)).clamp(bounds.left(), bounds.right());
        let b = (origin + line.x_for_index(range.end)).clamp(bounds.left(), bounds.right());
        Some(Bounds::from_corners(
            point(a.min(b), bounds.top()),
            point(a.max(b), bounds.bottom()),
        ))
    }

    fn character_index_for_point(
        &mut self,
        position: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        let bounds = self.last_bounds?;
        if !bounds.contains(&position) {
            return None;
        }
        if self.content.is_empty() {
            return Some(0);
        }
        let line = self.last_line.as_ref()?;
        let byte = line.closest_index_for_x(position.x - bounds.left() + self.scroll_x);
        Some(to_utf16(&self.content, byte))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_offsets_and_single_line_bounds_preserve_unicode() {
        let input = "А🦀Б";
        assert_eq!(utf8_range(input, 1..3), 2..6);
        assert_eq!(utf8_range(input, 2..2), 2..2);
        assert_eq!(utf8_range(input, 99..100), input.len()..input.len());
        assert_eq!(utf16_range(input, 2..6), 1..3);
        assert_eq!(bounded_insert("а\nб🦀", 5), ("а б".to_owned(), true));
        assert_eq!(bounded_insert("a\0\tb", 3), ("a b".to_owned(), false));
        let controls = "\0".repeat(MAX_QUERY_BYTES * 5);
        assert_eq!(bounded_insert(&controls, 5), (String::new(), true));
    }
}
