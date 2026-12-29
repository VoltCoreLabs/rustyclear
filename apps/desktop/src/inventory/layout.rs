use rustyclear_storage::{CatalogDensity, CatalogSortColumn, ProgramTablePreferences};
use rustyclear_ui::{
    components::programs::{
        ProgramColumn, ProgramColumns, ProgramInspectorResizeEvent, ProgramResizeEvent, ProgramSort,
    },
    theme::Density,
};
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Column(ProgramColumn),
    Inspector,
}
struct Drag {
    target: Target,
    start_x: f32,
    original: u16,
    moved: bool,
}
pub(crate) struct ViewLayout {
    pub density: Density,
    pub inspector_width: u16,
    pub show_columns: bool,
    drag: Option<Drag>,
}
impl Default for ViewLayout {
    fn default() -> Self {
        Self {
            density: Density::Standard,
            inspector_width: ProgramTablePreferences::default().inspector_width,
            show_columns: false,
            drag: None,
        }
    }
}
impl ViewLayout {
    pub fn preferences(&self, c: &ProgramColumns, sort: ProgramSort) -> ProgramTablePreferences {
        ProgramTablePreferences {
            widths: std::array::from_fn(|i| c.width_value(ProgramColumn::ALL[i])),
            visible: std::array::from_fn(|i| c.is_visible(ProgramColumn::ALL[i])),
            sort: stored(sort.column),
            descending: sort.descending,
            density: if self.density == Density::Compact {
                CatalogDensity::Compact
            } else {
                CatalogDensity::Comfortable
            },
            inspector_width: self.inspector_width,
        }
    }
    pub fn apply(&mut self, c: &mut ProgramColumns, p: ProgramTablePreferences) -> ProgramSort {
        self.cancel(c);
        for (i, col) in ProgramColumn::ALL.into_iter().enumerate() {
            c.resize_to(col, f32::from(p.widths[i]));
            c.set_visible(col, p.visible[i]);
        }
        self.density = if p.density == CatalogDensity::Compact {
            Density::Compact
        } else {
            Density::Standard
        };
        self.inspector_width = p.inspector_width.clamp(300, 480);
        ProgramSort {
            column: ProgramColumn::ALL[p.sort.index()],
            descending: p.descending,
        }
    }
    pub fn dragging(&self) -> bool {
        self.drag.is_some()
    }
    pub fn cancel(&mut self, c: &mut ProgramColumns) -> bool {
        let Some(d) = self.drag.take() else {
            return false;
        };
        self.set(c, d.target, f32::from(d.original));
        true
    }
    fn width(&self, c: &ProgramColumns, t: Target) -> u16 {
        match t {
            Target::Column(col) => c.width_value(col),
            Target::Inspector => self.inspector_width,
        }
    }
    fn set(&mut self, c: &mut ProgramColumns, t: Target, w: f32) -> bool {
        if !w.is_finite() {
            return false;
        }
        match t {
            Target::Column(col) => c.resize_to(col, w.round()),
            Target::Inspector => {
                let w = w.round().clamp(300., 480.) as u16;
                let changed = w != self.inspector_width;
                self.inspector_width = w;
                changed
            }
        }
    }
    fn begin(&mut self, c: &mut ProgramColumns, t: Target, x: f32) {
        self.cancel(c);
        if x.is_finite() {
            self.drag = Some(Drag {
                target: t,
                start_x: x,
                original: self.width(c, t),
                moved: false,
            })
        }
    }
    fn step_drag(&mut self, c: &mut ProgramColumns, t: Target, x: f32) {
        let Some(d) = &mut self.drag else { return };
        if d.target != t || !x.is_finite() {
            return;
        }
        let dx = if t == Target::Inspector {
            d.start_x - x
        } else {
            x - d.start_x
        };
        if !d.moved && dx.abs() < 3. {
            return;
        }
        d.moved = true;
        let w = f32::from(d.original) + dx;
        self.set(c, t, w);
    }
    fn finish(&mut self, c: &mut ProgramColumns, t: Target, x: f32) -> bool {
        if self.drag.as_ref().is_none_or(|d| d.target != t) {
            return false;
        }
        if !x.is_finite() {
            self.cancel(c);
            return false;
        }
        self.step_drag(c, t, x);
        let Some(d) = self.drag.take() else {
            return false;
        };
        self.width(c, t) != d.original
    }
    fn cancel_target(&mut self, c: &mut ProgramColumns, t: Target) {
        if self.drag.as_ref().is_some_and(|d| d.target == t) {
            self.cancel(c);
        }
    }
    fn replace(&mut self, c: &mut ProgramColumns, t: Target, w: f32) -> bool {
        self.cancel(c);
        self.set(c, t, w)
    }
    fn step(&mut self, c: &mut ProgramColumns, t: Target, delta: i16) -> bool {
        self.cancel(c);
        let w = f32::from(self.width(c, t)) + f32::from(delta);
        self.set(c, t, w)
    }
    pub fn column_event(&mut self, c: &mut ProgramColumns, e: ProgramResizeEvent) -> bool {
        use ProgramResizeEvent as E;
        match e {
            E::Begin { column, x } => self.begin(c, Target::Column(column), x),
            E::Move { column, x } => self.step_drag(c, Target::Column(column), x),
            E::Finish { column, x } => return self.finish(c, Target::Column(column), x),
            E::Cancel { column } => self.cancel_target(c, Target::Column(column)),
            E::Step { column, delta } => return self.step(c, Target::Column(column), delta),
            E::Reset { column } => {
                return self.replace(c, Target::Column(column), f32::from(column.minimum()));
            }
            E::Maximize { column } => return self.replace(c, Target::Column(column), 640.),
        }
        false
    }
    pub fn inspector_event(
        &mut self,
        c: &mut ProgramColumns,
        e: ProgramInspectorResizeEvent,
    ) -> bool {
        use ProgramInspectorResizeEvent as E;
        match e {
            E::Begin { x } => self.begin(c, Target::Inspector, x),
            E::Move { x } => self.step_drag(c, Target::Inspector, x),
            E::Finish { x } => return self.finish(c, Target::Inspector, x),
            E::Cancel => self.cancel_target(c, Target::Inspector),
            E::Step { delta } => return self.step(c, Target::Inspector, delta),
            E::Reset => {
                return self.replace(
                    c,
                    Target::Inspector,
                    f32::from(ProgramTablePreferences::default().inspector_width),
                );
            }
            E::Maximize => return self.replace(c, Target::Inspector, 480.),
        }
        false
    }
}
fn stored(c: ProgramColumn) -> CatalogSortColumn {
    CatalogSortColumn::ALL[c.index()]
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn drag_commit_rollback() {
        let mut l = ViewLayout::default();
        let mut c = ProgramColumns::default();
        let col = ProgramColumn::Name;
        assert!(!l.column_event(
            &mut c,
            ProgramResizeEvent::Begin {
                column: col,
                x: 100.
            }
        ));
        assert!(!l.column_event(
            &mut c,
            ProgramResizeEvent::Finish {
                column: col,
                x: 101.
            }
        ));
        assert!(!l.column_event(
            &mut c,
            ProgramResizeEvent::Begin {
                column: col,
                x: 100.
            }
        ));
        assert!(!l.column_event(
            &mut c,
            ProgramResizeEvent::Move {
                column: col,
                x: 500.
            }
        ));
        assert_eq!(c.width_value(col), 640);
        assert!(!l.column_event(&mut c, ProgramResizeEvent::Cancel { column: col }));
        assert_eq!(c.width_value(col), 240);
        assert!(!l.inspector_event(&mut c, ProgramInspectorResizeEvent::Begin { x: 400. }));
        assert!(l.inspector_event(&mut c, ProgramInspectorResizeEvent::Finish { x: 360. }));
        assert_eq!(
            l.inspector_width,
            ProgramTablePreferences::default().inspector_width + 40
        );
    }
}
