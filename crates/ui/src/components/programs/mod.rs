//! Native, reusable read-only program catalog presentation.

mod details;
mod icons;
mod menu;
mod resize;
mod table;

pub use details::{
    DEFAULT_INSPECTOR_WIDTH, ProgramDetailField, ProgramDetailsData, clamp_inspector_width,
    program_details,
};
pub use icons::{MAX_PROGRAM_ICON_EDGE, ProgramIcon, program_icon_from_bgra};
pub use menu::{ProgramMenuAction, ProgramMenuItem, program_context_menu};
pub(super) use table::tooltip_builder;
pub use table::{program_header, program_row, programs_table};

use crate::theme::Density;
use gpui::{App, ElementId, KeyBinding, Pixels, Point, SharedString, actions, px};

const SORT_KEY_CONTEXT: &str = "RustyClearProgramSort";
const RESIZE_KEY_CONTEXT: &str = "RustyClearColumnResize";
const MENU_KEY_CONTEXT: &str = "RustyClearProgramMenu";
actions!(
    rustyclear_programs,
    [
        ActivateSort,
        ResizeLeft,
        ResizeRight,
        ResizeReset,
        ResizeMax,
        ResizeCancel,
        ActivateMenu
    ]
);

pub fn bind_program_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("enter", ActivateSort, Some(SORT_KEY_CONTEXT)),
        KeyBinding::new("space", ActivateSort, Some(SORT_KEY_CONTEXT)),
        KeyBinding::new("left", ResizeLeft, Some(RESIZE_KEY_CONTEXT)),
        KeyBinding::new("right", ResizeRight, Some(RESIZE_KEY_CONTEXT)),
        KeyBinding::new("home", ResizeReset, Some(RESIZE_KEY_CONTEXT)),
        KeyBinding::new("end", ResizeMax, Some(RESIZE_KEY_CONTEXT)),
        KeyBinding::new("escape", ResizeCancel, Some(RESIZE_KEY_CONTEXT)),
        KeyBinding::new("enter", ActivateMenu, Some(MENU_KEY_CONTEXT)),
        KeyBinding::new("space", ActivateMenu, Some(MENU_KEY_CONTEXT)),
    ]);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProgramColumn {
    #[default]
    Name,
    Version,
    Kind,
    Size,
    Date,
    Scope,
}

impl ProgramColumn {
    pub const ALL: [Self; 6] = [
        Self::Name,
        Self::Version,
        Self::Kind,
        Self::Size,
        Self::Date,
        Self::Scope,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::Name => 0,
            Self::Version => 1,
            Self::Kind => 2,
            Self::Size => 3,
            Self::Date => 4,
            Self::Scope => 5,
        }
    }

    pub const fn minimum(self) -> u16 {
        match self {
            Self::Name => 240,
            Self::Date => 120,
            _ => 100,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "Приложение",
            Self::Version => "Версия",
            Self::Kind => "Тип",
            Self::Size => "Размер",
            Self::Date => "Дата",
            Self::Scope => "Область",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ProgramColumns {
    pub name: f32,
    pub version: f32,
    pub kind: f32,
    pub size: f32,
    pub date: f32,
    pub scope: f32,
    pub visible: [bool; 6],
}

impl Default for ProgramColumns {
    fn default() -> Self {
        Self {
            name: 240.,
            version: 100.,
            kind: 100.,
            size: 100.,
            date: 120.,
            scope: 100.,
            visible: [true; 6],
        }
    }
}

impl ProgramColumns {
    pub const CHECKBOX: f32 = 36.;
    pub const DETAILS: f32 = 40.;
    pub const MAX_WIDTH: f32 = 640.;

    pub fn is_visible(&self, column: ProgramColumn) -> bool {
        column == ProgramColumn::Name || self.visible[column.index()]
    }

    pub fn set_visible(&mut self, column: ProgramColumn, visible: bool) -> bool {
        if column == ProgramColumn::Name && !visible {
            return false;
        }
        let current = &mut self.visible[column.index()];
        let changed = *current != visible;
        *current = visible;
        changed
    }

    pub fn width_value(&self, column: ProgramColumn) -> u16 {
        let current = match column {
            ProgramColumn::Name => self.name,
            ProgramColumn::Version => self.version,
            ProgramColumn::Kind => self.kind,
            ProgramColumn::Size => self.size,
            ProgramColumn::Date => self.date,
            ProgramColumn::Scope => self.scope,
        };
        let minimum = f32::from(column.minimum());
        if current.is_finite() {
            current.round().clamp(minimum, Self::MAX_WIDTH) as u16
        } else {
            column.minimum()
        }
    }

    pub fn width(&self, column: ProgramColumn) -> Pixels {
        px(f32::from(self.width_value(column)))
    }

    /// Integer logical pixels, clamped to the design minimum and hard maximum.
    /// No invalid float can enter persisted geometry.
    pub fn resize_to(&mut self, column: ProgramColumn, width: f32) -> bool {
        if !width.is_finite() {
            return false;
        }
        let next = width
            .round()
            .clamp(f32::from(column.minimum()), Self::MAX_WIDTH);
        let current = match column {
            ProgramColumn::Name => &mut self.name,
            ProgramColumn::Version => &mut self.version,
            ProgramColumn::Kind => &mut self.kind,
            ProgramColumn::Size => &mut self.size,
            ProgramColumn::Date => &mut self.date,
            ProgramColumn::Scope => &mut self.scope,
        };
        let changed = *current != next;
        *current = next;
        changed
    }

    pub fn reset_widths(&mut self) {
        for column in ProgramColumn::ALL {
            self.resize_to(column, f32::from(column.minimum()));
        }
    }

    pub fn total_width(&self) -> Pixels {
        ProgramColumn::ALL
            .into_iter()
            .filter(|&column| self.is_visible(column))
            .fold(
                px(Self::CHECKBOX + Self::DETAILS + 2. * crate::theme::geometry::FOCUS_RING),
                |sum, column| sum + self.width(column),
            )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgramSort {
    pub column: ProgramColumn,
    pub descending: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProgramRowState {
    pub selected: bool,
    pub focused: bool,
    pub density: Density,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ProgramRowEvent {
    Click {
        ctrl: bool,
        shift: bool,
        double_click: bool,
    },
    Toggle,
    Details,
    ContextMenu {
        at: Point<Pixels>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ProgramResizeEvent {
    Begin { column: ProgramColumn, x: f32 },
    Move { column: ProgramColumn, x: f32 },
    Finish { column: ProgramColumn, x: f32 },
    Cancel { column: ProgramColumn },
    Step { column: ProgramColumn, delta: i16 },
    Reset { column: ProgramColumn },
    Maximize { column: ProgramColumn },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ProgramInspectorResizeEvent {
    Begin { x: f32 },
    Move { x: f32 },
    Finish { x: f32 },
    Cancel,
    Step { delta: i16 },
    Reset,
    Maximize,
}

/// Display-only projection of an actual application. Stable key originates
/// from the domain identity, never from row index or display name.
#[derive(Clone)]
pub struct ProgramRowData {
    pub key: ElementId,
    pub icon: ProgramIcon,
    pub name: SharedString,
    pub publisher: Option<SharedString>,
    pub version: SharedString,
    pub kind: SharedString,
    pub size: SharedString,
    pub date: SharedString,
    pub scope: SharedString,
    pub protection_note: Option<SharedString>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn visible_columns_and_widths_are_bounded_and_synced() {
        let mut cols = ProgramColumns::default();
        let initial = cols.total_width();
        assert!(!cols.set_visible(ProgramColumn::Name, false));
        assert!(cols.set_visible(ProgramColumn::Date, false));
        assert_eq!(cols.total_width(), initial - px(120.));
        assert!(!cols.resize_to(ProgramColumn::Name, f32::NAN));
        assert!(cols.resize_to(ProgramColumn::Version, 9999.));
        assert_eq!(cols.width_value(ProgramColumn::Version), 640);
        assert!(cols.resize_to(ProgramColumn::Version, 0.));
        assert_eq!(cols.width_value(ProgramColumn::Version), 100);
        cols.reset_widths();
        assert!(!cols.is_visible(ProgramColumn::Date));
        assert_eq!(cols.width_value(ProgramColumn::Name), 240);
    }
}
