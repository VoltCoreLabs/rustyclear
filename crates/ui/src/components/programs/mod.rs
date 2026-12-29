//! Native, reusable read-only program catalog presentation.

mod details;
mod table;

pub use details::{ProgramDetailField, ProgramDetailsData, program_details};
pub(super) use table::tooltip_builder;
pub use table::{program_header, program_row, programs_table};

use gpui::{App, ElementId, KeyBinding, Pixels, SharedString, actions, px};

const SORT_KEY_CONTEXT: &str = "RustyClearProgramSort";
actions!(rustyclear_programs, [ActivateSort]);

pub fn bind_program_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("enter", ActivateSort, Some(SORT_KEY_CONTEXT)),
        KeyBinding::new("space", ActivateSort, Some(SORT_KEY_CONTEXT)),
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
        }
    }
}

impl ProgramColumns {
    pub const CHECKBOX: f32 = 36.;
    pub const DETAILS: f32 = 40.;
    pub const MAX_WIDTH: f32 = 640.;

    pub fn width(&self, column: ProgramColumn) -> Pixels {
        let default = Self::default();
        let (current, minimum) = match column {
            ProgramColumn::Name => (self.name, default.name),
            ProgramColumn::Version => (self.version, default.version),
            ProgramColumn::Kind => (self.kind, default.kind),
            ProgramColumn::Size => (self.size, default.size),
            ProgramColumn::Date => (self.date, default.date),
            ProgramColumn::Scope => (self.scope, default.scope),
        };
        px(if current.is_finite() {
            current.clamp(minimum, Self::MAX_WIDTH)
        } else {
            minimum
        })
    }

    pub fn total_width(&self) -> Pixels {
        // Both header and rows reserve the same outer focus-ring area.
        ProgramColumn::ALL.into_iter().fold(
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgramRowEvent {
    Click {
        ctrl: bool,
        shift: bool,
        double_click: bool,
    },
    Toggle,
    Details,
}

/// Display-only projection of an actual application. Stable key originates
/// from the domain identity, never from row index or display name.
#[derive(Clone, Debug)]
pub struct ProgramRowData {
    pub key: ElementId,
    pub name: SharedString,
    pub publisher: Option<SharedString>,
    pub version: SharedString,
    pub kind: SharedString,
    pub size: SharedString,
    pub date: SharedString,
    pub scope: SharedString,
    pub protection_note: Option<SharedString>,
}
