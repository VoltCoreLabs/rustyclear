//! Golos Text metrics from DESIGN_SPEC.md §4.

use std::sync::OnceLock;

use gpui::{Font, FontFallbacks, FontWeight, Styled, font, px};

pub const FONT_FAMILY: &str = "Golos Text";
pub const FALLBACK_FONT_FAMILY: &str = "Segoe UI";

/// Use at the view root; the selected face and its fallback are inherited.
pub fn font_for_ui(golos_loaded: bool) -> Font {
    static FALLBACKS: OnceLock<FontFallbacks> = OnceLock::new();
    if golos_loaded {
        let mut face = font(FONT_FAMILY);
        face.fallbacks = Some(
            FALLBACKS
                .get_or_init(|| FontFallbacks::from_fonts(vec![FALLBACK_FONT_FAMILY.to_owned()]))
                .clone(),
        );
        face
    } else {
        font(FALLBACK_FONT_FAMILY)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextStyle {
    DisplayMetric,
    PageTitle,
    SectionTitle,
    PanelTitle,
    Body,
    BodyEmphasis,
    Table,
    Button,
    Caption,
    Technical,
}

impl TextStyle {
    /// Apply the type scale while preserving inherited font family and color.
    pub fn apply<E: Styled>(self, element: E) -> E {
        let (size, leading, weight) = match self {
            Self::DisplayMetric => (28., 36., FontWeight::SEMIBOLD),
            Self::PageTitle => (24., 32., FontWeight::SEMIBOLD),
            Self::SectionTitle => (18., 26., FontWeight::SEMIBOLD),
            Self::PanelTitle => (16., 24., FontWeight::SEMIBOLD),
            Self::Body => (14., 20., FontWeight::NORMAL),
            Self::BodyEmphasis => (14., 20., FontWeight::MEDIUM),
            Self::Table => (13., 20., FontWeight::NORMAL),
            Self::Button => (13., 20., FontWeight::MEDIUM),
            Self::Caption => (12., 16., FontWeight::NORMAL),
            Self::Technical => (12., 18., FontWeight::NORMAL),
        };
        element
            .text_size(px(size))
            .line_height(px(leading))
            .font_weight(weight)
    }
}
