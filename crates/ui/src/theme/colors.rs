//! Canonical light and dark palette (DESIGN_SPEC.md §3).

use gpui::{Hsla, WindowAppearance, rgb, rgba};

/// Controls whether the palette follows the system or an explicit preference.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThemeMode {
    Light,
    Dark,
    #[default]
    System,
}

macro_rules! color_roles {
    ($($role:ident => ($light:literal, $dark:literal)),+ $(,)?) => {
        /// Use semantic roles, not hexadecimal colors, in a view.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ColorRole {
            $($role),+
        }

        impl ColorRole {
            const fn values(self) -> (u32, u32) {
                match self {
                    $(Self::$role => ($light, $dark)),+
                }
            }
        }
    };
}

color_roles! {
    Window => (0xFF_FFFF, 0x10_1418),
    Sidebar => (0xF5_F7F9, 0x15_1A1F),
    Surface => (0xFF_FFFF, 0x19_1F25),
    SurfaceSubtle => (0xF5_F7F9, 0x20_272E),
    SurfaceHover => (0xED_F2F5, 0x25_2E36),
    SurfacePressed => (0xE2_E9ED, 0x30_3A43),
    Border => (0xDC_E3E9, 0x30_3A43),
    BorderStrong => (0xA8_B5C0, 0x59_6773),
    Text => (0x18_212B, 0xE8_EDF2),
    TextSecondary => (0x52_6170, 0xAA_B6C2),
    TextMuted => (0x64_748B, 0x96_A3AF),
    TextDisabled => (0x89_96A3, 0x68_7681),
    Accent => (0x08_7F8C, 0x48_C5C9),
    AccentHover => (0x07_6D78, 0x64_D4D7),
    AccentPressed => (0x06_5C66, 0x34_B1B6),
    OnAccent => (0xFF_FFFF, 0x10_1418),
    AccentSoft => (0xE5_F5F5, 0x17_3638),
    AccentText => (0x08_6B75, 0x7A_DDE0),
    Focus => (0x08_7F8C, 0x69_D9DE),
    Success => (0x18_794E, 0x65_D69A),
    SuccessSoft => (0xE7_F5ED, 0x17_352A),
    Warning => (0x89_5500, 0xF2_C16D),
    WarningSoft => (0xFF_F3D9, 0x38_2C19),
    Danger => (0xB4_2332, 0xFF_8B92),
    DangerSoft => (0xFC_EAEC, 0x3C_2027),
    DangerButton => (0xB4_2332, 0xC3_3A48),
    OnDanger => (0xFF_FFFF, 0xFF_FFFF),
    Info => (0x24_5D9C, 0x8B_BDF2),
    InfoSoft => (0xEA_F2FC, 0x1C_3047),
    Overlay => (0x1014_1866, 0x0000_0099),
}

/// Resolved colors for one window frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    dark: bool,
}

impl Palette {
    /// Resolve the current appearance without changing the state of any view.
    pub const fn for_appearance(mode: ThemeMode, system: WindowAppearance) -> Self {
        let dark = match mode {
            ThemeMode::Light => false,
            ThemeMode::Dark => true,
            ThemeMode::System => matches!(
                system,
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            ),
        };
        Self { dark }
    }

    pub const fn is_dark(self) -> bool {
        self.dark
    }

    /// Convert a semantic role to GPUI's color type. Overlay alone includes alpha.
    pub fn color(self, role: ColorRole) -> Hsla {
        let (light, dark) = role.values();
        let value = if self.dark { dark } else { light };
        if role == ColorRole::Overlay {
            rgba(value).into()
        } else {
            rgb(value).into()
        }
    }
}
