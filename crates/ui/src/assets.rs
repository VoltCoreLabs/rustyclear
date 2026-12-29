//! Bundled original Phosphor Regular icons and Golos Text. See assets/README.md.

use std::borrow::Cow;

use gpui::{App, AssetSource, Hsla, Result, SharedString, Styled, Svg, px, svg};

use crate::theme::FONT_FAMILY;

const GOLOS_FONT: &[u8] = include_bytes!("../../../assets/fonts/GolosText.ttf");
const GOLOS_LICENSE: &[u8] = include_bytes!("../../../assets/fonts/OFL.txt");
const PHOSPHOR_LICENSE: &[u8] = include_bytes!("../../../assets/icons/LICENSE");

macro_rules! embedded_icons {
    ($($icon:ident => $file:literal),+ $(,)?) => {
        /// Semantic names for the pinned upstream Regular glyphs.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum IconName {
            $($icon),+
        }

        impl IconName {
            const fn path(self) -> &'static str {
                match self {
                    $(Self::$icon => concat!("icons/", $file)),+
                }
            }
        }

        const ICON_FILES: &[&str] = &[$($file),+];

        fn icon_bytes(path: &str) -> Option<&'static [u8]> {
            match path {
                $(concat!("icons/", $file) => Some(include_bytes!(concat!("../../../assets/icons/", $file)))),+,
                _ => None,
            }
        }
    };
}

embedded_icons! {
    Overview => "squares-four.svg",
    Package => "package.svg",
    Store => "shopping-bag.svg",
    Portable => "folder-simple.svg",
    Leftovers => "broom.svg",
    Startup => "power.svg",
    Services => "gear-six.svg",
    Tasks => "calendar-check.svg",
    Drivers => "cpu.svg",
    ContextMenu => "list-bullets.svg",
    Disk => "hard-drives.svg",
    PackageManagers => "stack.svg",
    Monitoring => "pulse.svg",
    Snapshots => "camera.svg",
    Quarantine => "archive.svg",
    History => "clock-counter-clockwise.svg",
    Settings => "gear.svg",
    Search => "magnifying-glass.svg",
    Filter => "funnel-simple.svg",
    Delete => "trash.svg",
    Restore => "arrow-counter-clockwise.svg",
    Protected => "shield-check.svg",
    Warning => "warning.svg",
    Close => "x.svg",
    ChevronDown => "caret-down.svg",
    Refresh => "arrows-clockwise.svg",
    Info => "info.svg",
    Sidebar => "sidebar-simple.svg",
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IconSize {
    Inline = 14,
    Small = 16,
    Toolbar = 20,
    Large = 24,
    Empty = 40,
}

/// Render a decorative icon at the specified semantic size and label color.
/// Pair it with text; an icon-only control needs an accessible name and tooltip.
pub fn icon(name: IconName, size: IconSize, color: Hsla) -> Svg {
    let edge = px(size as u8 as f32);
    svg()
        .path(name.path())
        .w(edge)
        .h(edge)
        .flex_none()
        .text_color(color)
}

/// Closed, compile-time assets. Unknown names never resolve to the filesystem.
#[derive(Clone, Copy, Debug, Default)]
pub struct BundledAssets;

impl AssetSource for BundledAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        let bytes = match path {
            "fonts/GolosText.ttf" => Some(GOLOS_FONT),
            "fonts/OFL.txt" => Some(GOLOS_LICENSE),
            "icons/LICENSE" => Some(PHOSPHOR_LICENSE),
            _ => icon_bytes(path),
        };
        Ok(bytes.map(Cow::Borrowed))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let entries: Vec<_> = match path {
            "" => ["fonts", "icons"]
                .into_iter()
                .map(SharedString::from)
                .collect(),
            "fonts" => ["GolosText.ttf", "OFL.txt"]
                .into_iter()
                .map(SharedString::from)
                .collect(),
            "icons" => ICON_FILES
                .iter()
                .copied()
                .chain(std::iter::once("LICENSE"))
                .map(SharedString::from)
                .collect(),
            _ => Vec::new(),
        };
        Ok(entries)
    }
}

/// Register the embedded face in GPUI before the first window renders.
pub fn register_fonts(cx: &App) -> Result<()> {
    let text = cx.text_system();
    text.add_fonts(vec![Cow::Borrowed(GOLOS_FONT)])?;
    if text.all_font_names().iter().any(|name| name == FONT_FAMILY) {
        Ok(())
    } else {
        Err(std::io::Error::other("Golos Text was not exposed by the window text system").into())
    }
}
