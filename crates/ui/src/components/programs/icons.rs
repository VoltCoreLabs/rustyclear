//! In-memory application icon presentation. No path, URL, shell or decoder here.

use gpui::{AnyElement, IntoElement, RenderImage, Styled, div, img, px};
use image::{Frame, ImageBuffer, Rgba};
use std::sync::Arc;

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius},
};

pub const MAX_PROGRAM_ICON_EDGE: u32 = 256;

#[derive(Clone, Default)]
pub enum ProgramIcon {
    Loading,
    Ready(Arc<RenderImage>),
    #[default]
    Unavailable,
}

/// Construct one cached GPU-ready frame from the native adapter's bounded,
/// straight BGRA pixels. GPUI RenderImage explicitly expects BGRA; do not
/// reinterpret or premultiply the source, decode a file, or allocate unbounded.
pub fn program_icon_from_bgra(width: u32, height: u32, bytes: &[u8]) -> Option<Arc<RenderImage>> {
    if width == 0 || height == 0 || width > MAX_PROGRAM_ICON_EDGE || height > MAX_PROGRAM_ICON_EDGE
    {
        return None;
    }
    let expected = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)?;
    if bytes.len() != expected {
        return None;
    }
    let frame = ImageBuffer::<Rgba<u8>, Vec<u8>>::from_raw(width, height, bytes.to_vec())?;
    Some(Arc::new(RenderImage::new(vec![Frame::new(frame)])))
}

pub(super) fn program_icon(icon_state: &ProgramIcon, edge: f32, palette: Palette) -> AnyElement {
    match icon_state {
        ProgramIcon::Ready(image) => img(image.clone())
            .size(px(edge))
            .flex_none()
            .into_any_element(),
        ProgramIcon::Loading => div()
            .size(px(edge))
            .flex_none()
            .rounded(Radius::Small.px())
            .bg(palette.color(C::SurfaceSubtle))
            .into_any_element(),
        ProgramIcon::Unavailable => icon(
            IconName::Package,
            IconSize::Large,
            palette.color(C::TextSecondary),
        )
        .size(px(edge))
        .into_any_element(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_bounded_bgra_frames_are_accepted() {
        assert!(program_icon_from_bgra(0, 1, &[]).is_none());
        assert!(program_icon_from_bgra(257, 1, &[0; 4]).is_none());
        assert!(program_icon_from_bgra(1, 1, &[0; 3]).is_none());
        let sample = [7, 32, 190, 128];
        let image = program_icon_from_bgra(1, 1, &sample).expect("one bounded pixel");
        assert_eq!(image.as_bytes(0), Some(sample.as_slice()));
    }
}
