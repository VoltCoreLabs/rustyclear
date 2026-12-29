//! Value-only persisted desktop placement. No monitor identity or action.
//! Origin is physical outer-screen pixels; size is logical client pixels (DIP).
use crate::DomainError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WindowGeometryWire")]
pub struct WindowGeometry {
    pub x: i32,
    pub y: i32,
    pub client_width: u32,
    pub client_height: u32,
    pub dpi: u32,
}
#[derive(Deserialize)]
struct WindowGeometryWire {
    x: i32,
    y: i32,
    client_width: u32,
    client_height: u32,
    dpi: u32,
}
impl TryFrom<WindowGeometryWire> for WindowGeometry {
    type Error = DomainError;
    fn try_from(value: WindowGeometryWire) -> Result<Self, Self::Error> {
        Self::new(
            value.x,
            value.y,
            value.client_width,
            value.client_height,
            value.dpi,
        )
    }
}
impl WindowGeometry {
    pub const MIN_CLIENT_WIDTH: u32 = 960;
    pub const MIN_CLIENT_HEIGHT: u32 = 640;
    pub const MAX_CLIENT_DIMENSION: u32 = 8192;
    pub const MIN_DPI: u32 = 48;
    pub const MAX_DPI: u32 = 768;
    pub const MAX_ORIGIN: i32 = 1_000_000;
    pub fn new(
        x: i32,
        y: i32,
        client_width: u32,
        client_height: u32,
        dpi: u32,
    ) -> Result<Self, DomainError> {
        let geometry = Self {
            x,
            y,
            client_width,
            client_height,
            dpi,
        };
        geometry.validate()?;
        Ok(geometry)
    }
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(-Self::MAX_ORIGIN..=Self::MAX_ORIGIN).contains(&self.x)
            || !(-Self::MAX_ORIGIN..=Self::MAX_ORIGIN).contains(&self.y)
            || !(Self::MIN_CLIENT_WIDTH..=Self::MAX_CLIENT_DIMENSION).contains(&self.client_width)
            || !(Self::MIN_CLIENT_HEIGHT..=Self::MAX_CLIENT_DIMENSION).contains(&self.client_height)
            || !(Self::MIN_DPI..=Self::MAX_DPI).contains(&self.dpi)
        {
            return Err(DomainError::InvalidWindowGeometry);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_origin_and_logical_geometry_are_bounded() {
        let geometry =
            WindowGeometry::new(-1920, -120, 960, 640, 144).expect("negative monitor origin");
        assert_eq!(
            (
                geometry.x,
                geometry.y,
                geometry.client_width,
                geometry.client_height,
                geometry.dpi
            ),
            (-1920, -120, 960, 640, 144)
        );
        assert!(WindowGeometry::new(1_000_000, -1_000_000, 8192, 8192, 768).is_ok());
        for (x, y, w, h, dpi) in [
            (i32::MIN, 0, 960, 640, 96),
            (0, i32::MAX, 960, 640, 96),
            (0, 0, 959, 640, 96),
            (0, 0, 960, 639, 96),
            (0, 0, 8193, 640, 96),
            (0, 0, 960, 8193, 96),
            (0, 0, 960, 640, 0),
            (0, 0, 960, 640, 769),
        ] {
            assert!(WindowGeometry::new(x, y, w, h, dpi).is_err());
        }
    }
}
