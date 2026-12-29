//! Own desktop-window geometry only. Physical screen origin and logical client
//! size are kept separate; no display identity or HWND is ever persisted.
use rustyclear_domain::WindowGeometry;
use std::{fmt, num::NonZeroIsize};

#[cfg(windows)]
mod native;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowGeometryError {
    InvalidWindow,
    NotNormal,
    UnsupportedDpiAwareness,
    InvalidGeometry,
    InvalidMonitor,
    AlreadyRestored,
    PlacementChanged,
    Native {
        operation: &'static str,
        hresult: i32,
    },
    Unsupported,
}
impl fmt::Display for WindowGeometryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidWindow => {
                formatter.write_str("Not the current process/thread's own desktop window")
            }
            Self::NotNormal => formatter.write_str("Normal desktop window required"),
            Self::UnsupportedDpiAwareness => {
                formatter.write_str("Per-monitor DPI awareness not established")
            }
            Self::InvalidGeometry => formatter.write_str("Invalid native window geometry"),
            Self::InvalidMonitor => {
                formatter.write_str("Current valid monitor work area unavailable")
            }
            Self::AlreadyRestored => {
                formatter.write_str("Startup placement has already been attempted")
            }
            Self::PlacementChanged => {
                formatter.write_str("Window or monitor placement changed during startup")
            }
            Self::Native { operation, hresult } => {
                write!(formatter, "{operation}: HRESULT 0x{:08X}", hresult as u32)
            }
            Self::Unsupported => formatter.write_str("Native geometry requires Windows"),
        }
    }
}
impl std::error::Error for WindowGeometryError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowRestoreStatus {
    /// Saved geometry was restored and clamped to an observed work area.
    Restored,
    /// No usable saved placement/monitor; current monitor safe centered fallback.
    Default,
    /// The work area cannot contain the design minimum. The planned origin
    /// was observed in the work area, not proof the entire window or titlebar
    /// is visible. Never persist a below-minimum client size as valid geometry.
    LimitedWorkArea,
}

/// Call on the main GPUI thread with the live own native window handle. Normal
/// visible only; minimized, maximized and fullscreen are not persisted.
#[cfg(windows)]
pub fn capture_own_window(
    raw_hwnd: NonZeroIsize,
) -> Result<Option<WindowGeometry>, WindowGeometryError> {
    native::capture(raw_hwnd)
}
#[cfg(not(windows))]
pub fn capture_own_window(_: NonZeroIsize) -> Result<Option<WindowGeometry>, WindowGeometryError> {
    Err(WindowGeometryError::Unsupported)
}

/// Startup only: once, synchronously in creation before render/input, after
/// normal GPUI opening. Only moves/resizes the exact verified own desktop HWND.
/// No show/activate, z-order, global DPI or monitor settings changes. A
/// synchronous WM_DPICHANGED may adjust the own window during the bounded move.
#[cfg(windows)]
pub fn restore_own_window(
    raw_hwnd: NonZeroIsize,
    saved: Option<WindowGeometry>,
) -> Result<WindowRestoreStatus, WindowGeometryError> {
    native::restore(raw_hwnd, saved)
}
#[cfg(not(windows))]
pub fn restore_own_window(
    _: NonZeroIsize,
    _: Option<WindowGeometry>,
) -> Result<WindowRestoreStatus, WindowGeometryError> {
    Err(WindowGeometryError::Unsupported)
}

#[cfg(any(windows, test))]
mod layout {
    use super::{WindowGeometry, WindowGeometryError as E};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Rect {
        pub left: i32,
        pub top: i32,
        pub right: i32,
        pub bottom: i32,
    }
    impl Rect {
        pub fn width(self) -> i64 {
            i64::from(self.right) - i64::from(self.left)
        }
        pub fn height(self) -> i64 {
            i64::from(self.bottom) - i64::from(self.top)
        }
        pub fn valid(self) -> bool {
            (1..=i64::from(i32::MAX)).contains(&self.width())
                && (1..=i64::from(i32::MAX)).contains(&self.height())
        }
        pub fn from_size(x: i64, y: i64, width: i64, height: i64) -> Result<Self, E> {
            let cast = |n: i64| i32::try_from(n).map_err(|_| E::InvalidGeometry);
            let result = Self {
                left: cast(x)?,
                top: cast(y)?,
                right: cast(x.checked_add(width).ok_or(E::InvalidGeometry)?)?,
                bottom: cast(y.checked_add(height).ok_or(E::InvalidGeometry)?)?,
            };
            if result.valid() {
                Ok(result)
            } else {
                Err(E::InvalidGeometry)
            }
        }
        pub fn contains(self, other: Self) -> bool {
            other.left >= self.left
                && other.top >= self.top
                && other.right <= self.right
                && other.bottom <= self.bottom
        }
        pub fn contains_origin(self, other: Self) -> bool {
            other.left >= self.left
                && other.left < self.right
                && other.top >= self.top
                && other.top < self.bottom
        }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Frame {
        pub width: i64,
        pub height: i64,
    }
    pub(super) fn dpi_valid(dpi: u32) -> bool {
        (WindowGeometry::MIN_DPI..=WindowGeometry::MAX_DPI).contains(&dpi)
    }
    pub(super) fn physical(logical: u32, dpi: u32) -> Result<i64, E> {
        if logical == 0 || logical > WindowGeometry::MAX_CLIENT_DIMENSION || !dpi_valid(dpi) {
            return Err(E::InvalidGeometry);
        }
        // Ceil protects minimum client size when scaling at fractional DPI.
        Ok((i64::from(logical) * i64::from(dpi) + 95) / 96)
    }
    pub(super) fn logical(physical: i64, dpi: u32) -> Result<u32, E> {
        if !(1..=i64::from(i32::MAX)).contains(&physical) || !dpi_valid(dpi) {
            return Err(E::InvalidGeometry);
        }
        u32::try_from((physical * 96 + i64::from(dpi) / 2) / i64::from(dpi))
            .map_err(|_| E::InvalidGeometry)
    }
    pub(super) fn saved_screen_rect(saved: WindowGeometry) -> Result<Rect, E> {
        saved.validate().map_err(|_| E::InvalidGeometry)?;
        Rect::from_size(
            i64::from(saved.x),
            i64::from(saved.y),
            physical(saved.client_width, saved.dpi)?,
            physical(saved.client_height, saved.dpi)?,
        )
    }
    fn minimum(frame: Frame, dpi: u32) -> Result<(i64, i64), E> {
        if !(0..=1024).contains(&frame.width) || !(0..=1024).contains(&frame.height) {
            return Err(E::InvalidGeometry);
        }
        Ok((
            physical(WindowGeometry::MIN_CLIENT_WIDTH, dpi)? + frame.width,
            physical(WindowGeometry::MIN_CLIENT_HEIGHT, dpi)? + frame.height,
        ))
    }
    pub(super) fn fits_minimum(work: Rect, frame: Frame, dpi: u32) -> Result<bool, E> {
        if !work.valid() {
            return Err(E::InvalidMonitor);
        }
        let (width, height) = minimum(frame, dpi)?;
        Ok(work.width() >= width && work.height() >= height)
    }
    pub(super) fn minimum_client_present(width: i64, height: i64, dpi: u32) -> Result<bool, E> {
        Ok(width >= physical(WindowGeometry::MIN_CLIENT_WIDTH, dpi)?
            && height >= physical(WindowGeometry::MIN_CLIENT_HEIGHT, dpi)?)
    }
    pub(super) struct Planned {
        pub rect: Rect,
        pub limited: bool,
    }
    pub(super) fn plan(
        work: Rect,
        frame: Frame,
        dpi: u32,
        saved: Option<WindowGeometry>,
        keep_origin: bool,
    ) -> Result<Planned, E> {
        if !work.valid() {
            return Err(E::InvalidMonitor);
        }
        let (min_width, min_height) = minimum(frame, dpi)?;
        let saved = saved.filter(|value| value.validate().is_ok());
        let client_width = saved.map_or(1280, |v| v.client_width);
        let client_height = saved.map_or(800, |v| v.client_height);
        let natural_width = physical(client_width, dpi)? + frame.width;
        let natural_height = physical(client_height, dpi)? + frame.height;
        // A physically too-small work area cannot meet both requirements. Try
        // fitting it entirely (including caption); native min tracking may
        // prevent the fit, hence verify result and report LimitedWorkArea.
        let width = natural_width.max(min_width).min(work.width());
        let height = natural_height.max(min_height).min(work.height());
        let middle_x = i64::from(work.left) + (work.width() - width) / 2;
        let middle_y = i64::from(work.top) + (work.height() - height) / 2;
        let origin = saved.filter(|_| keep_origin);
        let x = origin
            .map_or(middle_x, |v| i64::from(v.x))
            .clamp(i64::from(work.left), i64::from(work.right) - width);
        let y = origin
            .map_or(middle_y, |v| i64::from(v.y))
            .clamp(i64::from(work.top), i64::from(work.bottom) - height);
        Ok(Planned {
            rect: Rect::from_size(x, y, width, height)?,
            limited: work.width() < min_width || work.height() < min_height,
        })
    }
    /// Initial cross-monitor move is centered and clipped in known target work
    /// area, before exact current target window DPI/nonclient is measured.
    pub(super) fn probe_rect(work: Rect, current: Rect) -> Result<Rect, E> {
        if !work.valid() || !current.valid() {
            return Err(E::InvalidGeometry);
        }
        let width = current.width().min(work.width());
        let height = current.height().min(work.height());
        Rect::from_size(
            i64::from(work.left) + (work.width() - width) / 2,
            i64::from(work.top) + (work.height() - height) / 2,
            width,
            height,
        )
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn negative_monitor_mixed_scale_work_area_and_small_monitor() {
            let work = Rect {
                left: -1920,
                top: 40,
                right: 0,
                bottom: 1080,
            };
            let frame = Frame {
                width: 24,
                height: 64,
            };
            let saved = WindowGeometry::new(-2000, -10, 1280, 800, 96).unwrap();
            let current = plan(work, frame, 144, Some(saved), true).unwrap();
            assert!(work.contains(current.rect));
            assert!(!current.limited);
            assert_eq!(current.rect.left, -1920);
            assert_eq!(current.rect.top, 40);
            assert_eq!(current.rect.width(), 1920);
            assert_eq!(current.rect.height(), 1040);
            assert_eq!(logical(1440, 144), Ok(960));
            assert_eq!(logical(1919, 192), Ok(960));
            assert!(!minimum_client_present(1919, 1280, 192).unwrap());
            assert!(minimum_client_present(1920, 1280, 192).unwrap());
            assert_eq!(physical(961, 120), Ok(1202));
            let small = Rect {
                left: -800,
                top: -600,
                right: 0,
                bottom: 0,
            };
            let limited = plan(small, frame, 192, Some(saved), false).unwrap();
            assert!(limited.limited);
            assert_eq!(limited.rect, small);
            assert!(!fits_minimum(small, frame, 192).unwrap());
            assert!(fits_minimum(work, frame, 144).unwrap());
        }
        #[test]
        fn stale_offscreen_or_invalid_geometry_centers_without_overflow() {
            let work = Rect {
                left: 100,
                top: 80,
                right: 2020,
                bottom: 1160,
            };
            let zero = Frame {
                width: 0,
                height: 0,
            };
            let offscreen = WindowGeometry::new(-1_000_000, 1_000_000, 1280, 800, 96).unwrap();
            let fallback = plan(work, zero, 96, Some(offscreen), false).unwrap();
            assert_eq!(
                fallback.rect,
                Rect {
                    left: 420,
                    top: 220,
                    right: 1700,
                    bottom: 1020
                }
            );
            let invalid = WindowGeometry {
                x: i32::MIN,
                ..offscreen
            };
            assert_eq!(
                plan(work, zero, 96, Some(invalid), true).unwrap().rect,
                fallback.rect
            );
            assert!(saved_screen_rect(invalid).is_err());
            assert!(Rect::from_size(i64::from(i32::MAX), 0, 100, 100).is_err());
            assert!(
                work.contains(
                    probe_rect(
                        work,
                        Rect {
                            left: -9000,
                            top: 0,
                            right: 9000,
                            bottom: 2000
                        }
                    )
                    .unwrap()
                )
            );
            assert!(!work.contains_origin(offscreen_rect()));
        }
        fn offscreen_rect() -> Rect {
            Rect {
                left: -10,
                top: -10,
                right: 10,
                bottom: 10,
            }
        }
    }
}
