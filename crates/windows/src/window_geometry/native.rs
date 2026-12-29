//! Exact GPUI-owned HWND only; no enumeration of windows/monitor names, display
//! setting, activation, opacity, z-order, or global DPI-awareness mutations.
use super::{
    WindowGeometry, WindowGeometryError as E, WindowRestoreStatus as Status,
    layout::{self, Frame, Rect},
};
use std::{
    num::NonZeroIsize,
    sync::atomic::{AtomicBool, Ordering},
};
use windows::Win32::{
    Foundation::{HWND, RECT},
    Graphics::Gdi::{
        GetMonitorInfoW, HMONITOR, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTONULL, MONITORINFO,
        MonitorFromRect, MonitorFromWindow,
    },
    System::Threading::{GetCurrentProcessId, GetCurrentThreadId},
    UI::{
        HiDpi::{
            DPI_AWARENESS_PER_MONITOR_AWARE, GetAwarenessFromDpiAwarenessContext, GetDpiForWindow,
            GetThreadDpiAwarenessContext, GetWindowDpiAwarenessContext,
        },
        WindowsAndMessaging::{
            GA_ROOT, GWL_STYLE, GetAncestor, GetClassNameW, GetClientRect, GetWindowLongW,
            GetWindowRect, GetWindowThreadProcessId, IsIconic, IsWindowVisible, IsZoomed,
            SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos, WS_CAPTION, WS_CHILD,
        },
    },
};

static RESTORE_ATTEMPTED: AtomicBool = AtomicBool::new(false);
fn native(operation: &'static str, error: windows::core::Error) -> E {
    E::Native {
        operation,
        hresult: error.code().0,
    }
}
fn from_native(rect: RECT) -> Rect {
    Rect {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
    }
}
fn to_native(rect: Rect) -> RECT {
    RECT {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
    }
}

/// Accept only the actual pinned GPUI top-level class on our GUI thread.
/// PID/thread check is the first HWND query; no other window is inspected.
fn own_window(raw: NonZeroIsize) -> Result<HWND, E> {
    let hwnd = HWND(raw.get() as *mut std::ffi::c_void);
    let mut pid = 0;
    // SAFETY: HWND from current GPUI caller, initialized PID output; used only
    // to prove ownership before any geometry or class query.
    let thread = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if thread == 0
        || pid != unsafe { GetCurrentProcessId() }
        || thread != unsafe { GetCurrentThreadId() }
    {
        return Err(E::InvalidWindow);
    }
    // SAFETY: exact current-thread owned live handle validated above.
    if unsafe { GetAncestor(hwnd, GA_ROOT) } != hwnd {
        return Err(E::InvalidWindow);
    }
    let mut class = [0u16; 64];
    let length = unsafe { GetClassNameW(hwnd, &mut class) };
    if length <= 0
        || length as usize >= class.len()
        || !class[..length as usize]
            .iter()
            .copied()
            .eq("Zed::Window".encode_utf16())
    {
        return Err(E::InvalidWindow);
    }
    // GetWindowRect is DPI-virtualized. Only accept physical coordinates when
    // both actual thread and actual HWND are per-monitor-aware. Do not set or
    // query unrelated processes' awareness. GetDpiForMonitor is not used.
    let thread_awareness =
        unsafe { GetAwarenessFromDpiAwarenessContext(GetThreadDpiAwarenessContext()) };
    let window_awareness =
        unsafe { GetAwarenessFromDpiAwarenessContext(GetWindowDpiAwarenessContext(hwnd)) };
    if thread_awareness != DPI_AWARENESS_PER_MONITOR_AWARE
        || window_awareness != DPI_AWARENESS_PER_MONITOR_AWARE
    {
        return Err(E::UnsupportedDpiAwareness);
    }
    Ok(hwnd)
}
fn normal(hwnd: HWND) -> bool {
    // SAFETY: verified own HWND only. Caption style rejects fullscreen; min/max
    // states are never stored as normal placement.
    let style = unsafe { GetWindowLongW(hwnd, GWL_STYLE) } as u32;
    style & WS_CAPTION.0 == WS_CAPTION.0
        && style & WS_CHILD.0 == 0
        && !unsafe { IsIconic(hwnd) }.as_bool()
        && !unsafe { IsZoomed(hwnd) }.as_bool()
}
#[derive(Clone, Copy)]
struct Measurement {
    outer: Rect,
    client_width: i64,
    client_height: i64,
    frame: Frame,
    dpi: u32,
}
fn measure(hwnd: HWND) -> Result<Measurement, E> {
    if !normal(hwnd) {
        return Err(E::NotNormal);
    }
    // SAFETY: live normal own HWND; DPI of this window (not a guessed
    // monitor DPI), initialized rect outputs, no geometry mutation.
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    if !layout::dpi_valid(dpi) {
        return Err(E::InvalidGeometry);
    }
    let mut outer = RECT::default();
    let mut client = RECT::default();
    unsafe { GetWindowRect(hwnd, &mut outer) }.map_err(|error| native("GetWindowRect", error))?;
    unsafe { GetClientRect(hwnd, &mut client) }.map_err(|error| native("GetClientRect", error))?;
    if dpi != unsafe { GetDpiForWindow(hwnd) } {
        return Err(E::PlacementChanged);
    }
    let outer = from_native(outer);
    let client = from_native(client);
    if !outer.valid() || !client.valid() || client.left != 0 || client.top != 0 {
        return Err(E::InvalidGeometry);
    }
    let frame = Frame {
        width: outer.width() - client.width(),
        height: outer.height() - client.height(),
    };
    if !(0..=1024).contains(&frame.width) || !(0..=1024).contains(&frame.height) {
        return Err(E::InvalidGeometry);
    }
    Ok(Measurement {
        outer,
        client_width: client.width(),
        client_height: client.height(),
        frame,
        dpi,
    })
}
fn work_area(monitor: HMONITOR) -> Result<Rect, E> {
    if monitor.is_invalid() {
        return Err(E::InvalidMonitor);
    }
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: live candidate or actual own-window monitor; only physical
    // rectangle/work-area metadata, no device names or monitor setting writes.
    if !unsafe { GetMonitorInfoW(monitor, &mut info) }.as_bool() {
        return Err(E::InvalidMonitor);
    }
    let full = from_native(info.rcMonitor);
    let work = from_native(info.rcWork);
    if !full.valid()
        || !work.valid()
        || !full.contains(work)
        || work.width() < 64
        || work.height() < 64
    {
        return Err(E::InvalidMonitor);
    }
    Ok(work)
}
fn actual_monitor(hwnd: HWND) -> Result<HMONITOR, E> {
    // SAFETY: verified own window, no unrelated window inspection.
    let monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONULL) };
    if monitor.is_invalid() {
        Err(E::InvalidMonitor)
    } else {
        Ok(monitor)
    }
}
fn position(raw: NonZeroIsize, rect: Rect) -> Result<(), E> {
    if !rect.valid() {
        return Err(E::InvalidGeometry);
    }
    let hwnd = own_window(raw)?;
    if !normal(hwnd) {
        return Err(E::NotNormal);
    }
    let width = i32::try_from(rect.width()).map_err(|_| E::InvalidGeometry)?;
    let height = i32::try_from(rect.height()).map_err(|_| E::InvalidGeometry)?;
    // SAFETY: same current-thread own verified top-level normal window;
    // checked physical signed bounds, no insert-after/z-order/activation,
    // called only under startup one-shot guard. No other window operation.
    unsafe {
        SetWindowPos(
            hwnd,
            None,
            rect.left,
            rect.top,
            width,
            height,
            SWP_NOACTIVATE | SWP_NOZORDER,
        )
    }
    .map_err(|error| native("SetWindowPos(own startup window)", error))
}
fn measure_on(raw: NonZeroIsize, target: HMONITOR) -> Result<(Measurement, Rect), E> {
    let hwnd = own_window(raw)?;
    if actual_monitor(hwnd)? != target {
        return Err(E::PlacementChanged);
    }
    let observed = measure(hwnd)?;
    let work = work_area(target)?;
    if actual_monitor(hwnd)? != target || observed.dpi != unsafe { GetDpiForWindow(hwnd) } {
        return Err(E::PlacementChanged);
    }
    Ok((observed, work))
}

pub(super) fn capture(raw: NonZeroIsize) -> Result<Option<WindowGeometry>, E> {
    let hwnd = own_window(raw)?;
    if !normal(hwnd) || !unsafe { IsWindowVisible(hwnd) }.as_bool() {
        return Ok(None);
    }
    if actual_monitor(hwnd).is_err() {
        return Ok(None);
    }
    let observed = measure(hwnd)?;
    // Round only after the actual physical minimum is met. A window one
    // pixel too small at high DPI must not become a valid minimum by rounding.
    if !layout::minimum_client_present(observed.client_width, observed.client_height, observed.dpi)?
    {
        return Ok(None);
    }
    let width = layout::logical(observed.client_width, observed.dpi)?;
    let height = layout::logical(observed.client_height, observed.dpi)?;
    if width < WindowGeometry::MIN_CLIENT_WIDTH || height < WindowGeometry::MIN_CLIENT_HEIGHT {
        return Ok(None);
    }
    // Persist only checked value data, never handles or monitor identity.
    WindowGeometry::new(
        observed.outer.left,
        observed.outer.top,
        width,
        height,
        observed.dpi,
    )
    .map(Some)
    .map_err(|_| E::InvalidGeometry)
}

pub(super) fn restore(raw: NonZeroIsize, saved: Option<WindowGeometry>) -> Result<Status, E> {
    let hwnd = own_window(raw)?;
    if !normal(hwnd) {
        return Err(E::NotNormal);
    }
    // Prevent any subsequent positioning call during this process lifetime,
    // including errors from startup or late asynchronous storage replies.
    if RESTORE_ATTEMPTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(E::AlreadyRestored);
    }
    let initial = measure(hwnd)?;
    // The initial GPUI default may be partly/wholly offscreen. Nearest is
    // only a fallback for the actual own window, never an arbitrary display ID.
    let initial_monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    let initial_work = work_area(initial_monitor)?;
    let initial_fits = layout::fits_minimum(initial_work, initial.frame, initial.dpi)?;
    let saved = saved.filter(|value| value.validate().is_ok());
    let saved_monitor = saved
        .and_then(|value| layout::saved_screen_rect(value).ok())
        .and_then(|rect| {
            // SAFETY: checked saved physical rectangle, no default for removed
            // display, no virtual desktop/monitor names or persistent IDs.
            let monitor = unsafe { MonitorFromRect(&to_native(rect), MONITOR_DEFAULTTONULL) };
            (!monitor.is_invalid()).then_some(monitor)
        });
    let mut target = saved_monitor.unwrap_or(initial_monitor);
    let mut keep_origin = saved_monitor.is_some();
    let mut work = match work_area(target) {
        Ok(work) => work,
        Err(_) if target != initial_monitor => {
            target = initial_monitor;
            keep_origin = false;
            initial_work
        }
        Err(error) => return Err(error),
    };
    let mut measured = initial;
    if target != initial_monitor {
        // Cross-monitor target DPI is not guessed from process DPI or old
        // saved scale. Move the own window once into the actual work area,
        // synchronously allowing WM_DPICHANGED, then require measured target.
        position(raw, layout::probe_rect(work, initial.outer)?)?;
        (measured, work) = measure_on(raw, target)?;
    }
    if !layout::fits_minimum(work, measured.frame, measured.dpi)?
        && target != initial_monitor
        && initial_fits
    {
        // Saved monitor cannot contain the minimum at its actual scale.
        // Fall back to the previously viable current monitor. At most one
        // correction before final clamping; no looping or late moves.
        target = initial_monitor;
        keep_origin = false;
        let fallback_work = work_area(target)?;
        position(raw, layout::probe_rect(fallback_work, measured.outer)?)?;
        (measured, work) = measure_on(raw, target)?;
    }
    let planned = layout::plan(work, measured.frame, measured.dpi, saved, keep_origin)?;
    position(raw, planned.rect)?;
    let (observed, actual_work) = measure_on(raw, target)?;
    if observed.dpi != measured.dpi || actual_work != work {
        return Err(E::PlacementChanged);
    }
    if planned.limited {
        // On tiny/very-high-DPI work areas the OS may enforce the minimum
        // track size. Require the planned visible origin, but do not claim
        // full fit, minimum size, or accessible titlebar controls.
        if observed.outer.left != planned.rect.left
            || observed.outer.top != planned.rect.top
            || !actual_work.contains_origin(observed.outer)
        {
            return Err(E::PlacementChanged);
        }
        Ok(Status::LimitedWorkArea)
    } else if observed.outer == planned.rect
        && actual_work.contains(observed.outer)
        && layout::minimum_client_present(
            observed.client_width,
            observed.client_height,
            observed.dpi,
        )?
    {
        Ok(if keep_origin {
            Status::Restored
        } else {
            Status::Default
        })
    } else {
        Err(E::PlacementChanged)
    }
}
