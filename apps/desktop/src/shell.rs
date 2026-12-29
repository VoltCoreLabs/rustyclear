//! Session-local window/sidebar state. Native placement is applied only once
//! before the initial Desktop is constructed. Storage receives only typed
//! geometry and navigation preferences, never HWNDs or platform/display IDs.
use std::{
    num::NonZeroIsize,
    time::{Duration, Instant},
};

use gpui::Window;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use rustyclear_storage::{ShellPreferences, SidebarPreference as StoredSidebar, WindowGeometry};
use rustyclear_ui::components::navigation::SidebarPreference;
use rustyclear_windows::window_geometry::{
    WindowRestoreStatus, capture_own_window, restore_own_window,
};

const SAVE_DEBOUNCE: Duration = Duration::from_millis(400);

pub(crate) fn own_hwnd(window: &Window) -> Option<NonZeroIsize> {
    match HasWindowHandle::window_handle(window).ok()?.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd),
        _ => None,
    }
}

/// The Core adapter checks ownership/current UI thread and normal window state.
/// No asynchronous restore, hidden window or generic native handle operations.
pub(crate) fn restore_once(window: &Window, saved: Option<WindowGeometry>) -> &'static str {
    let Some(hwnd) = own_hwnd(window) else {
        return "Нативное размещение недоступно; окно открыто стандартно.";
    };
    match restore_own_window(hwnd, saved) {
        Ok(WindowRestoreStatus::Restored) => {
            "Сохранённое размещение восстановлено с учётом доступного монитора."
        }
        Ok(WindowRestoreStatus::Default) => {
            "Использовано стандартное размещение в рабочей области монитора."
        }
        Ok(WindowRestoreStatus::LimitedWorkArea) => {
            "Рабочая область монитора меньше минимального окна; его начало размещено в доступной области. Полная видимость не гарантируется."
        }
        Err(_) => {
            "Не удалось подтвердить восстановление размещения; окно открыто без позднего перемещения."
        }
    }
}

pub(crate) fn capture(window: &Window) -> Result<Option<WindowGeometry>, ()> {
    if window.is_fullscreen() || window.is_maximized() {
        return Ok(None);
    }
    let hwnd = own_hwnd(window).ok_or(())?;
    capture_own_window(hwnd).map_err(|_| ())
}

pub(crate) fn ui_sidebar(value: StoredSidebar) -> SidebarPreference {
    match value {
        StoredSidebar::Auto => SidebarPreference::Auto,
        StoredSidebar::Wide => SidebarPreference::Wide,
        StoredSidebar::Compact => SidebarPreference::Compact,
    }
}
fn stored_sidebar(value: SidebarPreference) -> StoredSidebar {
    match value {
        SidebarPreference::Auto => StoredSidebar::Auto,
        SidebarPreference::Wide => StoredSidebar::Wide,
        SidebarPreference::Compact => StoredSidebar::Compact,
    }
}

pub(crate) struct ShellView {
    pub known: bool,
    pub edited: bool,
    pub restore_feedback: &'static str,
    pub capture_failed: bool,
    window_preference: Option<WindowGeometry>,
    last_normal: Option<WindowGeometry>,
    window_dirty: bool,
    sidebar_dirty: bool,
    groups_dirty: [bool; 3],
    dirty_since: Option<Instant>,
}

impl ShellView {
    pub fn new(
        initial: Option<ShellPreferences>,
        baseline: Result<Option<WindowGeometry>, ()>,
        restore_feedback: &'static str,
    ) -> Self {
        Self {
            known: initial.is_some(),
            edited: false,
            restore_feedback,
            capture_failed: baseline.is_err(),
            window_preference: initial.and_then(|preferences| preferences.window),
            last_normal: baseline.ok().flatten(),
            window_dirty: false,
            sidebar_dirty: false,
            groups_dirty: [false; 3],
            dirty_since: None,
        }
    }

    fn mark_changed(&mut self, now: Instant) {
        self.edited = true;
        self.dirty_since = Some(now);
    }
    pub fn dirty(&self) -> bool {
        self.dirty_since.is_some()
    }
    pub fn due(&self, now: Instant) -> bool {
        self.known
            && self
                .dirty_since
                .is_some_and(|start| now.saturating_duration_since(start) >= SAVE_DEBOUNCE)
    }
    pub fn record_normal(
        &mut self,
        sample: Result<Option<WindowGeometry>, ()>,
        now: Instant,
    ) -> bool {
        let failed = sample.is_err();
        let feedback_changed = self.capture_failed != failed;
        self.capture_failed = failed;
        let Ok(Some(current)) = sample else {
            return feedback_changed;
        };
        let previous = self.last_normal.replace(current);
        // First successful sample establishes a baseline, not a user move.
        // Never save a startup default, monitor clamp, minimized/maximized
        // rectangle, or fabricated position just because the store is late.
        if previous.is_none() || previous == Some(current) {
            return feedback_changed;
        }
        if self.window_preference != Some(current) {
            self.window_preference = Some(current);
            self.window_dirty = true;
            self.mark_changed(now);
            return true;
        }
        feedback_changed
    }

    pub fn mark_sidebar(&mut self, now: Instant) {
        self.sidebar_dirty = true;
        self.mark_changed(now);
    }
    pub fn mark_group(&mut self, index: usize, now: Instant) {
        self.groups_dirty[index] = true;
        self.mark_changed(now);
    }

    /// Only merge an initially unknown base once. A late store response may
    /// fill untouched navigation fields, but never changes actual window
    /// placement or overwrites edits the user already made in this session.
    pub fn merge_loaded(
        &mut self,
        loaded: ShellPreferences,
        sidebar: &mut SidebarPreference,
        groups: &mut [bool; 3],
    ) {
        if self.known {
            return;
        }
        if !self.window_dirty {
            self.window_preference = loaded.window;
        }
        if !self.sidebar_dirty {
            *sidebar = ui_sidebar(loaded.sidebar);
        }
        for (index, group) in groups.iter_mut().enumerate() {
            if !self.groups_dirty[index] {
                *group = loaded.groups_expanded[index];
            }
        }
        self.known = true;
    }

    /// A shell write combines the latest local edits with the actual loaded
    /// baseline. Do not write defaults over unknown preferences after an error.
    pub fn take_save(
        &mut self,
        sidebar: SidebarPreference,
        groups: [bool; 3],
        force: bool,
    ) -> Option<ShellPreferences> {
        if !self.known || (!self.dirty() && !force) {
            return None;
        }
        self.dirty_since = None;
        Some(ShellPreferences {
            window: self.window_preference,
            sidebar: stored_sidebar(sidebar),
            groups_expanded: groups,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_preferences_preserve_current_edits_and_never_save_startup_bounds() {
        let saved = WindowGeometry::new(0, 0, 1280, 800, 96).unwrap();
        let initial = WindowGeometry::new(-200, 200, 1200, 700, 96).unwrap();
        let moved = WindowGeometry::new(-50, 200, 1200, 700, 96).unwrap();
        let now = Instant::now();
        let mut shell = ShellView::new(None, Ok(Some(initial)), "test");
        let mut sidebar = SidebarPreference::Compact;
        let mut groups = [true, false, true];
        assert!(!shell.record_normal(Ok(Some(initial)), now));
        assert!(!shell.dirty());
        shell.record_normal(Ok(Some(moved)), now);
        shell.mark_sidebar(now);
        shell.mark_group(1, now);
        assert!(shell.take_save(sidebar, groups, true).is_none());
        shell.merge_loaded(
            ShellPreferences {
                window: Some(saved),
                sidebar: StoredSidebar::Wide,
                groups_expanded: [false, true, false],
            },
            &mut sidebar,
            &mut groups,
        );
        assert_eq!(groups, [false, false, false]);
        assert!(matches!(sidebar, SidebarPreference::Compact));
        assert!(!shell.due(now));
        assert!(shell.due(now + SAVE_DEBOUNCE));
        assert_eq!(
            shell.take_save(sidebar, groups, false).unwrap().window,
            Some(moved)
        );
        assert!(!shell.record_normal(Ok(None), now));
        assert!(!shell.dirty());
    }
}
