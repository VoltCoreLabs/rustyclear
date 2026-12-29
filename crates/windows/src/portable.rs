//! Explicitly added local portable candidates. The picker returns only a
//! selection; observation is a separate consented worker action. Neither
//! authorizes execution, deletion, or installation/ownership claims.
use rustyclear_domain::{
    FileIdentity, PortableObservation, PortableObserveError, PortableSelection, PortableTargetKind,
    WindowsText,
};
use std::{fmt, num::NonZeroIsize, sync::atomic::AtomicBool};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortablePickerError {
    InvalidWindow,
    ApartmentUnavailable,
    DialogUnavailable,
    InvalidSelection,
    Unsupported,
}
impl fmt::Display for PortablePickerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidWindow => "Окно выбора недоступно",
            Self::ApartmentUnavailable => "Поток диалога недоступен",
            Self::DialogUnavailable => "Не удалось открыть диалог выбора",
            Self::InvalidSelection => "Выберите один поддерживаемый локальный объект",
            Self::Unsupported => "Диалог не поддерживается",
        })
    }
}
impl std::error::Error for PortablePickerError {}

#[cfg(windows)]
mod picker;
/// Explicit modal picker on the owning GPUI GUI thread. No application scan.
#[cfg(windows)]
pub fn choose_portable_target(
    hwnd: NonZeroIsize,
    kind: PortableTargetKind,
) -> Result<Option<WindowsText>, PortablePickerError> {
    picker::choose(hwnd, kind)
}
#[cfg(not(windows))]
pub fn choose_portable_target(
    _: NonZeroIsize,
    _: PortableTargetKind,
) -> Result<Option<WindowsText>, PortablePickerError> {
    Err(PortablePickerError::Unsupported)
}
/// Read-only observation of exactly the supplied current-user selection, off
/// UI thread. A replacement must never be adopted on explicit refresh.
#[cfg(windows)]
pub fn observe_portable(
    selection: &PortableSelection,
    expected: Option<FileIdentity>,
    cancel: &AtomicBool,
) -> Result<PortableObservation, PortableObserveError> {
    crate::evidence::portable::observe(selection, expected, cancel)
}
#[cfg(not(windows))]
pub fn observe_portable(
    _: &PortableSelection,
    _: Option<FileIdentity>,
    _: &AtomicBool,
) -> Result<PortableObservation, PortableObserveError> {
    Err(PortableObserveError::Unsupported)
}
