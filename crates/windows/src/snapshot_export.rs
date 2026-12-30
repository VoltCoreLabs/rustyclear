//! Explicit redacted report export. The modal picker chooses a path only;
//! the separate worker consumes the opaque target and typed report document.
use rustyclear_domain::{
    SnapshotExportDocument, SnapshotExportWriteResult, SnapshotExportWriteStatus, UserSid,
};
#[cfg(any(windows, test))]
use rustyclear_domain::{WindowsText, snapshot_label_safe, snapshot_literal_file_path_valid};
use std::{fmt, num::NonZeroIsize, sync::atomic::AtomicBool, time::Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotExportPickerError {
    InvalidWindow,
    ApartmentUnavailable,
    DialogUnavailable,
    InvalidSelection,
    Unsupported,
}
impl fmt::Display for SnapshotExportPickerError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidWindow => "Окно выбора недоступно",
            Self::ApartmentUnavailable => "Поток диалога недоступен",
            Self::DialogUnavailable => "Не удалось открыть диалог выбора",
            Self::InvalidSelection => "Выберите поддерживаемый локальный путь JSON",
            Self::Unsupported => "Диалог не поддерживается",
        })
    }
}
impl std::error::Error for SnapshotExportPickerError {}

/// Owns only the actual selected literal path, not COM objects or handles.
/// No public constructor or clone; choosing this target does not create it.
pub struct SnapshotExportTarget {
    #[cfg(windows)]
    path: WindowsText,
    display_path: String,
}
impl SnapshotExportTarget {
    pub fn display_path(&self) -> &str {
        &self.display_path
    }
    #[cfg(windows)]
    fn from_path(path: WindowsText) -> Result<Self, SnapshotExportPickerError> {
        let display_path =
            safe_target_path(&path).ok_or(SnapshotExportPickerError::InvalidSelection)?;
        Ok(Self { path, display_path })
    }
}

/// Additional pure lexical validation; physical owner, root and parent
/// qualification is independently performed by the explicit save worker.
#[cfg(any(windows, test))]
pub(crate) fn safe_target_path(path: &WindowsText) -> Option<String> {
    let raw = path.as_wide();
    if !(4..=259).contains(&raw.len())
        || !matches!(raw[0], 65..=90 | 97..=122)
        || raw[1..3] != [58, 92]
        || !snapshot_literal_file_path_valid(path)
    {
        return None;
    }
    let display = String::from_utf16(raw).ok()?;
    if !snapshot_label_safe(&display) {
        return None;
    }
    let leaf = display.rsplit('\\').next()?;
    let suffix = leaf.as_bytes().get(leaf.len().checked_sub(5)?..)?;
    (leaf.len() > 5 && suffix.eq_ignore_ascii_case(b".json")).then_some(display)
}

#[cfg(windows)]
mod picker;
#[cfg(windows)]
pub fn choose_snapshot_export_target(
    hwnd: NonZeroIsize,
) -> Result<Option<SnapshotExportTarget>, SnapshotExportPickerError> {
    picker::choose(hwnd)
}
#[cfg(not(windows))]
pub fn choose_snapshot_export_target(
    _: NonZeroIsize,
) -> Result<Option<SnapshotExportTarget>, SnapshotExportPickerError> {
    Err(SnapshotExportPickerError::Unsupported)
}

/// Only the closed document can reach the writer, never arbitrary UI bytes.
#[cfg(windows)]
pub fn write_snapshot_export(
    document: &SnapshotExportDocument,
    target: SnapshotExportTarget,
    expected_owner: &UserSid,
    deadline: Instant,
    cancel: &AtomicBool,
) -> SnapshotExportWriteResult {
    if safe_target_path(&target.path).as_deref() != Some(target.display_path()) {
        return SnapshotExportWriteResult {
            status: SnapshotExportWriteStatus::UnsafeOrUnavailable,
            bytes_written: 0,
        };
    }
    crate::evidence::snapshot_export::write(
        document,
        &target.path,
        expected_owner,
        deadline,
        cancel,
    )
}
#[cfg(not(windows))]
pub fn write_snapshot_export(
    _: &SnapshotExportDocument,
    _: SnapshotExportTarget,
    _: &UserSid,
    _: Instant,
    _: &AtomicBool,
) -> SnapshotExportWriteResult {
    SnapshotExportWriteResult {
        status: SnapshotExportWriteStatus::Unsupported,
        bytes_written: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_json_target_shape_is_literal_and_displayable() {
        let valid = WindowsText::new(
            r"C:\Users\Fixture\Documents\rustyclear-report.json"
                .encode_utf16()
                .collect(),
        )
        .unwrap();
        assert_eq!(
            safe_target_path(&valid).as_deref(),
            Some(r"C:\Users\Fixture\Documents\rustyclear-report.json")
        );
        for rejected in [
            r"\\?\C:\Users\Fixture\Documents\r.json",
            r"\\server\share\r.json",
            r"C:\Users\Fixture\..\r.json",
            r"C:\Users\Fixture\r.json:stream",
            r"C:\Users\Fixture\NUL.json",
            r"C:\Users\FIXTUR~1\r.json",
            r"C:\Users\Fixture\r.txt",
            r"C:\Users\Fixture\.json",
            r"C:\Users\S-1-5-21-1\r.json",
        ] {
            let path = WindowsText::new(rejected.encode_utf16().collect()).unwrap();
            assert!(safe_target_path(&path).is_none());
        }
    }
}
