//! Explicit redacted report export. The modal picker chooses a path only;
//! the separate worker consumes the opaque format-bound target and typed
//! report document.
use rustyclear_domain::{
    SnapshotExportDocument, SnapshotExportFormat, SnapshotExportWriteResult,
    SnapshotExportWriteStatus, UserSid,
};
#[cfg(any(windows, test))]
use rustyclear_domain::{WindowsText, snapshot_export_destination_label};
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
            Self::InvalidSelection => "Выберите поддерживаемый локальный путь выбранного формата",
            Self::Unsupported => "Диалог не поддерживается",
        })
    }
}
impl std::error::Error for SnapshotExportPickerError {}

/// Owns only the actual selected literal path and chosen format, not COM
/// objects or handles.
/// No public constructor or clone; choosing this target does not create it.
pub struct SnapshotExportTarget {
    #[cfg(windows)]
    path: WindowsText,
    display_path: String,
    format: SnapshotExportFormat,
}
impl SnapshotExportTarget {
    pub fn display_path(&self) -> &str {
        &self.display_path
    }
    pub fn format(&self) -> SnapshotExportFormat {
        self.format
    }
    #[cfg(windows)]
    fn from_path(
        path: WindowsText,
        format: SnapshotExportFormat,
    ) -> Result<Self, SnapshotExportPickerError> {
        let display_path = snapshot_export_destination_label(&path, format)
            .ok_or(SnapshotExportPickerError::InvalidSelection)?;
        Ok(Self {
            path,
            display_path,
            format,
        })
    }
}

#[cfg(windows)]
mod picker;
#[cfg(windows)]
pub fn choose_snapshot_export_target(
    hwnd: NonZeroIsize,
    format: SnapshotExportFormat,
) -> Result<Option<SnapshotExportTarget>, SnapshotExportPickerError> {
    picker::choose(hwnd, format)
}
#[cfg(not(windows))]
pub fn choose_snapshot_export_target(
    _: NonZeroIsize,
    _: SnapshotExportFormat,
) -> Result<Option<SnapshotExportTarget>, SnapshotExportPickerError> {
    Err(SnapshotExportPickerError::Unsupported)
}

/// Only the closed document can reach the writer, never arbitrary UI bytes.
#[cfg(windows)]
pub fn write_snapshot_export(
    document: &SnapshotExportDocument,
    format: SnapshotExportFormat,
    target: SnapshotExportTarget,
    expected_owner: &UserSid,
    deadline: Instant,
    cancel: &AtomicBool,
) -> SnapshotExportWriteResult {
    if target.format() != format
        || snapshot_export_destination_label(&target.path, format).as_deref()
            != Some(target.display_path())
    {
        return SnapshotExportWriteResult {
            status: SnapshotExportWriteStatus::UnsafeOrUnavailable,
            bytes_written: 0,
        };
    }
    crate::evidence::snapshot_export::write(
        document,
        format,
        &target.path,
        expected_owner,
        deadline,
        cancel,
    )
}
#[cfg(not(windows))]
pub fn write_snapshot_export(
    _: &SnapshotExportDocument,
    _: SnapshotExportFormat,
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
    fn selected_target_shape_is_literal_displayable_and_format_bound() {
        use SnapshotExportFormat::{Csv, Html, Json};
        for (format, spelling) in [
            (Json, r"C:\Users\Fixture\Documents\rustyclear-report.json"),
            (Csv, r"C:\Users\Fixture\Documents\rustyclear-report.csv"),
            (Html, r"C:\Users\Fixture\Documents\rustyclear-report.html"),
        ] {
            let valid = WindowsText::new(spelling.encode_utf16().collect()).unwrap();
            for selected in [Json, Csv, Html] {
                assert_eq!(
                    snapshot_export_destination_label(&valid, selected).as_deref(),
                    (selected == format).then_some(spelling)
                );
            }
        }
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
            assert!(snapshot_export_destination_label(&path, Json).is_none());
        }
    }
}
