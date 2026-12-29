//! Explicit user-selected portable metadata, not installed software identity,
//! ownership, a cleanup target or permission.
use crate::{Architecture, DomainError, FileIdentity, TimestampMs, WindowsText};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const MAX_PORTABLE_ENTRIES: usize = 512;
pub const MAX_PORTABLE_IMMEDIATE_ENTRIES: u32 = 256;
pub const MAX_PORTABLE_PATH_UNITS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortableTargetKind {
    Folder,
    Executable,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableSelection {
    pub kind: PortableTargetKind,
    pub path: WindowsText,
    /// A separately disclosed, current EXE-only header read. Never automatic.
    pub inspect_pe: bool,
}
fn component(part: &[u16]) -> bool {
    if part.is_empty()
        || matches!(part.last(), Some(32 | 46))
        || part.iter().any(|&unit| {
            unit < 32
                || matches!(
                    unit,
                    34 | 37 | 42 | 47 | 58 | 60 | 62 | 63 | 124 | 126 | 127
                )
        })
    {
        return false;
    }
    let name = String::from_utf16_lossy(part).to_ascii_uppercase();
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    if matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return false;
    }
    !["COM", "LPT"].into_iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
}
/// A conservative displayable, literal direct DOS spelling. Native must
/// independently qualify fixed volume, own current owner/ACL, path and root.
pub fn portable_path_units(path: &WindowsText) -> Option<&[u16]> {
    let mut units = path.as_wide();
    if units.len() > MAX_PORTABLE_PATH_UNITS {
        return None;
    }
    if units.starts_with(&[92, 92, 63, 92]) {
        units = &units[4..]
    }
    if units.len() <= 3
        || !matches!(units[0],65..=90|97..=122)
        || units[1..3] != [58, 92]
        || units[3..].split(|unit| *unit == 92).count() > 127
    {
        return None;
    }
    if char::decode_utf16(units.iter().copied()).any(|unit|unit.map_or(true,|ch|ch.is_control()||matches!(ch,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{200b}'..='\u{200d}'|'\u{feff}')))||units[3..].split(|unit|*unit==92).any(|part|!component(part)){return None}
    Some(units)
}
impl PortableSelection {
    pub fn validate(&self) -> Result<(), DomainError> {
        let units = portable_path_units(&self.path).ok_or(DomainError::InvalidWindowsText)?;
        match self.kind {
            PortableTargetKind::Folder if self.inspect_pe => Err(DomainError::InvalidMetadata),
            PortableTargetKind::Executable => {
                let leaf = units
                    .rsplit(|unit| *unit == 92)
                    .next()
                    .ok_or(DomainError::InvalidWindowsText)?;
                if leaf.len() <= 4
                    || !leaf[leaf.len() - 4..]
                        .iter()
                        .zip(b".exe")
                        .all(|(&unit, &expected)| {
                            u8::try_from(unit)
                                .is_ok_and(|byte| byte.eq_ignore_ascii_case(&expected))
                        })
                {
                    return Err(DomainError::InvalidMetadata);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    pub fn drive_letter(&self) -> Option<char> {
        portable_path_units(&self.path).and_then(|path| char::from_u32(u32::from(path[0])))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortableCoverageStatus {
    Complete,
    Partial,
    Truncated,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableCoverage {
    pub status: PortableCoverageStatus,
    /// Direct non-dot entries examined, or exactly one selected executable.
    pub entries_seen: u32,
    pub files: u32,
    pub directories: u32,
    pub skipped: u32,
    pub unique_files: u32,
    /// Actual hardlink file entries omitted from sums; subset of skipped.
    pub hardlinked_entries: u32,
    /// Skipped known-file entries without accepted size, may overlap hardlinks.
    pub unknown_size_files: u32,
    pub issues: u32,
    /// Known unique accepted direct regular file sizes, not a subtree total or reclaim.
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}
impl PortableCoverage {
    pub fn validate(&self, kind: PortableTargetKind) -> Result<(), DomainError> {
        if self.entries_seen > MAX_PORTABLE_IMMEDIATE_ENTRIES
            || u64::from(self.files) + u64::from(self.directories) + u64::from(self.skipped)
                != u64::from(self.entries_seen)
            || self.unique_files > self.files
            || self.hardlinked_entries > self.skipped
            || self.unknown_size_files > self.skipped
            || (self.unique_files == 0 && (self.logical_bytes != 0 || self.allocated_bytes != 0))
            || (self.status == PortableCoverageStatus::Complete
                && (self.skipped != 0 || self.issues != 0 || self.unique_files != self.files))
            || (self.status == PortableCoverageStatus::Partial
                && self.skipped == 0
                && self.issues == 0
                && self.unique_files == self.files)
            || self.issues
                > MAX_PORTABLE_IMMEDIATE_ENTRIES
                    .saturating_mul(2)
                    .saturating_add(2)
        {
            return Err(DomainError::InvalidMetadata);
        }
        if kind == PortableTargetKind::Executable
            && (self.status != PortableCoverageStatus::Complete
                || self.entries_seen != 1
                || self.files != 1
                || self.unique_files != 1
                || self.directories != 0
                || self.skipped != 0)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortablePeStatus {
    NotRequested,
    Unavailable,
    NotPe,
    UnsupportedMachine,
    Observed(Architecture),
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableObservation {
    pub selection: PortableSelection,
    pub identity: FileIdentity,
    pub last_write: u64,
    pub observed_at: TimestampMs,
    pub coverage: PortableCoverage,
    pub pe: PortablePeStatus,
}
impl PortableObservation {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.selection.validate()?;
        self.coverage.validate(self.selection.kind)?;
        if self.identity.file_id == [0; 16]
            || (self.pe == PortablePeStatus::NotRequested) == self.selection.inspect_pe
            || matches!(
                self.pe,
                PortablePeStatus::Observed(Architecture::Unknown | Architecture::Neutral)
            )
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortableObserveError {
    InvalidPath,
    ProtectedOrForeign,
    UnsafePath,
    AccessDeniedOrUnavailable,
    Missing,
    Changed,
    Cancelled,
    Limit,
    Unsupported,
}
impl fmt::Display for PortableObserveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPath => "Неподдерживаемый путь или тип объекта",
            Self::ProtectedOrForeign => {
                "Личная, защищённая, чужая или недостаточно подтверждённая область"
            }
            Self::UnsafePath => "Небезопасный путь или физическая ссылка",
            Self::AccessDeniedOrUnavailable => "Метаданные недоступны",
            Self::Missing => "Выбранный объект отсутствует",
            Self::Changed => "Физическая привязка изменилась",
            Self::Cancelled => "Проверка отменена",
            Self::Limit => "Достигнут предел проверки",
            Self::Unsupported => "Проверка не поддерживается",
        })
    }
}
impl std::error::Error for PortableObserveError {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn portable_scope_and_sizes_never_construct_installed_identity() {
        let path =
            |value: &str| WindowsText::new(value.encode_utf16().collect()).expect("fixture path");
        for value in [
            r"C:\",
            r"C:\folder\*.exe",
            r"C:\folder\COM1.exe",
            r"C:\folder\..\agent.exe",
            r"\\server\share\agent.exe",
            r"C:\folder\file.exe:stream",
            "C:\\folder\\a\u{202e}.exe",
        ] {
            assert!(portable_path_units(&path(value)).is_none());
        }
        let good = PortableSelection {
            kind: PortableTargetKind::Executable,
            path: path(r"D:\Portable\Fixture\agent.exe"),
            inspect_pe: true,
        };
        assert!(good.validate().is_ok());
        let mut observation = PortableObservation {
            selection: good,
            identity: FileIdentity {
                volume_serial: 1,
                file_id: [1; 16],
            },
            last_write: 1,
            observed_at: TimestampMs::new(1).expect("fixture time"),
            coverage: PortableCoverage {
                status: PortableCoverageStatus::Complete,
                entries_seen: 1,
                files: 1,
                directories: 0,
                skipped: 0,
                unique_files: 1,
                hardlinked_entries: 0,
                unknown_size_files: 0,
                issues: 0,
                logical_bytes: 17,
                allocated_bytes: 4096,
            },
            pe: PortablePeStatus::Observed(Architecture::X64),
        };
        assert!(observation.validate().is_ok());
        observation.selection.inspect_pe = false;
        assert!(observation.validate().is_err());
        observation.pe = PortablePeStatus::NotRequested;
        assert!(observation.validate().is_ok());
        observation.coverage.hardlinked_entries = 1;
        assert!(observation.validate().is_err());
    }
}
