//! Bounded native metadata and icon observations. Nothing here authorizes
//! execution of an installer, an associated executable or a removal target.
#[cfg(windows)]
mod msi_template;
mod pe;
#[cfg(windows)]
mod qualify;
#[cfg(windows)]
mod supplement;
#[cfg(windows)]
mod trust;
use rustyclear_domain::{
    Application, Architecture, EvidenceShortcutHint, FileIdentity, SignatureStatus, WindowsText,
};
use std::{
    collections::VecDeque,
    fmt,
    sync::{Arc, atomic::AtomicBool},
};

/// Only used with the independently qualified retained protected helper file.
/// No path resolution, resource/version reads or executable mapping.
#[cfg(windows)]
pub(crate) fn inspect_executable_header(
    file: &mut std::fs::File,
    len: u64,
) -> Result<(Architecture, EmbeddedSignature), MetadataError> {
    pe::read_executable_header(file, len)
}
/// Only used with the independently qualified exact selected Portable EXE,
/// after the user separately enables its bounded header inspection.
#[cfg(windows)]
pub(crate) fn inspect_portable_header(
    file: &mut std::fs::File,
    len: u64,
) -> Result<Architecture, MetadataError> {
    pe::read_portable_architecture(file, len)
}
#[cfg(windows)]
pub(crate) fn verify_held_executable_signature(
    file: &std::fs::File,
    path: &WindowsText,
    embedded: EmbeddedSignature,
) -> SignatureStatus {
    trust::verify_held(file, path, embedded)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileStamp {
    pub identity: FileIdentity,
    pub logical_size: u64,
    pub last_write: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RegisteredIconEvidence {
    pub width: u32,
    pub height: u32,
    /// Straight alpha BGRA, exact width * height * 4 bytes, no encoded data.
    pub bgra: Arc<[u8]>,
    pub stamp: FileStamp,
    pub resource_index: i32,
}
pub type DecodedIcon = RegisteredIconEvidence;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbeddedSignature {
    Present,
    Absent,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociationSource {
    AppPathsMachine,
    AppPathsCurrentUser,
    StartMenuCurrentUser,
    StartMenuCommon,
    DesktopCurrentUser,
    DesktopCommon,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BinaryEvidence {
    pub identity: FileIdentity,
    pub stamp: FileStamp,
    pub path: WindowsText,
    pub architecture: Architecture,
    /// Cache-only embedded Authenticode provider result; no online revocation or catalog proof.
    pub signature: SignatureStatus,
    pub embedded_signature: EmbeddedSignature,
    pub version: Option<String>,
    pub provenance: AssociationSource,
    /// Existing refresh-only exact shortcut proof hints. No raw bytes or
    /// target command is retained; not a persisted inventory field.
    pub shortcuts: Vec<EvidenceShortcutHint>,
    pub shortcut_hints_limited: bool,
}
pub type AssociatedExecutable = BinaryEvidence;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupplementalStatus {
    Complete,
    Partial,
    Unavailable,
    Cancelled,
    Truncated,
    NotRun,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupplementalCoverage {
    pub source: AssociationSource,
    pub status: SupplementalStatus,
    pub observed: u32,
    pub accepted: u32,
    pub issue_count: u32,
}

#[derive(Clone)]
struct SupplementalLink {
    source: AssociationSource,
    target: WindowsText,
    shortcut: Option<EvidenceShortcutHint>,
    shortcut_limited: bool,
}

#[derive(Default)]
pub struct SupplementalIndex {
    pub coverage: Vec<SupplementalCoverage>,
    links: Vec<SupplementalLink>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataError {
    InvalidRecord,
    UnsupportedScope,
    MissingLocation,
    MalformedReference,
    UnsafePath,
    ProtectedPath,
    OutsideInstallRoot,
    Changed,
    UnsupportedFormat,
    Limit,
    MalformedPe,
    MalformedIcon,
    Ambiguous,
    Cancelled,
    Native {
        operation: &'static str,
        hresult: i32,
    },
    Io {
        win32: Option<i32>,
    },
    Unsupported,
}

impl fmt::Display for MetadataError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Native { operation, hresult } => {
                write!(formatter, "{operation}: HRESULT 0x{:08X}", hresult as u32)
            }
            Self::Io { win32 } => write!(formatter, "Metadata I/O error: {win32:?}"),
            Self::InvalidRecord => formatter.write_str("Invalid registration record"),
            Self::UnsupportedScope => formatter.write_str("Registration scope not supported"),
            Self::MissingLocation => {
                formatter.write_str("Verified installation location is unavailable")
            }
            Self::MalformedReference => {
                formatter.write_str("Malformed registration resource reference")
            }
            Self::UnsafePath => formatter.write_str("Unsafe local resource path"),
            Self::ProtectedPath => {
                formatter.write_str("Protected or unsupported resource location")
            }
            Self::OutsideInstallRoot => {
                formatter.write_str("Resource is outside the verified installation root")
            }
            Self::Changed => formatter.write_str("Resource identity or metadata changed"),
            Self::UnsupportedFormat => formatter.write_str("Unsupported resource format"),
            Self::Limit => formatter.write_str("Resource exceeds bounded metadata limits"),
            Self::MalformedPe => formatter.write_str("Malformed PE metadata"),
            Self::MalformedIcon => formatter.write_str("Malformed icon resource"),
            Self::Ambiguous => {
                formatter.write_str("Multiple distinct associated executable candidates")
            }
            Self::Cancelled => formatter.write_str("Supplemental metadata scan cancelled"),
            Self::Unsupported => formatter.write_str("Native metadata requires supported Windows"),
        }
    }
}
impl std::error::Error for MetadataError {}

#[derive(Default)]
pub struct IconCache {
    entries: VecDeque<(FileStamp, i32, Arc<RegisteredIconEvidence>)>,
    bytes: usize,
}
impl IconCache {
    pub fn new() -> Self {
        Self::default()
    }
    fn get(&mut self, stamp: FileStamp, index: i32) -> Option<Arc<RegisteredIconEvidence>> {
        let position = self
            .entries
            .iter()
            .position(|(key, slot, _)| *key == stamp && *slot == index)?;
        let entry = self.entries.remove(position)?;
        let image = entry.2.clone();
        self.entries.push_back(entry);
        Some(image)
    }
    fn put(&mut self, image: Arc<RegisteredIconEvidence>) {
        // Remove stale revisions of this exact physical identity/index.
        self.entries.retain(|(stamp, index, _)| {
            stamp.identity != image.stamp.identity || *index != image.resource_index
        });
        self.bytes = self
            .entries
            .iter()
            .map(|(_, _, image)| image.bgra.len())
            .sum();
        let size = image.bgra.len();
        if size > 8 * 1024 * 1024 {
            return;
        }
        while self.entries.len() >= 128 || self.bytes.saturating_add(size) > 8 * 1024 * 1024 {
            if let Some((_, _, old)) = self.entries.pop_front() {
                self.bytes = self.bytes.saturating_sub(old.bgra.len());
            } else {
                break;
            }
        }
        self.bytes += size;
        self.entries
            .push_back((image.stamp, image.resource_index, image));
    }
}

#[derive(Clone)]
pub struct VerifiedInstallLocation {
    path: WindowsText,
    pub stamp: FileStamp,
}
impl VerifiedInstallLocation {
    pub fn display_text(&self) -> &WindowsText {
        &self.path
    }
}

/// Strictly parse an inert DisplayIcon string, never a command or shell resource.
pub(crate) fn parse_icon_reference(raw: &WindowsText) -> Result<(WindowsText, i32), MetadataError> {
    fn trim(mut value: &[u16]) -> &[u16] {
        while value.first().is_some_and(|c| matches!(*c, 9 | 32)) {
            value = &value[1..];
        }
        while value.last().is_some_and(|c| matches!(*c, 9 | 32)) {
            value = &value[..value.len() - 1];
        }
        value
    }
    fn parse_index(value: &[u16]) -> Result<i32, MetadataError> {
        let value = String::from_utf16(value).map_err(|_| MetadataError::MalformedReference)?;
        let number = value
            .parse::<i32>()
            .map_err(|_| MetadataError::MalformedReference)?;
        if number.unsigned_abs() > 65535 {
            return Err(MetadataError::MalformedReference);
        }
        Ok(number)
    }
    let raw = trim(raw.as_wide());
    if raw.is_empty() {
        return Err(MetadataError::MalformedReference);
    }
    let (path, index) = if raw[0] == 34 {
        let end = raw[1..]
            .iter()
            .position(|c| *c == 34)
            .map(|p| p + 1)
            .ok_or(MetadataError::MalformedReference)?;
        let suffix = trim(&raw[end + 1..]);
        let index = if suffix.is_empty() {
            0
        } else if suffix[0] == 44 {
            parse_index(trim(&suffix[1..]))?
        } else {
            return Err(MetadataError::MalformedReference);
        };
        (&raw[1..end], index)
    } else {
        if raw.contains(&34) {
            return Err(MetadataError::MalformedReference);
        }
        match raw.iter().rposition(|c| *c == 44) {
            Some(end) => {
                if raw[..end].contains(&44) {
                    return Err(MetadataError::MalformedReference);
                }
                (trim(&raw[..end]), parse_index(trim(&raw[end + 1..]))?)
            }
            None => (raw, 0),
        }
    };
    if path.iter().any(|c| *c < 32 || matches!(*c, 34 | 37)) {
        return Err(MetadataError::MalformedReference);
    }
    let text = WindowsText::new(path.to_vec()).map_err(|_| MetadataError::MalformedReference)?;
    Ok((text, index))
}

#[cfg(windows)]
pub fn verify_install_location(
    application: &Application,
) -> Result<VerifiedInstallLocation, MetadataError> {
    qualify::verify_install_location(application)
}
#[cfg(not(windows))]
pub fn verify_install_location(_: &Application) -> Result<VerifiedInstallLocation, MetadataError> {
    Err(MetadataError::Unsupported)
}
#[cfg(windows)]
pub fn open_verified_install_folder(
    application: &Application,
    expected: &VerifiedInstallLocation,
    cancel: &AtomicBool,
) -> Result<(), MetadataError> {
    qualify::open_verified_install_folder(application, expected, cancel)
}
#[cfg(not(windows))]
pub fn open_verified_install_folder(
    _: &Application,
    _: &VerifiedInstallLocation,
    _: &AtomicBool,
) -> Result<(), MetadataError> {
    Err(MetadataError::Unsupported)
}

#[cfg(windows)]
pub fn load_registered_icon(
    application: &Application,
    reference: &WindowsText,
    cache: &mut IconCache,
) -> Result<Option<Arc<RegisteredIconEvidence>>, MetadataError> {
    let (path, index) = parse_icon_reference(reference)?;
    let mut verified = qualify::open_icon(application, &path)?;
    let stamp = verified.stamp;
    if let Some(image) = cache.get(stamp, index) {
        verified.recheck()?;
        return Ok(Some(image));
    }
    let extension = verified.extension();
    let pixels = if extension.eq_ignore_ascii_case("ico") {
        if index != 0 {
            return Ok(None);
        }
        pe::read_ico(&mut verified.file, stamp.logical_size)?
    } else {
        pe::read_pe_icon(&mut verified.file, stamp.logical_size, index)?
    };
    verified.recheck()?;
    let Some((width, height, bgra)) = pixels else {
        return Ok(None);
    };
    let image = Arc::new(RegisteredIconEvidence {
        width,
        height,
        bgra: bgra.into(),
        stamp,
        resource_index: index,
    });
    cache.put(image.clone());
    Ok(Some(image))
}
#[cfg(not(windows))]
pub fn load_registered_icon(
    _: &Application,
    _: &WindowsText,
    _: &mut IconCache,
) -> Result<Option<Arc<RegisteredIconEvidence>>, MetadataError> {
    Err(MetadataError::Unsupported)
}

pub fn inspect_registered_icon(
    application: &Application,
    reference: &WindowsText,
) -> Result<Option<RegisteredIconEvidence>, MetadataError> {
    load_registered_icon(application, reference, &mut IconCache::new())
        .map(|result| result.map(|image| (*image).clone()))
}

/// Strict direct LinkInfo proof subset, never Shell Link resolution.
/// Only used by the exact consent-bound C2 worker on its held .lnk file.
#[cfg(windows)]
pub(crate) fn strict_shortcut_target(bytes: &[u8]) -> Option<WindowsText> {
    supplement::strict_shortcut_target(bytes)
}

#[cfg(windows)]
pub fn gather_supplemental(cancel: &AtomicBool) -> SupplementalIndex {
    supplement::gather(cancel)
}
#[cfg(not(windows))]
pub fn gather_supplemental(_: &AtomicBool) -> SupplementalIndex {
    SupplementalIndex::default()
}

#[cfg(windows)]
pub fn inspect_associated_executable(
    application: &Application,
    index: &SupplementalIndex,
) -> Result<Option<AssociatedExecutable>, MetadataError> {
    supplement::inspect_associated(application, index)
}
#[cfg(not(windows))]
pub fn inspect_associated_executable(
    _: &Application,
    _: &SupplementalIndex,
) -> Result<Option<AssociatedExecutable>, MetadataError> {
    Err(MetadataError::Unsupported)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsiTemplateEvidence {
    pub architecture: Architecture,
    pub package: FileStamp,
}
#[cfg(windows)]
pub(crate) use msi_template::read_msi_template;

#[cfg(test)]
mod tests {
    use super::*;
    fn w(s: &str) -> WindowsText {
        WindowsText::new(s.encode_utf16().collect()).expect("fixture")
    }
    #[test]
    fn icon_cache_rejects_stale_file_stamp_and_bounds_entries() {
        let stamp = FileStamp {
            identity: FileIdentity {
                volume_serial: 1,
                file_id: [2; 16],
            },
            logical_size: 10,
            last_write: 1,
        };
        let pixel = Arc::new(RegisteredIconEvidence {
            width: 1,
            height: 1,
            bgra: Arc::from([1u8, 2, 3, 4]),
            stamp,
            resource_index: 0,
        });
        let mut cache = IconCache::new();
        cache.put(pixel.clone());
        assert_eq!(cache.get(stamp, 0).map(|p| p.bgra[0]), Some(1));
        let changed = FileStamp {
            last_write: 2,
            ..stamp
        };
        assert!(cache.get(changed, 0).is_none());
        for index in 1..129 {
            cache.put(Arc::new(RegisteredIconEvidence {
                resource_index: index,
                ..(*pixel).clone()
            }));
        }
        assert_eq!(cache.entries.len(), 128);
        assert!(cache.get(stamp, 0).is_none());
    }
    #[test]
    fn icon_reference_parses_only_single_path_and_index() {
        let (path, index) =
            parse_icon_reference(&w(r#""C:\Apps\Example, Inc\app.exe",-12"#)).expect("fixture");
        assert_eq!(path.display_lossy(), r"C:\Apps\Example, Inc\app.exe");
        assert_eq!(index, -12);
        for bad in [
            r#""C:\Apps\app.exe" --run"#,
            r"C:\a,b,c.exe",
            r"%SystemRoot%\a.exe,0",
            r"C:\a.exe,abc",
        ] {
            assert!(parse_icon_reference(&w(bad)).is_err());
        }
    }
}
