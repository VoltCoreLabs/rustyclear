use rustyclear_domain::{IdentityKey, NativeErrorCode, WindowsText};
use std::fmt;

pub const MAX_VALUE_BYTES: usize = 64 * 1024;

/// Only these fixed registration sources are queried. LoadedCurrentUser is the
/// current user's already loaded SID hive, an alias of logical HKCU (not scanned twice).
/// ExplicitLoadedUser is opt-in only, never part of default discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DiscoverySource {
    ArpMachine32,
    ArpMachine64,
    ArpCurrentUser,
    ArpLoadedCurrentUser,
    MsiMachine,
    MsiUserManaged,
    MsiUserUnmanaged,
    ArpExplicitLoadedUser,
}

impl DiscoverySource {
    /// Default machine/current-user sources. The explicit foreign source is never automatic.
    pub const ALL: [Self; 7] = [
        Self::ArpMachine32,
        Self::ArpMachine64,
        Self::ArpCurrentUser,
        Self::ArpLoadedCurrentUser,
        Self::MsiMachine,
        Self::MsiUserManaged,
        Self::MsiUserUnmanaged,
    ];
    #[cfg(windows)]
    pub(super) const COVERAGE_SLOTS: [Self; 8] = [
        Self::ArpMachine32,
        Self::ArpMachine64,
        Self::ArpCurrentUser,
        Self::ArpLoadedCurrentUser,
        Self::MsiMachine,
        Self::MsiUserManaged,
        Self::MsiUserUnmanaged,
        Self::ArpExplicitLoadedUser,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceStatus {
    Complete,
    Partial,
    Unavailable,
    Cancelled,
    Truncated,
    AliasSatisfied,
    NotRun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveryStatus {
    Complete,
    Partial,
    Cancelled,
    Truncated,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceCoverage {
    pub source: DiscoverySource,
    pub status: SourceStatus,
    pub observed: u32,
    pub emitted: u32,
    pub skipped: u32,
    pub issue_count: u32,
}

impl SourceCoverage {
    pub(crate) const fn new(source: DiscoverySource) -> Self {
        Self {
            source,
            status: SourceStatus::NotRun,
            observed: 0,
            emitted: 0,
            skipped: 0,
            issue_count: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueStage {
    Scope,
    Open,
    Enumerate,
    ReadValue,
    Decode,
    Limit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueKind {
    AccessDenied,
    NativeFailure,
    ChangedDuringScan,
    MalformedValue,
    SymbolicLink,
    ScopeMismatch,
    ImpersonatedThread,
    LimitExceeded,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryIssue {
    pub source: DiscoverySource,
    pub stage: IssueStage,
    pub kind: IssueKind,
    pub native_code: Option<NativeErrorCode>,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoverySummary {
    pub status: DiscoveryStatus,
    pub sources: Vec<SourceCoverage>,
    pub issues: Vec<DiscoveryIssue>,
    pub records_emitted: u32,
}

/// Events carry native observations, never commands authorized for execution.
/// The records intentionally do not implement Debug, to avoid logging raw data.
pub enum DiscoveryEvent {
    SourceStarted(DiscoverySource),
    Batch(Vec<DiscoveryRecord>),
    SourceFinished(SourceCoverage),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArpProperty {
    DisplayName,
    DisplayVersion,
    Publisher,
    InstallLocation,
    InstallDate,
    UninstallString,
    QuietUninstallString,
    DisplayIcon,
    EstimatedSize,
    WindowsInstaller,
    SystemComponent,
    NoRemove,
    ModifyPath,
    ParentKeyName,
    UrlInfoAbout,
}

impl ArpProperty {
    pub const ALL: [Self; 15] = [
        Self::DisplayName,
        Self::DisplayVersion,
        Self::Publisher,
        Self::InstallLocation,
        Self::InstallDate,
        Self::UninstallString,
        Self::QuietUninstallString,
        Self::DisplayIcon,
        Self::EstimatedSize,
        Self::WindowsInstaller,
        Self::SystemComponent,
        Self::NoRemove,
        Self::ModifyPath,
        Self::ParentKeyName,
        Self::UrlInfoAbout,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::DisplayName => "DisplayName",
            Self::DisplayVersion => "DisplayVersion",
            Self::Publisher => "Publisher",
            Self::InstallLocation => "InstallLocation",
            Self::InstallDate => "InstallDate",
            Self::UninstallString => "UninstallString",
            Self::QuietUninstallString => "QuietUninstallString",
            Self::DisplayIcon => "DisplayIcon",
            Self::EstimatedSize => "EstimatedSize",
            Self::WindowsInstaller => "WindowsInstaller",
            Self::SystemComponent => "SystemComponent",
            Self::NoRemove => "NoRemove",
            Self::ModifyPath => "ModifyPath",
            Self::ParentKeyName => "ParentKeyName",
            Self::UrlInfoAbout => "URLInfoAbout",
        }
    }

    pub const fn is_dword(self) -> bool {
        matches!(
            self,
            Self::EstimatedSize | Self::WindowsInstaller | Self::SystemComponent | Self::NoRemove
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueDecodeError {
    TooLarge,
    WrongType,
    InvalidLength,
    EmbeddedNul,
}

impl fmt::Display for ValueDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooLarge => "registry value exceeds limit",
            Self::WrongType => "unexpected registry value type",
            Self::InvalidLength => "invalid registry value length",
            Self::EmbeddedNul => "embedded NUL in registry text",
        })
    }
}
impl std::error::Error for ValueDecodeError {}

/// Exact raw value bytes. Decoding never expands environment strings or
/// interprets strings as paths or commands.
#[derive(Clone, PartialEq, Eq)]
pub struct RawRegistryValue {
    pub registry_type: u32,
    bytes: Vec<u8>,
}

impl RawRegistryValue {
    pub fn new(registry_type: u32, bytes: Vec<u8>) -> Result<Self, ValueDecodeError> {
        if bytes.len() > MAX_VALUE_BYTES {
            return Err(ValueDecodeError::TooLarge);
        }
        Ok(Self {
            registry_type,
            bytes,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn text_utf16(&self) -> Result<Option<WindowsText>, ValueDecodeError> {
        // Documented Win32 REG_SZ=1, REG_EXPAND_SZ=2. Preserve unpaired code units.
        if !matches!(self.registry_type, 1 | 2) {
            return Err(ValueDecodeError::WrongType);
        }
        if !self.bytes.len().is_multiple_of(2) {
            return Err(ValueDecodeError::InvalidLength);
        }
        let mut wide: Vec<u16> = self
            .bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        // RegQueryValueEx doesn't guarantee a terminal NUL; use the exact byte count.
        while wide.last() == Some(&0) {
            wide.pop();
        }
        if wide.is_empty() {
            return Ok(None);
        }
        if wide.contains(&0) {
            return Err(ValueDecodeError::EmbeddedNul);
        }
        WindowsText::new(wide)
            .map(Some)
            .map_err(|_| ValueDecodeError::TooLarge)
    }

    pub fn dword(&self) -> Result<u32, ValueDecodeError> {
        // Documented REG_DWORD=4 (little-endian), not big-endian or a numeric string.
        if self.registry_type != 4 {
            return Err(ValueDecodeError::WrongType);
        }
        let bytes: [u8; 4] = self
            .bytes
            .as_slice()
            .try_into()
            .map_err(|_| ValueDecodeError::InvalidLength)?;
        Ok(u32::from_le_bytes(bytes))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ArpValue {
    pub property: ArpProperty,
    pub value: RawRegistryValue,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ArpRecord {
    pub source: DiscoverySource,
    pub identity: IdentityKey,
    pub values: Vec<ArpValue>,
    pub unavailable: Vec<ArpProperty>,
}

impl ArpRecord {
    pub fn value(&self, property: ArpProperty) -> Option<&RawRegistryValue> {
        self.values
            .iter()
            .find(|value| value.property == property)
            .map(|value| &value.value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsiProperty {
    ProductName,
    Version,
    Publisher,
    InstallLocation,
    InstallDate,
    UrlInfoAbout,
    Template,
}

/// A verified installed product instance. Missing optional properties remain
/// absent. The InstallDate property may describe servicing, not first install.
#[derive(Clone, PartialEq, Eq)]
pub struct MsiRecord {
    pub source: DiscoverySource,
    pub identity: IdentityKey,
    pub product_name: Option<WindowsText>,
    pub version: Option<WindowsText>,
    pub publisher: Option<WindowsText>,
    pub install_location: Option<WindowsText>,
    pub install_date: Option<WindowsText>,
    pub url_info_about: Option<WindowsText>,
    pub template: Option<crate::metadata::MsiTemplateEvidence>,
    pub unavailable: Vec<MsiProperty>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum DiscoveryRecord {
    Arp(ArpRecord),
    Msi(MsiRecord),
}

impl DiscoveryRecord {
    pub const fn source(&self) -> DiscoverySource {
        match self {
            Self::Arp(record) => record.source,
            Self::Msi(record) => record.source,
        }
    }

    pub fn identity(&self) -> &IdentityKey {
        match self {
            Self::Arp(record) => &record.identity,
            Self::Msi(record) => &record.identity,
        }
    }

    #[cfg(windows)]
    pub(crate) fn raw_bytes(&self) -> usize {
        use rustyclear_domain::{MsiContext, RegistryHive};
        let identity_bytes = match self.identity() {
            IdentityKey::Arp { hive, key, .. } => {
                key.as_wide().len() * 2
                    + match hive {
                        RegistryHive::Machine => 0,
                        RegistryHive::User(sid) => sid.as_str().len(),
                    }
            }
            IdentityKey::Msi { context, .. } => {
                16 + match context {
                    MsiContext::Machine => 0,
                    MsiContext::UserManaged(sid) | MsiContext::UserUnmanaged(sid) => {
                        sid.as_str().len()
                    }
                }
            }
            _ => 0,
        };
        let values = match self {
            Self::Arp(record) => record
                .values
                .iter()
                .map(|value| value.value.bytes().len())
                .sum(),
            Self::Msi(record) => [
                &record.product_name,
                &record.version,
                &record.publisher,
                &record.install_location,
                &record.install_date,
                &record.url_info_about,
            ]
            .into_iter()
            .flatten()
            .map(|value| value.as_wide().len() * 2)
            .sum(),
        };
        identity_bytes.saturating_add(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn text_retains_exact_utf16_and_dwords_require_exact_type() {
        let value = RawRegistryValue::new(2, vec![0x00, 0xd8, 0x41, 0, 0, 0]).expect("raw");
        assert_eq!(
            value
                .text_utf16()
                .expect("text")
                .expect("present")
                .as_wide(),
            &[0xd800, 65]
        );
        for bytes in [vec![65], vec![65, 0, 0, 0, 66, 0]] {
            let raw = RawRegistryValue::new(1, bytes).expect("raw");
            assert!(raw.text_utf16().is_err());
        }
        assert_eq!(
            RawRegistryValue::new(4, vec![0, 4, 0, 0])
                .expect("raw")
                .dword(),
            Ok(1024)
        );
        assert!(
            RawRegistryValue::new(5, vec![0, 4, 0, 0])
                .expect("raw")
                .dword()
                .is_err()
        );
    }
}
