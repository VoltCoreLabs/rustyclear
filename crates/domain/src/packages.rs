//! Separate current-user package registration metadata, never an installed
//! application/operation token or authority to access a reported path.
use crate::{
    DomainError, PackageScanId, Protection, RegisteredPackageId, TimestampMs, UserSid, WindowsText,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_PACKAGE_EXAMINED: u32 = 5000;
pub const MAX_PACKAGE_IDENTITIES: u32 = 20_000;
pub const MAX_PACKAGE_RETAINED_TEXT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PACKAGE_PUBLISHER_UNITS: usize = 2048;
pub const MAX_PACKAGE_LOCATION_UNITS: usize = 4096;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageIdentity {
    pub full_name: String,
    pub family_name: String,
    pub name: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageVersion {
    pub major: u16,
    pub minor: u16,
    pub build: u16,
    pub revision: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageArchitecture {
    X86,
    X64,
    Arm,
    Arm64,
    Neutral,
    X86OnArm64,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageSignatureKind {
    Unknown,
    None,
    Developer,
    Enterprise,
    Store,
    System,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageLocationStatus {
    ReportedAtScan,
    Unavailable,
    NotRequested,
}

fn reserved_stem(value: &str) -> bool {
    let stem = value
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (stem.starts_with("COM") || stem.starts_with("LPT"))
        && matches!(
            stem.get(3..),
            Some("0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        )
}
fn identity_segment(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && !value.ends_with('.')
        && !value.to_ascii_lowercase().starts_with("xn--")
        && !value.to_ascii_lowercase().contains(".xn--")
        && !reserved_stem(value)
}
fn publisher_id(value: &str) -> bool {
    value.len() == 13
        && value
            .bytes()
            .all(|b| b"0123456789abcdefghjkmnpqrstvwxyz".contains(&b.to_ascii_lowercase()))
}
fn version_field(value: &str) -> Option<PackageVersion> {
    let mut parts = value.split('.');
    let mut next = || {
        let v = parts.next()?;
        if v.is_empty()
            || (v.len() > 1 && v.starts_with('0'))
            || !v.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        v.parse::<u16>().ok()
    };
    let version = PackageVersion {
        major: next()?,
        minor: next()?,
        build: next()?,
        revision: next()?,
    };
    parts.next().is_none().then_some(version)
}
fn architecture_field(value: &str) -> Option<PackageArchitecture> {
    Some(match value.to_ascii_lowercase().as_str() {
        "x86" => PackageArchitecture::X86,
        "x64" => PackageArchitecture::X64,
        "arm" => PackageArchitecture::Arm,
        "arm64" => PackageArchitecture::Arm64,
        "neutral" => PackageArchitecture::Neutral,
        "x86a64" => PackageArchitecture::X86OnArm64,
        _ => return None,
    })
}
impl PackageIdentity {
    fn fields(&self) -> Option<(PackageVersion, PackageArchitecture, bool)> {
        if !(30..=127).contains(&self.full_name.len())
            || !(17..=64).contains(&self.family_name.len())
            || !identity_segment(&self.name, 3, 50)
        {
            return None;
        }
        let mut full = self.full_name.split('_');
        let name = full.next()?;
        let version = version_field(full.next()?)?;
        let arch = architecture_field(full.next()?)?;
        let resource = full.next()?;
        let publisher = full.next()?;
        let mut family = self.family_name.split('_');
        let family_name = family.next()?;
        let family_publisher = family.next()?;
        if full.next().is_some()
            || family.next().is_some()
            || !identity_segment(name, 3, 50)
            || !identity_segment(family_name, 3, 50)
            || !(resource.is_empty() || resource == "~" || identity_segment(resource, 1, 30))
            || !publisher_id(publisher)
            || !publisher_id(family_publisher)
            || !name.eq_ignore_ascii_case(&self.name)
            || !name.eq_ignore_ascii_case(family_name)
            || !publisher.eq_ignore_ascii_case(family_publisher)
        {
            return None;
        }
        Some((version, arch, resource == "~"))
    }
    pub fn validate(&self) -> Result<(), DomainError> {
        self.fields()
            .map(|_| ())
            .ok_or(DomainError::InvalidIdentity)
    }
    pub fn validate_owner(&self, owner: &UserSid) -> Result<(), DomainError> {
        self.validate()?;
        let sid = owner.as_str().to_ascii_lowercase();
        if [&self.full_name, &self.family_name, &self.name]
            .into_iter()
            .any(|value| value.to_ascii_lowercase().contains(&sid))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    /// A comparison key for actual ASCII package full names, never a PFN or
    /// reconstructed package identity. Exact original spelling is retained.
    pub fn logical_full_name(&self) -> String {
        self.full_name.to_ascii_lowercase()
    }
    pub fn same_identity(&self, other: &Self) -> bool {
        self.full_name.eq_ignore_ascii_case(&other.full_name)
            && self.family_name.eq_ignore_ascii_case(&other.family_name)
            && self.name.eq_ignore_ascii_case(&other.name)
    }
}
/// Conservative display/privacy filter; the actual optional API datum is
/// omitted, never truncated or rewritten, if it contains a canonical SID.
fn contains_sid_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    for (index, window) in bytes.windows(4).enumerate() {
        if window.eq_ignore_ascii_case(b"S-1-") {
            let tail = &bytes[index + 4..];
            let length = tail
                .iter()
                .take_while(|byte| byte.is_ascii_digit() || **byte == b'-')
                .count();
            let end = index + 4 + length;
            // The scanned suffix is only ASCII, so these are UTF-8 boundaries.
            let candidate = value[index..end].trim_end_matches('-').to_ascii_uppercase();
            if UserSid::new(candidate).is_ok() {
                return true;
            }
        }
    }
    false
}
fn displayable(value: &str) -> bool {
    !value.is_empty()&&!contains_sid_token(value)&&value.chars().all(|c|!c.is_control()&&!matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
pub fn package_publisher_displayable(value: &str) -> bool {
    displayable(value) && value.encode_utf16().count() <= MAX_PACKAGE_PUBLISHER_UNITS
}
/// Display-only lexical qualification of the actual API path string, never a
/// file/volume identity proof or permission to touch the location.
pub fn package_location_displayable(value: &WindowsText) -> bool {
    if value.as_wide().len() > MAX_PACKAGE_LOCATION_UNITS {
        return false;
    }
    let Ok(value) = String::from_utf16(value.as_wide()) else {
        return false;
    };
    let bytes = value.as_bytes();
    if !displayable(&value)
        || bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1..3] != *b":\\"
    {
        return false;
    }
    value[3..].split('\\').all(|part| {
        !part.is_empty()
            && !matches!(part, "." | "..")
            && !part.ends_with(['.', ' '])
            && !reserved_stem(part)
            && !part.contains(['/', ':', '*', '?', '"', '<', '>', '|'])
    })
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageMetadata {
    pub identity: PackageIdentity,
    pub version: Option<PackageVersion>,
    pub architecture: PackageArchitecture,
    pub publisher: Option<String>,
    pub framework: Option<bool>,
    pub resource: Option<bool>,
    pub bundle: Option<bool>,
    pub optional: Option<bool>,
    pub development: Option<bool>,
    pub signature: PackageSignatureKind,
    pub status_ok: Option<bool>,
    pub location: PackageLocationStatus,
}
impl PackageMetadata {
    pub fn validate(&self) -> Result<(), DomainError> {
        let (version, arch, bundle) = self.identity.fields().ok_or(DomainError::InvalidIdentity)?;
        if self.version.is_some_and(|v| v != version)
            || (self.architecture != PackageArchitecture::Unknown && self.architecture != arch)
            || self.bundle.is_some_and(|v| v != bundle)
            || self
                .publisher
                .as_deref()
                .is_some_and(|v| !package_publisher_displayable(v))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub fn validate_owner(&self, owner: &UserSid) -> Result<(), DomainError> {
        self.validate()?;
        self.identity.validate_owner(owner)
    }
    /// Conservative eligibility for the separately consented family-data
    /// metadata observation. Saved API flags must actually be known; this is
    /// not trusted signature evidence or authority to read a directory.
    pub fn family_data_eligible(&self) -> bool {
        self.framework == Some(false)
            && self.resource == Some(false)
            && self.bundle == Some(false)
            && !matches!(
                self.signature,
                PackageSignatureKind::Unknown | PackageSignatureKind::System
            )
    }
    pub fn protection(&self) -> Protection {
        if self.framework == Some(true)
            || self.resource == Some(true)
            || self.bundle == Some(true)
            || self.signature == PackageSignatureKind::System
        {
            Protection::Protected
        } else {
            Protection::Unknown
        }
    }
    pub fn unknown_fields(&self) -> u32 {
        [
            self.version.is_none(),
            self.architecture == PackageArchitecture::Unknown,
            self.publisher.is_none(),
            self.framework.is_none(),
            self.resource.is_none(),
            self.bundle.is_none(),
            self.optional.is_none(),
            self.development.is_none(),
            self.signature == PackageSignatureKind::Unknown,
            self.status_ok.is_none(),
            self.location != PackageLocationStatus::ReportedAtScan,
        ]
        .into_iter()
        .map(u32::from)
        .sum()
    }
    pub fn same_observation(&self, other: &Self) -> bool {
        self.identity.same_identity(&other.identity)
            && self.version == other.version
            && self.architecture == other.architecture
            && self.publisher == other.publisher
            && self.framework == other.framework
            && self.resource == other.resource
            && self.bundle == other.bundle
            && self.optional == other.optional
            && self.development == other.development
            && self.signature == other.signature
            && self.status_ok == other.status_ok
            && self.location == other.location
    }
    fn text_bytes(&self) -> usize {
        self.identity.full_name.len()
            + self.identity.family_name.len()
            + self.identity.name.len()
            + self.publisher.as_ref().map_or(0, String::len)
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct PackageObservation {
    pub metadata: PackageMetadata,
    /// Actual selected API metadata only; not serialized into the catalogue.
    pub install_location: Option<WindowsText>,
}
impl PackageObservation {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.metadata.validate()?;
        if (self.metadata.location == PackageLocationStatus::ReportedAtScan)
            != self.install_location.is_some()
            || self
                .install_location
                .as_ref()
                .is_some_and(|value| !package_location_displayable(value))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub fn validate_owner(&self, owner: &UserSid) -> Result<(), DomainError> {
        self.validate()?;
        self.metadata.validate_owner(owner)
    }
    pub fn retained_text_bytes(&self) -> usize {
        self.metadata.text_bytes()
            + self
                .install_location
                .as_ref()
                .map_or(0, |v| v.as_wide().len() * 2)
    }
    pub fn same_observation(&self, other: &Self) -> bool {
        self.metadata.same_observation(&other.metadata)
            && self.install_location == other.install_location
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageScanStatus {
    Complete,
    Partial,
    Truncated,
    Cancelled,
    Unavailable,
    Unsupported,
    OwnerChanged,
}
impl PackageScanStatus {
    pub const fn usable(self) -> bool {
        matches!(self, Self::Complete | Self::Partial | Self::Truncated)
    }
}
pub struct PackageNativeScan {
    pub owner: Option<UserSid>,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub status: PackageScanStatus,
    pub examined: u32,
    pub skipped: u32,
    pub issues: u32,
    pub observations: Vec<PackageObservation>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageScanSummary {
    pub id: PackageScanId,
    pub owner: Option<UserSid>,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub status: PackageScanStatus,
    pub examined: u32,
    pub emitted: u32,
    pub duplicates: u32,
    pub conflicting_observations: u32,
    pub skipped: u32,
    pub issues: u32,
    pub unknown_fields: u32,
}
impl PackageScanSummary {
    pub fn validate_usable(&self) -> Result<(), DomainError> {
        if !self.status.usable()
            || self.owner.is_none()
            || !matches!((self.started_at,self.finished_at),(Some(a),Some(b)) if a<=b)
            || self.examined > MAX_PACKAGE_EXAMINED
            || (self.status != PackageScanStatus::Complete && self.examined == 0)
            || self
                .emitted
                .checked_add(self.duplicates)
                .and_then(|n| n.checked_add(self.conflicting_observations))
                .and_then(|n| n.checked_add(self.skipped))
                != Some(self.examined)
            || self.unknown_fields > self.emitted * 11
            || self.status == PackageScanStatus::Complete
                && (self.skipped != 0
                    || self.conflicting_observations != 0
                    || self.issues != 0
                    || self.unknown_fields != 0)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
pub struct PackageScanResult {
    pub summary: PackageScanSummary,
    pub observations: Vec<PackageObservation>,
}
impl PackageScanResult {
    pub fn validate_usable(&self) -> Result<(), DomainError> {
        self.summary.validate_usable()?;
        let owner = self
            .summary
            .owner
            .as_ref()
            .ok_or(DomainError::InvalidMetadata)?;
        if self.observations.len() != self.summary.emitted as usize {
            return Err(DomainError::InvalidMetadata);
        }
        let mut keys = BTreeSet::new();
        let mut text = 0usize;
        let mut unknown = 0u32;
        for row in &self.observations {
            row.validate_owner(owner)?;
            if !keys.insert(row.metadata.identity.logical_full_name()) {
                return Err(DomainError::InvalidMetadata);
            }
            text = text
                .checked_add(row.retained_text_bytes())
                .ok_or(DomainError::InvalidMetadata)?;
            unknown += row.metadata.unknown_fields();
        }
        if text > MAX_PACKAGE_RETAINED_TEXT_BYTES || unknown != self.summary.unknown_fields {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct PackageCatalogEntry {
    pub id: RegisteredPackageId,
    pub metadata: PackageMetadata,
}
#[derive(Clone, PartialEq, Eq)]
pub struct PackageCatalogSnapshot {
    pub revision: u32,
    pub summary: PackageScanSummary,
    pub rows: Vec<PackageCatalogEntry>,
}
