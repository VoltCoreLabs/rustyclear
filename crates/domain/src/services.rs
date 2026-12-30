//! Explicit, read-only local SCM observations. These RAM-only types neither
//! identify an installed application's owner nor authorize a service action.
use crate::{
    DomainError, EvidenceServiceAccount, EvidenceServiceStart, EvidenceServiceState, TimestampMs,
    UserSid,
};
use std::collections::HashSet;

pub const MAX_SERVICE_CATALOGUE_ROWS: u32 = 5000;
pub const MAX_SERVICE_ENUM_CALLS: u8 = 16;
pub const MAX_SERVICE_CONFIG_DEPENDENCIES: u16 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    OwnProcess,
    SharedProcess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceCatalogueStatus {
    Complete,
    Partial,
    Truncated,
    Unavailable,
    AccessDenied,
    Cancelled,
    OwnerChanged,
    Unsupported,
    InvalidMetadata,
    Limit,
}

impl ServiceCatalogueStatus {
    pub const fn usable(self) -> bool {
        matches!(self, Self::Complete | Self::Partial | Self::Truncated)
    }
}

/// Deliberately conservative presentation/identity subset, independent of
/// D2c's stricter service attribution rules. Protected OS services can appear
/// here. No names are ever used to infer ownership or authorize an action.
pub fn service_catalogue_key_safe(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 256
        && key.bytes().any(|b| b.is_ascii_alphanumeric())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !key.starts_with('.')
        && !key.ends_with('.')
        && !key.to_ascii_lowercase().contains("s-1-")
}
pub fn service_catalogue_label_safe(label: &str, max_units: usize) -> bool {
    !label.trim().is_empty()
        && label.encode_utf16().count() <= max_units
        && !label.to_ascii_lowercase().contains("s-1-")
        && label.chars().all(|c| {
            !c.is_control()
                && !matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        })
}

/// Avoid reflecting an obvious DOS/UNC path accidentally embedded in a
/// displayed SCM label. This is a conservative presentation filter, not a
/// guarantee of semantic privacy or proof about a service's owner.
pub fn service_catalogue_display_safe(label: &str) -> bool {
    service_catalogue_label_safe(label, 256)
        && !label.contains(r"\")
        && !label.contains("//")
        && !label
            .as_bytes()
            .windows(3)
            .any(|w| w[0].is_ascii_alphabetic() && w[1] == b':' && matches!(w[2], b'\\' | b'/'))
}

#[derive(Clone, PartialEq, Eq)]
pub struct ServiceCatalogueRow {
    /// Actual safe literal SCM key, not display name or process ID.
    pub key: String,
    /// Absent means unavailable, never a reconstructed display name.
    pub display_name: Option<String>,
    pub kind: ServiceKind,
    pub state: EvidenceServiceState,
}
impl ServiceCatalogueRow {
    pub fn validate(&self) -> Result<(), DomainError> {
        if service_catalogue_key_safe(&self.key)
            && self
                .display_name
                .as_deref()
                .is_none_or(service_catalogue_display_safe)
        {
            Ok(())
        } else {
            Err(DomainError::InvalidMetadata)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServiceCatalogueCoverage {
    /// Actual attempted enumerator calls (not SCM open/close).
    pub enum_calls: u8,
    /// Actual returned entries examined within the bounded traversal.
    pub examined: u32,
    pub emitted: u32,
    pub skipped: u32,
    /// All actual members of repeated logical key groups, never first-wins.
    pub ambiguous: u32,
    /// Actual accepted rows withheld on cancellation, owner/scope loss, etc.
    pub discarded: u32,
    /// Missing safe display labels among accepted (emitted or discarded).
    pub display_unavailable: u32,
    pub issues: u32,
    /// Actual source traversal finished, not a claim of all system services.
    pub exhausted: bool,
}
impl ServiceCatalogueCoverage {
    pub fn validate(self) -> Result<(), DomainError> {
        let classified = self
            .emitted
            .checked_add(self.skipped)
            .and_then(|n| n.checked_add(self.ambiguous))
            .and_then(|n| n.checked_add(self.discarded));
        if self.enum_calls > MAX_SERVICE_ENUM_CALLS
            || self.examined > MAX_SERVICE_CATALOGUE_ROWS
            || classified != Some(self.examined)
            || self.display_unavailable > self.emitted + self.discarded
            || self.issues > MAX_SERVICE_CATALOGUE_ROWS + u32::from(MAX_SERVICE_ENUM_CALLS) + 1
            || (self.enum_calls == 0 && (self.examined != 0 || self.exhausted))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub const fn completed(self) -> bool {
        self.exhausted
            && self.skipped == 0
            && self.ambiguous == 0
            && self.discarded == 0
            && self.display_unavailable == 0
            && self.issues == 0
    }
}

/// Normalize actual safe returned rows. The caller has counted skipped and
/// examined rows, and sets emitted to the raw accepted row count. The only
/// retained representative is a genuinely unique logical SCM key. All rows
/// of every repeated group are removed, even if their metadata agrees.
pub fn normalize_service_catalogue_rows(
    rows: &mut Vec<ServiceCatalogueRow>,
    coverage: &mut ServiceCatalogueCoverage,
) -> Result<(), DomainError> {
    if rows.len() > MAX_SERVICE_CATALOGUE_ROWS as usize
        || coverage.emitted as usize != rows.len()
        || coverage.ambiguous != 0
        || coverage.discarded != 0
        || rows.iter().any(|row| row.validate().is_err())
    {
        return Err(DomainError::InvalidMetadata);
    }
    coverage.display_unavailable =
        rows.iter().filter(|row| row.display_name.is_none()).count() as u32;
    coverage.validate()?;
    // ASCII is a strict key-name subset, so this is ordinal case-insensitive
    // equivalence without a lossy Unicode conversion or fuzzy display-name match.
    let mut keyed: Vec<_> = std::mem::take(rows)
        .into_iter()
        .map(|row| (row.key.to_ascii_lowercase(), row))
        .collect();
    keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut keyed = keyed.into_iter().peekable();
    while let Some((key, row)) = keyed.next() {
        let mut count = 1u32;
        while keyed.peek().is_some_and(|(next, _)| next == &key) {
            keyed.next();
            count += 1;
        }
        if count == 1 {
            rows.push(row);
        } else {
            coverage.ambiguous += count;
        }
    }
    coverage.emitted = rows.len() as u32;
    coverage.display_unavailable =
        rows.iter().filter(|row| row.display_name.is_none()).count() as u32;
    coverage.validate()
}

#[derive(Clone, PartialEq, Eq)]
pub struct ServiceCatalogueReport {
    pub status: ServiceCatalogueStatus,
    pub coverage: ServiceCatalogueCoverage,
    pub rows: Vec<ServiceCatalogueRow>,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
}
fn chronological(start: Option<TimestampMs>, finish: Option<TimestampMs>) -> bool {
    match (start, finish) {
        (None, Some(_)) => false,
        (Some(a), Some(b)) => a <= b,
        _ => true,
    }
}

impl ServiceCatalogueReport {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.coverage.validate()?;
        if !chronological(self.started_at, self.finished_at)
            || (self.coverage.enum_calls > 0 && self.started_at.is_none())
        {
            return Err(DomainError::InvalidTimestamp);
        }
        let c = self.coverage;
        if !self.status.usable() {
            return if self.rows.is_empty() && c.emitted == 0 {
                Ok(())
            } else {
                Err(DomainError::InvalidMetadata)
            };
        }
        if self.started_at.is_none()
            || self.finished_at.is_none()
            || c.enum_calls == 0
            || c.discarded != 0
            || self.rows.len() != c.emitted as usize
            || self
                .rows
                .iter()
                .filter(|row| row.display_name.is_none())
                .count()
                != c.display_unavailable as usize
            || (self.status == ServiceCatalogueStatus::Complete) != c.completed()
            || (self.status != ServiceCatalogueStatus::Complete && c.examined == 0)
            || (self.status == ServiceCatalogueStatus::Truncated && c.exhausted)
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut keys = HashSet::with_capacity(self.rows.len());
        for row in &self.rows {
            row.validate()?;
            if !keys.insert(row.key.to_ascii_lowercase()) {
                return Err(DomainError::InvalidMetadata);
            }
        }
        Ok(())
    }

    /// Reject a previously usable sample after an actual owner/scope/cancel
    /// failure without rewriting sampled coverage as a fictitious empty scan.
    pub fn discard(&mut self, status: ServiceCatalogueStatus) -> Result<(), DomainError> {
        if status.usable() {
            return Err(DomainError::InvalidMetadata);
        }
        self.validate()?;
        self.coverage.discarded += self.coverage.emitted;
        self.coverage.emitted = 0;
        self.rows.clear();
        self.status = status;
        self.validate()
    }

    /// A rejected malformed result has no trusted coverage. This is a
    /// failure marker only; the foreground must not interpret zero counters
    /// as a valid empty enumeration.
    pub fn unobserved(status: ServiceCatalogueStatus) -> Self {
        Self {
            status,
            coverage: ServiceCatalogueCoverage::default(),
            rows: Vec::new(),
            started_at: None,
            finished_at: None,
        }
    }
}

/// Native-private ordinary current owner for the exact call. Service
/// ownership is NOT represented by this user token.
pub struct ServiceCatalogueNative {
    pub owner: Option<UserSid>,
    pub report: ServiceCatalogueReport,
}
impl ServiceCatalogueNative {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.report.validate()?;
        if self.report.status.usable() && self.owner.is_none() {
            return Err(DomainError::ScopeMismatch);
        }
        if self.report.status == ServiceCatalogueStatus::OwnerChanged && self.owner.is_some() {
            return Err(DomainError::ScopeMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceConfigStatus {
    Observed,
    Changed,
    NotFound,
    Unavailable,
    AccessDenied,
    Unsupported,
    Cancelled,
    Limit,
    OwnerChanged,
    InvalidMetadata,
    Stale,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ServiceConfigObservation {
    pub kind: ServiceKind,
    /// Two actual status samples. They need not be equal to each other or
    /// to the earlier catalogue sample; the configuration is next-run data.
    pub state_before: EvidenceServiceState,
    pub state_after: EvidenceServiceState,
    pub startup: Option<EvidenceServiceStart>,
    pub account: Option<EvidenceServiceAccount>,
    /// Configured dependency entries including group references, not graph edges.
    pub dependency_count: u16,
    /// A safe exact basename of a strict already returned literal .exe
    /// reference, not a path, opened object or actual running image.
    pub binary_leaf: Option<String>,
    pub arguments_present: Option<bool>,
}
/// Strict DOS component parity for a configured executable *basename*.
/// No path joining, normalization, file access or execution permission.
pub fn service_config_binary_leaf_safe(leaf: &str) -> bool {
    if !service_catalogue_label_safe(leaf, 255)
        || leaf.len() <= 4
        || !leaf.to_ascii_lowercase().ends_with(".exe")
        || matches!(leaf.chars().last(), Some('.' | ' '))
        || leaf.chars().any(|c| {
            matches!(
                c,
                '/' | '\\' | ':' | '%' | '~' | '"' | '*' | '?' | '<' | '>' | '|'
            )
        })
    {
        return false;
    }
    let upper = leaf.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or("").trim_end_matches(' ');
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
impl ServiceConfigObservation {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.dependency_count > MAX_SERVICE_CONFIG_DEPENDENCIES
            || self.binary_leaf.is_some() != self.arguments_present.is_some()
            || self
                .binary_leaf
                .as_deref()
                .is_some_and(|leaf| !service_config_binary_leaf_safe(leaf))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ServiceConfigReport {
    pub key: Option<String>,
    pub status: ServiceConfigStatus,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub status_calls: u8,
    pub config_calls: u8,
    pub observation: Option<ServiceConfigObservation>,
}
impl ServiceConfigReport {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !chronological(self.started_at, self.finished_at)
            || self.status_calls > 2
            || self.config_calls > self.status_calls
            || (self.status_calls > 0 && (self.started_at.is_none() || self.key.is_none()))
            || self
                .key
                .as_deref()
                .is_some_and(|name| !service_catalogue_key_safe(name))
            || ((self.status == ServiceConfigStatus::Observed) != self.observation.is_some())
        {
            return Err(DomainError::InvalidMetadata);
        }
        if let Some(obs) = &self.observation {
            obs.validate()?;
            if self.key.is_none()
                || self.started_at.is_none()
                || self.finished_at.is_none()
                || self.status_calls != 2
                || self.config_calls != 2
            {
                return Err(DomainError::InvalidMetadata);
            }
        }
        Ok(())
    }
    pub fn unobserved(key: Option<String>, status: ServiceConfigStatus) -> Self {
        Self {
            key,
            status,
            started_at: None,
            finished_at: None,
            status_calls: 0,
            config_calls: 0,
            observation: None,
        }
    }
    pub fn discard(&mut self, status: ServiceConfigStatus) {
        self.status = status;
        self.observation = None;
    }
}
pub struct ServiceConfigNative {
    pub owner: Option<UserSid>,
    pub report: ServiceConfigReport,
}
impl ServiceConfigNative {
    pub fn validate_for(
        &self,
        owner: &UserSid,
        row: &ServiceCatalogueRow,
    ) -> Result<(), DomainError> {
        self.report.validate()?;
        if self.report.key.as_deref() != Some(row.key.as_str())
            || self.owner.as_ref().is_some_and(|actual| actual != owner)
            || (self.report.status == ServiceConfigStatus::Observed
                && (self.owner.as_ref() != Some(owner)
                    || self
                        .report
                        .observation
                        .as_ref()
                        .is_none_or(|obs| obs.kind != row.kind)))
            || (self.report.status == ServiceConfigStatus::OwnerChanged && self.owner.is_some())
        {
            return Err(DomainError::ScopeMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_catalogue_duplicate_groups_and_unknown_config_are_not_authority() {
        let t = TimestampMs::new(1).unwrap();
        let row = |key: &str, display_name: Option<&str>| ServiceCatalogueRow {
            key: key.into(),
            display_name: display_name.map(str::to_owned),
            kind: ServiceKind::OwnProcess,
            state: EvidenceServiceState::Running,
        };
        let mut rows = vec![
            row("Fixture", Some("one")),
            row("fixture", Some("one")),
            row("Other", None),
        ];
        let mut coverage = ServiceCatalogueCoverage {
            enum_calls: 1,
            examined: 4,
            emitted: 3,
            skipped: 1,
            exhausted: true,
            ..Default::default()
        };
        normalize_service_catalogue_rows(&mut rows, &mut coverage).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(coverage.ambiguous, 2);
        assert_eq!(coverage.display_unavailable, 1);
        let mut report = ServiceCatalogueReport {
            status: ServiceCatalogueStatus::Partial,
            coverage,
            rows,
            started_at: Some(t),
            finished_at: Some(t),
        };
        report.validate().unwrap();
        report.status = ServiceCatalogueStatus::Complete;
        assert!(report.validate().is_err());
        report.status = ServiceCatalogueStatus::Partial;
        report
            .discard(ServiceCatalogueStatus::OwnerChanged)
            .unwrap();
        assert_eq!(report.coverage.discarded, 1);
        assert!(report.rows.is_empty());
        assert!(!service_catalogue_key_safe("service_S-1-5-21-99"));
        let mut config = ServiceConfigObservation {
            kind: ServiceKind::OwnProcess,
            state_before: EvidenceServiceState::Running,
            state_after: EvidenceServiceState::Stopped,
            startup: None,
            account: None,
            dependency_count: 0,
            binary_leaf: None,
            arguments_present: None,
        };
        config.validate().unwrap();
        config.binary_leaf = Some(r"C:\Private\secret.exe".into());
        config.arguments_present = Some(false);
        assert!(config.validate().is_err());
        for invalid in ["CON.exe", "NUL .exe", "COM¹.exe", "LPT9.exe", "CONIN$.exe"] {
            config.binary_leaf = Some(invalid.into());
            assert!(config.validate().is_err());
        }
        config.binary_leaf = Some("program.exe".into());
        config.validate().unwrap();
        assert!(!service_catalogue_display_safe(r"Name C:\Users\Other"));
        assert!(!service_catalogue_display_safe(r"\\server\Share"));
        assert!(service_catalogue_display_safe("Normal Service / Adapter"));
    }
}
