//! Explicit selected MSI terminal service references, not service enumeration,
//! ownership, authority or a new cleanup object.
use crate::{
    ApplicationScope, DomainError, EvidenceCoverageStatus as Status, EvidenceFileOrigin,
    EvidenceGraphRow, EvidenceMsiContext, EvidenceMsiFileLink, EvidenceMsiKeyPathStatus,
    EvidenceMsiReport, EvidenceObjectKind, EvidenceOriginReason as Reason, EvidenceSourceKind,
    FileIdentity, MAX_EVIDENCE_MSI_COMPONENTS, ObjectId, ObjectLocation, Protection, TimestampMs,
    WindowsText,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

pub const MAX_EVIDENCE_SERVICE_LOCATORS: u32 = 64;
pub const MAX_EVIDENCE_SERVICE_ATTEMPTS: u32 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMsiServiceScope {
    NotRequested,
    SelectedMachineServices,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceServiceStart {
    Automatic,
    Demand,
    Disabled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceServiceAccount {
    LocalSystem,
    LocalService,
    NetworkService,
    Other,
}

/// The exact service key name, not display name or a guessed product name.
/// Conservative ASCII subset, not a claim that arbitrary SC names are safe.
pub fn validate_service_name(name: &WindowsText) -> bool {
    let Ok(name) = String::from_utf16(name.as_wide()) else {
        return false;
    };
    if name.is_empty()
        || name.len() > 256
        || !name.is_ascii()
        || name.starts_with('.')
        || name.ends_with('.')
        || !name.bytes().any(|b| b.is_ascii_alphanumeric())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    ![
        "rustyclear",
        "microsoft",
        "windows",
        "system",
        "driver",
        "credential",
        "password",
        "security",
        "winmgmt",
        "windefend",
        "wuauserv",
        "lsass",
        "samss",
        "rpcss",
        "eventlog",
        "services",
        "svchost",
        "trustedinstaller",
        "taskschd",
        "schedule",
        "dcomlaunch",
        "plugplay",
        "cryptsvc",
        "bits",
        "msiserver",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}
/// Input validated as ASCII before case-insensitive exact SCM logical matching.
pub fn service_name_key(name: &WindowsText) -> Option<Vec<u16>> {
    validate_service_name(name).then(|| {
        name.as_wide()
            .iter()
            .map(|unit| (*unit as u8).to_ascii_lowercase() as u16)
            .collect()
    })
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceServiceMetadata {
    pub name: WindowsText,
    pub start: EvidenceServiceStart,
    pub state: EvidenceServiceState,
    pub account: EvidenceServiceAccount,
    pub dependency_count: u32,
    pub arguments_present: bool,
}
impl EvidenceServiceMetadata {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !validate_service_name(&self.name) || self.dependency_count > 128 {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub const fn protection(&self) -> Protection {
        Protection::Protected
    }
    pub fn same_metadata(&self, other: &Self) -> bool {
        self.start == other.start
            && self.state == other.state
            && self.account == other.account
            && self.dependency_count == other.dependency_count
            && self.arguments_present == other.arguments_present
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMsiServiceOutcome {
    NotChecked,
    NoObservedRoot,
    NoExactTerminalLocator,
    UnsupportedLocator,
    LocatorUnavailable,
    ServiceUnavailable,
    UnsupportedConfig,
    NoMatchingObservedFile,
    Changed,
    Limit,
    ObservedService,
}
impl EvidenceMsiServiceOutcome {
    pub const fn eligible(self) -> bool {
        matches!(
            self,
            Self::ServiceUnavailable
                | Self::UnsupportedConfig
                | Self::NoMatchingObservedFile
                | Self::Changed
                | Self::Limit
                | Self::ObservedService
        )
    }
    pub const fn encoded(self) -> bool {
        self.eligible() || matches!(self, Self::UnsupportedLocator)
    }
    pub const fn observed(self) -> bool {
        matches!(self, Self::ObservedService)
    }
    pub const fn completed(self) -> bool {
        matches!(self, Self::NoExactTerminalLocator | Self::ObservedService)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMsiServiceCoverage {
    pub status: Status,
    pub reason: Reason,
    pub components: u32,
    pub service_locators: u32,
    pub eligible: u32,
    /// Valid locator relations admitted to SCM work, including duplicate names.
    pub locator_attempts: u32,
    /// Accepted component-to-service links, not unique logical service nodes.
    pub emitted: u32,
    pub api_attempts: u32,
    pub issues: u32,
}
impl EvidenceMsiServiceCoverage {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.components as usize > MAX_EVIDENCE_MSI_COMPONENTS
            || self.service_locators > self.components
            || self.eligible > self.service_locators
            || self.locator_attempts > MAX_EVIDENCE_SERVICE_LOCATORS
            || self.emitted > self.locator_attempts
            || self.api_attempts > MAX_EVIDENCE_SERVICE_ATTEMPTS
            || self.api_attempts < self.locator_attempts
            || self.issues > self.components
            || (self.emitted > 0 && self.api_attempts < 1 + 6 * self.emitted)
            || (self.status == Status::Complete) != (self.reason == Reason::Completed)
            || self.status == Status::NotRun
            || self.reason == Reason::NotRequested
            || (self.status == Status::Complete && self.issues != 0)
            || (self.status == Status::Unavailable && self.emitted != 0)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
pub struct EvidenceMsiServiceObservation {
    pub component_code: Uuid,
    pub observed_at: TimestampMs,
    pub outcome: EvidenceMsiServiceOutcome,
    pub metadata: Option<EvidenceServiceMetadata>,
    pub file: Option<EvidenceMsiFileLink>,
}
pub struct EvidenceMsiServiceNativeSummary {
    pub coverage: EvidenceMsiServiceCoverage,
    pub observations: Vec<EvidenceMsiServiceObservation>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceMsiServiceNode {
    /// Per-scan contiguous ordinal, not a global Candidate or ObjectId.
    pub id: u32,
    pub metadata: EvidenceServiceMetadata,
    pub file_object: ObjectId,
    pub file_identity: FileIdentity,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceMsiServiceRelation {
    pub component_code: Uuid,
    pub observed_at: TimestampMs,
    pub outcome: EvidenceMsiServiceOutcome,
    pub node: Option<u32>,
}
/// Capability boundary only; no task query or fabricated task result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceTaskAnchorAvailability {
    UnavailableNoExactAnchor,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceMsiServiceReport {
    pub coverage: EvidenceMsiServiceCoverage,
    pub nodes: Vec<EvidenceMsiServiceNode>,
    pub relations: Vec<EvidenceMsiServiceRelation>,
    pub task_anchor: EvidenceTaskAnchorAvailability,
}
fn proper_service_component(part: &[u16]) -> bool {
    if part.is_empty()
        || matches!(part.last(), Some(32 | 46))
        || part.iter().any(|&unit| {
            unit < 32 || matches!(unit, 34 | 37 | 42 | 47 | 58 | 60 | 62 | 63 | 124 | 126)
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
pub(crate) fn exact_dos(path: &WindowsText) -> Option<&[u16]> {
    let mut units = path.as_wide();
    if units.len() > 32767 {
        return None;
    }
    if units.starts_with(&[92, 92, 63, 92]) {
        units = &units[4..];
    }
    if units.len() <= 3 || !matches!(units[0],65..=90|97..=122) || units[1..3] != [58, 92] {
        return None;
    }
    if char::decode_utf16(units.iter().copied()).any(|unit| unit.is_err())
        || units[3..].split(|unit| *unit == 92).count() > 127
        || units[3..]
            .split(|unit| *unit == 92)
            .any(|part| !proper_service_component(part))
    {
        return None;
    }
    Some(units)
}
/// Already-recorded ordinary EXE under the actual accepted root. This is
/// an additional shape check, not a physical path/ACL revalidation.
pub fn service_file_scope_row(root: &EvidenceGraphRow, row: &EvidenceGraphRow) -> bool {
    if root.source != EvidenceSourceKind::InstallTree
        || root.kind != EvidenceObjectKind::Directory
        || root.file_origin.is_none()
        || root.file_origin == Some(EvidenceFileOrigin::DirectShortcut)
        || row.kind != EvidenceObjectKind::File
        || row.source != EvidenceSourceKind::InstallTree
        || row.file_origin != root.file_origin
        || row.link_count != Some(1)
    {
        return false;
    }
    let (
        ObjectLocation::File {
            path: root_path,
            identity: Some(root_id),
            ..
        },
        ObjectLocation::File {
            path,
            identity: Some(file_id),
            ..
        },
    ) = (
        &root.candidate.object.location,
        &row.candidate.object.location,
    )
    else {
        return false;
    };
    if root_id.file_id == [0; 16]
        || file_id.file_id == [0; 16]
        || root_id.volume_serial != file_id.volume_serial
        || root_id == file_id
    {
        return false;
    }
    let (Some(root), Some(file)) = (exact_dos(root_path), exact_dos(path)) else {
        return false;
    };
    if file.len() <= root.len() + 1
        || file.get(..root.len()) != Some(root)
        || file.get(root.len()) != Some(&92)
        || path.as_wide().last() == Some(&92)
    {
        return false;
    }
    let Some(leaf) = file.rsplit(|unit| *unit == 92).next() else {
        return false;
    };
    leaf.len() > 4
        && leaf[leaf.len() - 4..]
            .iter()
            .zip(b".exe")
            .all(|(&unit, &expected)| {
                u8::try_from(unit).is_ok_and(|byte| byte.eq_ignore_ascii_case(&expected))
            })
}
impl EvidenceMsiServiceReport {
    pub fn validate(
        &self,
        msi: &EvidenceMsiReport,
        scope: Option<&ApplicationScope>,
    ) -> Result<(), DomainError> {
        self.coverage.validate()?;
        if scope.is_some_and(|scope| *scope != ApplicationScope::Machine)
            || msi
                .coverage
                .context
                .is_some_and(|context| context != EvidenceMsiContext::Machine)
            || self.coverage.locator_attempts > msi.coverage.matched
            || self.coverage.components as usize != self.relations.len()
            || self.relations.len() != msi.components.len()
            || self.nodes.len() > self.relations.len()
            || self.coverage.status == Status::Cancelled
            || matches!(
                self.coverage.reason,
                Reason::Cancelled | Reason::Invalidated
            )
            || (self.coverage.status == Status::Complete && msi.coverage.status != Status::Complete)
        {
            return Err(DomainError::InvalidMetadata);
        }
        if self
            .relations
            .iter()
            .any(|relation| relation.outcome == EvidenceMsiServiceOutcome::NoObservedRoot)
            && (self.coverage.status != Status::Unavailable
                || self.coverage.service_locators != 0
                || self.coverage.eligible != 0
                || self.coverage.locator_attempts != 0
                || self.coverage.emitted != 0
                || self.coverage.api_attempts != 0
                || self
                    .relations
                    .iter()
                    .any(|relation| relation.outcome != EvidenceMsiServiceOutcome::NoObservedRoot))
        {
            return Err(DomainError::InvalidMetadata);
        }
        let components: HashMap<_, _> = msi
            .components
            .iter()
            .map(|c| (c.component_code, c))
            .collect();
        let mut keys = HashSet::new();
        for (index, node) in self.nodes.iter().enumerate() {
            node.metadata.validate()?;
            if node.id as usize != index
                || node.file_identity.file_id == [0; 16]
                || !keys.insert(
                    service_name_key(&node.metadata.name).ok_or(DomainError::InvalidMetadata)?,
                )
            {
                return Err(DomainError::InvalidMetadata);
            }
        }
        let mut seen = HashSet::new();
        let mut used = HashSet::new();
        let mut counts = [0u32; 4];
        for relation in &self.relations {
            let component = components
                .get(&relation.component_code)
                .ok_or(DomainError::InvalidMetadata)?;
            if !seen.insert(relation.component_code)
                || relation.observed_at != component.observed_at
                || relation.outcome.observed() != relation.node.is_some()
                || (relation.outcome.observed()
                    && component.key_path_status != EvidenceMsiKeyPathStatus::RegistryReference)
            {
                return Err(DomainError::InvalidMetadata);
            }
            if let Some(node) = relation.node {
                if node as usize >= self.nodes.len() {
                    return Err(DomainError::InvalidMetadata);
                }
                used.insert(node);
            }
            counts[0] += u32::from(relation.outcome.encoded());
            counts[1] += u32::from(relation.outcome.eligible());
            counts[2] += u32::from(relation.outcome.observed());
            counts[3] += u32::from(!relation.outcome.completed());
        }
        if used.len() != self.nodes.len()
            || counts
                != [
                    self.coverage.service_locators,
                    self.coverage.eligible,
                    self.coverage.emitted,
                    self.coverage.issues,
                ]
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    /// The same selected LOCAL locator cannot be both an approved D2a key
    /// context and an exact terminal Services leaf. No new read is made.
    pub fn validate_registry_context(
        &self,
        registry: Option<&crate::EvidenceMsiRegistryReport>,
    ) -> Result<(), DomainError> {
        if let Some(registry) = registry {
            for relation in self
                .relations
                .iter()
                .filter(|relation| relation.outcome.observed())
            {
                if !registry.relations.iter().any(|key| {
                    key.component_code == relation.component_code
                        && key.outcome == crate::EvidenceMsiRegistryOutcome::UnapprovedKey
                }) {
                    return Err(DomainError::InvalidMetadata);
                }
            }
        }
        Ok(())
    }
    pub fn requires_file_scope(&self) -> bool {
        self.coverage.status == Status::Complete
            || self.coverage.api_attempts > 0
            || self.coverage.locator_attempts > 0
            || self
                .relations
                .iter()
                .any(|relation| relation.outcome != EvidenceMsiServiceOutcome::NoObservedRoot)
    }
    pub fn validate_file_rows(&self, rows: &[EvidenceGraphRow]) -> Result<(), DomainError> {
        if !self.requires_file_scope() {
            return Ok(());
        }
        let root = rows
            .iter()
            .find(|row| {
                row.source == EvidenceSourceKind::InstallTree
                    && row.file_origin != Some(EvidenceFileOrigin::DirectShortcut)
            })
            .filter(|row| row.kind == EvidenceObjectKind::Directory && row.file_origin.is_some())
            .ok_or(DomainError::InvalidMetadata)?;
        if !rows.iter().any(|row| service_file_scope_row(root, row)) {
            return Err(DomainError::InvalidMetadata);
        }
        for node in &self.nodes {
            if !rows.iter().any(|row|row.candidate.object.id==node.file_object&&service_file_scope_row(root,row)&&matches!(&row.candidate.object.location,ObjectLocation::File{identity:Some(id),..} if *id==node.file_identity)){return Err(DomainError::InvalidMetadata)}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_lexical_scope_rejects_native_dos_aliases_and_wildcards() {
        let check = |value: &str| {
            exact_dos(&WindowsText::new(value.encode_utf16().collect()).expect("synthetic path"))
                .is_some()
        };
        assert!(check(r"C:\Program Files\Fixture\agent.exe"));
        assert!(check(r"\\?\C:\Program Files\Fixture\agent.exe"));
        for path in [
            r"C:\root\*.exe",
            r"C:\root\a?.exe",
            r"C:\root\a<.exe",
            r"C:\root\a>.exe",
            r"C:\root\a|.exe",
            r"C:\root\CON.exe",
            r"C:\root\PRN .exe",
            r"C:\root\COM0.exe",
            r"C:\root\LPT³.exe",
            r"C:\root\CONIN$.exe",
            r"C:\root\..\agent.exe",
            r"C:\root\agent.exe\",
        ] {
            assert!(!check(path));
        }
        assert!(!check(&format!("C:\\{}agent.exe", "d\\".repeat(128))));
    }
}
