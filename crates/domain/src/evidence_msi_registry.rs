//! Strict read-only MSI registry key contexts. The numeric raw locator never
//! leaves native code. No value/default, payload, enumeration or authorization.
use crate::{
    ApplicationScope, DomainError, EvidenceCoverageStatus as Status, EvidenceMsiKeyPathStatus,
    EvidenceMsiReport, EvidenceOriginReason as Reason, MAX_EVIDENCE_MSI_COMPONENTS, ObjectId,
    Protection, RegistryHive, RegistryView, TimestampMs, WindowsText,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

pub const MAX_EVIDENCE_MSI_REGISTRY_METADATA_ATTEMPTS: u32 = 32_768;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMsiRegistryScope {
    NotRequested,
    SelectedSharedKeyContexts,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMsiRegistryOrigin {
    OwnSoftwareKey,
    MachineAppPathsKey,
    MachineTypeLibKey,
}
impl EvidenceMsiRegistryOrigin {
    pub const fn protection(self) -> Protection {
        match self {
            Self::OwnSoftwareKey => Protection::Unknown,
            Self::MachineAppPathsKey | Self::MachineTypeLibKey => Protection::Protected,
        }
    }
}

fn ordinary_component(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 255
        && !part.starts_with(' ')
        && !part.starts_with('.')
        && !part.ends_with(' ')
        && !part.ends_with('.')
        && part.bytes().any(|b| b.is_ascii_alphanumeric())
        && part.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-' | b'(' | b')' | b'+')
        })
}
fn normalized(part: &str) -> String {
    part.bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|b| b.to_ascii_lowercase() as char)
        .collect()
}
fn protected_component(part: &str) -> bool {
    let n = normalized(part);
    [
        "microsoft",
        "windows",
        "system",
        "wow6432",
        "wowaa32",
        "rustyclear",
        "common",
        "shared",
        "credential",
        "password",
        "secret",
        "privatekey",
        "authentication",
        "security",
        "installer",
    ]
    .iter()
    .any(|prefix| n.starts_with(*prefix))
        || [
            "token",
            "apikey",
            "licensekey",
            "password",
            "secret",
            "credential",
            "privatekey",
            "authsettings",
            "authentication",
            "oauth",
        ]
        .iter()
        .any(|part| n.contains(*part))
        || matches!(
            n.as_str(),
            "classes"
                | "policies"
                | "wow64"
                | "wowarm32node"
                | "con"
                | "prn"
                | "aux"
                | "nul"
                | "com1"
                | "com2"
                | "com3"
                | "com4"
                | "com5"
                | "com6"
                | "com7"
                | "com8"
                | "com9"
                | "lpt1"
                | "lpt2"
                | "lpt3"
                | "lpt4"
                | "lpt5"
                | "lpt6"
                | "lpt7"
                | "lpt8"
                | "lpt9"
                | "software"
                | "currentversion"
                | "run"
                | "runonce"
                | "environment"
                | "services"
                | "service"
                | "taskcache"
                | "taskscheduler"
                | "uninstall"
                | "msi"
                | "sam"
                | "lsa"
                | "cryptography"
                | "oauth"
                | "auth"
                | "token"
                | "tokens"
                | "licensekey"
                | "identity"
                | "identitycrl"
                | "profile"
                | "profiles"
                | "profilelist"
                | "userprofile"
                | "userdata"
                | "appdata"
                | "documents"
                | "projects"
                | "saves"
                | "downloads"
                | "explorer"
                | "shell"
                | "drivers"
                | "driver"
                | "dotnet"
                | "net"
                | "visualc"
                | "webview2"
                | "directx"
                | "appx"
                | "packages"
                | "packagerepository"
                | "componentbasedservicing"
        )
}
fn eq(part: &str, fixed: &str) -> bool {
    part.eq_ignore_ascii_case(fixed)
}
fn prefix(parts: &[&str], fixed: &[&str]) -> bool {
    parts.len() >= fixed.len() && parts.iter().zip(fixed).all(|(a, b)| eq(a, b))
}
fn exe_leaf(part: &str) -> bool {
    ordinary_component(part)
        && part.len() > 4
        && part[part.len() - 4..].eq_ignore_ascii_case(".exe")
        && !protected_component(&part[..part.len() - 4])
        && !matches!(
            part.to_ascii_lowercase().as_str(),
            "explorer.exe"
                | "cmd.exe"
                | "powershell.exe"
                | "pwsh.exe"
                | "msiexec.exe"
                | "rundll32.exe"
                | "regsvr32.exe"
                | "services.exe"
                | "svchost.exe"
                | "lsass.exe"
                | "winlogon.exe"
                | "taskmgr.exe"
                | "regedit.exe"
                | "conhost.exe"
                | "mmc.exe"
                | "wscript.exe"
                | "cscript.exe"
                | "schtasks.exe"
                | "dllhost.exe"
                | "control.exe"
                | "systemsettings.exe"
        )
}
fn guid_leaf(part: &str) -> bool {
    if part.len() != 38 || !part.starts_with('{') || !part.ends_with('}') {
        return false;
    }
    Uuid::parse_str(part).is_ok_and(|id| {
        !id.is_nil() && format!("{{{}}}", id.hyphenated()).eq_ignore_ascii_case(part)
    })
}

/// Closed documented Shared branches; no WOW64 view inferred from MSI
/// numeric prefixes. The native parser must first establish a terminal key
/// locator, same current selected hive, and repeated exact membership.
pub fn classify_shared_msi_registry_key(
    hive: &RegistryHive,
    key: &WindowsText,
) -> Option<EvidenceMsiRegistryOrigin> {
    let key = String::from_utf16(key.as_wide()).ok()?;
    // Deliberately conservative grammar; do not normalize Unicode confusables
    // into an allowed or protected name.
    if !key.is_ascii() {
        return None;
    }
    let parts: Vec<_> = key.split('\\').collect();
    if parts.len() > 32 || parts.iter().any(|part| part.is_empty() || part.len() > 255) {
        return None;
    }
    use EvidenceMsiRegistryOrigin as O;
    match hive {
        RegistryHive::User(_)
            if parts.len() >= 3
                && eq(parts[0], "Software")
                && parts[1..]
                    .iter()
                    .all(|part| ordinary_component(part) && !protected_component(part)) =>
        {
            Some(O::OwnSoftwareKey)
        }
        RegistryHive::Machine
            if parts.len() == 6
                && prefix(
                    &parts,
                    &[
                        "Software",
                        "Microsoft",
                        "Windows",
                        "CurrentVersion",
                        "App Paths",
                    ],
                )
                && exe_leaf(parts[5]) =>
        {
            Some(O::MachineAppPathsKey)
        }
        RegistryHive::Machine
            if parts.len() == 4
                && prefix(&parts, &["Software", "Classes", "TypeLib"])
                && guid_leaf(parts[3]) =>
        {
            Some(O::MachineTypeLibKey)
        }
        _ => None,
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMsiRegistryKey {
    pub origin: EvidenceMsiRegistryOrigin,
    pub hive: RegistryHive,
    pub view: RegistryView,
    pub key: WindowsText,
    pub last_write: u64,
    pub subkeys: u32,
    pub values: u32,
}
impl EvidenceMsiRegistryKey {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.view != RegistryView::Shared
            || self.last_write == 0
            || classify_shared_msi_registry_key(&self.hive, &self.key) != Some(self.origin)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub fn validate_scope(&self, scope: &ApplicationScope) -> Result<(), DomainError> {
        self.validate()?;
        if !matches!(
            (&self.hive, scope),
            (RegistryHive::Machine, ApplicationScope::Machine)
        ) && !matches!((&self.hive,scope),(RegistryHive::User(a),ApplicationScope::User(b)) if a==b)
        {
            return Err(DomainError::ScopeMismatch);
        }
        Ok(())
    }
    /// Initial held chain, final literal link/stamp checks and fresh exact
    /// logical chain reopen each account for actual metadata-only calls.
    pub fn minimum_metadata_attempts(&self) -> u32 {
        let parts = self.key.as_wide().split(|unit| *unit == 92).count() as u32
            + u32::from(matches!(self.hive, RegistryHive::User(_)));
        5 * parts + 4
    }
    pub fn same_metadata(&self, other: &Self) -> bool {
        self.hive == other.hive
            && self.view == other.view
            && self.origin == other.origin
            && self.last_write == other.last_write
            && self.subkeys == other.subkeys
            && self.values == other.values
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMsiRegistryOutcome {
    NotChecked,
    NoLocalRegistryLocator,
    AmbiguousValue,
    UnsupportedHiveView,
    UnapprovedKey,
    LocatorUnavailable,
    KeyUnavailable,
    KeyChanged,
    ObservedKey,
}
impl EvidenceMsiRegistryOutcome {
    pub const fn encoded(self) -> bool {
        matches!(
            self,
            Self::AmbiguousValue
                | Self::UnsupportedHiveView
                | Self::UnapprovedKey
                | Self::KeyUnavailable
                | Self::KeyChanged
                | Self::ObservedKey
        )
    }
    pub const fn eligible(self) -> bool {
        matches!(
            self,
            Self::KeyUnavailable | Self::KeyChanged | Self::ObservedKey
        )
    }
    pub const fn observed(self) -> bool {
        matches!(self, Self::ObservedKey)
    }
    pub const fn completed(self) -> bool {
        matches!(self, Self::NoLocalRegistryLocator | Self::ObservedKey)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMsiRegistryCoverage {
    pub status: Status,
    pub reason: Reason,
    pub components: u32,
    pub registry_locators: u32,
    pub eligible: u32,
    /// Accepted component-to-key links, not unique key nodes.
    pub emitted: u32,
    pub metadata_attempts: u32,
    pub issues: u32,
}
impl EvidenceMsiRegistryCoverage {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.components as usize > MAX_EVIDENCE_MSI_COMPONENTS
            || self.registry_locators > self.components
            || self.eligible > self.registry_locators
            || self.emitted > self.eligible
            || self.metadata_attempts > MAX_EVIDENCE_MSI_REGISTRY_METADATA_ATTEMPTS
            || self.metadata_attempts < self.emitted.saturating_mul(2)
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
pub struct EvidenceMsiRegistryObservation {
    pub component_code: Uuid,
    pub observed_at: TimestampMs,
    pub outcome: EvidenceMsiRegistryOutcome,
    pub key: Option<EvidenceMsiRegistryKey>,
}
pub struct EvidenceMsiRegistryNativeSummary {
    pub coverage: EvidenceMsiRegistryCoverage,
    pub observations: Vec<EvidenceMsiRegistryObservation>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMsiRegistryNode {
    pub id: ObjectId,
    pub key: EvidenceMsiRegistryKey,
    /// Optional same-scan existing ordinary logical key (not a default value
    /// or physical handle identity). No second cleanup candidate is created.
    pub existing_object: Option<ObjectId>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMsiRegistryRelation {
    pub component_code: Uuid,
    pub observed_at: TimestampMs,
    pub outcome: EvidenceMsiRegistryOutcome,
    pub node_id: Option<ObjectId>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMsiRegistryReport {
    pub coverage: EvidenceMsiRegistryCoverage,
    pub nodes: Vec<EvidenceMsiRegistryNode>,
    pub relations: Vec<EvidenceMsiRegistryRelation>,
}
impl EvidenceMsiRegistryReport {
    pub fn validate(
        &self,
        msi: &EvidenceMsiReport,
        scope: Option<&ApplicationScope>,
    ) -> Result<(), DomainError> {
        self.coverage.validate()?;
        if self.coverage.components as usize != self.relations.len()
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
        let components: HashMap<_, _> = msi
            .components
            .iter()
            .map(|c| (c.component_code, c))
            .collect();
        let mut ids = HashSet::new();
        let mut keys = HashSet::new();
        let mut node_keys = HashMap::new();
        for node in &self.nodes {
            node.key.validate()?;
            if let Some(scope) = scope {
                node.key.validate_scope(scope)?;
            }
            if !ids.insert(node.id)
                || !keys.insert((&node.key.hive, node.key.view, &node.key.key))
                || node.existing_object.is_some_and(|id| id != node.id)
            {
                return Err(DomainError::InvalidMetadata);
            }
            node_keys.insert(node.id, &node.key);
        }
        let mut used = HashSet::new();
        let mut actual_components = HashSet::new();
        let mut counts = [0u32; 3];
        let mut minimum = 0u64;
        let mut issues = 0u32;
        for relation in &self.relations {
            let component = components
                .get(&relation.component_code)
                .ok_or(DomainError::InvalidMetadata)?;
            if !actual_components.insert(relation.component_code)
                || relation.observed_at != component.observed_at
                || relation.outcome.observed() != relation.node_id.is_some()
                || relation.node_id.is_some_and(|id| !ids.contains(&id))
                || (relation.outcome.observed()
                    && component.key_path_status != EvidenceMsiKeyPathStatus::RegistryReference)
                || (self.coverage.status == Status::Complete && !relation.outcome.completed())
            {
                return Err(DomainError::InvalidMetadata);
            }
            if let Some(id) = relation.node_id {
                used.insert(id);
                minimum += u64::from(
                    node_keys
                        .get(&id)
                        .ok_or(DomainError::InvalidMetadata)?
                        .minimum_metadata_attempts(),
                );
            }
            issues += u32::from(!relation.outcome.completed());
            counts[0] += u32::from(relation.outcome.encoded());
            counts[1] += u32::from(relation.outcome.eligible());
            counts[2] += u32::from(relation.outcome.observed());
        }
        if used != ids
            || minimum > u64::from(self.coverage.metadata_attempts)
            || issues != self.coverage.issues
            || counts
                != [
                    self.coverage.registry_locators,
                    self.coverage.eligible,
                    self.coverage.emitted,
                ]
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_shared_key_grammar_refuses_protected_or_redirected_aliases() {
        let key = |s: &str| WindowsText::new(s.encode_utf16().collect()).expect("fixture key");
        let user = RegistryHive::User(
            crate::UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic user"),
        );
        assert_eq!(
            classify_shared_msi_registry_key(
                &user,
                &key(r"Software\FixtureVendor\FixtureProduct\Config")
            ),
            Some(EvidenceMsiRegistryOrigin::OwnSoftwareKey)
        );
        for forbidden in [
            r"Software\Microsoft\Windows",
            r"Software\FixtureVendor",
            r"Software\FixtureVendor\Product\Credentials",
            r"Software\FixtureVendor\Product\ApiTokens",
            r"Software\FixtureVendor\Product\RefreshToken",
            r"Software\FixtureVendor\Product\AccessTokens",
            r"Software\FixtureVendor\Product\AuthSettings",
            r"Software\FixtureVendor\Product\LicenseKeys",
            r"Software\FixtureVendor\RustyClear",
            r"Software\Classes\TypeLib",
            r"Software\Vendor\..",
            r"Software\Vendor\Product\",
            r"Software\Vendor\\Product",
            r"Software\Vendor\Программа",
        ] {
            assert_eq!(
                classify_shared_msi_registry_key(&user, &key(forbidden)),
                None
            );
        }
        let machine = RegistryHive::Machine;
        assert_eq!(
            classify_shared_msi_registry_key(
                &machine,
                &key(r"Software\Microsoft\Windows\CurrentVersion\App Paths\Fixture.exe")
            ),
            Some(EvidenceMsiRegistryOrigin::MachineAppPathsKey)
        );
        assert_eq!(
            classify_shared_msi_registry_key(
                &machine,
                &key(r"Software\Classes\TypeLib\{12345678-1234-1234-1234-123456789abc}")
            ),
            Some(EvidenceMsiRegistryOrigin::MachineTypeLibKey)
        );
        for forbidden in [
            r"Software\Vendor\Product",
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\App Paths\cmd.exe",
            r"Software\Microsoft\Windows\CurrentVersion\App Paths\Fixture.exe\Default",
            r"Software\Classes\CLSID\{12345678-1234-1234-1234-123456789abc}",
            r"Software\Classes\TypeLib\{00000000-0000-0000-0000-000000000000}",
            r"Software\Classes\.fixture",
            r"Software\Wow6432Node\Classes\TypeLib\{12345678-1234-1234-1234-123456789abc}",
        ] {
            assert_eq!(
                classify_shared_msi_registry_key(&machine, &key(forbidden)),
                None
            );
        }
    }
}
