//! Versioned local review rules. Captured references are inert metadata; no
//! interpretation as paths to open, commands, ownership or action permission.
use crate::{
    ApplicationId, ApplicationScope, DomainError, EvidenceFileOrigin, EvidenceObjectKind,
    EvidenceOrigin, EvidenceScanId, FileIdentity, IdentityKey, ObjectId, PlanId, PlanRevision,
    RegistryHive, RegistryLinkProof, RegistryValueName, RegistryView, RuleId, TimestampMs,
    WindowsText,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_LOCAL_RULES: usize = 128;
pub const MAX_LOCAL_RULE_REVISIONS: u32 = 32;
pub const MAX_LOCAL_RULE_CHANGES: u64 = 16_384;
pub const MAX_LOCAL_RULE_CHANGE_PAGE: u32 = 64;
pub const MAX_RULE_REFERENCE_UNITS: usize = 8192;
pub const MAX_RULE_RECORD_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleVersion {
    pub id: RuleId,
    pub revision: u32,
}
impl RuleVersion {
    pub fn validate(self) -> Result<(), DomainError> {
        if !(1..=MAX_LOCAL_RULE_REVISIONS).contains(&self.revision) {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Exclude,
    RequireReview,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRequirements {
    pub complete_source: bool,
    pub single_link: bool,
    pub no_other_observed_owner: bool,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reference_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleReference {
    File {
        origin: EvidenceFileOrigin,
        root_identity: FileIdentity,
        relative: Vec<WindowsText>,
        target_identity: FileIdentity,
        kind: EvidenceObjectKind,
    },
    RegistryKey {
        hive: RegistryHive,
        view: RegistryView,
        key: WindowsText,
        origin: EvidenceOrigin,
        proof: RegistryLinkProof,
    },
    RegistryValue {
        hive: RegistryHive,
        view: RegistryView,
        key: WindowsText,
        value: RegistryValueName,
        value_type: u32,
        byte_count: u32,
        origin: EvidenceOrigin,
        proof: RegistryLinkProof,
    },
}
fn displayable(text: &WindowsText) -> bool {
    text.as_wide().len()<=MAX_RULE_REFERENCE_UNITS
        && String::from_utf16(text.as_wide()).is_ok_and(|s|!s.chars().any(|c|c.is_control() || matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')))
}
fn relative_component(text: &WindowsText) -> bool {
    if !displayable(text) || text.as_wide().len() > 255 {
        return false;
    }
    let Ok(s) = String::from_utf16(text.as_wide()) else {
        return false;
    };
    if s.is_empty()
        || matches!(s.as_str(), "." | "..")
        || s.starts_with(' ')
        || s.ends_with(' ')
        || s.ends_with('.')
        || s.chars().any(|c| {
            matches!(
                c,
                '\\' | '/' | ':' | '*' | '?' | '%' | '~' | '"' | '<' | '>' | '|'
            )
        })
    {
        return false;
    }
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}
fn registry_scope(
    hive: &RegistryHive,
    view: RegistryView,
    scope: &ApplicationScope,
    origin: EvidenceOrigin,
    proof: RegistryLinkProof,
    key: &WindowsText,
) -> bool {
    let valid_scope = matches!(
        (hive, scope),
        (RegistryHive::Machine, ApplicationScope::Machine)
    ) || matches!((hive,scope),(RegistryHive::User(a),ApplicationScope::User(b))if a==b);
    let valid_proof = match (origin, proof) {
        (EvidenceOrigin::ExactRegistration, RegistryLinkProof::SelectedRegistration) => {
            match hive {
                RegistryHive::Machine => {
                    matches!(view, RegistryView::View32 | RegistryView::View64)
                }
                RegistryHive::User(_) => view == RegistryView::Shared,
            }
        }
        (EvidenceOrigin::AppPaths, RegistryLinkProof::ExactExecutableReference) => {
            view == RegistryView::Shared
        }
        _ => false,
    };
    valid_scope
        && valid_proof
        && displayable(key)
        && key
            .as_wide()
            .split(|unit| *unit == 92)
            .all(|part| !part.is_empty())
}
impl RuleReference {
    pub fn validate(
        &self,
        scope: &ApplicationScope,
        requirements: RuleRequirements,
    ) -> Result<(), DomainError> {
        let valid = match self {
            Self::File {
                origin,
                root_identity,
                relative,
                target_identity,
                kind,
            } => {
                let units: usize = relative.iter().map(|part| part.as_wide().len()).sum();
                *origin != EvidenceFileOrigin::DirectShortcut
                    && !matches!(
                        (origin, scope),
                        (
                            EvidenceFileOrigin::SelectedLocalLowRoot,
                            ApplicationScope::Machine
                        ) | (
                            EvidenceFileOrigin::SelectedProgramDataRoot,
                            ApplicationScope::User(_)
                        )
                    )
                    && matches!(
                        kind,
                        EvidenceObjectKind::File | EvidenceObjectKind::Directory
                    )
                    && root_identity.file_id != [0; 16]
                    && target_identity.file_id != [0; 16]
                    && root_identity != target_identity
                    && root_identity.volume_serial == target_identity.volume_serial
                    && !relative.is_empty()
                    && relative.len() <= 16
                    && units <= MAX_RULE_REFERENCE_UNITS
                    && relative.iter().all(relative_component)
            }
            Self::RegistryKey {
                hive,
                view,
                key,
                origin,
                proof,
            } => {
                !requirements.single_link
                    && registry_scope(hive, *view, scope, *origin, *proof, key)
            }
            Self::RegistryValue {
                hive,
                view,
                key,
                value,
                value_type,
                byte_count,
                origin,
                proof,
            } => {
                !requirements.single_link
                    && registry_scope(hive, *view, scope, *origin, *proof, key)
                    && match value {
                        RegistryValueName::Default => true,
                        RegistryValueName::Named(name) => displayable(name),
                    }
                    && (*origin != EvidenceOrigin::AppPaths
                        || (matches!(value, RegistryValueName::Default)
                            && *value_type == 1
                            && *byte_count > 0
                            && *byte_count <= 65536
                            && byte_count.is_multiple_of(2)))
            }
        };
        if !valid {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCaptureProvenance {
    pub scan_id: EvidenceScanId,
    pub object_id: ObjectId,
    pub plan_id: PlanId,
    pub plan_revision: PlanRevision,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRuleDefinition {
    pub schema_version: u8,
    pub version: RuleVersion,
    pub application_id: ApplicationId,
    pub identity: IdentityKey,
    pub scope: ApplicationScope,
    pub reference: RuleReference,
    pub effect: RuleEffect,
    pub requirements: RuleRequirements,
    pub captured: RuleCaptureProvenance,
    pub created_at: TimestampMs,
}
impl LocalRuleDefinition {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.version.validate()?;
        self.identity.validate()?;
        if self.schema_version != 1
            || !matches!(
                self.scope,
                ApplicationScope::Machine | ApplicationScope::User(_)
            )
            || !matches!(
                self.identity,
                IdentityKey::Msi { .. } | IdentityKey::Arp { .. }
            )
            || !self.identity.matches_scope(&self.scope)
        {
            return Err(DomainError::InvalidMetadata);
        }
        self.reference.validate(&self.scope, self.requirements)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMissingEvidence {
    CompleteSource,
    SingleLink,
    NoOtherObservedOwner,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEvaluationStatus {
    Matched,
    NotObserved,
    MissingEvidence,
    Ambiguous,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleEvaluation {
    pub version: RuleVersion,
    pub effect: RuleEffect,
    pub status: RuleEvaluationStatus,
    pub object_id: Option<ObjectId>,
    pub missing: Vec<RuleMissingEvidence>,
}
impl RuleEvaluation {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.version.validate()?;
        let missing: HashSet<_> = self.missing.iter().collect();
        if missing.len() != self.missing.len()
            || self.missing.len() > 3
            || self.object_id.is_some()
                != matches!(
                    self.status,
                    RuleEvaluationStatus::Matched | RuleEvaluationStatus::MissingEvidence
                )
            || (self.status == RuleEvaluationStatus::MissingEvidence) == self.missing.is_empty()
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleEvaluationReport {
    pub scan_id: EvidenceScanId,
    pub generation: u64,
    pub evaluations: Vec<RuleEvaluation>,
}
impl RuleEvaluationReport {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.generation > MAX_LOCAL_RULE_CHANGES || self.evaluations.len() > MAX_LOCAL_RULES {
            return Err(DomainError::InvalidMetadata);
        }
        let mut ids = HashSet::new();
        for row in &self.evaluations {
            row.validate()?;
            if !ids.insert(row.version.id) {
                return Err(DomainError::InvalidMetadata);
            }
        }
        Ok(())
    }
}
