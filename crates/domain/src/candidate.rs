use crate::{
    CandidateId, DomainError, FileIdentity, ObjectId, RegistryHive, RegistryView, TimestampMs,
    UserSid, WindowsText, application::valid_text,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryValueName {
    Default,
    Named(WindowsText),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeObjectKind {
    Service,
    ScheduledTask,
    StartupEntry,
    Driver,
    FirewallRule,
    Package,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectLocation {
    File {
        path: WindowsText,
        identity: Option<FileIdentity>,
        owner_sid: Option<UserSid>,
    },
    RegistryKey {
        hive: RegistryHive,
        view: RegistryView,
        key: WindowsText,
    },
    RegistryValue {
        hive: RegistryHive,
        view: RegistryView,
        key: WindowsText,
        value: RegistryValueName,
        value_type: u32,
    },
    Native {
        kind: NativeObjectKind,
        name: WindowsText,
        sid: Option<UserSid>,
    },
}

/// Metadata only; raw contents are not copied into a generic audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectSnapshot {
    pub observed_at: TimestampMs,
    pub logical_bytes: Option<u64>,
    pub allocated_bytes: Option<u64>,
    pub content_sha256: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRef {
    pub id: ObjectId,
    pub location: ObjectLocation,
    pub snapshot: ObjectSnapshot,
}

impl ObjectRef {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let ObjectLocation::File {
            identity: Some(identity),
            ..
        } = &self.location
            && identity.file_id == [0; 16]
        {
            return Err(DomainError::InvalidIdentity);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    Registry,
    Msi,
    Msix,
    Filesystem,
    PackageManager,
    ServiceManager,
    TaskScheduler,
    Signature,
    Snapshot,
    Rule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    ExactIdentity,
    DeclaredOwnership,
    VerifiedExclusiveOwnership,
    InstallationLocation,
    NameMatch,
    PublisherMatch,
    Dependency,
    SharedResource,
    ProtectedResource,
    UserData,
    UnknownOwnership,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidencePolarity {
    Positive,
    Negative,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub source: EvidenceSource,
    pub kind: EvidenceKind,
    pub polarity: EvidencePolarity,
    pub observed_at: TimestampMs,
    /// Explanatory metadata, not raw user-file contents.
    pub explanation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Confidence(u8);

impl Confidence {
    pub fn new(score: u8) -> Result<Self, DomainError> {
        score.try_into()
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for Confidence {
    type Error = DomainError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value > 100 {
            return Err(DomainError::InvalidConfidence);
        }
        Ok(Self(value))
    }
}

impl From<Confidence> for u8 {
    fn from(value: Confidence) -> Self {
        value.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ownership {
    ExclusiveVerified,
    Shared,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataCategory {
    ProgramFile,
    Cache,
    Log,
    Configuration,
    UserDocument,
    UserProfile,
    System,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreCapability {
    BackupPossible,
    NotRestorable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewSuggestion {
    StrongEvidence,
    ManualReview,
    DoNotSelect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub id: CandidateId,
    pub object: ObjectRef,
    pub evidence: Vec<Evidence>,
    pub confidence: Confidence,
    pub ownership: Ownership,
    pub protection: crate::Protection,
    pub category: DataCategory,
    pub size_bytes: Option<u64>,
    pub restore: RestoreCapability,
}

impl Candidate {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.object.validate()?;
        if self.evidence.len() > 4096
            || self
                .evidence
                .iter()
                .any(|evidence| !valid_text(&evidence.explanation, 4096))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }

    /// This is a review suggestion, not a deletion decision or proof of ownership.
    pub fn review_suggestion(&self) -> ReviewSuggestion {
        use ReviewSuggestion::*;
        if self.validate().is_err()
            || self.ownership != Ownership::ExclusiveVerified
            || self.protection != crate::Protection::NotProtected
            || self.restore != RestoreCapability::BackupPossible
            || !matches!(
                self.category,
                DataCategory::ProgramFile
                    | DataCategory::Cache
                    | DataCategory::Log
                    | DataCategory::Configuration
            )
            || self.confidence.get() < 60
            || self.evidence.iter().any(|evidence| {
                evidence.polarity == EvidencePolarity::Negative
                    || matches!(
                        evidence.kind,
                        EvidenceKind::SharedResource
                            | EvidenceKind::ProtectedResource
                            | EvidenceKind::UserData
                            | EvidenceKind::UnknownOwnership
                    )
            })
        {
            return DoNotSelect;
        }
        if self.confidence.get() >= 95
            && self.evidence.iter().any(|evidence| {
                evidence.kind == EvidenceKind::VerifiedExclusiveOwnership
                    && evidence.polarity == EvidencePolarity::Positive
            })
        {
            StrongEvidence
        } else {
            ManualReview
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Protection;

    #[test]
    fn confidence_cannot_override_protection_or_missing_evidence() {
        let mut candidate = Candidate {
            id: CandidateId::new(),
            object: ObjectRef {
                id: ObjectId::new(),
                location: ObjectLocation::Native {
                    kind: NativeObjectKind::Service,
                    name: WindowsText::new(vec![65]).expect("name"),
                    sid: None,
                },
                snapshot: ObjectSnapshot {
                    observed_at: TimestampMs::new(1).expect("time"),
                    logical_bytes: None,
                    allocated_bytes: None,
                    content_sha256: None,
                },
            },
            evidence: vec![],
            confidence: Confidence::new(100).expect("score"),
            ownership: Ownership::ExclusiveVerified,
            protection: Protection::NotProtected,
            category: DataCategory::ProgramFile,
            size_bytes: None,
            restore: RestoreCapability::BackupPossible,
        };
        assert_eq!(
            candidate.review_suggestion(),
            ReviewSuggestion::ManualReview
        );
        candidate.protection = Protection::Protected;
        assert_eq!(candidate.review_suggestion(), ReviewSuggestion::DoNotSelect);
        candidate.protection = Protection::NotProtected;
        candidate.ownership = Ownership::Shared;
        assert_eq!(candidate.review_suggestion(), ReviewSuggestion::DoNotSelect);
        assert!(Confidence::new(101).is_err());
    }
}
