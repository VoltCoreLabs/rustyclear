//! Selected-app read-only evidence. Neither a scan nor its persisted metadata
//! authorizes mutation, establishes exclusive ownership or constitutes backup.
use crate::{
    Application, ApplicationId, ApplicationScope, Candidate, DomainError, Evidence, EvidenceKind,
    EvidencePolarity, EvidenceScanId, EvidenceSource, IdentityKey, ObjectLocation, ObjectSnapshot,
    Ownership, Protection, RestoreCapability, TimestampMs, WindowsText,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_EVIDENCE_OBJECTS: usize = 5_000;
pub const MAX_EVIDENCE_COMPETING_ROOTS: usize = 512;
pub const MAX_EVIDENCE_PATH_UNITS: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct EvidenceDeclaredRoot {
    pub application_id: ApplicationId,
    pub path: WindowsText,
}

/// The native adapter must independently verify a declared root and the exact
/// currently installed registration. Competing roots are conservative exclusions,
/// never new roots to inspect or proof of ownership.
#[derive(Clone)]
pub struct EvidenceScanScope {
    pub application: Application,
    pub registrations: Vec<IdentityKey>,
    pub competing_roots: Vec<WindowsText>,
}
impl EvidenceScanScope {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.application.validate()?;
        if !matches!(
            self.application.scope,
            ApplicationScope::Machine | ApplicationScope::User(_)
        ) || self.registrations.is_empty()
            || self.registrations.len() > 16
            || self.competing_roots.len() > MAX_EVIDENCE_COMPETING_ROOTS
            || self
                .competing_roots
                .iter()
                .map(|path| path.as_wide().len())
                .sum::<usize>()
                > MAX_EVIDENCE_PATH_UNITS
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut keys = HashSet::new();
        for identity in &self.registrations {
            identity.validate()?;
            if !matches!(identity, IdentityKey::Arp { .. } | IdentityKey::Msi { .. })
                || !identity.matches_scope(&self.application.scope)
                || !keys.insert(identity)
            {
                return Err(DomainError::InvalidIdentity);
            }
        }
        if !keys.contains(&self.application.identity) {
            return Err(DomainError::InvalidIdentity);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSourceKind {
    InstallTree,
    Registration,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceObjectKind {
    File,
    Directory,
    RegistryKey,
    RegistryValue,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceCoverageStatus {
    Complete,
    Partial,
    Unavailable,
    Cancelled,
    Truncated,
    NotRun,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCoverage {
    pub source: EvidenceSourceKind,
    pub status: EvidenceCoverageStatus,
    pub observed: u32,
    pub emitted: u32,
    pub skipped: u32,
    pub issues: u32,
}
impl EvidenceCoverage {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.emitted > self.observed
            || self.skipped > self.observed
            || self
                .emitted
                .checked_add(self.skipped)
                .is_none_or(|count| count > self.observed)
            || (self.status == EvidenceCoverageStatus::NotRun
                && (self.observed != 0 || self.emitted != 0 || self.skipped != 0))
            || (self.status == EvidenceCoverageStatus::Complete
                && (self.observed != self.emitted || self.skipped != 0 || self.issues != 0))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

/// No path/content-bearing Debug formatting; raw registry bytes or file
/// contents are not part of this first metadata-only scan interface.
pub struct EvidenceNativeObject {
    pub source: EvidenceSourceKind,
    pub kind: EvidenceObjectKind,
    pub location: ObjectLocation,
    pub snapshot: ObjectSnapshot,
    pub link_count: Option<u32>,
}
pub enum EvidenceNativeEvent {
    Progress(EvidenceCoverage),
    Batch(Vec<EvidenceNativeObject>),
}
pub struct EvidenceNativeSummary {
    pub coverage: Vec<EvidenceCoverage>,
    /// Final exact selected registration/root proof no longer holds. All
    /// observations must be discarded, not persisted as ordinary Partial.
    pub binding_invalidated: bool,
}
impl EvidenceNativeObject {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_location(
            self.source,
            self.kind,
            &self.location,
            &self.snapshot,
            self.link_count,
        )
    }
}
fn validate_location(
    source: EvidenceSourceKind,
    kind: EvidenceObjectKind,
    location: &ObjectLocation,
    snapshot: &ObjectSnapshot,
    links: Option<u32>,
) -> Result<(), DomainError> {
    let shape = match (source, kind, location) {
        (
            EvidenceSourceKind::InstallTree,
            EvidenceObjectKind::File | EvidenceObjectKind::Directory,
            ObjectLocation::File {
                identity: Some(identity),
                ..
            },
        ) => {
            identity.file_id != [0; 16]
                && links.is_some_and(|count| count > 0)
                && match kind {
                    EvidenceObjectKind::File => snapshot.logical_bytes.is_some(),
                    EvidenceObjectKind::Directory => {
                        snapshot.logical_bytes.is_none() && snapshot.allocated_bytes.is_none()
                    }
                    _ => false,
                }
        }
        (
            EvidenceSourceKind::Registration,
            EvidenceObjectKind::RegistryKey,
            ObjectLocation::RegistryKey { .. },
        ) => {
            links.is_none()
                && snapshot.logical_bytes.is_none()
                && snapshot.allocated_bytes.is_none()
        }
        (
            EvidenceSourceKind::Registration,
            EvidenceObjectKind::RegistryValue,
            ObjectLocation::RegistryValue { .. },
        ) => {
            links.is_none()
                && snapshot.logical_bytes.is_some()
                && snapshot.allocated_bytes.is_none()
        }
        _ => false,
    };
    if !shape || snapshot.content_sha256.is_some() {
        return Err(DomainError::InvalidMetadata);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRelationship {
    Declared,
    Inferred,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceOwnerEdge {
    pub application_id: ApplicationId,
    pub relationship: EvidenceRelationship,
}

/// Closed, static explanatory facts for this metadata-only slice. No raw
/// registry contents, filenames or private command strings in explanations.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EvidenceFactReason {
    ExactRegistration,
    DeclaredInstallRoot,
    PhysicalFileId,
    OtherDeclaredRoot,
    MultipleLinks,
    ProtectedApplication,
    ProtectedRegistry,
    UnverifiedProtection,
    UnverifiedOwnership,
    DirectoryContext,
}
impl EvidenceFactReason {
    const ALL: [Self; 10] = [
        Self::ExactRegistration,
        Self::DeclaredInstallRoot,
        Self::PhysicalFileId,
        Self::OtherDeclaredRoot,
        Self::MultipleLinks,
        Self::ProtectedApplication,
        Self::ProtectedRegistry,
        Self::UnverifiedProtection,
        Self::UnverifiedOwnership,
        Self::DirectoryContext,
    ];
    pub fn fact(self, observed_at: TimestampMs) -> Evidence {
        use self::EvidenceFactReason::*;
        use EvidenceKind as K;
        use EvidencePolarity as P;
        use EvidenceSource as S;
        let (source, kind, polarity, explanation) = match self {
            ExactRegistration => (
                S::Registry,
                K::ExactIdentity,
                P::Positive,
                "Метаданные точной наблюдаемой регистрации.",
            ),
            DeclaredInstallRoot => (
                S::Filesystem,
                K::InstallationLocation,
                P::Positive,
                "Объект обнаружен в проверенном заявленном каталоге установки.",
            ),
            PhysicalFileId => (
                S::Filesystem,
                K::ExactIdentity,
                P::Positive,
                "Идентичность файла или каталога получена с физического дескриптора.",
            ),
            OtherDeclaredRoot => (
                S::Filesystem,
                K::SharedResource,
                P::Negative,
                "Ветвь содержит другой заявленный каталог; принадлежность не установлена.",
            ),
            MultipleLinks => (
                S::Filesystem,
                K::SharedResource,
                P::Negative,
                "У объекта более одной жёсткой ссылки; исключительная принадлежность не доказана.",
            ),
            ProtectedApplication => (
                S::Rule,
                K::ProtectedResource,
                P::Negative,
                "Приложение отмечено как защищённое.",
            ),
            ProtectedRegistry => (
                S::Rule,
                K::ProtectedResource,
                P::Negative,
                "Объект относится к защищённой области реестра.",
            ),
            UnverifiedProtection => (
                S::Rule,
                K::ProtectedResource,
                P::Negative,
                "Отсутствие защиты текущего объекта не подтверждено.",
            ),
            UnverifiedOwnership => (
                S::Rule,
                K::UnknownOwnership,
                P::Negative,
                "Исключительная принадлежность и возможность резервирования не проверены.",
            ),
            DirectoryContext => (
                S::Filesystem,
                K::UnknownOwnership,
                P::Negative,
                "Каталог отображается как контекст, не как цель удаления.",
            ),
        };
        Evidence {
            source,
            kind,
            polarity,
            observed_at,
            explanation: explanation.to_owned(),
        }
    }
    fn matches(fact: &Evidence) -> bool {
        Self::ALL
            .iter()
            .any(|reason| reason.fact(fact.observed_at) == *fact)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct EvidenceGraphRow {
    pub candidate: Candidate,
    pub kind: EvidenceObjectKind,
    pub source: EvidenceSourceKind,
    pub link_count: Option<u32>,
    pub owners: Vec<EvidenceOwnerEdge>,
}
impl EvidenceGraphRow {
    pub fn validate(&self, selected: ApplicationId) -> Result<(), DomainError> {
        self.candidate.validate()?;
        validate_location(
            self.source,
            self.kind,
            &self.candidate.object.location,
            &self.candidate.object.snapshot,
            self.link_count,
        )?;
        let mut owners = HashSet::new();
        let at = self.candidate.object.snapshot.observed_at;
        let has = |reason: EvidenceFactReason| self.candidate.evidence.contains(&reason.fact(at));
        let relation = match self.source {
            EvidenceSourceKind::InstallTree => EvidenceRelationship::Inferred,
            EvidenceSourceKind::Registration => EvidenceRelationship::Declared,
        };
        let association = match self.source {
            EvidenceSourceKind::InstallTree => {
                has(EvidenceFactReason::DeclaredInstallRoot)
                    && has(EvidenceFactReason::PhysicalFileId)
            }
            EvidenceSourceKind::Registration => has(EvidenceFactReason::ExactRegistration),
        };
        let confidence_limit = if self.kind == EvidenceObjectKind::Directory
            || self.owners.len() > 1
            || (self.kind == EvidenceObjectKind::File
                && self.link_count.is_some_and(|links| links > 1))
        {
            59
        } else if self.source == EvidenceSourceKind::Registration {
            82
        } else {
            72
        };
        if self.candidate.ownership != Ownership::Unknown
            || self.candidate.category != crate::DataCategory::Unknown
            || self.candidate.confidence.get() > confidence_limit
            || !association
            || self
                .candidate
                .evidence
                .iter()
                .enumerate()
                .any(|(i, fact)| self.candidate.evidence[..i].contains(fact))
            || (self.kind == EvidenceObjectKind::Directory
                && !has(EvidenceFactReason::DirectoryContext))
            || (self.kind == EvidenceObjectKind::File
                && self.link_count.is_some_and(|links| links > 1)
                && !has(EvidenceFactReason::MultipleLinks))
            || (self.owners.len() > 1
                && (self.kind != EvidenceObjectKind::Directory
                    || !has(EvidenceFactReason::OtherDeclaredRoot)))
            || self.owners.iter().any(|edge| {
                edge.relationship
                    != if edge.application_id == selected {
                        relation
                    } else {
                        EvidenceRelationship::Inferred
                    }
            })
            || (self.candidate.protection == Protection::Unknown
                && !has(EvidenceFactReason::UnverifiedProtection))
            || (self.candidate.protection == Protection::Protected
                && !has(EvidenceFactReason::ProtectedApplication)
                && !has(EvidenceFactReason::ProtectedRegistry))
            || self.candidate.protection == Protection::NotProtected
            || self.candidate.restore != RestoreCapability::Unknown
            || self.candidate.confidence.get() >= 95
            || self.owners.is_empty()
            || self.owners.len() > MAX_EVIDENCE_COMPETING_ROOTS + 1
            || !self
                .owners
                .iter()
                .any(|edge| edge.application_id == selected)
            || self
                .owners
                .iter()
                .any(|edge| !owners.insert(edge.application_id))
            || self.candidate.evidence.is_empty()
            || self.candidate.evidence.len() > 16
            || self.candidate.evidence.iter().any(|fact| {
                fact.observed_at != self.candidate.object.snapshot.observed_at
                    || !EvidenceFactReason::matches(fact)
            })
            || !self.candidate.evidence.contains(
                &EvidenceFactReason::UnverifiedOwnership
                    .fact(self.candidate.object.snapshot.observed_at),
            )
            || self.candidate.size_bytes != self.candidate.object.snapshot.logical_bytes
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

pub struct EvidenceScanResult {
    pub id: EvidenceScanId,
    pub application_id: ApplicationId,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
    pub coverage: Vec<EvidenceCoverage>,
    pub rows: Vec<EvidenceGraphRow>,
}
impl EvidenceScanResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.started_at > self.finished_at
            || self.rows.len() > MAX_EVIDENCE_OBJECTS
            || self.coverage.len() != 2
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut sources = HashSet::new();
        let mut objects = HashSet::new();
        let mut candidates = HashSet::new();
        #[derive(PartialEq, Eq, Hash)]
        enum LocationKey<'a> {
            File(&'a WindowsText),
            RegistryKey(
                &'a crate::RegistryHive,
                crate::RegistryView,
                &'a WindowsText,
            ),
            RegistryValue(
                &'a crate::RegistryHive,
                crate::RegistryView,
                &'a WindowsText,
                &'a crate::RegistryValueName,
            ),
        }
        let mut locations = HashSet::new();
        let mut physical = HashSet::new();
        let mut path_units = 0usize;
        for row in &self.rows {
            row.validate(self.application_id)?;
            if !objects.insert(row.candidate.object.id)
                || !candidates.insert(row.candidate.id)
                || row.candidate.object.snapshot.observed_at < self.started_at
                || row.candidate.object.snapshot.observed_at > self.finished_at
            {
                return Err(DomainError::InvalidMetadata);
            }
            let location = match &row.candidate.object.location {
                ObjectLocation::File {
                    path,
                    identity: Some(identity),
                    ..
                } => {
                    if !physical.insert(*identity) {
                        return Err(DomainError::InvalidMetadata);
                    }
                    LocationKey::File(path)
                }
                ObjectLocation::File { identity: None, .. } => {
                    return Err(DomainError::InvalidMetadata);
                }
                ObjectLocation::RegistryKey { hive, view, key } => {
                    LocationKey::RegistryKey(hive, *view, key)
                }
                ObjectLocation::RegistryValue {
                    hive,
                    view,
                    key,
                    value,
                    ..
                } => LocationKey::RegistryValue(hive, *view, key, value),
                ObjectLocation::Native { .. } => return Err(DomainError::InvalidMetadata),
            };
            if !locations.insert(location) {
                return Err(DomainError::InvalidMetadata);
            }
            path_units += match &row.candidate.object.location {
                ObjectLocation::File { path, .. } => path.as_wide().len(),
                ObjectLocation::RegistryKey { key, .. } => key.as_wide().len(),
                ObjectLocation::RegistryValue { key, value, .. } => {
                    key.as_wide().len()
                        + match value {
                            crate::RegistryValueName::Default => 0,
                            crate::RegistryValueName::Named(name) => name.as_wide().len(),
                        }
                }
                ObjectLocation::Native { .. } => return Err(DomainError::InvalidMetadata),
            };
            if path_units > MAX_EVIDENCE_PATH_UNITS {
                return Err(DomainError::InvalidMetadata);
            }
        }
        for coverage in &self.coverage {
            coverage.validate()?;
            if !sources.insert(coverage.source)
                || usize::try_from(coverage.emitted).ok()
                    != Some(
                        self.rows
                            .iter()
                            .filter(|row| row.source == coverage.source)
                            .count(),
                    )
            {
                return Err(DomainError::InvalidMetadata);
            }
        }
        Ok(())
    }
    pub fn cancelled(&self) -> bool {
        self.coverage
            .iter()
            .any(|coverage| coverage.status == EvidenceCoverageStatus::Cancelled)
    }
}
