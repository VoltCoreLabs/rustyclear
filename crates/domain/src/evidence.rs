//! Selected-app read-only evidence. Neither a scan nor its persisted metadata
//! authorizes mutation, establishes exclusive ownership or constitutes backup.
use crate::{
    Application, ApplicationId, ApplicationScope, Candidate, DomainError, Evidence, EvidenceKind,
    EvidencePolarity, EvidenceScanId, EvidenceSource, FileIdentity, IdentityKey, ObjectLocation,
    ObjectSnapshot, Ownership, Protection, RegistryValueName, RestoreCapability, TimestampMs,
    WindowsText,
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

/// Qualified executable evidence from the current F03 in-memory catalogue.
#[derive(Clone, PartialEq, Eq)]
pub struct EvidenceExecutableHint {
    pub path: WindowsText,
    pub identity: FileIdentity,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceScanMode {
    Quick,
    ExpandedRegistry,
}

/// The native adapter must independently verify a declared root and the exact
/// currently installed registration. Competing roots are conservative exclusions,
/// never new roots to inspect or proof of ownership.
#[derive(Clone)]
pub struct EvidenceScanScope {
    pub mode: EvidenceScanMode,
    pub application: Application,
    pub registrations: Vec<IdentityKey>,
    pub competing_roots: Vec<WindowsText>,
    pub executable_hint: Option<EvidenceExecutableHint>,
}
impl EvidenceScanScope {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.application.validate()?;
        if self.executable_hint.as_ref().is_some_and(|hint| {
            self.mode != EvidenceScanMode::ExpandedRegistry
                || hint.identity.file_id == [0; 16]
                || self.application.install_location.is_none()
        }) {
            return Err(DomainError::InvalidMetadata);
        }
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
/// Origins never imply an implemented source. Unknown linked origins have an
/// explicit unavailable/not-requested coverage row, not fabricated evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum EvidenceOrigin {
    InstallTree = 1,
    ExactRegistration,
    AppPaths,
    Run,
    RunOnce,
    RegisteredCapabilities,
    SoftwareReference,
    ClassClsid,
    TypeLib,
    FileAssociation,
    UrlProtocol,
    ShellExtension,
    Environment,
}
impl EvidenceOrigin {
    pub const ALL: [Self; 13] = [
        Self::InstallTree,
        Self::ExactRegistration,
        Self::AppPaths,
        Self::Run,
        Self::RunOnce,
        Self::RegisteredCapabilities,
        Self::SoftwareReference,
        Self::ClassClsid,
        Self::TypeLib,
        Self::FileAssociation,
        Self::UrlProtocol,
        Self::ShellExtension,
        Self::Environment,
    ];
    pub const fn source(self) -> EvidenceSourceKind {
        match self {
            Self::InstallTree => EvidenceSourceKind::InstallTree,
            _ => EvidenceSourceKind::Registration,
        }
    }
    pub const fn implemented(self) -> bool {
        matches!(
            self,
            Self::InstallTree | Self::ExactRegistration | Self::AppPaths
        )
    }
}
impl EvidenceScanMode {
    pub const fn origins(self) -> &'static [EvidenceOrigin] {
        match self {
            Self::Quick => &[
                EvidenceOrigin::InstallTree,
                EvidenceOrigin::ExactRegistration,
            ],
            Self::ExpandedRegistry => &EvidenceOrigin::ALL,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryLinkProof {
    SelectedRegistration,
    ExactExecutableReference,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceValueRead {
    MetadataOnly,
    RawBytesValidated,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceOriginReason {
    Completed,
    NoMatchingReference,
    NoExactAnchor,
    ScopeUnavailable,
    ReferenceMismatch,
    AccessDenied,
    Changed,
    Limit,
    Unsupported,
    Invalidated,
    Cancelled,
    NotRequested,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceOriginCoverage {
    pub origin: EvidenceOrigin,
    pub status: EvidenceCoverageStatus,
    pub reason: EvidenceOriginReason,
    pub observed: u32,
    pub emitted: u32,
    pub skipped: u32,
    pub issues: u32,
    /// Successful bounded proof reads only; not all native metadata calls.
    pub raw_value_reads: u32,
    pub raw_bytes_read: u64,
}
impl EvidenceOriginCoverage {
    pub fn validate(&self) -> Result<(), DomainError> {
        EvidenceCoverage {
            source: self.origin.source(),
            status: self.status,
            observed: self.observed,
            emitted: self.emitted,
            skipped: self.skipped,
            issues: self.issues,
        }
        .validate()?;
        if self.raw_value_reads > 256
            || self.raw_bytes_read > 4 * 1024 * 1024
            || self.raw_bytes_read > u64::from(self.raw_value_reads) * 65_536
            || (self.raw_value_reads == 0 && self.raw_bytes_read != 0)
            || (self.origin == EvidenceOrigin::InstallTree && self.raw_value_reads != 0)
            || (self.status == EvidenceCoverageStatus::Complete
                && self.reason != EvidenceOriginReason::Completed)
            || (self.reason == EvidenceOriginReason::Completed
                && self.status != EvidenceCoverageStatus::Complete)
            || (self.reason == EvidenceOriginReason::NotRequested
                && self.status != EvidenceCoverageStatus::NotRun)
            || (self.status == EvidenceCoverageStatus::NotRun
                && (self.raw_value_reads != 0 || self.raw_bytes_read != 0))
            || (self.reason == EvidenceOriginReason::NoMatchingReference
                && self.origin != EvidenceOrigin::AppPaths)
            || (!self.origin.implemented()
                && self.origin != EvidenceOrigin::Environment
                && !matches!(
                    (self.status, self.reason),
                    (
                        EvidenceCoverageStatus::Unavailable,
                        EvidenceOriginReason::NoExactAnchor | EvidenceOriginReason::Unsupported
                    ) | (
                        EvidenceCoverageStatus::Cancelled,
                        EvidenceOriginReason::Cancelled
                    )
                ))
            || (self.origin == EvidenceOrigin::Environment
                && (self.status != EvidenceCoverageStatus::NotRun
                    || self.reason != EvidenceOriginReason::NotRequested))
            || (!self.origin.implemented()
                && (self.observed != 0
                    || self.emitted != 0
                    || self.skipped != 0
                    || self.raw_value_reads != 0
                    || self.raw_bytes_read != 0
                    || !matches!(
                        self.status,
                        EvidenceCoverageStatus::Unavailable
                            | EvidenceCoverageStatus::NotRun
                            | EvidenceCoverageStatus::Cancelled
                    )
                    || self.status == EvidenceCoverageStatus::Complete))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
impl EvidenceCoverage {
    /// Accurate broad compatibility counts for these disjoint C1 origins.
    pub fn validate_origin_rollup(
        &self,
        origins: &[EvidenceOriginCoverage],
    ) -> Result<(), DomainError> {
        let mut counts = [0u64; 4];
        for entry in origins
            .iter()
            .filter(|entry| entry.origin.source() == self.source)
        {
            counts[0] += u64::from(entry.observed);
            counts[1] += u64::from(entry.emitted);
            counts[2] += u64::from(entry.skipped);
            counts[3] += u64::from(entry.issues);
            if self.status == EvidenceCoverageStatus::Complete
                && entry.status != EvidenceCoverageStatus::Complete
                && !(entry.origin == EvidenceOrigin::Environment
                    && entry.status == EvidenceCoverageStatus::NotRun
                    && entry.reason == EvidenceOriginReason::NotRequested)
            {
                return Err(DomainError::InvalidMetadata);
            }
        }
        if counts
            != [
                u64::from(self.observed),
                u64::from(self.emitted),
                u64::from(self.skipped),
                u64::from(self.issues),
            ]
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
/// Validate the actual narrow App Paths proof metadata, including historical
/// pairs. Raw content is neither retained nor recomputed by this function.
pub fn validate_app_paths_pair(
    rows: &[&EvidenceGraphRow],
    proof: &EvidenceOriginCoverage,
    scope: Option<&ApplicationScope>,
) -> Result<(), DomainError> {
    if proof.origin != EvidenceOrigin::AppPaths || proof.emitted as usize != rows.len() {
        return Err(DomainError::InvalidMetadata);
    }
    if rows.is_empty() {
        return if proof.status == EvidenceCoverageStatus::Complete {
            Err(DomainError::InvalidMetadata)
        } else {
            Ok(())
        };
    }
    if rows.len() != 2
        || !matches!(
            (proof.status, proof.reason),
            (
                EvidenceCoverageStatus::Complete,
                EvidenceOriginReason::Completed
            ) | (
                EvidenceCoverageStatus::Partial,
                EvidenceOriginReason::ScopeUnavailable | EvidenceOriginReason::Limit
            ) | (
                EvidenceCoverageStatus::Truncated,
                EvidenceOriginReason::Limit
            )
        )
    {
        return Err(DomainError::InvalidMetadata);
    }
    let key = rows
        .iter()
        .find(|row| row.kind == EvidenceObjectKind::RegistryKey)
        .ok_or(DomainError::InvalidMetadata)?;
    let value = rows
        .iter()
        .find(|row| row.kind == EvidenceObjectKind::RegistryValue)
        .ok_or(DomainError::InvalidMetadata)?;
    let (
        ObjectLocation::RegistryKey {
            hive,
            view,
            key: registry_key,
        },
        ObjectLocation::RegistryValue {
            hive: value_hive,
            view: value_view,
            key: value_key,
            value: RegistryValueName::Default,
            value_type: 1,
        },
    ) = (
        &key.candidate.object.location,
        &value.candidate.object.location,
    )
    else {
        return Err(DomainError::InvalidMetadata);
    };
    let size = value
        .candidate
        .object
        .snapshot
        .logical_bytes
        .ok_or(DomainError::InvalidMetadata)?;
    let prefix: Vec<u16> = r"Software\Microsoft\Windows\CurrentVersion\App Paths\"
        .encode_utf16()
        .collect();
    let leaf = registry_key
        .as_wide()
        .strip_prefix(prefix.as_slice())
        .ok_or(DomainError::InvalidMetadata)?;
    let suffix = leaf
        .get(leaf.len().saturating_sub(4)..)
        .ok_or(DomainError::InvalidMetadata)?;
    let exe = [46u16, 101, 120, 101];
    let extension = suffix.len() == 4
        && suffix.iter().zip(exe).all(|(&actual, expected)| {
            actual == expected || ((97..=122).contains(&expected) && actual == expected - 32)
        });
    let correct_scope = scope.is_none_or(|scope| match (scope, hive) {
        (ApplicationScope::Machine, crate::RegistryHive::Machine) => true,
        (ApplicationScope::User(expected), crate::RegistryHive::User(actual)) => expected == actual,
        _ => false,
    });
    if hive != value_hive
        || view != value_view
        || *view != crate::RegistryView::Shared
        || registry_key != value_key
        || !correct_scope
        || leaf.len() <= 4
        || leaf.len() > 255
        || leaf.contains(&92)
        || !extension
        || rows.iter().any(|row| {
            row.origins != [EvidenceOrigin::AppPaths]
                || row.registry_proof != Some(RegistryLinkProof::ExactExecutableReference)
        })
        || proof.raw_value_reads < 2
        || size == 0
        || size > 65_536
        || !size.is_multiple_of(2)
        || proof.raw_bytes_read < size * 2
    {
        return Err(DomainError::InvalidMetadata);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub enum EvidenceProgress {
    Group(EvidenceCoverage),
    Origin(EvidenceOriginCoverage),
}

/// No path/content-bearing Debug formatting; raw registry bytes or file
/// contents are not part of this first metadata-only scan interface.
pub struct EvidenceNativeObject {
    pub source: EvidenceSourceKind,
    pub kind: EvidenceObjectKind,
    pub location: ObjectLocation,
    pub snapshot: ObjectSnapshot,
    pub link_count: Option<u32>,
    pub origins: Vec<EvidenceOrigin>,
    pub registry_proof: Option<RegistryLinkProof>,
    pub value_read: Option<EvidenceValueRead>,
}
pub enum EvidenceNativeEvent {
    Progress(EvidenceCoverage),
    OriginProgress(EvidenceOriginCoverage),
    Batch(Vec<EvidenceNativeObject>),
}
pub struct EvidenceNativeSummary {
    pub coverage: Vec<EvidenceCoverage>,
    pub origin_coverage: Vec<EvidenceOriginCoverage>,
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
        )?;
        validate_provenance(
            self.source,
            self.kind,
            &self.location,
            &self.origins,
            self.registry_proof,
            self.value_read,
            false,
        )
    }
}

fn validate_provenance(
    source: EvidenceSourceKind,
    kind: EvidenceObjectKind,
    location: &ObjectLocation,
    origins: &[EvidenceOrigin],
    proof: Option<RegistryLinkProof>,
    value_read: Option<EvidenceValueRead>,
    legacy: bool,
) -> Result<(), DomainError> {
    if origins.is_empty() {
        return if legacy && proof.is_none() && value_read.is_none() {
            Ok(())
        } else {
            Err(DomainError::InvalidMetadata)
        };
    }
    let mut seen = HashSet::new();
    if origins.len() > EvidenceOrigin::ALL.len()
        || origins.iter().any(|origin| {
            origin.source() != source || !origin.implemented() || !seen.insert(*origin)
        })
    {
        return Err(DomainError::InvalidMetadata);
    }
    let valid = match source {
        EvidenceSourceKind::InstallTree => {
            origins == [EvidenceOrigin::InstallTree] && proof.is_none() && value_read.is_none()
        }
        EvidenceSourceKind::Registration => {
            if origins == [EvidenceOrigin::ExactRegistration] {
                proof == Some(RegistryLinkProof::SelectedRegistration)
                    && match kind {
                        EvidenceObjectKind::RegistryKey => value_read.is_none(),
                        EvidenceObjectKind::RegistryValue => {
                            value_read == Some(EvidenceValueRead::MetadataOnly)
                        }
                        _ => false,
                    }
            } else if origins == [EvidenceOrigin::AppPaths] {
                proof == Some(RegistryLinkProof::ExactExecutableReference)
                    && match (kind, location) {
                        (EvidenceObjectKind::RegistryKey, _) => value_read.is_none(),
                        (
                            EvidenceObjectKind::RegistryValue,
                            ObjectLocation::RegistryValue {
                                value: RegistryValueName::Default,
                                value_type: 1,
                                ..
                            },
                        ) => value_read == Some(EvidenceValueRead::RawBytesValidated),
                        _ => false,
                    }
            } else {
                false
            }
        }
    };
    if valid {
        Ok(())
    } else {
        Err(DomainError::InvalidMetadata)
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
    ExactExecutableRegistryReference,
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
    const ALL: [Self; 11] = [
        Self::ExactRegistration,
        Self::ExactExecutableRegistryReference,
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
            ExactExecutableRegistryReference => (
                S::Registry,
                K::InstallationLocation,
                P::Positive,
                "Точная ссылка App Paths совпала с физически проверенным исполняемым файлом.",
            ),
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
    pub origins: Vec<EvidenceOrigin>,
    pub registry_proof: Option<RegistryLinkProof>,
    pub value_read: Option<EvidenceValueRead>,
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
        // Legacy v8 historical rows have explicit broad-only provenance in Store;
        // new EvidenceScanResult validation requires actual nonempty origins.
        validate_provenance(
            self.source,
            self.kind,
            &self.candidate.object.location,
            &self.origins,
            self.registry_proof,
            self.value_read,
            true,
        )?;
        let mut owners = HashSet::new();
        let at = self.candidate.object.snapshot.observed_at;
        let has = |reason: EvidenceFactReason| self.candidate.evidence.contains(&reason.fact(at));
        let relation = match self.source {
            EvidenceSourceKind::InstallTree => EvidenceRelationship::Inferred,
            EvidenceSourceKind::Registration
                if self.registry_proof == Some(RegistryLinkProof::ExactExecutableReference) =>
            {
                EvidenceRelationship::Inferred
            }
            EvidenceSourceKind::Registration => EvidenceRelationship::Declared,
        };
        let association = match self.source {
            EvidenceSourceKind::InstallTree => {
                has(EvidenceFactReason::DeclaredInstallRoot)
                    && has(EvidenceFactReason::PhysicalFileId)
            }
            EvidenceSourceKind::Registration => {
                if self.registry_proof == Some(RegistryLinkProof::ExactExecutableReference) {
                    has(EvidenceFactReason::ExactExecutableRegistryReference)
                } else {
                    has(EvidenceFactReason::ExactRegistration)
                }
            }
        };
        let confidence_limit = if self.kind == EvidenceObjectKind::Directory
            || self.owners.len() > 1
            || (self.kind == EvidenceObjectKind::File
                && self.link_count.is_some_and(|links| links > 1))
        {
            59
        } else if self.registry_proof == Some(RegistryLinkProof::ExactExecutableReference) {
            78
        } else if self.source == EvidenceSourceKind::Registration {
            82
        } else {
            72
        };
        if self.candidate.ownership != Ownership::Unknown
            || self.candidate.category != crate::DataCategory::Unknown
            || self.candidate.confidence.get() > confidence_limit
            || !association
            || has(EvidenceFactReason::ExactExecutableRegistryReference)
                != (self.registry_proof == Some(RegistryLinkProof::ExactExecutableReference))
            || (self.registry_proof == Some(RegistryLinkProof::ExactExecutableReference)
                && has(EvidenceFactReason::ExactRegistration))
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
    pub mode: EvidenceScanMode,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
    pub coverage: Vec<EvidenceCoverage>,
    pub origin_coverage: Vec<EvidenceOriginCoverage>,
    pub rows: Vec<EvidenceGraphRow>,
}
impl EvidenceScanResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.started_at > self.finished_at
            || self.rows.len() > MAX_EVIDENCE_OBJECTS
            || self.coverage.len() != 2
            || self.origin_coverage.len() != self.mode.origins().len()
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
            if row.origins.is_empty()
                || row
                    .origins
                    .iter()
                    .any(|origin| !self.mode.origins().contains(origin))
            {
                return Err(DomainError::InvalidMetadata);
            }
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
        let app_paths: Vec<_> = self
            .rows
            .iter()
            .filter(|row| row.origins.contains(&EvidenceOrigin::AppPaths))
            .collect();
        if let Some(proof) = self
            .origin_coverage
            .iter()
            .find(|entry| entry.origin == EvidenceOrigin::AppPaths)
        {
            validate_app_paths_pair(&app_paths, proof, None)?;
        } else if !app_paths.is_empty() {
            return Err(DomainError::InvalidMetadata);
        }
        let mut origin_set = HashSet::new();
        for entry in &self.origin_coverage {
            entry.validate()?;
            if !self.mode.origins().contains(&entry.origin)
                || !origin_set.insert(entry.origin)
                || usize::try_from(entry.emitted).ok()
                    != Some(
                        self.rows
                            .iter()
                            .filter(|row| row.origins.contains(&entry.origin))
                            .count(),
                    )
                || (entry.origin == EvidenceOrigin::Environment
                    && (entry.status != EvidenceCoverageStatus::NotRun
                        || entry.reason != EvidenceOriginReason::NotRequested))
            {
                return Err(DomainError::InvalidMetadata);
            }
        }
        for group in &self.coverage {
            group.validate_origin_rollup(&self.origin_coverage)?;
        }
        Ok(())
    }
    pub fn cancelled(&self) -> bool {
        self.coverage
            .iter()
            .any(|coverage| coverage.status == EvidenceCoverageStatus::Cancelled)
            || self
                .origin_coverage
                .iter()
                .any(|coverage| coverage.status == EvidenceCoverageStatus::Cancelled)
    }
}
