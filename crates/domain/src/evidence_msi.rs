//! Selected MSI registered-component metadata only. A client registration is
//! not proof that two installations use the same physical file.
use crate::{
    ApplicationId, DomainError, EvidenceCoverageStatus as Status, EvidenceOriginReason as Reason,
    EvidenceScanScope, FileIdentity, IdentityKey, MsiContext, ObjectId, TimestampMs, WindowsText,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;

pub const MAX_EVIDENCE_MSI_COMPONENTS: usize = 512;
pub const MAX_EVIDENCE_MSI_INDEX_IDS: u32 = 20_000;
pub const MAX_EVIDENCE_MSI_API_ATTEMPTS: u32 = 80_000;
pub const MAX_EVIDENCE_MSI_CLIENTS: usize = 64;
pub const MAX_EVIDENCE_MSI_KNOWN_CLIENTS: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMsiScope {
    NotRequested,
    SelectedProductComponents,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum EvidenceMsiContext {
    Machine = 1,
    CurrentUserManaged,
    CurrentUserUnmanaged,
}
impl EvidenceMsiContext {
    pub const ALL: [Self; 3] = [
        Self::Machine,
        Self::CurrentUserManaged,
        Self::CurrentUserUnmanaged,
    ];
}
impl From<&MsiContext> for EvidenceMsiContext {
    fn from(context: &MsiContext) -> Self {
        match context {
            MsiContext::Machine => Self::Machine,
            MsiContext::UserManaged(_) => Self::CurrentUserManaged,
            MsiContext::UserUnmanaged(_) => Self::CurrentUserUnmanaged,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct EvidenceMsiKnownClient {
    pub identity: IdentityKey,
    pub application_id: ApplicationId,
}
/// Current sealed catalog. Peer identities and exact selected SID are private
/// RAM inputs; historical component reports contain only AppIds/context tags.
#[derive(Clone, PartialEq, Eq)]
pub struct EvidenceMsiBinding {
    pub selected: IdentityKey,
    pub known_clients: Vec<EvidenceMsiKnownClient>,
    pub known_clients_limited: bool,
}
impl EvidenceMsiBinding {
    pub fn context(&self) -> Result<EvidenceMsiContext, DomainError> {
        match &self.selected {
            IdentityKey::Msi { context, .. } => Ok(context.into()),
            _ => Err(DomainError::InvalidIdentity),
        }
    }
    pub fn validate(&self, scope: &EvidenceScanScope) -> Result<(), DomainError> {
        self.selected.validate()?;
        self.context()?;
        if self.selected != scope.application.identity
            || !scope.registrations.contains(&self.selected)
            || !self.selected.matches_scope(&scope.application.scope)
            || scope
                .registrations
                .iter()
                .filter(|key| matches!(key, IdentityKey::Msi { .. }))
                .count()
                != 1
            || self.known_clients.len() > MAX_EVIDENCE_MSI_KNOWN_CLIENTS
        {
            return Err(DomainError::InvalidIdentity);
        }
        let mut identities = HashSet::new();
        let mut owners = HashSet::new();
        for client in &self.known_clients {
            client.identity.validate()?;
            let IdentityKey::Msi { context, .. } = &client.identity else {
                return Err(DomainError::InvalidIdentity);
            };
            let foreign = match (&scope.application.scope, context) {
                (
                    crate::ApplicationScope::User(own),
                    MsiContext::UserManaged(sid) | MsiContext::UserUnmanaged(sid),
                ) => own != sid,
                _ => false,
            };
            if foreign
                || client.identity == self.selected
                || client.application_id == scope.application.id
                || !identities.insert(&client.identity)
                || !owners.insert((EvidenceMsiContext::from(context), client.application_id))
            {
                return Err(DomainError::InvalidIdentity);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EvidenceMsiCoverage {
    pub context: Option<EvidenceMsiContext>,
    pub status: Status,
    pub reason: Reason,
    /// Successful ID-only index entries, including unrelated IDs discarded by native.
    pub indexed: u32,
    /// Exact selected membership found; includes skipped/changed nodes.
    pub matched: u32,
    pub emitted: u32,
    /// Actual native API attempts, including failed attempts and final rechecks.
    pub api_attempts: u32,
    pub issues: u32,
    pub known_clients_limited: bool,
}
impl EvidenceMsiCoverage {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.indexed > MAX_EVIDENCE_MSI_INDEX_IDS
            || self.api_attempts > MAX_EVIDENCE_MSI_API_ATTEMPTS
            || self.indexed > self.api_attempts
            || self.emitted > self.matched
            || self.matched > self.indexed
            || self.matched as usize > MAX_EVIDENCE_MSI_COMPONENTS
            || (self.status == Status::Complete) != (self.reason == Reason::Completed)
            || self.reason == Reason::NotRequested
            || self.status == Status::NotRun
            || (self.status == Status::Complete
                && (self.context.is_none()
                    || self.matched != self.emitted
                    || self.issues != 0
                    || self.known_clients_limited
                    || self.api_attempts == 0))
            || (self.context.is_none()
                && (self.indexed != 0
                    || self.matched != 0
                    || self.emitted != 0
                    || self.api_attempts != 0
                    || self.known_clients_limited
                    || !matches!(self.status, Status::Unavailable | Status::Cancelled)))
            || (self.status == Status::Unavailable && self.emitted != 0)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EvidenceMsiClientCoverage {
    pub context: EvidenceMsiContext,
    pub status: Status,
    pub observed: u32,
    pub selected: u32,
    pub known: u32,
    pub unknown: u32,
    pub issues: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EvidenceMsiClientEdge {
    pub context: EvidenceMsiContext,
    pub application_id: ApplicationId,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceMsiKeyPathStatus {
    NotChecked,
    NotLocal,
    RegistryReference,
    OutsideOrUnobserved,
    PhysicalMismatch,
    MatchedObservedFile,
    Unavailable,
}
#[derive(Clone, PartialEq, Eq)]
pub struct EvidenceMsiFileLink {
    pub path: WindowsText,
    pub identity: FileIdentity,
}
pub struct EvidenceMsiNativeComponent {
    pub component_code: Uuid,
    pub observed_at: TimestampMs,
    pub clients: Vec<EvidenceMsiClientEdge>,
    pub client_coverage: Vec<EvidenceMsiClientCoverage>,
    pub key_path_status: EvidenceMsiKeyPathStatus,
    pub file: Option<EvidenceMsiFileLink>,
}
pub struct EvidenceMsiNativeSummary {
    pub services: Option<crate::EvidenceMsiServiceNativeSummary>,
    pub registry: Option<crate::EvidenceMsiRegistryNativeSummary>,
    pub coverage: EvidenceMsiCoverage,
    pub components: Vec<EvidenceMsiNativeComponent>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMsiComponent {
    pub component_code: Uuid,
    pub observed_at: TimestampMs,
    pub clients: Vec<EvidenceMsiClientEdge>,
    pub client_coverage: Vec<EvidenceMsiClientCoverage>,
    pub key_path_status: EvidenceMsiKeyPathStatus,
    /// Existing same-scan ordinary physical file observation; never a new candidate.
    pub file_object: Option<ObjectId>,
    /// Native rechecked identity of the linked ordinary file, not a path or authority.
    pub file_identity: Option<FileIdentity>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMsiReport {
    pub coverage: EvidenceMsiCoverage,
    pub components: Vec<EvidenceMsiComponent>,
}
impl EvidenceMsiComponent {
    pub fn validate(
        &self,
        context: EvidenceMsiContext,
        application_id: ApplicationId,
    ) -> Result<(), DomainError> {
        if self.component_code.is_nil()
            || self.client_coverage.len() != EvidenceMsiContext::ALL.len()
            || self.clients.len() > MAX_EVIDENCE_MSI_CLIENTS
            || (self.key_path_status == EvidenceMsiKeyPathStatus::MatchedObservedFile)
                != self.file_object.is_some()
            || self.file_object.is_some() != self.file_identity.is_some()
            || self
                .file_identity
                .is_some_and(|identity| identity.file_id == [0; 16])
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut contexts = HashSet::new();
        let mut edges = HashSet::new();
        for edge in &self.clients {
            if edge.application_id == application_id || !edges.insert(*edge) {
                return Err(DomainError::InvalidMetadata);
            }
        }
        let mut total = 0u64;
        for entry in &self.client_coverage {
            if !contexts.insert(entry.context)
                || entry.selected != u32::from(entry.context == context)
                || entry.observed as u64
                    != u64::from(entry.selected) + u64::from(entry.known) + u64::from(entry.unknown)
                || entry.known as usize
                    != self
                        .clients
                        .iter()
                        .filter(|e| e.context == entry.context)
                        .count()
                || entry.status == Status::Cancelled
                || (entry.status == Status::Complete && entry.issues != 0)
                || (matches!(entry.status, Status::Unavailable | Status::NotRun)
                    && entry.observed != 0)
            {
                return Err(DomainError::InvalidMetadata);
            }
            total += u64::from(entry.observed);
        }
        if total > MAX_EVIDENCE_MSI_CLIENTS as u64 {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
impl EvidenceMsiReport {
    pub fn validate(
        &self,
        application_id: ApplicationId,
        started_at: TimestampMs,
        finished_at: TimestampMs,
    ) -> Result<(), DomainError> {
        self.coverage.validate()?;
        if self.coverage.emitted as usize != self.components.len()
            || self.coverage.status == Status::Cancelled
            || matches!(
                self.coverage.reason,
                Reason::Cancelled | Reason::Invalidated
            )
            || self.components.len() > MAX_EVIDENCE_MSI_COMPONENTS
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut codes = HashSet::new();
        let mut minimum_attempts = u64::from(self.coverage.indexed);
        for component in &self.components {
            component.validate(
                self.coverage.context.ok_or(DomainError::InvalidMetadata)?,
                application_id,
            )?;
            if component.observed_at < started_at
                || component.observed_at > finished_at
                || !codes.insert(component.component_code)
                || (self.coverage.status == Status::Complete
                    && component
                        .client_coverage
                        .iter()
                        .any(|entry| entry.status != Status::Complete))
            {
                return Err(DomainError::InvalidMetadata);
            }
            // Native repeats every accepted related-client set before a node
            // can be emitted, including partial sets. Index attempts and
            // these two passes are disjoint, so this is a truthful minimum.
            minimum_attempts += 2 * component
                .client_coverage
                .iter()
                .map(|entry| u64::from(entry.observed))
                .sum::<u64>();
        }
        if u64::from(self.coverage.api_attempts) < minimum_attempts {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub fn validate_binding(&self, scope: &EvidenceScanScope) -> Result<(), DomainError> {
        if scope.msi_scope != EvidenceMsiScope::SelectedProductComponents {
            return Err(DomainError::InvalidMetadata);
        }
        if let Some(binding) = &scope.msi_binding {
            if self.coverage.context != Some(binding.context()?)
                || self.coverage.known_clients_limited != binding.known_clients_limited
            {
                return Err(DomainError::InvalidMetadata);
            }
            let known: HashSet<_> = binding
                .known_clients
                .iter()
                .filter_map(|known| match &known.identity {
                    IdentityKey::Msi { context, .. } => {
                        Some((EvidenceMsiContext::from(context), known.application_id))
                    }
                    _ => None,
                })
                .collect();
            for edge in self
                .components
                .iter()
                .flat_map(|component| &component.clients)
            {
                if !known.contains(&(edge.context, edge.application_id)) {
                    return Err(DomainError::InvalidIdentity);
                }
            }
        } else if self.coverage.context.is_some()
            || self.coverage.reason != Reason::NoExactAnchor
            || self.coverage.status != Status::Unavailable
        {
            return Err(DomainError::InvalidIdentity);
        }
        Ok(())
    }
}
