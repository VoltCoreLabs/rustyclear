//! Read-only registered MSI component associations. A registered client is not
//! proof of physical sharing, exclusive ownership, or a deletion candidate.

mod coverage;
mod details;
mod registry;
mod service;
mod table;

pub use coverage::msi_coverage_panel;
pub use details::msi_component_details;
pub use registry::{
    MsiRegistryCoverageData, MsiRegistryKeyData, MsiRegistryOrigin, MsiRegistryOutcome,
    MsiRegistryRelationData, msi_registry_context_panel, msi_registry_coverage_panel,
};
pub use service::{
    MsiServiceAccount, MsiServiceCoverageData, MsiServiceNodeData, MsiServiceOutcome,
    MsiServiceRelationData, MsiServiceStart, MsiServiceState, MsiTaskAnchorAvailability,
    msi_service_context_panel, msi_service_coverage_panel,
};
pub use table::{msi_component_row, msi_components_table};

use gpui::{ElementId, SharedString};

use super::{EvidenceCoverageStatus, EvidenceOriginReason};

pub const MSI_COMPONENT_ROW_LIMIT: usize = 512;
pub const MSI_COMPONENT_CLIENT_LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiEvidenceContext {
    Machine,
    CurrentUserManaged,
    CurrentUserUnmanaged,
}

impl MsiEvidenceContext {
    const fn label(self) -> &'static str {
        match self {
            Self::Machine => "Компьютер",
            Self::CurrentUserManaged => "Текущий пользователь · управляемая установка",
            Self::CurrentUserUnmanaged => "Текущий пользователь · неуправляемая установка",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiKeyPathStatus {
    NotChecked,
    NotLocal,
    RegistryReference,
    OutsideOrUnobserved,
    PhysicalMismatch,
    MatchedObservedFile,
    Unavailable,
}

impl MsiKeyPathStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::NotChecked => "Не проверен",
            Self::NotLocal => "Не локальный",
            Self::RegistryReference => "Ссылка реестра (не файл)",
            Self::OutsideOrUnobserved => "Вне области или не наблюдался",
            Self::PhysicalMismatch => "Физическая идентичность не совпала",
            Self::MatchedObservedFile => "Совпадение с наблюдавшимся файлом",
            Self::Unavailable => "Недоступен",
        }
    }
}

#[derive(Clone, Copy)]
pub struct MsiCoverageData {
    pub context: Option<MsiEvidenceContext>,
    pub status: EvidenceCoverageStatus,
    pub reason: EvidenceOriginReason,
    pub indexed: u32,
    pub matched: u32,
    pub emitted: u32,
    pub api_attempts: u32,
    pub issues: u32,
    pub known_clients_limited: bool,
}

#[derive(Clone)]
pub struct MsiComponentRowData {
    /// Actual selected component's stable key; never a foreign client ID or path.
    pub key: ElementId,
    /// The observed selected component code (GUID).
    pub title: SharedString,
    pub key_path: MsiKeyPathStatus,
    /// Count of observed selected-app client registrations.
    pub selected_clients: u32,
    /// Count of observed *other* client registrations mapped to known local apps.
    pub known_clients: u32,
    /// Count of observed registrations not mapped to known local apps.
    pub unknown_clients: u32,
    pub partial: bool,
    pub file_linked: bool,
    pub registry_context: Option<MsiRegistryOutcome>,
}

#[derive(Clone)]
pub struct MsiClientRow {
    pub context: MsiEvidenceContext,
    /// Owner-sanitized local catalog label, never a peer ProductCode, SID or path.
    pub application: SharedString,
    pub selected: bool,
}

#[derive(Clone, Copy)]
pub struct MsiClientCoverageRow {
    pub context: MsiEvidenceContext,
    pub status: EvidenceCoverageStatus,
    pub observed: u32,
    pub selected: u32,
    pub known: u32,
    pub unknown: u32,
    pub issues: u32,
}

#[derive(Clone)]
pub struct MsiComponentDetailsData {
    pub row: MsiComponentRowData,
    pub observed_at: SharedString,
    pub clients: Vec<MsiClientRow>,
    pub coverage: Vec<MsiClientCoverageRow>,
}
