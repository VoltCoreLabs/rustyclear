//! Fresh catalogue details: bounded safe display data in RAM; no commands or URLs.
//! Persistent summaries carry typed field status and provenance only.
use super::{InventoryObservation, InventorySource};
use crate::StorageError;
use rustyclear_domain::{
    Application, ApplicationScope, Architecture, EvidenceShortcutHint, EvidenceShortcutSource,
    FileIdentity, IdentityKey, Protection, SignatureStatus, WindowsText, validate_shortcut_hints,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum RegistrationField {
    DisplayName,
    DisplayVersion,
    Publisher,
    InstallLocation,
    InstallDate,
    UninstallString,
    QuietUninstallString,
    DisplayIcon,
    EstimatedSize,
    WindowsInstaller,
    SystemComponent,
    NoRemove,
    ModifyPath,
    ParentKeyName,
    UrlInfoAbout,
}
impl RegistrationField {
    pub const ALL: [Self; 15] = [
        Self::DisplayName,
        Self::DisplayVersion,
        Self::Publisher,
        Self::InstallLocation,
        Self::InstallDate,
        Self::UninstallString,
        Self::QuietUninstallString,
        Self::DisplayIcon,
        Self::EstimatedSize,
        Self::WindowsInstaller,
        Self::SystemComponent,
        Self::NoRemove,
        Self::ModifyPath,
        Self::ParentKeyName,
        Self::UrlInfoAbout,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::DisplayName => "DisplayName",
            Self::DisplayVersion => "DisplayVersion",
            Self::Publisher => "Publisher",
            Self::InstallLocation => "InstallLocation",
            Self::InstallDate => "InstallDate",
            Self::UninstallString => "UninstallString",
            Self::QuietUninstallString => "QuietUninstallString",
            Self::DisplayIcon => "DisplayIcon",
            Self::EstimatedSize => "EstimatedSize",
            Self::WindowsInstaller => "WindowsInstaller",
            Self::SystemComponent => "SystemComponent",
            Self::NoRemove => "NoRemove",
            Self::ModifyPath => "ModifyPath",
            Self::ParentKeyName => "ParentKeyName",
            Self::UrlInfoAbout => "URLInfoAbout",
        }
    }
    pub const fn is_dword(self) -> bool {
        matches!(
            self,
            Self::EstimatedSize | Self::WindowsInstaller | Self::SystemComponent | Self::NoRemove
        )
    }
    pub const fn allows_safe_text(self) -> bool {
        matches!(
            self,
            Self::DisplayName
                | Self::DisplayVersion
                | Self::Publisher
                | Self::InstallLocation
                | Self::InstallDate
                | Self::ParentKeyName
        )
    }
}
#[derive(Clone)]
pub enum RegistrationState {
    Unavailable,
    Missing,
    Invalid {
        native_type: u32,
        byte_count: u32,
    },
    Text {
        byte_count: u32,
        safe_text: Option<WindowsText>,
    },
    Dword {
        value: u32,
    },
}
#[derive(Clone)]
pub struct RegistrationFieldValue {
    pub field: RegistrationField,
    pub state: RegistrationState,
}
#[derive(Clone)]
pub struct RegistrationMetadata {
    pub source: InventorySource,
    pub identity: IdentityKey,
    pub fields: Vec<RegistrationFieldValue>,
}
impl RegistrationMetadata {
    pub fn field(&self, field: RegistrationField) -> Option<&RegistrationState> {
        self.fields
            .iter()
            .find(|row| row.field == field)
            .map(|row| &row.state)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationFlag {
    Set,
    Clear,
    Unknown,
    Conflicting,
}
impl RegistrationFlag {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Set => "Да",
            Self::Clear => "Нет",
            Self::Unknown => "Неизвестно",
            Self::Conflicting => "Противоречие",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureOrigin {
    MsiSummaryTemplate,
    VerifiedExecutablePe,
}
impl ArchitectureOrigin {
    pub const fn label(self) -> &'static str {
        match self {
            Self::MsiSummaryTemplate => "MSI · Summary Template",
            Self::VerifiedExecutablePe => "Связанный исполняемый PE",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableOrigin {
    AppPathsMachine,
    AppPathsCurrentUser,
    StartMenuCurrentUser,
    StartMenuCommon,
    DesktopCurrentUser,
    DesktopCommon,
}
impl ExecutableOrigin {
    pub const fn label(self) -> &'static str {
        match self {
            Self::AppPathsMachine => "App Paths · компьютер",
            Self::AppPathsCurrentUser => "App Paths · пользователь",
            Self::StartMenuCurrentUser => "Пуск · пользователь",
            Self::StartMenuCommon => "Пуск · общие",
            Self::DesktopCurrentUser => "Рабочий стол · пользователь",
            Self::DesktopCommon => "Рабочий стол · общий",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddedSignatureState {
    Present,
    Absent,
    Unknown,
}
impl EmbeddedSignatureState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Present => "Присутствует",
            Self::Absent => "В PE не обнаружена",
            Self::Unknown => "Неизвестно",
        }
    }
}
#[derive(Clone)]
pub struct ObservedExecutable {
    pub path: WindowsText,
    pub identity: FileIdentity,
    pub architecture: Architecture,
    pub signature: SignatureStatus,
    pub embedded_signature: EmbeddedSignatureState,
    pub version: Option<String>,
    pub source: ExecutableOrigin,
    /// Exact already-observed qualified shortcut references in live F03 RAM.
    pub shortcuts: Vec<EvidenceShortcutHint>,
    pub shortcut_hints_limited: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ShortcutSourceCount {
    pub(crate) source: EvidenceShortcutSource,
    pub(crate) count: u8,
}
pub(crate) fn shortcut_source_counts(hints: &[EvidenceShortcutHint]) -> Vec<ShortcutSourceCount> {
    EvidenceShortcutSource::ALL
        .iter()
        .filter_map(|&source| {
            let count = hints.iter().filter(|hint| hint.source == source).count();
            (count > 0).then_some(ShortcutSourceCount {
                source,
                count: count as u8,
            })
        })
        .collect()
}
#[derive(Clone, Default)]
pub struct InventoryDetails {
    pub registrations: Vec<RegistrationMetadata>,
    /// Inert raw DisplayIcon for qualified native loader only.
    pub display_icon_raw: Option<WindowsText>,
    pub architecture_origin: Option<ArchitectureOrigin>,
    pub msi_template_architecture: Option<Architecture>,
    pub executable: Option<ObservedExecutable>,
    pub architecture_conflict: bool,
}
impl InventoryDetails {
    pub fn system_component(&self) -> RegistrationFlag {
        self.flag(RegistrationField::SystemComponent)
    }
    pub fn no_remove(&self) -> RegistrationFlag {
        self.flag(RegistrationField::NoRemove)
    }
    pub fn windows_installer(&self) -> RegistrationFlag {
        self.flag(RegistrationField::WindowsInstaller)
    }
    fn flag(&self, field: RegistrationField) -> RegistrationFlag {
        let (mut set, mut clear) = (false, false);
        for row in &self.registrations {
            match row.field(field) {
                Some(RegistrationState::Dword { value: 1 }) => set = true,
                Some(RegistrationState::Dword { value: 0 }) => clear = true,
                _ => {}
            }
        }
        match (set, clear) {
            (true, true) => RegistrationFlag::Conflicting,
            (true, false) => RegistrationFlag::Set,
            (false, true) => RegistrationFlag::Clear,
            _ => RegistrationFlag::Unknown,
        }
    }
    pub(super) fn validate(
        &self,
        application: &Application,
        observations: &[InventoryObservation],
    ) -> Result<(), StorageError> {
        let has_details = !self.registrations.is_empty()
            || self.display_icon_raw.is_some()
            || self.architecture_origin.is_some()
            || self.msi_template_architecture.is_some()
            || self.executable.is_some()
            || self.architecture_conflict;
        if self.registrations.len() > 16
            || has_details && self.registrations.len() != observations.len()
            || has_details && application.executable.is_some() != self.executable.is_some()
            || has_details
                && application.architecture != Architecture::Unknown
                && self.architecture_origin.is_none()
            || self
                .msi_template_architecture
                .is_some_and(|arch| arch == Architecture::Unknown)
            || self.msi_template_architecture.is_some()
                && !self
                    .registrations
                    .iter()
                    .any(|row| matches!(row.identity, IdentityKey::Msi { .. }))
            || self.architecture_conflict
                && (self.architecture_origin.is_some()
                    || application.architecture != Architecture::Unknown)
            || self.architecture_origin.is_some()
                && application.architecture == Architecture::Unknown
        {
            return Err(StorageError::InvalidRecord("inventory details"));
        }
        match self.architecture_origin {
            Some(ArchitectureOrigin::MsiSummaryTemplate)
                if self.msi_template_architecture != Some(application.architecture) =>
            {
                return Err(StorageError::InvalidRecord(
                    "template architecture provenance",
                ));
            }
            Some(ArchitectureOrigin::VerifiedExecutablePe)
                if self
                    .executable
                    .as_ref()
                    .is_none_or(|value| value.architecture != application.architecture) =>
            {
                return Err(StorageError::InvalidRecord("PE architecture provenance"));
            }
            _ => {}
        }
        if application.signature != SignatureStatus::Unknown
            && !self.registrations.is_empty()
            && self
                .executable
                .as_ref()
                .is_none_or(|value| value.signature != application.signature)
        {
            return Err(StorageError::InvalidRecord("signature provenance"));
        }
        let mut seen = std::collections::HashSet::new();
        let mut icon_present = false;
        for metadata in &self.registrations {
            if !seen.insert((metadata.source, &metadata.identity))
                || !observations
                    .iter()
                    .any(|row| row.source == metadata.source && row.identity == metadata.identity)
                || metadata.fields.len() != RegistrationField::ALL.len()
            {
                return Err(StorageError::InvalidRecord("registration metadata"));
            }
            let arp = matches!(metadata.identity, IdentityKey::Arp { .. });
            for (entry, expected) in metadata.fields.iter().zip(RegistrationField::ALL) {
                if entry.field != expected {
                    return Err(StorageError::InvalidRecord("registration field order"));
                }
                match &entry.state {
                    RegistrationState::Unavailable | RegistrationState::Missing => {}
                    RegistrationState::Invalid { byte_count, .. } if *byte_count <= 65536 => {}
                    RegistrationState::Text {
                        byte_count,
                        safe_text,
                    } if !entry.field.is_dword()
                        && *byte_count <= 65536
                        && byte_count.is_multiple_of(2) =>
                    {
                        if safe_text.as_ref().is_some_and(|text| {
                            !entry.field.allows_safe_text()
                                || text.as_wide().len() * 2 > *byte_count as usize
                        }) {
                            return Err(StorageError::InvalidRecord("registration text boundary"));
                        }
                        if entry.field == RegistrationField::DisplayIcon
                            && self.display_icon_raw.as_ref().is_some_and(|value| {
                                value.as_wide().len() * 2 <= *byte_count as usize
                            })
                        {
                            icon_present = true;
                        }
                    }
                    RegistrationState::Dword { value } if arp && entry.field.is_dword() => {
                        if *value == 1
                            && matches!(
                                entry.field,
                                RegistrationField::SystemComponent | RegistrationField::NoRemove
                            )
                            && application.protection != Protection::Protected
                        {
                            return Err(StorageError::InvalidRecord("protection provenance"));
                        }
                    }
                    _ => return Err(StorageError::InvalidRecord("registration value")),
                }
            }
        }
        if self.display_icon_raw.is_some() && !icon_present {
            return Err(StorageError::InvalidRecord("icon provenance"));
        }
        if let Some(executable) = &self.executable {
            let compatible_scope = matches!(
                (&application.scope, executable.source),
                (
                    ApplicationScope::Machine,
                    ExecutableOrigin::AppPathsMachine
                        | ExecutableOrigin::StartMenuCommon
                        | ExecutableOrigin::DesktopCommon
                ) | (
                    ApplicationScope::User(_),
                    ExecutableOrigin::AppPathsCurrentUser
                        | ExecutableOrigin::StartMenuCurrentUser
                        | ExecutableOrigin::DesktopCurrentUser
                )
            );
            if !compatible_scope
                || validate_shortcut_hints(
                    &executable.shortcuts,
                    executable.shortcut_hints_limited,
                    &application.scope,
                )
                .is_err()
                || executable.signature != application.signature
                || matches!(
                    executable.signature,
                    SignatureStatus::Verified | SignatureStatus::Invalid
                ) && executable.embedded_signature != EmbeddedSignatureState::Present
                || executable.identity.file_id == [0; 16]
                || executable
                    .version
                    .as_ref()
                    .is_some_and(|value| value.len() > 16384 || value.contains('\0'))
                || application.executable.as_ref() != Some(&executable.path)
            {
                return Err(StorageError::InvalidRecord("executable metadata"));
            }
        }
        Ok(())
    }
    pub(super) fn ram_bytes(&self) -> usize {
        let mut bytes = self
            .display_icon_raw
            .as_ref()
            .map_or(0, |v| v.as_wide().len() * 2);
        for row in &self.registrations {
            bytes = bytes.saturating_add(32 * row.fields.len());
            if let IdentityKey::Arp { key, .. } = &row.identity {
                bytes = bytes.saturating_add(key.as_wide().len() * 2);
            }
            for entry in &row.fields {
                if let RegistrationState::Text {
                    safe_text: Some(value),
                    ..
                } = &entry.state
                {
                    bytes = bytes.saturating_add(value.as_wide().len() * 2);
                }
            }
        }
        if let Some(v) = &self.executable {
            bytes = bytes.saturating_add(
                v.shortcuts
                    .iter()
                    .map(|hint| hint.path.as_wide().len() * 2 + 64)
                    .sum::<usize>(),
            );
            bytes = bytes
                .saturating_add(v.path.as_wide().len() * 2)
                .saturating_add(v.version.as_ref().map_or(0, String::len));
        }
        bytes
    }
    pub(super) fn summary(
        &self,
        source: InventorySource,
        key: &IdentityKey,
    ) -> Option<SafeRegistrationSummary> {
        let metadata = self
            .registrations
            .iter()
            .find(|row| row.source == source && &row.identity == key)?;
        Some(SafeRegistrationSummary {
            fields: metadata
                .fields
                .iter()
                .map(|value| SafeField {
                    field: value.field,
                    state: match &value.state {
                        RegistrationState::Unavailable => SafeState::Unavailable,
                        RegistrationState::Missing => SafeState::Missing,
                        RegistrationState::Invalid {
                            native_type,
                            byte_count,
                        } => SafeState::Invalid {
                            native_type: *native_type,
                            byte_count: *byte_count,
                        },
                        RegistrationState::Text { byte_count, .. } => SafeState::Text {
                            byte_count: *byte_count,
                        },
                        RegistrationState::Dword { value } => SafeState::Dword { value: *value },
                    },
                })
                .collect(),
            architecture_origin: self.architecture_origin,
            msi_template_architecture: self.msi_template_architecture,
            architecture_conflict: self.architecture_conflict,
            executable_source: self.executable.as_ref().map(|v| v.source),
            shortcut_sources: self
                .executable
                .as_ref()
                .map(|v| shortcut_source_counts(&v.shortcuts)),
            shortcut_hints_limited: self.executable.as_ref().map(|v| v.shortcut_hints_limited),
            embedded_signature: self.executable.as_ref().map(|v| v.embedded_signature),
            executable_signature: self.executable.as_ref().map(|v| v.signature),
        })
    }
}
/// Dedicated serialization shape: cannot encode raw strings or paths.
#[derive(Serialize)]
pub(super) struct SafeRegistrationSummary {
    fields: Vec<SafeField>,
    architecture_origin: Option<ArchitectureOrigin>,
    msi_template_architecture: Option<Architecture>,
    architecture_conflict: bool,
    executable_source: Option<ExecutableOrigin>,
    /// Safe counts/source enums only; path/FileID/stamp never persisted here.
    shortcut_sources: Option<Vec<ShortcutSourceCount>>,
    shortcut_hints_limited: Option<bool>,
    embedded_signature: Option<EmbeddedSignatureState>,
    executable_signature: Option<SignatureStatus>,
}
#[derive(Serialize)]
struct SafeField {
    field: RegistrationField,
    state: SafeState,
}
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum SafeState {
    Unavailable,
    Missing,
    Invalid { native_type: u32, byte_count: u32 },
    Text { byte_count: u32 },
    Dword { value: u32 },
}
