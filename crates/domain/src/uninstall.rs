//! RAM-only observations of one selected registered uninstall provider.
//! These types deliberately implement no wire format or execution authority.
use crate::{
    ApplicationScope, DomainError, EvidenceFileOrigin, EvidenceMsiContext,
    EvidenceMsiRegistryScope, EvidenceMsiScope, EvidenceMsiServiceScope, EvidenceScanId,
    EvidenceScanMode, EvidenceScanScope, FileIdentity, IdentityKey, InstallationSource,
    MAX_EVIDENCE_OBJECTS, MAX_EVIDENCE_PATH_UNITS, ObjectId, Protection, RegistryHive,
    RegistryView, TimestampMs, UserSid, WindowsText, evidence_msi_service::exact_dos,
};
use std::collections::HashSet;

pub const MAX_UNINSTALL_COMMAND_BYTES: u32 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallProviderKind {
    MsiProductState,
    ArpStandard,
}

#[derive(Clone, PartialEq, Eq)]
pub struct UninstallRootWitness {
    pub object_id: ObjectId,
    pub path: WindowsText,
    pub identity: FileIdentity,
    pub owner_sid: UserSid,
    pub origin: EvidenceFileOrigin,
}

#[derive(Clone, PartialEq, Eq)]
pub struct UninstallFileWitness {
    pub object_id: ObjectId,
    pub path: WindowsText,
    pub identity: FileIdentity,
    pub owner_sid: UserSid,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

/// All paths are previously accepted graph metadata. Never use a command-derived
/// path for a native open unless it exactly matches one of these witnesses.
#[derive(Clone)]
pub struct UninstallArpBinding {
    pub scan_id: EvidenceScanId,
    pub scope: EvidenceScanScope,
    pub root: UninstallRootWitness,
    pub files: Vec<UninstallFileWitness>,
}

#[derive(Clone)]
pub struct UninstallProviderBinding {
    pub owner: UserSid,
    pub selected: IdentityKey,
    pub scope: ApplicationScope,
    pub kind: UninstallProviderKind,
    pub arp: Option<UninstallArpBinding>,
}

fn ordinary_owner(scope: &ApplicationScope, owner: &UserSid) -> bool {
    match scope {
        ApplicationScope::User(expected) => expected == owner,
        ApplicationScope::Machine => matches!(
            owner.as_str(),
            "S-1-5-18"
                | "S-1-5-32-544"
                | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        ),
        _ => false,
    }
}

/// Shape only. Actual no-follow handles and current ACL/ID checks are mandatory.
pub fn uninstall_witness_owner(scope: &ApplicationScope, owner: &UserSid) -> bool {
    ordinary_owner(scope, owner)
}

impl UninstallProviderBinding {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.selected.validate()?;
        if !self.selected.matches_scope(&self.scope)
            || !matches!(
                &self.scope,
                ApplicationScope::Machine | ApplicationScope::User(_)
            )
            || matches!(&self.scope, ApplicationScope::User(sid) if sid != &self.owner)
        {
            return Err(DomainError::ScopeMismatch);
        }
        match (&self.kind, &self.selected, &self.arp) {
            (UninstallProviderKind::MsiProductState, IdentityKey::Msi { .. }, None) => Ok(()),
            (
                UninstallProviderKind::ArpStandard,
                IdentityKey::Arp { hive, view, .. },
                Some(arp),
            ) if matches!(
                (hive, view),
                (
                    RegistryHive::Machine,
                    RegistryView::View32 | RegistryView::View64
                ) | (RegistryHive::User(_), RegistryView::Shared)
            ) =>
            {
                arp.validate(self)
            }
            _ => Err(DomainError::InvalidMetadata),
        }
    }

    /// Compare only fully validated, exact private material, not names or a
    /// hash sent by a caller. The scope is deliberately narrowed to one source.
    pub fn same_binding(&self, other: &Self) -> bool {
        self.owner == other.owner
            && self.selected == other.selected
            && self.scope == other.scope
            && self.kind == other.kind
            && match (&self.arp, &other.arp) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    a.scan_id == b.scan_id
                        && a.root == b.root
                        && a.files == b.files
                        && a.scope.application == b.scope.application
                        && a.scope.registrations == b.scope.registrations
                        && a.scope.competing_roots == b.scope.competing_roots
                        && a.scope.file_scope == b.scope.file_scope
                }
                _ => false,
            }
    }
}

impl UninstallArpBinding {
    fn validate(&self, binding: &UninstallProviderBinding) -> Result<(), DomainError> {
        self.scope.validate()?;
        let root = &self.root;
        let root_path = exact_dos(&root.path).ok_or(DomainError::InvalidMetadata)?;
        let app = &self.scope.application;
        let origin_compatible = matches!(
            (&binding.scope, root.origin),
            (_, EvidenceFileOrigin::StandardInstallRoot)
                | (
                    ApplicationScope::User(_),
                    EvidenceFileOrigin::SelectedLocalLowRoot
                )
                | (
                    ApplicationScope::Machine,
                    EvidenceFileOrigin::SelectedProgramDataRoot
                )
        );
        if !origin_compatible
            || !self.scope.file_scope.origins().contains(&root.origin)
            || app.identity != binding.selected
            || app.scope != binding.scope
            || app.installation_source != InstallationSource::Arp
            || app.protection == Protection::Protected
            || app.install_location.as_ref() != Some(&root.path)
            || app.executable.is_some()
            || self.scope.registrations.as_slice() != std::slice::from_ref(&binding.selected)
            || self.scope.mode != EvidenceScanMode::Quick
            || self.scope.msi_scope != EvidenceMsiScope::NotRequested
            || self.scope.msi_registry_scope != EvidenceMsiRegistryScope::NotRequested
            || self.scope.msi_service_scope != EvidenceMsiServiceScope::NotRequested
            || self.scope.msi_binding.is_some()
            || self.scope.executable_hint.is_some()
            || !self.scope.shortcut_hints.is_empty()
            || self.scope.shortcut_hints_limited
            || root.identity.file_id == [0; 16]
            || !ordinary_owner(&binding.scope, &root.owner_sid)
            || self.files.len() > MAX_EVIDENCE_OBJECTS
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut ids = HashSet::from([root.object_id]);
        let mut physical = HashSet::from([root.identity]);
        let mut paths = HashSet::from([root_path]);
        let mut path_units = root.path.as_wide().len();
        for file in &self.files {
            let path = exact_dos(&file.path).ok_or(DomainError::InvalidMetadata)?;
            let leaf = path.rsplit(|unit| *unit == 92).next().unwrap_or(&[]);
            if path.len() <= root_path.len() + 1
                || path.get(..root_path.len()) != Some(root_path)
                || path.get(root_path.len()) != Some(&92)
                || leaf.len() <= 4
                || !leaf[leaf.len() - 4..]
                    .iter()
                    .zip(b".exe")
                    .all(|(&unit, byte)| {
                        u8::try_from(unit).is_ok_and(|value| value.eq_ignore_ascii_case(byte))
                    })
                || file.identity.file_id == [0; 16]
                || file.identity.volume_serial != root.identity.volume_serial
                || !ordinary_owner(&binding.scope, &file.owner_sid)
                || !ids.insert(file.object_id)
                || !physical.insert(file.identity)
                || !paths.insert(path)
            {
                return Err(DomainError::InvalidMetadata);
            }
            path_units = path_units
                .checked_add(file.path.as_wide().len())
                .ok_or(DomainError::InvalidMetadata)?;
            if path_units > MAX_EVIDENCE_PATH_UNITS {
                return Err(DomainError::InvalidMetadata);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallProviderStatus {
    Observed,
    Changed,
    OwnerChanged,
    Unavailable,
    Unsupported,
    Cancelled,
    Limit,
    InvalidMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallMsiState {
    Installed,
    Advertised,
    /// ERROR_UNKNOWN_PRODUCT for this exact queried context only.
    UnknownProduct,
    AccessDenied,
    Unavailable,
    InvalidMetadata,
}
impl UninstallMsiState {
    pub const fn known(self) -> bool {
        matches!(
            self,
            Self::Installed | Self::Advertised | Self::UnknownProduct
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UninstallMsiObservation {
    /// Canonical EvidenceMsiContext::ALL order; no foreign-user context.
    pub states: [UninstallMsiState; 3],
    pub api_attempts: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallMsiResolution {
    SelectedInstalledOnlyAmongSampled,
    SelectedNotInstalled,
    Ambiguous,
    Incomplete,
}
impl UninstallMsiObservation {
    pub fn resolution(&self, selected: EvidenceMsiContext) -> UninstallMsiResolution {
        let index = selected as usize - 1;
        if self.states.iter().enumerate().any(|(i, state)| {
            i != index
                && matches!(
                    state,
                    UninstallMsiState::Installed | UninstallMsiState::Advertised
                )
        }) {
            return UninstallMsiResolution::Ambiguous;
        }
        if self.states.iter().any(|state| !state.known()) {
            return UninstallMsiResolution::Incomplete;
        }
        if matches!(
            self.states[index],
            UninstallMsiState::Advertised | UninstallMsiState::UnknownProduct
        ) {
            return UninstallMsiResolution::SelectedNotInstalled;
        }
        UninstallMsiResolution::SelectedInstalledOnlyAmongSampled
    }

    fn validate(self) -> bool {
        self.api_attempts == 6 && self.states.iter().any(|state| state.known())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallFlagState {
    Missing,
    False,
    True,
    Unavailable,
    Invalid,
}
impl UninstallFlagState {
    fn blocks(self) -> bool {
        matches!(self, Self::True | Self::Unavailable | Self::Invalid)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallValueMetadata {
    Missing,
    Present { registry_type: u32, byte_count: u32 },
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallCommandStatus {
    NotReadProtected,
    NotReadFlagsUnavailable,
    NotReadMsiClaim,
    NoEligibleObservedFile,
    Missing,
    WrongType,
    TooLarge,
    Malformed,
    Unavailable,
    UnsupportedPath,
    NoMatchedObservedFile,
    PhysicalUnavailableOrMismatch,
    MatchedMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UninstallArpObservation {
    pub system_component: UninstallFlagState,
    pub no_remove: UninstallFlagState,
    pub windows_installer: UninstallFlagState,
    pub standard: UninstallValueMetadata,
    pub quiet: UninstallValueMetadata,
    pub command: UninstallCommandStatus,
    pub matched_object: Option<ObjectId>,
    pub arguments_present: Option<bool>,
    /// Only successful standard command payload reads, not all registry proof calls.
    pub command_reads: u8,
    pub command_bytes_read: u64,
}
impl UninstallArpObservation {
    fn validate(self, arp: &UninstallArpBinding, matched_identity: Option<FileIdentity>) -> bool {
        use UninstallCommandStatus as C;
        use UninstallFlagState as F;
        use UninstallValueMetadata as V;
        let matched = self.command == C::MatchedMetadata;
        if self.matched_object.is_some() != matched
            || matched_identity.is_some() != matched
            || self.arguments_present.is_some() != matched
            || (matched
                && !arp.files.iter().any(|file| {
                    Some(file.object_id) == self.matched_object
                        && Some(file.identity) == matched_identity
                }))
        {
            return false;
        }
        let safe = ![
            self.system_component,
            self.no_remove,
            self.windows_installer,
        ]
        .into_iter()
        .any(F::blocks);
        let protected = self.system_component == F::True || self.no_remove == F::True;
        let bad_flags = [
            self.system_component,
            self.no_remove,
            self.windows_installer,
        ]
        .into_iter()
        .any(|flag| matches!(flag, F::Unavailable | F::Invalid));
        let present = match self.standard {
            V::Present {
                registry_type,
                byte_count,
            } => Some((registry_type, byte_count)),
            _ => None,
        };
        let bounded = present.is_some_and(|(kind, bytes)| {
            kind == 1 && (2..=MAX_UNINSTALL_COMMAND_BYTES).contains(&bytes) && bytes % 2 == 0
        });
        let twice = self.command_reads == 2
            && present.is_some_and(|(_, bytes)| self.command_bytes_read == 2 * u64::from(bytes));
        let none = self.command_reads == 0 && self.command_bytes_read == 0;
        match self.command {
            C::NotReadProtected => protected && none,
            C::NotReadFlagsUnavailable => bad_flags && none,
            C::NotReadMsiClaim => self.windows_installer == F::True && none,
            C::NoEligibleObservedFile => safe && bounded && arp.files.is_empty() && none,
            C::Missing => safe && self.standard == V::Missing && none,
            C::Unavailable => safe && self.standard == V::Unavailable && none,
            C::WrongType => safe && present.is_some_and(|(kind, _)| kind != 1) && none,
            C::TooLarge => {
                safe && present
                    .is_some_and(|(kind, bytes)| kind == 1 && bytes > MAX_UNINSTALL_COMMAND_BYTES)
                    && none
            }
            C::Malformed => {
                safe && present.is_some_and(|(kind, bytes)| {
                    kind == 1
                        && bytes <= MAX_UNINSTALL_COMMAND_BYTES
                        && if bytes < 2 || bytes % 2 != 0 {
                            none
                        } else {
                            twice && !arp.files.is_empty()
                        }
                })
            }
            C::UnsupportedPath
            | C::NoMatchedObservedFile
            | C::PhysicalUnavailableOrMismatch
            | C::MatchedMetadata => safe && bounded && twice && !arp.files.is_empty(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallProviderObservation {
    Msi(UninstallMsiObservation),
    Arp(UninstallArpObservation),
}

/// Native-private worker result; no raw path, command, digest or arguments.
/// Owner and matching physical ID are removed before any UI projection.
pub struct UninstallProviderNative {
    pub owner: Option<UserSid>,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub status: UninstallProviderStatus,
    pub observation: Option<UninstallProviderObservation>,
    pub matched_identity: Option<FileIdentity>,
}
impl UninstallProviderNative {
    pub fn validate_for_binding(
        &self,
        binding: &UninstallProviderBinding,
    ) -> Result<(), DomainError> {
        binding.validate()?;
        if matches!((self.started_at, self.finished_at), (Some(a), Some(b)) if a > b)
            || (self.finished_at.is_some() && self.started_at.is_none())
        {
            return Err(DomainError::InvalidTimestamp);
        }
        if self.status != UninstallProviderStatus::Observed {
            return if self.observation.is_none() && self.matched_identity.is_none() {
                Ok(())
            } else {
                Err(DomainError::InvalidMetadata)
            };
        }
        if self.owner.as_ref() != Some(&binding.owner)
            || self.started_at.is_none()
            || self.finished_at.is_none()
        {
            return Err(DomainError::ScopeMismatch);
        }
        let valid = match (binding.kind, self.observation, &binding.arp) {
            (
                UninstallProviderKind::MsiProductState,
                Some(UninstallProviderObservation::Msi(msi)),
                None,
            ) => self.matched_identity.is_none() && msi.validate(),
            (
                UninstallProviderKind::ArpStandard,
                Some(UninstallProviderObservation::Arp(arp)),
                Some(proof),
            ) => arp.validate(proof, self.matched_identity),
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(DomainError::InvalidMetadata)
        }
    }
}
