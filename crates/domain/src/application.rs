use crate::{ApplicationId, DomainError, TimestampMs, UserSid, WindowsText};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileIdentity {
    pub volume_serial: u64,
    pub file_id: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryHive {
    Machine,
    User(UserSid),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryView {
    View32,
    View64,
    /// A documented shared WOW64 key (for example HKCU ARP).
    Shared,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsiContext {
    Machine,
    UserManaged(UserSid),
    UserUnmanaged(UserSid),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsixScope {
    User(UserSid),
    Provisioned,
}

/// Authoritative identity from an actual source. Exact typed values are distinct.
/// For registry identity, compare key text ordinally within the same hive/view/SID;
/// keep the exact original UTF-16 spelling as provenance.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKey {
    Msi {
        product_code: Uuid,
        context: MsiContext,
    },
    Arp {
        hive: RegistryHive,
        view: RegistryView,
        key: WindowsText,
    },
    Msix {
        package_full_name: String,
        scope: MsixScope,
    },
    Portable {
        file: FileIdentity,
    },
}

impl IdentityKey {
    pub fn validate(&self) -> Result<(), DomainError> {
        match self {
            Self::Msi { product_code, .. } if product_code.is_nil() => {
                Err(DomainError::InvalidIdentity)
            }
            Self::Msix {
                package_full_name, ..
            } if !valid_text(package_full_name, 1024) => Err(DomainError::InvalidIdentity),
            Self::Portable { file } if file.file_id == [0; 16] => Err(DomainError::InvalidIdentity),
            _ => Ok(()),
        }
    }

    pub fn matches_scope(&self, scope: &ApplicationScope) -> bool {
        match (self, scope) {
            (
                Self::Msi {
                    context: MsiContext::Machine,
                    ..
                }
                | Self::Arp {
                    hive: RegistryHive::Machine,
                    ..
                },
                ApplicationScope::Machine,
            ) => true,
            (
                Self::Msi {
                    context: MsiContext::UserManaged(sid) | MsiContext::UserUnmanaged(sid),
                    ..
                }
                | Self::Arp {
                    hive: RegistryHive::User(sid),
                    ..
                }
                | Self::Msix {
                    scope: MsixScope::User(sid),
                    ..
                },
                ApplicationScope::User(current),
            ) => sid == current,
            (
                Self::Msix {
                    scope: MsixScope::Provisioned,
                    ..
                },
                ApplicationScope::Provisioned,
            ) => true,
            (
                Self::Portable { .. },
                ApplicationScope::User(_) | ApplicationScope::Machine | ApplicationScope::Unknown,
            ) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationScope {
    Machine,
    User(UserSid),
    Provisioned,
    Unknown,
}

macro_rules! enum_values {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }
    };
}

enum_values!(Architecture {
    X86,
    X64,
    Arm,
    Arm64,
    Neutral,
    Unknown
});
enum_values!(InstallationType {
    Win32,
    Msi,
    Msix,
    Portable,
    Pwa,
    Unknown
});
enum_values!(InstallationSource {
    Arp,
    WindowsInstaller,
    PackageManager,
    MicrosoftStore,
    WinGet,
    Scoop,
    Chocolatey,
    Shortcut,
    FileMetadata,
    Unknown
});
enum_values!(MetadataSource {
    Arp,
    Msi,
    Msix,
    PeResource,
    Filesystem,
    PackageManager,
    Unknown
});
enum_values!(SignatureStatus {
    Verified,
    Invalid,
    Unsigned,
    Unknown
});
enum_values!(Protection {
    Protected,
    NotProtected,
    Unknown
});
enum_values!(DependencyKind { Declared, Inferred });

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedSize {
    pub bytes: u64,
    pub source: MetadataSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedDate {
    pub timestamp: TimestampMs,
    pub source: MetadataSource,
}

/// Aliases are evidence only, not keys for automatic coalescing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalClaim {
    MsiUpgradeCode(Uuid),
    PackageFamilyName(String),
    PackageManagerId {
        manager: InstallationSource,
        id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    pub identity: IdentityKey,
    pub kind: DependencyKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Application {
    pub id: ApplicationId,
    pub identity: IdentityKey,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub architecture: Architecture,
    pub installation_type: InstallationType,
    pub installation_source: InstallationSource,
    pub scope: ApplicationScope,
    pub install_location: Option<WindowsText>,
    pub executable: Option<WindowsText>,
    pub signature: SignatureStatus,
    pub estimated_size: Option<ObservedSize>,
    pub installation_date: Option<ObservedDate>,
    pub observed_at: TimestampMs,
    pub protection: Protection,
    pub claims: Vec<ExternalClaim>,
    pub dependencies: Vec<Dependency>,
}

pub(crate) fn valid_text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.contains('\0')
}

impl Application {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.identity.validate()?;
        if !self.identity.matches_scope(&self.scope) {
            return Err(DomainError::ScopeMismatch);
        }
        if !valid_text(&self.name, 16_384)
            || [&self.version, &self.publisher]
                .into_iter()
                .flatten()
                .any(|text| !valid_text(text, 16_384))
            || self.claims.len() > 1024
            || self.dependencies.len() > 4096
            || self
                .installation_date
                .as_ref()
                .is_some_and(|date| date.timestamp > self.observed_at)
        {
            return Err(DomainError::InvalidMetadata);
        }
        for claim in &self.claims {
            let valid = match claim {
                ExternalClaim::MsiUpgradeCode(code) => !code.is_nil(),
                ExternalClaim::PackageFamilyName(name) => valid_text(name, 1024),
                ExternalClaim::PackageManagerId { id, .. } => valid_text(id, 4096),
            };
            if !valid {
                return Err(DomainError::InvalidMetadata);
            }
        }
        for dependency in &self.dependencies {
            dependency.identity.validate()?;
            if dependency.identity == self.identity {
                return Err(DomainError::InvalidMetadata);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_identity_never_merges_different_views_or_users() {
        let key = WindowsText::new("App".encode_utf16().collect()).expect("key");
        let user = UserSid::new("S-1-5-21-1".into()).expect("SID");
        let machine = IdentityKey::Arp {
            hive: RegistryHive::Machine,
            view: RegistryView::View64,
            key: key.clone(),
        };
        let other_view = IdentityKey::Arp {
            hive: RegistryHive::Machine,
            view: RegistryView::View32,
            key: key.clone(),
        };
        let per_user = IdentityKey::Arp {
            hive: RegistryHive::User(user.clone()),
            view: RegistryView::View64,
            key,
        };
        assert_ne!(machine, other_view);
        assert_ne!(machine, per_user);
        assert!(!per_user.matches_scope(&ApplicationScope::Machine));
        assert!(per_user.matches_scope(&ApplicationScope::User(user)));
    }
}
