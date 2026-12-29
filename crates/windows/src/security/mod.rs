//! Read-only physical evidence for an explicitly selected user file target.
//! A successful observation does not authorize removal or prove future safety.
use rustyclear_domain::{
    Application, ApplicationScope, FileIdentity, ObjectLocation, ObjectRef, Protection, UserSid,
    WindowsText,
};
use std::fmt;

#[cfg(windows)]
pub(crate) mod acl;
#[cfg(all(test, windows))]
mod fixture;
#[cfg(windows)]
pub(crate) mod physical;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileSecurityError {
    InvalidRecord,
    UnsupportedScope,
    UnsupportedTarget,
    MissingIdentity,
    MissingOwner,
    MissingInstallRoot,
    DigestNotRevalidated,
    ProtectedRoot,
    ProtectionUnknown,
    OutsideInstallRoot,
    UnsafePath,
    IdentityMismatch,
    OwnerMismatch,
    UnsafeAcl,
    SnapshotChanged,
    Native {
        operation: &'static str,
        hresult: i32,
    },
    Io {
        win32: Option<i32>,
    },
    Unsupported,
}

impl fmt::Display for FileSecurityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidRecord => formatter.write_str("Invalid application or object record"),
            Self::UnsupportedScope => formatter.write_str("Current-user file scope required"),
            Self::UnsupportedTarget => {
                formatter.write_str("Only existing regular files are supported")
            }
            Self::MissingIdentity => formatter.write_str("Expected physical file identity missing"),
            Self::MissingOwner => formatter.write_str("Expected file owner missing"),
            Self::MissingInstallRoot => {
                formatter.write_str("Expected application installation root missing")
            }
            Self::DigestNotRevalidated => {
                formatter.write_str("Content digest requires a separate verified read")
            }
            Self::ProtectionUnknown => {
                formatter.write_str("Application protection has not been verified")
            }
            Self::ProtectedRoot => formatter
                .write_str("File is outside the permitted application-data roots or protected"),
            Self::OutsideInstallRoot => formatter
                .write_str("File is not a strict physical descendant of the application root"),
            Self::UnsafePath => formatter.write_str("Unsafe or unsupported local path"),
            Self::IdentityMismatch => formatter.write_str("File identity changed"),
            Self::OwnerMismatch => {
                formatter.write_str("File owner does not match the current user")
            }
            Self::UnsafeAcl => formatter
                .write_str("File access control list is unknown or not conservatively restricted"),
            Self::SnapshotChanged => formatter.write_str("File metadata snapshot changed"),
            Self::Native { operation, hresult } => {
                write!(formatter, "{operation}: HRESULT 0x{:08X}", hresult as u32)
            }
            Self::Io { win32 } => write!(formatter, "File metadata I/O error: {win32:?}"),
            Self::Unsupported => formatter
                .write_str("Physical file review requires supported ordinary-user Windows x64"),
        }
    }
}

impl std::error::Error for FileSecurityError {}

/// Physical metadata checked on one retained, read-only handle chain.
/// No file handles, raw file contents, ACLs, user SIDs or path strings returned.
/// This does not grant write/delete access or prove ownership exclusively belongs
/// to the application. Later execution must revalidate all evidence immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSecurityObservation {
    pub identity: FileIdentity,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

#[cfg(any(windows, test))]
struct Prepared<'a> {
    owner: &'a UserSid,
    root: &'a WindowsText,
    path: &'a WindowsText,
    expected: FileIdentity,
    logical: Option<u64>,
    allocated: Option<u64>,
}

#[cfg(any(windows, test))]
fn preflight<'a>(
    application: &'a Application,
    object: &'a ObjectRef,
) -> Result<Prepared<'a>, FileSecurityError> {
    application
        .validate()
        .map_err(|_| FileSecurityError::InvalidRecord)?;
    object
        .validate()
        .map_err(|_| FileSecurityError::InvalidRecord)?;
    let ApplicationScope::User(current) = &application.scope else {
        return Err(FileSecurityError::UnsupportedScope);
    };
    match application.protection {
        Protection::Protected => return Err(FileSecurityError::ProtectedRoot),
        Protection::Unknown => return Err(FileSecurityError::ProtectionUnknown),
        Protection::NotProtected => {}
    }
    let ObjectLocation::File {
        path,
        identity,
        owner_sid,
    } = &object.location
    else {
        return Err(FileSecurityError::UnsupportedTarget);
    };
    let expected = identity.ok_or(FileSecurityError::MissingIdentity)?;
    let owner = owner_sid.as_ref().ok_or(FileSecurityError::MissingOwner)?;
    if owner != current {
        return Err(FileSecurityError::OwnerMismatch);
    }
    let root = application
        .install_location
        .as_ref()
        .ok_or(FileSecurityError::MissingInstallRoot)?;
    if object.snapshot.content_sha256.is_some() {
        return Err(FileSecurityError::DigestNotRevalidated);
    }
    Ok(Prepared {
        owner,
        root,
        path,
        expected,
        logical: object.snapshot.logical_bytes,
        allocated: object.snapshot.allocated_bytes,
    })
}

/// Validate metadata for the exact expected current-user regular file under a
/// verified application install root within local/roaming AppData. No directory
/// enumeration or content reads; explicit parent handles only. Machine/unknown scope and other
/// target kinds are blocked; call only for explicit reviewed candidates off UI.
#[cfg(windows)]
pub fn observe_file_target(
    application: &Application,
    object: &ObjectRef,
) -> Result<FileSecurityObservation, FileSecurityError> {
    physical::observe(preflight(application, object)?)
}

#[cfg(not(windows))]
pub fn observe_file_target(
    _: &Application,
    _: &ObjectRef,
) -> Result<FileSecurityObservation, FileSecurityError> {
    Err(FileSecurityError::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        ApplicationId, Architecture, IdentityKey, InstallationSource, InstallationType, ObjectId,
        ObjectSnapshot, RegistryHive, RegistryView, SignatureStatus, TimestampMs,
    };

    #[test]
    fn preflight_requires_exact_owner_identity_scope_and_no_unverified_digest() {
        let sid = UserSid::new("S-1-5-21-99".into()).expect("fixture owner");
        let text =
            |value: &str| WindowsText::new(value.encode_utf16().collect()).expect("fixture text");
        let time = TimestampMs::new(1).expect("fixture time");
        let app = Application {
            id: ApplicationId::new(),
            identity: IdentityKey::Arp {
                hive: RegistryHive::User(sid.clone()),
                view: RegistryView::Shared,
                key: text("Synthetic"),
            },
            name: "Synthetic".into(),
            version: None,
            publisher: None,
            architecture: Architecture::Unknown,
            installation_type: InstallationType::Win32,
            installation_source: InstallationSource::Arp,
            scope: ApplicationScope::User(sid.clone()),
            install_location: Some(text(r"C:\Synthetic\App")),
            executable: None,
            signature: SignatureStatus::Unknown,
            estimated_size: None,
            installation_date: None,
            observed_at: time,
            protection: Protection::NotProtected,
            claims: vec![],
            dependencies: vec![],
        };
        let mut object = ObjectRef {
            id: ObjectId::new(),
            location: ObjectLocation::File {
                path: text(r"C:\Synthetic\App\file"),
                identity: Some(FileIdentity {
                    volume_serial: 1,
                    file_id: [1; 16],
                }),
                owner_sid: Some(sid.clone()),
            },
            snapshot: ObjectSnapshot {
                observed_at: time,
                logical_bytes: None,
                allocated_bytes: None,
                content_sha256: None,
            },
        };
        assert!(preflight(&app, &object).is_ok());
        let mut unknown = app.clone();
        unknown.protection = Protection::Unknown;
        assert!(matches!(
            preflight(&unknown, &object),
            Err(FileSecurityError::ProtectionUnknown)
        ));
        object.snapshot.content_sha256 = Some([0; 32]);
        assert!(matches!(
            preflight(&app, &object),
            Err(FileSecurityError::DigestNotRevalidated)
        ));
        object.snapshot.content_sha256 = None;
        if let ObjectLocation::File { owner_sid, .. } = &mut object.location {
            *owner_sid = Some(UserSid::new("S-1-5-21-100".into()).expect("other fixture owner"));
        }
        assert!(matches!(
            preflight(&app, &object),
            Err(FileSecurityError::OwnerMismatch)
        ));
        if let ObjectLocation::File {
            owner_sid,
            identity,
            ..
        } = &mut object.location
        {
            *owner_sid = Some(sid);
            *identity = None;
        }
        assert!(matches!(
            preflight(&app, &object),
            Err(FileSecurityError::MissingIdentity)
        ));
    }
}
