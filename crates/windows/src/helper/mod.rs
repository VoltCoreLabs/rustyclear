//! Ordinary local capability diagnostic, protected-install observation and
//! separate release-gated elevated capability transport. No qualified privileged
//! launcher, mutation, action authority or proof of safe system execution.
use rustyclear_domain::{CapabilityProtocolError, HandshakeNonce};
use std::{fmt, sync::atomic::AtomicBool};

#[cfg(windows)]
mod elevated;
#[cfg(windows)]
mod io;
#[cfg(windows)]
mod pipe;
#[cfg(windows)]
mod protected_install;
#[cfg(windows)]
mod release_identity;
#[cfg(windows)]
mod token;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperError {
    Native {
        operation: &'static str,
        hresult: i32,
    },
    Protocol(CapabilityProtocolError),
    ScopeMismatch,
    MalformedNativeResponse,
    Timeout,
    Cancelled,
    Unsupported,
    SigningIdentityUnavailable,
    LaunchQualificationUnavailable,
    UacDeclined,
}

impl fmt::Display for HelperError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Native { operation, hresult } => {
                write!(formatter, "{operation}: HRESULT 0x{:08X}", hresult as u32)
            }
            Self::Protocol(error) => fmt::Display::fmt(&error, formatter),
            Self::ScopeMismatch => formatter.write_str("Helper peer scope or privilege mismatch"),
            Self::MalformedNativeResponse => formatter.write_str("Invalid native helper response"),
            Self::Timeout => formatter.write_str("Capability handshake deadline reached"),
            Self::Cancelled => formatter.write_str("Capability handshake cancelled"),
            Self::SigningIdentityUnavailable => {
                formatter.write_str("Approved signed helper release is unavailable")
            }
            Self::LaunchQualificationUnavailable => {
                formatter.write_str("Protected cross-logon launch is not qualified")
            }
            Self::UacDeclined => formatter.write_str("User Account Control request declined"),
            Self::Unsupported => {
                formatter.write_str("Supported Windows x64 helper endpoint required")
            }
        }
    }
}

impl std::error::Error for HelperError {}
impl From<CapabilityProtocolError> for HelperError {
    fn from(error: CapabilityProtocolError) -> Self {
        Self::Protocol(error)
    }
}

/// A verified read-only capability reply, not authorization or trust of a
/// privileged installation. No execution capabilities are defined in F04.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperCapabilities {
    pub protocol_version: u16,
    pub read_only: bool,
}

/// Serve exactly one capability handshake. Call on a dedicated worker/process,
/// never elevated. A fresh nonce is required for every diagnostic invocation.
#[cfg(windows)]
pub fn serve_capabilities_once(
    nonce: HandshakeNonce,
    cancel: &AtomicBool,
) -> Result<(), HelperError> {
    pipe::serve(nonce, cancel)
}

#[cfg(not(windows))]
pub fn serve_capabilities_once(_: HandshakeNonce, _: &AtomicBool) -> Result<(), HelperError> {
    Err(HelperError::Unsupported)
}

/// Query an already-created same-owner diagnostic pipe. No process is launched.
#[cfg(windows)]
pub fn query_capabilities_once(
    nonce: HandshakeNonce,
    cancel: &AtomicBool,
) -> Result<HelperCapabilities, HelperError> {
    pipe::query(nonce, cancel)
}

#[cfg(not(windows))]
pub fn query_capabilities_once(
    _: HandshakeNonce,
    _: &AtomicBool,
) -> Result<HelperCapabilities, HelperError> {
    Err(HelperError::Unsupported)
}

/// Redacted, observed installation evidence. No path, owner, hash or SID leaves
/// this boundary; PhysicalChecksPassed is not signed-release or launch trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedInstallationStatus {
    Missing,
    UnsafePath,
    UnsafeAcl,
    InvalidImage,
    PhysicalChecksPassed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedReleaseStatus {
    SigningIdentityUnavailable,
    NotChecked,
    ArtifactMismatch,
    SignatureUnverified,
    OfflineReleaseVerified,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedLaunchStatus {
    /// A signed release alone doesn't qualify Shell/UAC cross-logon path and
    /// loader dependency handling. No launch route is currently enabled.
    LaunchQualificationUnavailable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedHelperReadiness {
    pub installation: ProtectedInstallationStatus,
    pub release: ProtectedReleaseStatus,
    pub launch: ProtectedLaunchStatus,
}

/// Explicit worker diagnostic of only the fixed protected installed helper.
/// No elevation, registry edits, process launch, network/revocation fetch,
/// arbitrary paths or caller-provided release pin. Cancellation is cooperative.
#[cfg(windows)]
pub fn check_protected_helper(
    cancel: &AtomicBool,
) -> Result<ProtectedHelperReadiness, HelperError> {
    protected_install::check(cancel)
}
#[cfg(not(windows))]
pub fn check_protected_helper(_: &AtomicBool) -> Result<ProtectedHelperReadiness, HelperError> {
    Err(HelperError::Unsupported)
}

/// Internal capability-only elevated binary endpoint. Accepts only a fresh
/// correlation nonce, not a path, target, privileged action or command. This
/// never elevates the caller or launches another process; all pairing checks
/// must pass on actual tokens and the exact installed process image.
#[cfg(windows)]
pub fn connect_elevated_capability_once(
    nonce: HandshakeNonce,
    cancel: &AtomicBool,
) -> Result<(), HelperError> {
    elevated::serve_high_client(nonce, cancel)
}
#[cfg(not(windows))]
pub fn connect_elevated_capability_once(
    _: HandshakeNonce,
    _: &AtomicBool,
) -> Result<(), HelperError> {
    Err(HelperError::Unsupported)
}

#[cfg(windows)]
fn native_error(operation: &'static str, error: windows::core::Error) -> HelperError {
    HelperError::Native {
        operation,
        hresult: error.code().0,
    }
}

#[cfg(windows)]
struct OwnedHandle(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl OwnedHandle {
    fn new(raw: windows::Win32::Foundation::HANDLE) -> Result<Self, HelperError> {
        if raw.is_invalid() {
            Err(HelperError::MalformedNativeResponse)
        } else {
            Ok(Self(raw))
        }
    }
}

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns one successfully acquired kernel handle.
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.0) };
    }
}

#[cfg(windows)]
pub(crate) fn review_owner() -> Result<rustyclear_domain::UserSid, HelperError> {
    token::current_identity().map(|identity| identity.user)
}

// Private actual current/owned returned child token comparison for the
// standard provider primitive. No caller-supplied PID or token elevation.
#[cfg(windows)]
pub(crate) struct StandardIdentity(token::Identity);
#[cfg(windows)]
impl StandardIdentity {
    pub(crate) fn current() -> Result<Self, HelperError> {
        token::current_identity().map(Self)
    }
    pub(crate) fn owner(&self) -> &rustyclear_domain::UserSid {
        &self.0.user
    }
    pub(crate) fn still_current(&self) -> bool {
        token::current_identity().is_ok_and(|actual| actual == self.0)
    }
    pub(crate) fn matches_owned_child(&self, process: windows::Win32::Foundation::HANDLE) -> bool {
        self.still_current()
            && token::primary_for_process(process).is_ok_and(|actual| actual == self.0)
    }
}
