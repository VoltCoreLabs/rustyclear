//! Bounded, read-only discovery of registered Win32/MSI applications.
//! Default own/machine discovery plus separately selected loaded profile scope.
//! No hive loading, installer execution, path resolution, or shell calls.
mod record;
pub use record::*;
mod loaded_scope;
pub use loaded_scope::*;
#[cfg(windows)]
mod limits;
#[cfg(windows)]
mod msi;
#[cfg(windows)]
mod registry;
#[cfg(windows)]
pub(crate) use msi::selected_msi_snapshot;
#[cfg(windows)]
pub(crate) use registry::{
    ProofReadTally, SelectedAppPath, SelectedArp, SelectedReferenceError, open_selected_app_path,
    open_selected_arp, selected_own_arp_present,
};
#[cfg(windows)]
mod sid;

use rustyclear_domain::{NativeErrorCode, WindowsText};
use std::{cmp::Ordering, ops::ControlFlow, sync::atomic::AtomicBool};

/// Recheck that a native worker callback did not change thread identity.
#[cfg(windows)]
pub(crate) fn evidence_scope_still_unimpersonated() -> bool {
    sid::ensure_unimpersonated().is_ok()
}

/// Compare exact UTF-16 registry key text using Windows ordinal case-insensitive
/// semantics. The caller must first match the registry hive, view, and user SID.
/// Does not normalize data, and never compares display names to identify an app.
#[cfg(windows)]
pub fn registry_key_order(
    left: &WindowsText,
    right: &WindowsText,
) -> Result<Ordering, NativeErrorCode> {
    use windows::Win32::{
        Foundation::GetLastError,
        Globalization::{CSTR_EQUAL, CSTR_GREATER_THAN, CSTR_LESS_THAN, CompareStringOrdinal},
    };
    // SAFETY: slices are bounded, initialized UTF-16 with explicit lengths.
    let result = unsafe { CompareStringOrdinal(left.as_wide(), right.as_wide(), true) };
    match result {
        CSTR_LESS_THAN => Ok(Ordering::Less),
        CSTR_EQUAL => Ok(Ordering::Equal),
        CSTR_GREATER_THAN => Ok(Ordering::Greater),
        // SAFETY: immediately retrieve the thread's error after failed comparison.
        _ => Err(NativeErrorCode::Win32(unsafe { GetLastError() }.0)),
    }
}

#[cfg(not(windows))]
pub fn registry_key_order(_: &WindowsText, _: &WindowsText) -> Result<Ordering, NativeErrorCode> {
    Err(NativeErrorCode::Win32(50)) // ERROR_NOT_SUPPORTED
}

/// Call on a dedicated non-impersonating background thread. Callback batches
/// contain at most 64 rows. Cancellation is cooperative between native calls;
/// a synchronous native call already in progress cannot be interrupted here.
#[cfg(windows)]
pub fn discover_installed(
    cancel: &AtomicBool,
    emit: impl FnMut(DiscoveryEvent) -> ControlFlow<()>,
) -> DiscoverySummary {
    use DiscoverySource as S;
    use limits::Scan;

    let mut scan = Scan::new(cancel, emit);
    if !scan.checkpoint(S::ArpMachine32) {
        return scan.summary();
    }
    // F03 never reads an impersonated account's inventory. Windows x64 only
    // until ARM64 view semantics and compatibility have been verified.
    if let Err(failure) = sid::ensure_unimpersonated() {
        return unavailable_summary(DiscoveryStatus::Partial, failure.kind, failure.code);
    }
    match crate::probe_host() {
        Ok(host) if host.elevated => {
            return unavailable_summary(DiscoveryStatus::Partial, IssueKind::ScopeMismatch, None);
        }
        Ok(host) if host.native_arch != crate::Architecture::X64 => {
            return unavailable_summary(DiscoveryStatus::Unsupported, IssueKind::Unsupported, None);
        }
        Ok(_) => {}
        Err(crate::HostError::Native { hresult, .. }) => {
            return unavailable_summary(
                DiscoveryStatus::Partial,
                IssueKind::NativeFailure,
                Some(NativeErrorCode::HResult(hresult)),
            );
        }
        Err(_) => {
            return unavailable_summary(DiscoveryStatus::Partial, IssueKind::Unsupported, None);
        }
    }
    if !scan.checkpoint(S::ArpMachine32) {
        return scan.summary();
    }
    let own_sid = sid::current_user_sid();
    let mut user_hive_verified = false;

    for source in S::ALL {
        if !scan.start(source) {
            scan.finish(source, SourceStatus::NotRun);
            break;
        }
        let status = match source {
            S::ArpMachine32 | S::ArpMachine64 => registry::scan_machine(&mut scan, source),
            S::ArpCurrentUser => match &own_sid {
                Ok(sid) => {
                    let result = registry::scan_current_user(&mut scan, sid);
                    user_hive_verified = result.hive_verified;
                    result.status
                }
                Err(failure) => {
                    scan.issue(source, IssueStage::Scope, failure.kind, failure.code);
                    SourceStatus::Unavailable
                }
            },
            S::ArpLoadedCurrentUser => match &own_sid {
                Ok(_) if user_hive_verified => SourceStatus::AliasSatisfied,
                Ok(_) => SourceStatus::Unavailable,
                Err(failure) => {
                    scan.issue(source, IssueStage::Scope, failure.kind, failure.code);
                    SourceStatus::Unavailable
                }
            },
            // Never scheduled by ALL; fail closed if the default source list changes.
            S::ArpExplicitLoadedUser => SourceStatus::NotRun,
            S::MsiMachine => msi::scan_products(&mut scan, source, None),
            S::MsiUserManaged | S::MsiUserUnmanaged => match &own_sid {
                Ok(sid) => msi::scan_products(&mut scan, source, Some(sid)),
                Err(failure) => {
                    scan.issue(source, IssueStage::Scope, failure.kind, failure.code);
                    SourceStatus::Unavailable
                }
            },
        };
        scan.finish(source, status);
    }
    scan.summary()
}

#[cfg(windows)]
fn unavailable_summary(
    status: DiscoveryStatus,
    kind: IssueKind,
    native_code: Option<NativeErrorCode>,
) -> DiscoverySummary {
    DiscoverySummary {
        status,
        sources: DiscoverySource::ALL
            .map(|source| SourceCoverage {
                status: SourceStatus::Unavailable,
                issue_count: 1,
                ..SourceCoverage::new(source)
            })
            .to_vec(),
        issues: DiscoverySource::ALL
            .map(|source| DiscoveryIssue {
                source,
                stage: IssueStage::Scope,
                kind,
                native_code,
                count: 1,
            })
            .to_vec(),
        records_emitted: 0,
    }
}

#[cfg(not(windows))]
pub fn discover_installed(
    _: &AtomicBool,
    _: impl FnMut(DiscoveryEvent) -> ControlFlow<()>,
) -> DiscoverySummary {
    DiscoverySummary {
        status: DiscoveryStatus::Unsupported,
        sources: DiscoverySource::ALL.map(SourceCoverage::new).to_vec(),
        issues: Vec::new(),
        records_emitted: 0,
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn ordinal_comparison_for_synthetic_keys() {
        let left = WindowsText::new("Software\\App".encode_utf16().collect()).expect("key");
        let right = WindowsText::new("SOFTWARE\\app".encode_utf16().collect()).expect("key");
        assert_eq!(registry_key_order(&left, &right), Ok(Ordering::Equal));
    }
}
