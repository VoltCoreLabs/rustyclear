//! Explicit selected-app metadata scan. No content reads except transient exact
//! registration InstallLocation, no arbitrary roots, writes, execution or backup.
use rustyclear_domain::{EvidenceNativeEvent, EvidenceNativeSummary, EvidenceScanScope};
use std::{ops::ControlFlow, sync::atomic::AtomicBool, time::Instant};
#[cfg(any(windows, test))]
mod directory;
#[cfg(windows)]
mod files;
#[cfg(windows)]
mod limits;
#[cfg(windows)]
mod registry;
#[cfg(windows)]
mod relative;
#[cfg(windows)]
mod scope;

/// The supplied catalog scope is only a request. Native checks re-establish
/// actual own/machine registration and exact declared root before any tree walk.
/// Cancellation is cooperative; no claim that a blocked native call is preempted.
#[cfg(windows)]
pub fn scan_selected_app(
    request: &EvidenceScanScope,
    cancel: &AtomicBool,
    binding_deadline: Instant,
    emit: impl FnMut(EvidenceNativeEvent) -> ControlFlow<()>,
) -> EvidenceNativeSummary {
    use rustyclear_domain::{EvidenceCoverageStatus as Status, EvidenceSourceKind as Source};
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return limits::cancelled();
    }
    if Instant::now() >= binding_deadline {
        return limits::expired_binding();
    }
    let owner = scope::verify_owner(request);
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return limits::cancelled();
    }
    if Instant::now() >= binding_deadline {
        return limits::expired_binding();
    }
    let Some(owner) = owner else {
        return limits::unavailable();
    };
    let mut scan = limits::Scan::new(cancel, binding_deadline, emit);
    if scan.begin(Source::Registration) {
        let registrations = registry::scan(request, &mut scan);
        scan.end(Source::Registration, registrations.status);
        if scan.begin(Source::InstallTree) {
            let status = if registrations.root_confirmed {
                files::scan(request, &owner, &mut scan)
            } else {
                scan.issue(Source::InstallTree);
                Status::Unavailable
            };
            scan.end(Source::InstallTree, status);
        }
    }
    scan.summary()
}
#[cfg(not(windows))]
pub fn scan_selected_app(
    _: &EvidenceScanScope,
    _: &AtomicBool,
    _: Instant,
    _: impl FnMut(EvidenceNativeEvent) -> ControlFlow<()>,
) -> EvidenceNativeSummary {
    use rustyclear_domain::{EvidenceCoverage, EvidenceCoverageStatus, EvidenceSourceKind};
    EvidenceNativeSummary {
        binding_invalidated: false,
        coverage: [
            EvidenceSourceKind::Registration,
            EvidenceSourceKind::InstallTree,
        ]
        .map(|source| EvidenceCoverage {
            source,
            status: EvidenceCoverageStatus::Unavailable,
            observed: 0,
            emitted: 0,
            skipped: 0,
            issues: 1,
        })
        .to_vec(),
    }
}
