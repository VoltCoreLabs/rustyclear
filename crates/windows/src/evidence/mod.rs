//! Explicit selected-app metadata scan. No content reads except transient exact
//! registration InstallLocation / exact App Paths default proof. No arbitrary
//! roots, writes, execution, raw retention or backup.
use rustyclear_domain::{EvidenceNativeEvent, EvidenceNativeSummary, EvidenceScanScope};
use std::{ops::ControlFlow, sync::atomic::AtomicBool, time::Instant};
#[cfg(windows)]
mod app_paths;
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
    use rustyclear_domain::{
        EvidenceCoverageStatus as Status, EvidenceOrigin as Origin, EvidenceOriginReason as Reason,
        EvidenceScanMode as Mode, EvidenceSourceKind as Source,
    };
    let mode = request.mode;
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return limits::cancelled(mode);
    }
    if Instant::now() >= binding_deadline {
        return limits::expired_binding(mode);
    }
    let owner = scope::verify_owner(request);
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return limits::cancelled(mode);
    }
    if Instant::now() >= binding_deadline {
        return limits::expired_binding(mode);
    }
    let Some(owner) = owner else {
        return limits::unavailable(mode);
    };
    let mut scan = limits::Scan::new(cancel, binding_deadline, mode, emit);
    if scan.begin(Source::Registration) {
        let registrations = registry::scan(request, &mut scan);
        scan.end_origin(
            Origin::ExactRegistration,
            registrations.status,
            registrations.reason,
        );
        let group_status = if mode == Mode::ExpandedRegistry {
            let app_status = if scan.begin_origin(Origin::AppPaths) {
                let result = app_paths::scan(request, registrations.root_confirmed, &mut scan);
                scan.end_origin(Origin::AppPaths, result.status, result.reason);
                result.status
            } else {
                scan.end_origin(Origin::AppPaths, Status::NotRun, Reason::NotRequested);
                Status::NotRun
            };
            // Other expanded registry origins are explicit unavailable/not-run;
            // a complete proof of these exact sources is not a full registry sweep.
            if registrations.status == Status::Truncated || app_status == Status::Truncated {
                Status::Truncated
            } else if registrations.status == Status::Unavailable
                && app_status == Status::Unavailable
            {
                Status::Unavailable
            } else {
                Status::Partial
            }
        } else {
            registrations.status
        };
        scan.end(Source::Registration, group_status);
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
    request: &EvidenceScanScope,
    _: &AtomicBool,
    _: Instant,
    _: impl FnMut(EvidenceNativeEvent) -> ControlFlow<()>,
) -> EvidenceNativeSummary {
    use rustyclear_domain::{
        EvidenceCoverage, EvidenceCoverageStatus, EvidenceOrigin, EvidenceOriginCoverage,
        EvidenceOriginReason, EvidenceSourceKind,
    };
    EvidenceNativeSummary {
        binding_invalidated: false,
        origin_coverage: request
            .mode
            .origins()
            .iter()
            .map(|&origin| EvidenceOriginCoverage {
                origin,
                status: if origin == EvidenceOrigin::Environment {
                    EvidenceCoverageStatus::NotRun
                } else {
                    EvidenceCoverageStatus::Unavailable
                },
                reason: if origin == EvidenceOrigin::Environment {
                    EvidenceOriginReason::NotRequested
                } else {
                    EvidenceOriginReason::Unsupported
                },
                observed: 0,
                emitted: 0,
                skipped: 0,
                issues: matches!(
                    origin,
                    EvidenceOrigin::InstallTree | EvidenceOrigin::ExactRegistration
                ) as u32,
                raw_value_reads: 0,
                raw_bytes_read: 0,
            })
            .collect(),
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
