//! Explicit selected-app read-only evidence. Content exceptions are transient
//! exact registration InstallLocation / App Paths default and separately
//! consented, exact bounded .lnk payload proof; no unrelated file content,
//! arbitrary roots, writes, execution, raw persistence or backup.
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
mod msi;
#[cfg(windows)]
pub(crate) mod package_data;
#[cfg(windows)]
pub(crate) mod portable;
#[cfg(windows)]
pub(crate) mod quarantine;
#[cfg(windows)]
mod registry;
#[cfg(windows)]
mod relative;
#[cfg(windows)]
mod scope;
#[cfg(windows)]
mod shortcuts;
// Separate explicit redacted report output; never called by selected scanning.
#[cfg(windows)]
pub(crate) mod snapshot_export;
#[cfg(windows)]
pub(crate) mod uninstall;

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
        EvidenceCoverageStatus as Status, EvidenceFileOrigin as FileOrigin, EvidenceFileScope,
        EvidenceMsiScope, EvidenceOrigin as Origin, EvidenceOriginReason as Reason,
        EvidenceScanMode as Mode, EvidenceSourceKind as Source,
    };
    let mode = request.mode;
    let file_scope = request.file_scope;
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return limits::cancelled(
            mode,
            file_scope,
            msi::initial_summary(request, Status::Cancelled, Reason::Cancelled),
        );
    }
    if Instant::now() >= binding_deadline {
        return limits::expired_binding(
            mode,
            file_scope,
            msi::initial_summary(request, Status::Unavailable, Reason::Invalidated),
        );
    }
    let owner = scope::verify_owner(request);
    if cancel.load(std::sync::atomic::Ordering::Acquire) {
        return limits::cancelled(
            mode,
            file_scope,
            msi::initial_summary(request, Status::Cancelled, Reason::Cancelled),
        );
    }
    if Instant::now() >= binding_deadline {
        return limits::expired_binding(
            mode,
            file_scope,
            msi::initial_summary(request, Status::Unavailable, Reason::Invalidated),
        );
    }
    let Some(owner) = owner else {
        return limits::unavailable(
            mode,
            file_scope,
            msi::initial_summary(request, Status::Unavailable, Reason::ScopeUnavailable),
        );
    };
    let collect_msi_files = request.msi_scope == EvidenceMsiScope::SelectedProductComponents
        && request.msi_binding.is_some();
    let mut scan = limits::Scan::new(
        cancel,
        binding_deadline,
        mode,
        file_scope,
        collect_msi_files,
        emit,
    );
    let mut primary_current = false;
    let mut msi_tree = None;
    if scan.begin(Source::Registration) {
        let registrations = registry::scan(request, &mut scan);
        primary_current = registrations.primary_current;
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
            let (tree_status, held_tree) = if registrations.root_confirmed {
                files::scan(request, &owner, &mut scan)
            } else {
                let _ = scan.begin_file_origin(FileOrigin::StandardInstallRoot);
                scan.issue(Source::InstallTree);
                (Status::Unavailable, None)
            };
            scan.end_file_origin(tree_status, reason_for(tree_status));
            let status = if file_scope == EvidenceFileScope::ExpandedVerifiedFiles {
                let (shortcut_status, reason) =
                    if scan.begin_file_origin(FileOrigin::DirectShortcut) {
                        shortcuts::scan(
                            request,
                            &owner,
                            registrations.root_confirmed,
                            held_tree.as_ref(),
                            &mut scan,
                        )
                    } else {
                        (Status::Partial, Reason::ScopeUnavailable)
                    };
                scan.end_file_origin(shortcut_status, reason);
                // Keep the exact tree binding alive across the additional
                // requested origin and its progress callbacks. Never reopen
                // a replaced selected root to validate an earlier tree batch.
                if let Some(tree) = held_tree.as_ref()
                    && !tree.binding_still_current(request, &mut scan)
                {
                    scan.invalidate_binding(Source::InstallTree);
                }
                if tree_status == Status::Truncated || shortcut_status == Status::Truncated {
                    Status::Truncated
                } else if tree_status == Status::Unavailable
                    && shortcut_status == Status::Unavailable
                {
                    Status::Unavailable
                } else if tree_status == Status::Complete && shortcut_status == Status::Complete {
                    Status::Complete
                } else {
                    Status::Partial
                }
            } else {
                tree_status
            };
            scan.end(Source::InstallTree, status);
            if collect_msi_files {
                msi_tree = held_tree;
            }
        }
    }
    let msi = msi::scan(
        request,
        &owner,
        primary_current,
        msi_tree.as_ref(),
        &mut scan,
    );
    scan.summary(msi)
}
#[cfg(windows)]
fn reason_for(
    status: rustyclear_domain::EvidenceCoverageStatus,
) -> rustyclear_domain::EvidenceOriginReason {
    use rustyclear_domain::{EvidenceCoverageStatus as S, EvidenceOriginReason as R};
    match status {
        S::Complete => R::Completed,
        S::Truncated => R::Limit,
        S::Cancelled => R::Cancelled,
        S::NotRun => R::NotRequested,
        _ => R::ScopeUnavailable,
    }
}
#[cfg(not(windows))]
pub fn scan_selected_app(
    request: &EvidenceScanScope,
    _: &AtomicBool,
    _: Instant,
    _: impl FnMut(EvidenceNativeEvent) -> ControlFlow<()>,
) -> EvidenceNativeSummary {
    use rustyclear_domain::{
        EvidenceCoverage, EvidenceCoverageStatus, EvidenceFileOrigin, EvidenceFileOriginCoverage,
        EvidenceMsiCoverage, EvidenceMsiNativeSummary, EvidenceMsiRegistryCoverage,
        EvidenceMsiRegistryNativeSummary, EvidenceMsiRegistryScope, EvidenceMsiScope,
        EvidenceMsiServiceCoverage, EvidenceMsiServiceNativeSummary, EvidenceMsiServiceScope,
        EvidenceOrigin, EvidenceOriginCoverage, EvidenceOriginReason, EvidenceSourceKind,
    };
    EvidenceNativeSummary {
        msi: (request.msi_scope == EvidenceMsiScope::SelectedProductComponents).then(|| {
            let context = request
                .msi_binding
                .as_ref()
                .and_then(|binding| binding.context().ok());
            EvidenceMsiNativeSummary {
                registry: (request.msi_registry_scope
                    == EvidenceMsiRegistryScope::SelectedSharedKeyContexts)
                    .then(|| EvidenceMsiRegistryNativeSummary {
                        coverage: EvidenceMsiRegistryCoverage {
                            status: EvidenceCoverageStatus::Unavailable,
                            reason: if request.msi_binding.is_none() {
                                EvidenceOriginReason::NoExactAnchor
                            } else {
                                EvidenceOriginReason::Unsupported
                            },
                            components: 0,
                            registry_locators: 0,
                            eligible: 0,
                            emitted: 0,
                            metadata_attempts: 0,
                            issues: 0,
                        },
                        observations: vec![],
                    }),
                services: (request.msi_service_scope
                    == EvidenceMsiServiceScope::SelectedMachineServices)
                    .then(|| EvidenceMsiServiceNativeSummary {
                        coverage: EvidenceMsiServiceCoverage {
                            status: EvidenceCoverageStatus::Unavailable,
                            reason: if request.msi_binding.is_none() {
                                EvidenceOriginReason::NoExactAnchor
                            } else {
                                EvidenceOriginReason::Unsupported
                            },
                            components: 0,
                            service_locators: 0,
                            eligible: 0,
                            locator_attempts: 0,
                            emitted: 0,
                            api_attempts: 0,
                            issues: 0,
                        },
                        observations: vec![],
                    }),
                coverage: EvidenceMsiCoverage {
                    context,
                    status: EvidenceCoverageStatus::Unavailable,
                    reason: if request.msi_binding.is_none() {
                        EvidenceOriginReason::NoExactAnchor
                    } else {
                        EvidenceOriginReason::Unsupported
                    },
                    indexed: 0,
                    matched: 0,
                    emitted: 0,
                    api_attempts: 0,
                    issues: 0,
                    known_clients_limited: context.is_some()
                        && request
                            .msi_binding
                            .as_ref()
                            .is_some_and(|binding| binding.known_clients_limited),
                },
                components: vec![],
            }
        }),
        binding_invalidated: false,
        file_origin_coverage: request
            .file_scope
            .origins()
            .iter()
            .map(|&origin| {
                let requested = matches!(
                    origin,
                    EvidenceFileOrigin::StandardInstallRoot | EvidenceFileOrigin::DirectShortcut
                );
                EvidenceFileOriginCoverage {
                    origin,
                    status: if requested {
                        EvidenceCoverageStatus::Unavailable
                    } else {
                        EvidenceCoverageStatus::NotRun
                    },
                    reason: if requested {
                        EvidenceOriginReason::Unsupported
                    } else {
                        EvidenceOriginReason::NotRequested
                    },
                    observed: 0,
                    emitted: 0,
                    skipped: 0,
                    issues: (origin == EvidenceFileOrigin::StandardInstallRoot) as u32,
                    link_reads: 0,
                    link_bytes_read: 0,
                }
            })
            .collect(),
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
