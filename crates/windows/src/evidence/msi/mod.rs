//! Explicit read-only installed MSI registered-component evidence. This is a
//! bounded selected-context ID index, not a product database or file sweep.
//! Cross-context clients are registration relations, never same-file ownership.
mod api;
mod clients;
mod path;
mod registry_context;
mod service;
use super::{
    files::HeldTree,
    limits::{Scan, observed_now},
};
use crate::helper::review_owner;
use api::{Budget, Context, Failure};
use rustyclear_domain::{
    EvidenceCoverageStatus as Status, EvidenceMsiCoverage, EvidenceMsiKeyPathStatus as PathStatus,
    EvidenceMsiNativeComponent, EvidenceMsiNativeSummary, EvidenceMsiRegistryCoverage,
    EvidenceMsiRegistryNativeSummary, EvidenceMsiRegistryObservation, EvidenceMsiRegistryOutcome,
    EvidenceMsiRegistryScope, EvidenceMsiScope, EvidenceMsiServiceCoverage,
    EvidenceMsiServiceNativeSummary, EvidenceMsiServiceObservation, EvidenceMsiServiceOutcome,
    EvidenceMsiServiceScope, EvidenceNativeEvent, EvidenceOriginReason as Reason,
    EvidenceScanScope, IdentityKey, MAX_EVIDENCE_MSI_CLIENTS, MAX_EVIDENCE_MSI_COMPONENTS,
    MAX_EVIDENCE_MSI_INDEX_IDS, UserSid,
};
use std::{
    collections::HashSet,
    ops::ControlFlow,
    time::{Duration, Instant},
};

// A final full peer pass can consume at most 64 related rows plus three
// terminators, with two bounded same-index attempts each, and a key-path call.
const NODE_FINAL_RESERVE: u32 =
    (MAX_EVIDENCE_MSI_CLIENTS as u32 + 3) * api::SAME_INDEX_ATTEMPTS + 1;
const FINAL_BINDING_RESERVE: Duration = Duration::from_secs(2);
const NODE_FINAL_TIME: Duration = Duration::from_millis(150);

fn coverage(request: &EvidenceScanScope, status: Status, reason: Reason) -> EvidenceMsiCoverage {
    let context = request
        .msi_binding
        .as_ref()
        .and_then(|binding| binding.context().ok());
    EvidenceMsiCoverage {
        context,
        status,
        reason,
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
    }
}
fn registry_requested(request: &EvidenceScanScope) -> bool {
    request.msi_registry_scope == EvidenceMsiRegistryScope::SelectedSharedKeyContexts
}
fn registry_coverage(
    d1: &EvidenceMsiCoverage,
    observations: &[EvidenceMsiRegistryObservation],
    budget: &registry_context::Budget,
) -> EvidenceMsiRegistryCoverage {
    let issues = observations
        .iter()
        .filter(|row| !row.outcome.completed())
        .count() as u32;
    let (status, reason) = if d1.status == Status::Cancelled || d1.reason == Reason::Invalidated {
        (d1.status, d1.reason)
    } else if budget.limited() || d1.status == Status::Truncated {
        (Status::Truncated, Reason::Limit)
    } else if d1.status == Status::Unavailable {
        (Status::Unavailable, d1.reason)
    } else if d1.status == Status::Complete && issues == 0 {
        (Status::Complete, Reason::Completed)
    } else {
        (Status::Partial, Reason::ScopeUnavailable)
    };
    EvidenceMsiRegistryCoverage {
        status,
        reason,
        components: observations.len() as u32,
        registry_locators: observations
            .iter()
            .filter(|row| row.outcome.encoded())
            .count() as u32,
        eligible: observations
            .iter()
            .filter(|row| row.outcome.eligible())
            .count() as u32,
        emitted: observations
            .iter()
            .filter(|row| row.outcome.observed())
            .count() as u32,
        metadata_attempts: budget.attempts(),
        issues,
    }
}
fn registry_summary(
    request: &EvidenceScanScope,
    d1: &EvidenceMsiCoverage,
    observations: Vec<EvidenceMsiRegistryObservation>,
    budget: &registry_context::Budget,
) -> Option<EvidenceMsiRegistryNativeSummary> {
    registry_requested(request).then(|| EvidenceMsiRegistryNativeSummary {
        coverage: registry_coverage(d1, &observations, budget),
        observations,
    })
}
fn service_requested(request: &EvidenceScanScope) -> bool {
    request.msi_service_scope == EvidenceMsiServiceScope::SelectedMachineServices
}
fn service_coverage(
    d1: &EvidenceMsiCoverage,
    observations: &[EvidenceMsiServiceObservation],
    budget: &service::Budget,
    scope_available: bool,
) -> EvidenceMsiServiceCoverage {
    let issues = observations
        .iter()
        .filter(|row| !row.outcome.completed())
        .count() as u32;
    let (status, reason) = if d1.status == Status::Cancelled || d1.reason == Reason::Invalidated {
        (d1.status, d1.reason)
    } else if d1.status == Status::Unavailable {
        (Status::Unavailable, d1.reason)
    } else if !scope_available {
        (Status::Unavailable, Reason::ScopeUnavailable)
    } else if budget.limited() || d1.status == Status::Truncated {
        (Status::Truncated, Reason::Limit)
    } else if d1.status == Status::Complete && issues == 0 {
        (Status::Complete, Reason::Completed)
    } else {
        (Status::Partial, Reason::ScopeUnavailable)
    };
    EvidenceMsiServiceCoverage {
        status,
        reason,
        components: observations.len() as u32,
        service_locators: observations
            .iter()
            .filter(|row| row.outcome.encoded())
            .count() as u32,
        eligible: observations
            .iter()
            .filter(|row| row.outcome.eligible())
            .count() as u32,
        locator_attempts: budget.locators(),
        emitted: observations
            .iter()
            .filter(|row| row.outcome.observed())
            .count() as u32,
        api_attempts: budget.attempts(),
        issues,
    }
}
fn service_summary(
    request: &EvidenceScanScope,
    d1: &EvidenceMsiCoverage,
    observations: Vec<EvidenceMsiServiceObservation>,
    budget: &service::Budget,
    scope_available: bool,
) -> Option<EvidenceMsiServiceNativeSummary> {
    service_requested(request).then(|| EvidenceMsiServiceNativeSummary {
        coverage: service_coverage(d1, &observations, budget, scope_available),
        observations,
    })
}
/// Requested but not performed is explicit, never a fabricated zero index.
/// The context, if an anchor was supplied, is the requested scope only.
pub(super) fn initial_summary(
    request: &EvidenceScanScope,
    status: Status,
    reason: Reason,
) -> Option<EvidenceMsiNativeSummary> {
    (request.msi_scope == EvidenceMsiScope::SelectedProductComponents).then(|| {
        let reason = if request.msi_binding.is_none() && status == Status::Unavailable {
            Reason::NoExactAnchor
        } else {
            reason
        };
        let row = coverage(request, status, reason);
        EvidenceMsiNativeSummary {
            registry: registry_summary(request, &row, vec![], &registry_context::Budget::default()),
            services: service_summary(request, &row, vec![], &service::Budget::default(), false),
            coverage: row,
            components: vec![],
        }
    })
}
fn finish_empty(
    request: &EvidenceScanScope,
    status: Status,
    reason: Reason,
    budget: &Budget,
) -> EvidenceMsiNativeSummary {
    let mut row = coverage(request, status, reason);
    row.api_attempts = budget.attempts();
    row.issues = u32::from(row.api_attempts != 0 && status != Status::Cancelled);
    EvidenceMsiNativeSummary {
        registry: registry_summary(request, &row, vec![], &registry_context::Budget::default()),
        services: service_summary(request, &row, vec![], &service::Budget::default(), false),
        coverage: row,
        components: vec![],
    }
}
fn failure_reason(failure: Failure) -> Reason {
    match failure {
        Failure::AccessDenied => Reason::AccessDenied,
        Failure::Limit | Failure::Stopped => Reason::Limit,
        Failure::Malformed => Reason::ReferenceMismatch,
        Failure::Native => Reason::ScopeUnavailable,
    }
}
/// Runs only after ordinary file/registration sources have stopped, preserving
/// their original 20s budget and retaining the exact accepted root if present.
/// The optional phase has its own <=30s effective deadline. New ordinary file
/// traversal cannot occur here; only exact emitted-path metadata rechecks.
pub(super) fn scan<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    request: &EvidenceScanScope,
    owner: &UserSid,
    primary_current: bool,
    held: Option<&HeldTree>,
    scan: &mut Scan<'_, F>,
) -> Option<EvidenceMsiNativeSummary> {
    if request.msi_scope != EvidenceMsiScope::SelectedProductComponents {
        return None;
    }
    let Some(binding) = request.msi_binding.as_ref() else {
        return initial_summary(request, Status::Unavailable, Reason::NoExactAnchor);
    };
    // Current actual MSI primary only. Do not infer a live ARP/MSI alias
    // association or expand raw registry property reads to justify one.
    if !primary_current || binding.selected != request.application.identity {
        return initial_summary(request, Status::Unavailable, Reason::ScopeUnavailable);
    }
    let IdentityKey::Msi {
        product_code,
        context,
    } = &binding.selected
    else {
        return initial_summary(request, Status::Unavailable, Reason::NoExactAnchor);
    };
    let Some(selected_context) = Context::selected(context, owner) else {
        return initial_summary(request, Status::Unavailable, Reason::ScopeUnavailable);
    };
    if service_requested(request)
        && selected_context.tag != rustyclear_domain::EvidenceMsiContext::Machine
    {
        return initial_summary(request, Status::Unavailable, Reason::ScopeUnavailable);
    }
    let Some(known) = clients::known_clients(binding, owner) else {
        return initial_summary(request, Status::Unavailable, Reason::ScopeUnavailable);
    };
    if !scan.begin_msi_phase() {
        return if scan.msi_cancelled() {
            initial_summary(request, Status::Cancelled, Reason::Cancelled)
        } else {
            initial_summary(request, Status::Unavailable, Reason::ScopeUnavailable)
        };
    }
    if review_owner().as_ref() != Ok(owner) {
        scan.invalidate_msi_binding();
        return initial_summary(request, Status::Unavailable, Reason::Invalidated);
    }
    let index = scan.take_msi_files();
    let service_file_scope = service_requested(request) && service::file_scope(held, &index);
    let full_deadline = scan.native_deadline();
    let work_deadline = full_deadline
        .checked_sub(FINAL_BINDING_RESERVE)
        .unwrap_or_else(Instant::now);
    let mut budget = Budget::default();
    let installed = api::installed(&selected_context, *product_code, &mut budget, &mut || {
        Instant::now() < work_deadline && scan.binding_checkpoint()
    });
    match installed {
        Ok(true) => {}
        Ok(false) => {
            scan.invalidate_msi_binding();
            return Some(finish_empty(
                request,
                Status::Unavailable,
                Reason::Invalidated,
                &budget,
            ));
        }
        Err(failure) => {
            // Base evidence established the actual MSI primary already. Any
            // attempted re-establishment that cannot confirm installed state
            // loses the exact selected binding, not merely a component source.
            // No-call cutoff is different; user cancellation always wins.
            let (status, reason) = if scan.msi_cancelled() {
                (Status::Cancelled, Reason::Cancelled)
            } else if budget.attempts() != 0 {
                scan.invalidate_msi_binding();
                (Status::Unavailable, Reason::Invalidated)
            } else if matches!(failure, Failure::Stopped | Failure::Limit) {
                (Status::Truncated, Reason::Limit)
            } else {
                (Status::Unavailable, failure_reason(failure))
            };
            return Some(finish_empty(request, status, reason, &budget));
        }
    }
    // If any ordinary root evidence was delivered, establish the exact same
    // retained root binding before the independent MSI stage starts its index.
    if held.is_some_and(|tree| !tree.binding_still_current(request, scan)) {
        scan.invalidate_msi_binding();
        return Some(finish_empty(
            request,
            Status::Unavailable,
            Reason::Invalidated,
            &budget,
        ));
    }
    let mut row = coverage(request, Status::Partial, Reason::ScopeUnavailable);
    row.api_attempts = budget.attempts();
    scan.msi_progress(row);
    let mut nodes = Vec::new();
    let mut registry_observations = Vec::new();
    let mut registry_budget = registry_context::Budget::default();
    let mut service_observations = Vec::new();
    let mut service_budget = service::Budget::default();
    if registry_requested(request) {
        scan.msi_registry_progress(registry_coverage(
            &row,
            &registry_observations,
            &registry_budget,
        ));
    }
    if service_requested(request) {
        scan.msi_service_progress(service_coverage(
            &row,
            &service_observations,
            &service_budget,
            service_file_scope,
        ));
    }
    let mut selected_ids = HashSet::new();
    let mut index_finished = false;
    let mut index_failure = None;
    let mut limited = false;
    let mut incomplete = false;
    for component_index in 0..MAX_EVIDENCE_MSI_INDEX_IDS {
        if !scan.binding_checkpoint()
            || Instant::now() >= work_deadline
            || budget.remaining() < NODE_FINAL_RESERVE
            || selected_ids.len() >= MAX_EVIDENCE_MSI_COMPONENTS
        {
            limited = true;
            break;
        }
        let component =
            match api::component(&selected_context, component_index, &mut budget, &mut || {
                Instant::now() < work_deadline && scan.binding_checkpoint()
            }) {
                Ok(Some(component)) => {
                    row.indexed += 1;
                    component
                }
                Ok(None) => {
                    index_finished = true;
                    break;
                }
                Err(failure) => {
                    row.issues += 1;
                    index_failure = Some(failure);
                    limited |= matches!(failure, Failure::Limit | Failure::Stopped);
                    incomplete = true;
                    break;
                }
            };
        if selected_ids.contains(&component) {
            row.issues += 1;
            incomplete = true;
            continue;
        }
        match clients::selected(
            &selected_context,
            component,
            *product_code,
            &mut budget,
            &mut || Instant::now() < work_deadline && scan.binding_checkpoint(),
        ) {
            Ok(false) => {} // unrelated GUID discarded, no path or peer lookups
            Ok(true) => {
                selected_ids.insert(component);
                row.matched += 1;
                let before = match clients::collect(
                    owner,
                    selected_context.tag,
                    component,
                    &mut budget,
                    &mut || Instant::now() < work_deadline && scan.binding_checkpoint(),
                ) {
                    Ok(clients) => clients,
                    Err(failure) => {
                        row.issues += 1;
                        limited |= matches!(failure, Failure::Stopped | Failure::Limit);
                        incomplete = true;
                        break;
                    }
                };
                if !before.selected(selected_context.tag, *product_code) {
                    row.issues += 1;
                    limited |= before.truncated();
                    incomplete = true;
                    continue;
                }
                let path_request = path::PathRequest {
                    context: &selected_context,
                    product: *product_code,
                    component,
                    held,
                    index: &index,
                    deadline: work_deadline,
                    registry_owner: registry_requested(request).then_some(owner),
                    service_requested: service_requested(request),
                    service_file_scope,
                };
                let mut path = match path_request.initial(
                    &mut budget,
                    &mut registry_budget,
                    &mut service_budget,
                    scan,
                ) {
                    Ok(path) => path,
                    Err(failure) => {
                        row.issues += 1;
                        limited |= matches!(failure, Failure::Limit | Failure::Stopped);
                        incomplete = true;
                        break;
                    }
                };
                // Before yielding a node, independently repeat the complete
                // bounded related-client scope and exact selected key-path proof.
                // Reserve its worst-case remaining API quota and a cooperative
                // time margin; no proof is emitted on missing final budget.
                if budget.remaining() < NODE_FINAL_RESERVE
                    || work_deadline.saturating_duration_since(Instant::now()) < NODE_FINAL_TIME
                {
                    row.issues += 1;
                    limited = true;
                    incomplete = true;
                    break;
                }
                let after = match clients::collect(
                    owner,
                    selected_context.tag,
                    component,
                    &mut budget,
                    &mut || Instant::now() < work_deadline && scan.binding_checkpoint(),
                ) {
                    Ok(clients) => clients,
                    Err(failure) => {
                        row.issues += 1;
                        limited |= matches!(failure, Failure::Limit | Failure::Stopped);
                        incomplete = true;
                        break;
                    }
                };
                if after != before || !after.selected(selected_context.tag, *product_code) {
                    row.issues += 1;
                    limited |= after.truncated() || before.truncated();
                    incomplete = true;
                    continue;
                }
                let path_stable = match path_request.finish(
                    &mut path,
                    &mut budget,
                    &mut registry_budget,
                    &mut service_budget,
                    scan,
                ) {
                    Ok(stable) => stable,
                    Err(failure) => {
                        row.issues += 1;
                        limited |= matches!(failure, Failure::Limit | Failure::Stopped);
                        incomplete = true;
                        break;
                    }
                };
                if !path_stable
                    || matches!(
                        path.status,
                        PathStatus::PhysicalMismatch | PathStatus::Unavailable
                    )
                {
                    row.issues += 1;
                    incomplete = true;
                }
                if !after.complete() {
                    row.issues += after.issues().max(1);
                    limited |= after.truncated();
                    incomplete = true;
                }
                if Instant::now() >= work_deadline || !scan.binding_checkpoint() {
                    limited = true;
                    incomplete = true;
                    row.issues += 1;
                    break;
                }
                let Some(observed_at) = observed_now() else {
                    row.issues += 1;
                    incomplete = true;
                    break;
                };
                let (edges, client_coverage) =
                    after.project(selected_context.tag, *product_code, &known);
                let key_path_status = path.status;
                let (file, registry, service) = path.parts(component, observed_at);
                if registry_requested(request) {
                    // Every actual emitted D1 component has one explicit D2
                    // outcome. This fallback is non-positive and never invents
                    // a key if the optional locator was not observed.
                    registry_observations.push(registry.unwrap_or(
                        EvidenceMsiRegistryObservation {
                            component_code: component,
                            observed_at,
                            outcome: EvidenceMsiRegistryOutcome::NotChecked,
                            key: None,
                        },
                    ));
                }
                if service_requested(request) {
                    service_observations.push(service.unwrap_or(EvidenceMsiServiceObservation {
                        component_code: component,
                        observed_at,
                        outcome: EvidenceMsiServiceOutcome::NotChecked,
                        metadata: None,
                        file: None,
                    }));
                }
                nodes.push(EvidenceMsiNativeComponent {
                    component_code: component,
                    observed_at,
                    clients: edges,
                    client_coverage,
                    key_path_status,
                    file,
                });
                row.emitted = nodes.len() as u32;
            }
            Err(failure) => {
                row.issues += 1;
                incomplete = true;
                limited |= matches!(failure, Failure::Limit | Failure::Stopped);
                if failure == Failure::Stopped || budget.remaining() == 0 {
                    break;
                }
            }
        }
        if row.indexed.is_multiple_of(128) {
            row.api_attempts = budget.attempts();
            scan.msi_progress(row);
            if registry_requested(request) {
                scan.msi_registry_progress(registry_coverage(
                    &row,
                    &registry_observations,
                    &registry_budget,
                ));
            }
            if service_requested(request) {
                scan.msi_service_progress(service_coverage(
                    &row,
                    &service_observations,
                    &service_budget,
                    service_file_scope,
                ));
            }
        }
    }
    if !index_finished && index_failure.is_none() {
        // Bounded index exhaustion or an explicit stop before NO_MORE_ITEMS.
        limited = true;
    }
    if scan.msi_cancelled() {
        row.status = Status::Cancelled;
        row.reason = Reason::Cancelled;
        row.api_attempts = budget.attempts();
        return Some(EvidenceMsiNativeSummary {
            registry: registry_summary(request, &row, registry_observations, &registry_budget),
            services: service_summary(
                request,
                &row,
                service_observations,
                &service_budget,
                service_file_scope,
            ),
            coverage: row,
            components: nodes,
        });
    }
    // The full independent phase permits only final binding rechecks after
    // the work cutoff. The reserved MSI attempt cannot be spent on index work.
    budget.reserve_final_state();
    let stable = scan.binding_checkpoint()
        && review_owner().as_ref() == Ok(owner)
        && api::installed(&selected_context, *product_code, &mut budget, &mut || {
            scan.binding_checkpoint()
        }) == Ok(true)
        && held.is_none_or(|tree| tree.binding_still_current(request, scan))
        && scan.binding_checkpoint();
    row.api_attempts = budget.attempts();
    if !stable {
        scan.invalidate_msi_binding();
        row.status = if scan.msi_cancelled() {
            Status::Cancelled
        } else {
            Status::Partial
        };
        row.reason = if scan.msi_cancelled() {
            Reason::Cancelled
        } else {
            Reason::Invalidated
        };
        return Some(EvidenceMsiNativeSummary {
            registry: registry_summary(request, &row, registry_observations, &registry_budget),
            services: service_summary(
                request,
                &row,
                service_observations,
                &service_budget,
                service_file_scope,
            ),
            coverage: row,
            components: nodes,
        });
    }
    (row.status, row.reason) = if limited {
        (Status::Truncated, Reason::Limit)
    } else if let Some(failure) = index_failure {
        (
            if row.indexed == 0 {
                Status::Unavailable
            } else {
                Status::Partial
            },
            failure_reason(failure),
        )
    } else if incomplete
        || row.known_clients_limited
        || row.matched != row.emitted
        || row.issues != 0
    {
        (Status::Partial, Reason::ScopeUnavailable)
    } else {
        (Status::Complete, Reason::Completed)
    };
    Some(EvidenceMsiNativeSummary {
        registry: registry_summary(request, &row, registry_observations, &registry_budget),
        services: service_summary(
            request,
            &row,
            service_observations,
            &service_budget,
            service_file_scope,
        ),
        coverage: row,
        components: nodes,
    })
}
