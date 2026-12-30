//! The single exact, currently unqualified, native deployment path. An actual
//! OS request cannot be canceled; dropping/ending observation is not rollback.
//! No generic launch, helper, elevation, alternate user, retry, paths or cleanup.
use super::{
    Apartment, Budget, PackageManager, PackageRemovalPrepared, R, actual_proof, owner_current,
    package_info, review_native, timestamp,
};
use rustyclear_domain::{
    PackageRemovalDispatch as D, PackageRemovalExecutionObservation as Observation,
    PackageRemovalNoDispatchReason as N, PackageRemovalPostState as P, TimestampMs,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};
use windows::core::HSTRING;

const WAIT_LIMIT: Duration = Duration::from_secs(10 * 60);
const POLL: Duration = Duration::from_millis(250);
const POST_LIMIT: Duration = Duration::from_secs(20);

fn finish_time(started: Option<TimestampMs>) -> Option<TimestampMs> {
    timestamp().filter(|end| started.is_some_and(|start| start <= *end))
}
fn not_attempted(reason: N, started: Option<TimestampMs>) -> Observation {
    Observation {
        started_at: started,
        finished_at: finish_time(started),
        dispatch: D::NotAttempted(reason),
        api_attempts: 0,
        post_state: P::NotChecked,
        post_attempts: 0,
    }
}
fn blocker(status: R) -> N {
    match status {
        R::Cancelled => N::Cancelled,
        R::Limit => N::Expired,
        R::Changed
        | R::NotRegistered
        | R::ProtectedOrUnknown
        | R::FamilyNotUnique
        | R::RelatedPackages
        | R::OwnerChanged
        | R::InvalidMetadata => N::Changed,
        R::Unavailable | R::AccessDenied | R::Unsupported | R::StandaloneObserved => N::Unavailable,
    }
}
fn active(end: Instant, cancel: &AtomicBool) -> bool {
    !cancel.load(Ordering::Acquire) && Instant::now() < end
}
fn post_state(prepared: &PackageRemovalPrepared, cancel: &AtomicBool, attempts: &mut u8) -> P {
    let Some(end) = Instant::now().checked_add(POST_LIMIT) else {
        return P::NotChecked;
    };
    let first = package_info::post_presence(
        &prepared.owner,
        &prepared.proof.identity,
        end,
        cancel,
        attempts,
    );
    let Ok(first) = first else {
        return if *attempts == 0 {
            P::NotChecked
        } else {
            P::Unavailable
        };
    };
    let second = package_info::post_presence(
        &prepared.owner,
        &prepared.proof.identity,
        end,
        cancel,
        attempts,
    );
    match second {
        Ok(second) if first == second && *attempts == 2 => {
            if first {
                P::ExactPresent
            } else {
                P::ExactAbsent
            }
        }
        Ok(_) => P::Changed,
        Err(_) => P::Unavailable,
    }
}

/// The ordinary production gate is deliberately false even after actual
/// positive read-only proof. The code after it describes the one future
/// qualified operation only, never a generic remove API for a caller string.
pub(super) fn run(prepared: PackageRemovalPrepared, cancel: &AtomicBool) -> Observation {
    if !prepared.launch_qualified() {
        return not_attempted(N::GateUnavailable, None);
    }
    let started = timestamp();
    if started.is_none() {
        return not_attempted(N::Unavailable, None);
    }
    if cancel.load(Ordering::Acquire) {
        return not_attempted(N::Cancelled, started);
    }
    if Instant::now() >= prepared.deadline {
        return not_attempted(N::Expired, started);
    }
    // Future exact post-durable-permit reproof. No retry or different target
    // if anything changed; only the same actual complete observation passes.
    let current = review_native(
        &prepared.owner,
        &prepared.proof.identity,
        prepared.deadline,
        cancel,
    );
    let Some(proof) = actual_proof(&current, &prepared.owner, &prepared.proof.identity) else {
        return not_attempted(blocker(current.review.status), started);
    };
    if proof.identity != prepared.proof.identity || proof.samples != prepared.proof.samples {
        return not_attempted(N::Changed, started);
    }
    let Some(budget) = Budget::new(prepared.deadline, cancel) else {
        return not_attempted(N::Expired, started);
    };
    let _apartment = match budget.required(Apartment::initialize) {
        Ok(value) => value,
        Err(reason) => return not_attempted(blocker(reason), started),
    };
    let manager = match budget.required(PackageManager::new) {
        Ok(value) => value,
        Err(reason) => return not_attempted(blocker(reason), started),
    };
    let full = HSTRING::from(prepared.proof.identity.full_name.as_str());
    if let Err(reason) = owner_current(&prepared.owner, false, &budget) {
        return not_attempted(blocker(reason), started);
    }
    let call_start = timestamp();
    if !matches!((started,call_start),(Some(a),Some(b)) if a<=b
        && prepared.proof.finished_at<=b && proof.finished_at<=b)
    {
        return not_attempted(N::Unavailable, started);
    }
    if let Err(reason) = budget.check() {
        return not_attempted(blocker(reason), started);
    }
    // This is the one sole future deployment call: exact same selected
    // FullName, ordinary current owner, standard noncancelable OS method.
    // No overload, user argument, helper, UAC, reset or deprovision request.
    // A method rejection is still an attempted call, not proof of no effect.
    let operation = manager.RemovePackageAsync(&full);
    let dispatch = match operation {
        Err(error) => {
            let hresult = error.code().0;
            if hresult < 0 {
                D::CallRejected { hresult }
            } else {
                D::Unknown
            }
        }
        Ok(operation) => {
            // Inferred pinned windows-future 0.2.1 status type, documented
            // AsyncStatus numeric values 0 Started, 1 Completed, 2 Canceled,
            // 3 Error. Do not fetch ErrorText, ActivityId or Cancel/Close.
            if let Some(end) = Instant::now().checked_add(WAIT_LIMIT) {
                loop {
                    if cancel.load(Ordering::Acquire) {
                        break D::WaitCancelled;
                    }
                    if Instant::now() >= end {
                        break D::TimedOut;
                    }
                    let status = operation.Status();
                    if Instant::now() >= end {
                        break D::TimedOut;
                    }
                    match status.map(|value| value.0) {
                        Ok(0) => {
                            let remaining = end.saturating_duration_since(Instant::now());
                            thread::sleep(remaining.min(POLL));
                        }
                        Ok(1) => {
                            let result = active(end, cancel)
                                .then(|| operation.GetResults().ok())
                                .flatten()
                                .filter(|_| active(end, cancel));
                            let extended_error = result.and_then(|result| {
                                if active(end, cancel) {
                                    result
                                        .ExtendedErrorCode()
                                        .ok()
                                        .filter(|_| active(end, cancel))
                                        .map(|value| value.0)
                                } else {
                                    None
                                }
                            });
                            break D::Completed { extended_error };
                        }
                        Ok(2) => break D::AsyncCancelled,
                        Ok(3) => {
                            let hresult = active(end, cancel)
                                .then(|| operation.ErrorCode().ok().map(|value| value.0))
                                .flatten()
                                .filter(|_| active(end, cancel));
                            let result = active(end, cancel)
                                .then(|| operation.GetResults().ok())
                                .flatten()
                                .filter(|_| active(end, cancel));
                            let extended_error = result.and_then(|result| {
                                if active(end, cancel) {
                                    result
                                        .ExtendedErrorCode()
                                        .ok()
                                        .filter(|_| active(end, cancel))
                                        .map(|value| value.0)
                                } else {
                                    None
                                }
                            });
                            break D::AsyncError {
                                hresult,
                                extended_error,
                            };
                        }
                        _ => break D::Unknown,
                    }
                }
            } else {
                D::Unknown
            }
        }
    };
    // Only an actual terminal async response permits independent exact current
    // registration checks. Never postcheck a method rejection or a detached,
    // timed-out, unknown or canceled observation of a nonterminal operation.
    let mut post_attempts = 0;
    let post_state = if matches!(
        dispatch,
        D::Completed { .. } | D::AsyncError { .. } | D::AsyncCancelled
    ) {
        post_state(&prepared, cancel, &mut post_attempts)
    } else {
        P::NotChecked
    };
    Observation {
        started_at: call_start,
        finished_at: finish_time(call_start),
        dispatch,
        api_attempts: 1,
        post_state,
        post_attempts,
    }
}
