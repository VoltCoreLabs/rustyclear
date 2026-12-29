//! Explicit current-owner package family data metadata. Only selected fixed
//! categories, not an installed-package path, contents, recursive scan or
//! authority to restore, purge, remove or estimate reclaimable storage.
mod aggregate;
mod scope;
use super::limits::observed_now;
use crate::appx::{current_package_owner, observe_data_head};
use rustyclear_domain::{
    PackageDataCategory as Category, PackageDataCategoryObservation as Observation,
    PackageDataCategoryOutcome as Outcome, PackageDataNative, PackageDataScope,
    PackageDataStatus as Status, PackageIdentity, UserSid,
};
use scope::{Base, CategoryProof};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_WORK: Duration = Duration::from_secs(20);
const FINAL_RESERVE: Duration = Duration::from_secs(3);
const QA_PROFILE: &str = "RUSTYCLEAR_QA_PROFILE";

struct Budget<'a> {
    cancel: &'a AtomicBool,
    work_end: Instant,
    end: Instant,
}
impl<'a> Budget<'a> {
    fn new(cancel: &'a AtomicBool) -> Result<Self, Status> {
        let end = Instant::now().checked_add(MAX_WORK).ok_or(Status::Limit)?;
        let work_end = end.checked_sub(FINAL_RESERVE).ok_or(Status::Limit)?;
        Ok(Self {
            cancel,
            work_end,
            end,
        })
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }
    fn active(&self) -> bool {
        !self.cancelled() && Instant::now() < self.end
    }
    fn work(&self) -> bool {
        !self.cancelled() && Instant::now() < self.work_end
    }
    fn require(&self) -> Result<(), Status> {
        if self.cancelled() {
            Err(Status::Cancelled)
        } else if !self.active() {
            Err(Status::Limit)
        } else {
            Ok(())
        }
    }
    fn work_failure(&self, fallback: Status) -> Status {
        if self.cancelled() {
            Status::Cancelled
        } else if !self.work() {
            Status::Limit
        } else {
            fallback
        }
    }
    fn final_failure(&self, fallback: Status) -> Status {
        self.require().err().unwrap_or(fallback)
    }
    fn final_owner(&self, owner: &UserSid) -> Result<(), Status> {
        self.require()?;
        let actual = current_package_owner();
        self.require()?;
        if actual.as_ref() != Ok(owner) {
            return Err(Status::OwnerChanged);
        }
        Ok(())
    }
}
fn collect(
    owner: &UserSid,
    identity: &PackageIdentity,
    selection: PackageDataScope,
    result: &mut PackageDataNative,
    budget: &Budget<'_>,
) -> Result<(), Status> {
    if identity.validate_owner(owner).is_err() || selection.validate().is_err() {
        return Err(Status::InvalidMetadata);
    }
    // Prior saved metadata eligibility is independently validated by the
    // private Store anchor (known false framework/resource/bundle, known
    // non-System signature kind). HEAD flags are NOT a fresh signature check.
    let (head, flags) =
        match observe_data_head(owner, identity, budget.cancel, budget.work_end, true) {
            Ok(value) => value,
            Err(Status::NotRegistered) => {
                result.owner = Some(owner.clone());
                return Err(Status::NotRegistered);
            }
            Err(Status::ProtectedOrUnknown) => {
                // The first actual HEAD reported disqualifying property bits
                // under the previously proven owner. Re-establish only that
                // owner within this same deadline before exposing the reason.
                // No further package or filesystem query.
                budget.final_owner(owner)?;
                result.owner = Some(owner.clone());
                return Err(Status::ProtectedOrUnknown);
            }
            Err(status) => return Err(status),
        };
    result.owner = Some(owner.clone());
    let base = Base::open(owner, &head, budget)?;
    let mut categories = Category::ALL.map(|category| Observation {
        category,
        outcome: if selection.requested(category) {
            Outcome::NotRunLimit
        } else {
            Outcome::NotRequested
        },
    });
    let mut proofs: [Option<CategoryProof>; 4] = std::array::from_fn(|_| None);
    if let Some(family) = base.family.as_ref() {
        for (row, proof) in categories.iter_mut().zip(&mut proofs) {
            if !selection.requested(row.category) {
                continue;
            }
            if budget.cancelled() {
                return Err(Status::Cancelled);
            }
            if !budget.work() {
                break;
            }
            let (outcome, retained) = family.sample_category(row.category, budget)?;
            row.outcome = outcome;
            *proof = retained;
        }
    }
    // Exact fresh current registered HEAD + identical actual flags/literal PFN
    // after traversal. Final binding work gets a reserved part of the same
    // 20s cooperative budget; no late package/FS scan or automatic fallback.
    let (latest, latest_flags) =
        observe_data_head(owner, identity, budget.cancel, budget.end, false)?;
    if !latest.same_identity(&head)
        || latest.family_name != head.family_name
        || latest_flags != flags
    {
        return Err(Status::Changed);
    }
    base.current(&head, budget)?;
    let Some(family) = base.family.as_ref() else {
        // Base::current proved the same exact family name absent a second
        // time under the same retained qualified Packages directory.
        budget.final_owner(owner)?;
        return Err(Status::RootAbsent);
    };
    for (row, proof) in categories.iter_mut().zip(&proofs) {
        if let Some(proof) = proof
            && !family.reprove(row.category, proof, budget)?
        {
            row.outcome = Outcome::Changed;
        }
    }
    // Root/profile/mapping/owner loss discards ALL accumulated category data,
    // independently of otherwise sampled children. Per-category changes are
    // represented separately only while the global binding is still current.
    base.current(&head, budget)?;
    budget.final_owner(owner)?;
    if !categories
        .iter()
        .any(|row| matches!(row.outcome, Outcome::Absent | Outcome::Sampled(_)))
    {
        return Err(
            if categories
                .iter()
                .any(|row| row.outcome == Outcome::NotRunLimit)
            {
                Status::Limit
            } else {
                Status::Unavailable
            },
        );
    }
    result.head = Some(latest);
    result.head_flags = Some(latest_flags);
    result.categories = Some(categories);
    Ok(())
}
pub(crate) fn inspect(
    owner: &UserSid,
    identity: &PackageIdentity,
    selection: PackageDataScope,
    cancel: &AtomicBool,
) -> PackageDataNative {
    let mut result = PackageDataNative {
        owner: None,
        head: None,
        head_flags: None,
        scope: selection,
        started_at: observed_now(),
        finished_at: None,
        status: Status::Unavailable,
        categories: None,
    };
    let mut status = if cancel.load(Ordering::Acquire) {
        Status::Cancelled
    } else if result.started_at.is_none() || std::env::var_os(QA_PROFILE).is_some() {
        // Synthetic QA profile is never permission to inspect real packages
        // or the actual owner's application data folders.
        Status::Unavailable
    } else {
        match Budget::new(cancel) {
            Ok(budget) => match collect(owner, identity, selection, &mut result, &budget) {
                Ok(()) => Status::Observed,
                Err(status) => status,
            },
            Err(status) => status,
        }
    };
    if cancel.load(Ordering::Acquire) {
        status = Status::Cancelled;
    }
    result.finished_at = observed_now();
    result.status = status;
    if status == Status::Observed
        && result
            .validate_observed(owner, identity, selection)
            .is_err()
    {
        result.status = Status::InvalidMetadata;
    }
    if result.status != Status::Observed {
        result.head = None;
        result.head_flags = None;
        result.categories = None;
        if result.status == Status::OwnerChanged {
            result.owner = None;
        }
    }
    result
}
