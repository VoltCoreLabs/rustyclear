//! Narrow own-user standard uninstaller preparation and single dispatch.
//! Actual production launch remains immutable-unqualified in this revision.
#[cfg(all(windows, test))]
pub(in crate::evidence) mod fixture_support;
mod image;
mod process;
mod signer;

use super::super::limits::observed_now;
use super::{Budget, QA_PROFILE, Status, arp, physical};
use crate::{
    helper::StandardIdentity, metadata::EmbeddedSignature,
    standard_uninstall::StandardNativePreparation,
};
use rustyclear_domain::{
    ApplicationScope, ObjectId, StandardExecutionObservation, StandardImageObservation,
    StandardPrelaunchBlocker as B, StandardPreparationStatus as E, StandardProcessOutcome as O,
    StandardProviderReview, StandardRegistrationState as R, UninstallProviderBinding,
    standard_review_label_safe,
};
use std::{
    marker::PhantomData,
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

// Reviewed release qualification requires genuine isolated medium-user
// Windows verification, including mapped-image/loader/IFEO limitations.
// No user setting, environment variable, feature, debug or fixture can
// change this immutable production build gate.
const MEDIUM_LAUNCH_QUALIFIED: bool = false;
const POST_WINDOW: Duration = Duration::from_secs(3);

fn map(status: Status) -> E {
    match status {
        Status::Changed => E::Changed,
        Status::OwnerChanged => E::OwnerChanged,
        Status::Cancelled => E::Cancelled,
        Status::Limit => E::Limit,
        Status::Unsupported => E::Unsupported,
        Status::InvalidMetadata => E::InvalidMetadata,
        Status::Observed | Status::Unavailable => E::Unavailable,
    }
}
fn budget_error(budget: &Budget<'_>) -> E {
    map(budget.failure(Status::Unavailable))
}
fn blocker(status: E) -> B {
    match status {
        E::Cancelled => B::Cancelled,
        E::Changed | E::OwnerChanged | E::Ineligible | E::InvalidMetadata => B::Changed,
        E::UnsafeToken => B::UnsafeToken,
        _ => B::Unavailable,
    }
}
fn safe_endpoint(path: &rustyclear_domain::WindowsText) -> Option<String> {
    let units = path.as_wide();
    if units.len() <= 3
        || units.len() > 259
        || !matches!(units[0],65..=90|97..=122)
        || units[1..3] != [58, 92]
    {
        return None;
    }
    let endpoint = String::from_utf16(units).ok()?;
    standard_review_label_safe(&endpoint, 4096).then_some(endpoint)
}

/// Non-cloneable, same dedicated actor only; raw payloads are not retained.
/// Private image and signer digest never cross the reviewed report boundary.
pub struct StandardPrepared {
    binding: UninstallProviderBinding,
    registry: arp::PreparedRegistry,
    proof: physical::Proof,
    image: image::Image,
    cwd: image::WorkingDirectory,
    identity: StandardIdentity,
    signer: signer::Identity,
    observation: StandardImageObservation,
    deadline: Instant,
    _actor: PhantomData<Rc<()>>,
}
impl StandardPrepared {
    pub fn observation(&self) -> &StandardImageObservation {
        &self.observation
    }
    pub fn matches_binding(&self, other: &UninstallProviderBinding) -> bool {
        self.binding.same_binding(other)
    }
    pub const fn launch_qualified(&self) -> bool {
        MEDIUM_LAUNCH_QUALIFIED
    }

    /// Consuming, single-use capsule. Ordinary code cannot acquire launch
    /// authority while the immutable release qualification is absent. Any
    /// later enabled build must additionally gate this call behind durable
    /// exact current Store permit before entering the native primitive.
    pub fn run(mut self, cancel: &AtomicBool) -> StandardExecutionObservation {
        let started_at = observed_now();
        let process = if cancel.load(Ordering::Acquire) {
            O::NotAttempted(B::Cancelled)
        } else if !self.launch_qualified() {
            O::NotAttempted(B::Unqualified)
        } else if started_at.is_none() {
            O::NotAttempted(B::Unavailable)
        } else {
            // The false qualification above is a deliberate release block,
            // not a placeholder launch or fallback. This shared native
            // sequence is independently used by the synthetic test child.
            match self.dispatch(cancel) {
                Ok(running) => {
                    // Drop all lock/share restrictions immediately after
                    // resume, before waiting, to permit legitimate self-removal.
                    let Self {
                        binding,
                        identity,
                        registry,
                        proof,
                        image,
                        cwd,
                        ..
                    } = self;
                    drop((registry, proof, image, cwd));
                    let process = running.wait(cancel);
                    let registration = post_state(&binding, Some(&identity), process, cancel);
                    return finish(process, registration, started_at);
                }
                Err(status) => status,
            }
        };
        // Any ResumeThread attempt uncertain also releases retained holds
        // without killing/retrying. No post-state read on unconfirmed exit.
        drop(self);
        finish(process, R::NotChecked, started_at)
    }
    fn dispatch(&mut self, cancel: &AtomicBool) -> Result<process::Running, O> {
        let budget = Budget::new(cancel, self.deadline)
            .map_err(|status| O::NotAttempted(blocker(map(status))))?;
        let preflight = (|| {
            if !self.identity.still_current() {
                return Err(E::UnsafeToken);
            }
            let arp = self.binding.arp.as_ref().ok_or(E::InvalidMetadata)?;
            self.image.same_bytes(&budget)?;
            self.cwd.current(&budget)?;
            let fresh = signer::observe(self.image.file(), self.image.path(), &self.cwd, &budget)?;
            if fresh != self.signer {
                return Err(E::Changed);
            }
            self.registry
                .current(&self.binding, self.proof.witness(), &budget)?;
            if !self.proof.current(arp, &self.binding.owner, &budget) {
                return Err(E::Changed);
            }
            self.image.current(&budget)?;
            if !budget.active() {
                return Err(budget_error(&budget));
            }
            Ok(())
        })();
        preflight.map_err(|e| O::NotAttempted(blocker(e)))?;
        let Self {
            binding,
            registry,
            proof,
            image,
            cwd,
            identity,
            ..
        } = self;
        process::start(image, cwd, identity, &budget, || {
            registry.current(binding, proof.witness(), &budget)?;
            if !proof.current(
                binding.arp.as_ref().ok_or(E::InvalidMetadata)?,
                &binding.owner,
                &budget,
            ) {
                return Err(E::Changed);
            }
            Ok(())
        })
    }
}
fn finish(
    process: O,
    registration: R,
    started_at: Option<rustyclear_domain::TimestampMs>,
) -> StandardExecutionObservation {
    StandardExecutionObservation {
        process,
        registration,
        started_at,
        finished_at: started_at.and_then(|start| observed_now().filter(|end| *end >= start)),
    }
}
fn post_state(
    binding: &UninstallProviderBinding,
    identity: Option<&StandardIdentity>,
    process: O,
    cancel: &AtomicBool,
) -> R {
    if !matches!(process, O::Exited { .. }) || cancel.load(Ordering::Acquire) {
        return R::NotChecked;
    }
    let Some(identity) =
        identity.filter(|identity| identity.owner() == &binding.owner && identity.still_current())
    else {
        return R::Unavailable;
    };
    let Some(deadline) = Instant::now().checked_add(POST_WINDOW) else {
        return R::Unavailable;
    };
    let sampled = crate::discovery::selected_own_arp_present(&binding.selected, cancel, deadline);
    if cancel.load(Ordering::Acquire) {
        return R::NotChecked;
    }
    if Instant::now() >= deadline || !identity.still_current() {
        return R::Unavailable;
    }
    match sampled {
        Some(true) => R::Present,
        Some(false) => R::Absent,
        None => R::Unavailable,
    }
}
fn collect(
    binding: &UninstallProviderBinding,
    expected_object: ObjectId,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<StandardPrepared, E> {
    let started_at = observed_now().ok_or(E::Unavailable)?;
    let budget = Budget::new(cancel, deadline).map_err(map)?;
    binding.validate().map_err(|_| E::InvalidMetadata)?;
    if !matches!(&binding.scope,ApplicationScope::User(owner) if owner==&binding.owner) {
        return Err(E::Ineligible);
    }
    let arp = binding.arp.as_ref().ok_or(E::Ineligible)?;
    let expected = arp
        .files
        .iter()
        .find(|f| f.object_id == expected_object)
        .ok_or(E::Ineligible)?;
    let endpoint = safe_endpoint(&expected.path).ok_or(E::Ineligible)?;
    let identity = StandardIdentity::current().map_err(|_| E::UnsafeToken)?;
    if identity.owner() != &binding.owner {
        return Err(E::OwnerChanged);
    }
    let (mut registry, proof) = arp::PreparedRegistry::prepare(binding, expected_object, &budget)?;
    let data = proof
        .standard_data(&binding.owner, &budget)
        .ok_or_else(|| {
            if budget.active() {
                E::Changed
            } else {
                budget_error(&budget)
            }
        })?;
    let mut image = image::Image::new(data, &binding.owner, &budget)?;
    if image.embedded() != EmbeddedSignature::Present {
        return Err(E::SignatureUnavailable);
    }
    let cwd = image::WorkingDirectory::open(&budget)?;
    let signer = signer::observe(image.file(), image.path(), &cwd, &budget)?;
    image.same_bytes(&budget)?;
    registry.current(binding, proof.witness(), &budget)?;
    if !proof.current(arp, &binding.owner, &budget) {
        return Err(E::Changed);
    }
    cwd.current(&budget)?;
    if !identity.still_current() {
        return Err(E::OwnerChanged);
    }
    if !budget.active() {
        return Err(budget_error(&budget));
    }
    let finished_at = observed_now().ok_or(E::Unavailable)?;
    let observation = StandardImageObservation {
        matched_object: expected_object,
        endpoint,
        signer: signer.label.clone(),
        started_at,
        finished_at,
    };
    observation.validate().map_err(|_| E::InvalidMetadata)?;
    Ok(StandardPrepared {
        binding: binding.clone(),
        registry,
        proof,
        image,
        cwd,
        identity,
        signer,
        observation,
        deadline,
        _actor: PhantomData,
    })
}
pub(crate) fn prepare(
    binding: &UninstallProviderBinding,
    expected_object: ObjectId,
    deadline: Instant,
    cancel: &AtomicBool,
) -> StandardNativePreparation {
    let result = if cancel.load(Ordering::Acquire) {
        Err(E::Cancelled)
    } else if std::env::var_os(QA_PROFILE).is_some() {
        Err(E::Unavailable)
    } else {
        collect(binding, expected_object, deadline, cancel)
    };
    if cancel.load(Ordering::Acquire) {
        return StandardNativePreparation {
            review: StandardProviderReview {
                status: E::Cancelled,
                image: None,
            },
            prepared: None,
        };
    }
    match result {
        Ok(prepared) => StandardNativePreparation {
            review: StandardProviderReview {
                status: E::VerifiedImage,
                image: Some(prepared.observation.clone()),
            },
            prepared: Some(prepared),
        },
        Err(status) => StandardNativePreparation {
            review: StandardProviderReview {
                status,
                image: None,
            },
            prepared: None,
        },
    }
}
