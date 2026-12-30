//! Explicit standard-provider image observation. No arbitrary launch command,
//! path, authority, elevation or enabled execution in the unqualified build.
use rustyclear_domain::{ObjectId, StandardProviderReview, UninstallProviderBinding};
use std::{sync::atomic::AtomicBool, time::Instant};

#[cfg(windows)]
pub use crate::evidence::uninstall::standard::StandardPrepared;
#[cfg(not(windows))]
pub struct StandardPrepared {
    observation: rustyclear_domain::StandardImageObservation,
}
#[cfg(not(windows))]
impl StandardPrepared {
    pub fn observation(&self) -> &rustyclear_domain::StandardImageObservation {
        &self.observation
    }
    pub fn matches_binding(&self, _: &UninstallProviderBinding) -> bool {
        false
    }
    pub const fn launch_qualified(&self) -> bool {
        false
    }
    pub fn run(self, _: &AtomicBool) -> rustyclear_domain::StandardExecutionObservation {
        use rustyclear_domain::{
            StandardExecutionObservation, StandardPrelaunchBlocker, StandardProcessOutcome,
            StandardRegistrationState,
        };
        StandardExecutionObservation {
            process: StandardProcessOutcome::NotAttempted(StandardPrelaunchBlocker::Unqualified),
            registration: StandardRegistrationState::NotChecked,
            started_at: None,
            finished_at: None,
        }
    }
}
pub struct StandardNativePreparation {
    pub review: StandardProviderReview,
    pub prepared: Option<StandardPrepared>,
}
#[cfg(windows)]
pub fn prepare_standard_provider(
    binding: &UninstallProviderBinding,
    expected_object: ObjectId,
    deadline: Instant,
    cancel: &AtomicBool,
) -> StandardNativePreparation {
    crate::evidence::uninstall::standard::prepare(binding, expected_object, deadline, cancel)
}
#[cfg(not(windows))]
pub fn prepare_standard_provider(
    _: &UninstallProviderBinding,
    _: ObjectId,
    _: Instant,
    _: &AtomicBool,
) -> StandardNativePreparation {
    StandardNativePreparation {
        review: StandardProviderReview {
            status: rustyclear_domain::StandardPreparationStatus::Unsupported,
            image: None,
        },
        prepared: None,
    }
}
