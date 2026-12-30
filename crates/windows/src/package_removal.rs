//! Separate selected current-user package-removal method review and gated
//! native provider; no all-user, arbitrary identity launcher or cleanup path.
#[cfg(windows)]
pub use crate::appx::removal::{
    PackageRemovalPreparation, PackageRemovalPrepared, prepare_package_removal,
};

#[cfg(not(windows))]
mod unsupported {
    use rustyclear_domain::{
        PackageIdentity, PackageRemovalDispatch, PackageRemovalExecutionObservation,
        PackageRemovalNative, PackageRemovalNoDispatchReason, PackageRemovalPostState,
        PackageRemovalProof, PackageRemovalReview, PackageRemovalReviewStatus,
        PackageRemovalSample, UserSid,
    };
    use std::{marker::PhantomData, rc::Rc, sync::atomic::AtomicBool, time::Instant};

    pub struct PackageRemovalPreparation {
        pub native: PackageRemovalNative,
        pub prepared: Option<PackageRemovalPrepared>,
    }
    pub struct PackageRemovalPrepared {
        proof: PackageRemovalProof,
        owner: UserSid,
        _actor: PhantomData<Rc<()>>,
    }
    impl PackageRemovalPrepared {
        pub fn proof(&self) -> &PackageRemovalProof {
            &self.proof
        }
        pub fn matches_binding(&self, owner: &UserSid, identity: &PackageIdentity) -> bool {
            &self.owner == owner && &self.proof.identity == identity
        }
        pub fn launch_qualified(&self) -> bool {
            false
        }
        pub fn run(self, _: &AtomicBool) -> PackageRemovalExecutionObservation {
            PackageRemovalExecutionObservation {
                started_at: None,
                finished_at: None,
                dispatch: PackageRemovalDispatch::NotAttempted(
                    PackageRemovalNoDispatchReason::GateUnavailable,
                ),
                api_attempts: 0,
                post_state: PackageRemovalPostState::NotChecked,
                post_attempts: 0,
            }
        }
    }
    pub fn prepare_package_removal(
        _: &UserSid,
        _: &PackageIdentity,
        _: Instant,
        _: &AtomicBool,
    ) -> PackageRemovalPreparation {
        PackageRemovalPreparation {
            native: PackageRemovalNative {
                owner: None,
                identity: None,
                review: PackageRemovalReview {
                    status: PackageRemovalReviewStatus::Unsupported,
                    started_at: None,
                    finished_at: None,
                    samples: std::array::from_fn(|_| PackageRemovalSample::default()),
                },
            },
            prepared: None,
        }
    }
}
#[cfg(not(windows))]
pub use unsupported::{PackageRemovalPreparation, PackageRemovalPrepared, prepare_package_removal};
