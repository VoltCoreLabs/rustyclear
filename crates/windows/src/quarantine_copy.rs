//! Separate selected one-file BackupOnly review and currently gated effect.
//! No generic path/bytes mutation, restore, purge or source deletion API.
#[cfg(windows)]
pub use crate::evidence::quarantine::copy::{
    QuarantineCopyPreparation, QuarantineCopyPrepared, prepare_quarantine_copy,
};

#[cfg(not(windows))]
mod unsupported {
    use rustyclear_domain::{
        QuarantineCopyDisposition, QuarantineCopyIo, QuarantineCopyNative,
        QuarantineCopyObservation, QuarantineCopyPayloadEffect, QuarantineCopyReason,
        QuarantineCopyReview, QuarantineCopyReviewStatus, QuarantineCopyVaultEffect,
        QuarantineFileCopyBinding, QuarantineManifest,
    };
    use std::{marker::PhantomData, rc::Rc, sync::atomic::AtomicBool, time::Instant};
    pub struct QuarantineCopyPreparation {
        pub review: QuarantineCopyReview,
        pub prepared: Option<QuarantineCopyPrepared>,
    }
    pub struct QuarantineCopyPrepared {
        binding: QuarantineFileCopyBinding,
        review: QuarantineCopyReview,
        _actor: PhantomData<Rc<()>>,
    }
    impl QuarantineCopyPrepared {
        pub fn observation(&self) -> &QuarantineCopyReview {
            &self.review
        }
        pub fn matches_binding(&self, binding: &QuarantineFileCopyBinding) -> bool {
            self.binding.same_binding(binding)
        }
        pub fn launch_qualified(&self) -> bool {
            false
        }
        pub fn run(self, _: &QuarantineManifest, _: &AtomicBool) -> QuarantineCopyNative {
            QuarantineCopyNative {
                observation: QuarantineCopyObservation {
                    started_at: None,
                    finished_at: None,
                    vault_effect: QuarantineCopyVaultEffect::NotAttempted,
                    payload_effect: QuarantineCopyPayloadEffect::NotAttempted,
                    disposition: QuarantineCopyDisposition::NotAttempted,
                    reason: Some(QuarantineCopyReason::GateUnavailable),
                    io: QuarantineCopyIo::default(),
                },
                receipt: None,
                source: None,
            }
        }
    }
    pub fn prepare_quarantine_copy(
        _: &QuarantineFileCopyBinding,
        _: Instant,
        _: &AtomicBool,
    ) -> QuarantineCopyPreparation {
        QuarantineCopyPreparation {
            review: QuarantineCopyReview {
                status: QuarantineCopyReviewStatus::Unsupported,
                started_at: None,
                finished_at: None,
                vault: None,
            },
            prepared: None,
        }
    }
}
#[cfg(not(windows))]
pub use unsupported::{QuarantineCopyPreparation, QuarantineCopyPrepared, prepare_quarantine_copy};
