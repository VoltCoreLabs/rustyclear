//! Explicit proof of the one prior matched own-user executable. This ordinary
//! desktop path is read-only: it cannot mint a confirmation or start a process.
use super::provider::ProviderFailure;
use rustyclear_domain::{ObjectId, StandardPreparationStatus, standard_review_label_safe};
use rustyclear_storage::{
    StandardUninstallReviewReport, Store, UninstallPreflightTarget, UninstallProviderRequest,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct StandardSelection {
    pub sequence: u64,
    pub provider_generation: u64,
    pub target: UninstallPreflightTarget,
    pub object: ObjectId,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct StandardStamp {
    pub selection: StandardSelection,
    pub generation: u64,
}
pub(crate) struct StandardJob {
    pub stamp: StandardStamp,
    request: UninstallProviderRequest,
    endpoint: String,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct StandardCompletion {
    pub stamp: StandardStamp,
    pub result: Result<StandardUninstallReviewReport, ProviderFailure>,
}
impl StandardCompletion {
    pub fn failed(stamp: StandardStamp) -> Self {
        Self {
            stamp,
            result: Err(ProviderFailure::Unavailable),
        }
    }
}
impl StandardJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> StandardCompletion {
        let result = opened
            .map_err(|_| ProviderFailure::Unavailable)
            .and_then(|store| {
                if self.cancel.load(Ordering::Acquire) {
                    return Err(ProviderFailure::Cancelled);
                }
                if self.request.target() != self.stamp.selection.target
                    || !standard_review_label_safe(&self.endpoint, 4096)
                {
                    return Err(ProviderFailure::Stale);
                }
                let report = rustyclear_engine::uninstall::review_standard_uninstall(
                    store,
                    &self.request,
                    self.stamp.selection.object,
                    &self.endpoint,
                    &self.cancel,
                )
                .map_err(ProviderFailure::from_storage)?;
                if report_consistent(&report, self.stamp.selection, &self.endpoint) {
                    Ok(report)
                } else {
                    Err(ProviderFailure::Stale)
                }
            });
        StandardCompletion {
            stamp: self.stamp,
            result,
        }
    }
}
fn report_consistent(
    report: &StandardUninstallReviewReport,
    selection: StandardSelection,
    endpoint: &str,
) -> bool {
    report.target == selection.target
        && report.expected_object == selection.object
        && !report.launch_qualified
        && report.review.validate().is_ok()
        && report.review.image.as_ref().is_none_or(|image| {
            image.matched_object == selection.object && image.endpoint == endpoint
        })
}
#[derive(Default)]
pub(crate) enum StandardPhase {
    #[default]
    Idle,
    Consent,
    Working,
    Result(StandardUninstallReviewReport),
    Error(ProviderFailure),
}
#[derive(Default)]
pub(crate) struct StandardView {
    generation: u64,
    pub selection: Option<StandardSelection>,
    pub endpoint: Option<String>,
    pub phase: StandardPhase,
    pending: Option<(StandardStamp, Arc<AtomicBool>)>,
}
impl StandardView {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn visible(&self) -> bool {
        !matches!(self.phase, StandardPhase::Idle)
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn cancelling(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|(_, cancel)| cancel.load(Ordering::Acquire))
    }
    pub fn open(&mut self, selection: StandardSelection, endpoint: String) -> bool {
        if self.visible() || self.busy() || !standard_review_label_safe(&endpoint, 4096) {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        self.selection = Some(selection);
        self.endpoint = Some(endpoint);
        self.phase = StandardPhase::Consent;
        true
    }
    pub fn close(&mut self) {
        if let Some((_, cancel)) = &self.pending {
            cancel.store(true, Ordering::Release)
        }
        self.generation = self.generation.wrapping_add(1);
        self.selection = None;
        self.endpoint = None;
        self.phase = StandardPhase::Idle;
    }
    pub fn begin(
        &mut self,
        generation: u64,
        selection: StandardSelection,
        request: UninstallProviderRequest,
    ) -> Option<StandardJob> {
        if self.generation != generation
            || self.selection != Some(selection)
            || self.busy()
            || !matches!(self.phase, StandardPhase::Consent)
            || request.target() != selection.target
        {
            return None;
        }
        let endpoint = self.endpoint.clone()?;
        self.generation = self.generation.wrapping_add(1);
        let stamp = StandardStamp {
            selection,
            generation: self.generation,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some((stamp, cancel.clone()));
        self.phase = StandardPhase::Working;
        Some(StandardJob {
            stamp,
            request,
            endpoint,
            cancel,
        })
    }
    pub fn cancel(&mut self, generation: u64) -> bool {
        if generation != self.generation || !matches!(self.phase, StandardPhase::Working) {
            return false;
        }
        let Some((_, cancel)) = &self.pending else {
            return false;
        };
        cancel.store(true, Ordering::Release);
        self.generation = self.generation.wrapping_add(1);
        self.phase = StandardPhase::Error(ProviderFailure::Cancelled);
        true
    }
    pub fn accept(
        &mut self,
        completion: StandardCompletion,
        current: Option<StandardSelection>,
    ) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|(stamp, _)| *stamp != completion.stamp)
        {
            return false;
        }
        let (_, cancel) = self.pending.take().expect("checked standard proof");
        if cancel.load(Ordering::Acquire)
            || completion.stamp.generation != self.generation
            || self.selection != Some(completion.stamp.selection)
            || self.selection != current
            || !matches!(self.phase, StandardPhase::Working)
        {
            return false;
        }
        self.phase = match completion.result {
            Ok(report)
                if self.endpoint.as_ref().is_some_and(|endpoint| {
                    report_consistent(&report, completion.stamp.selection, endpoint)
                }) =>
            {
                StandardPhase::Result(report)
            }
            Ok(_) => StandardPhase::Error(ProviderFailure::Stale),
            Err(error) => StandardPhase::Error(error),
        };
        true
    }
    pub fn binding_lost(&self) -> bool {
        match &self.phase {
            StandardPhase::Error(ProviderFailure::Owner | ProviderFailure::Stale) => true,
            StandardPhase::Result(report) => matches!(
                report.review.status,
                StandardPreparationStatus::OwnerChanged | StandardPreparationStatus::Changed
            ),
            _ => false,
        }
    }
}
impl Drop for StandardView {
    fn drop(&mut self) {
        self.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        ApplicationId, EvidenceScanId, PlanId, PlanRevision, StandardImageObservation,
        StandardProviderReview, TimestampMs, UninstallProviderKind,
    };
    use rustyclear_storage::PlanVersion;

    #[test]
    fn proof_ack_requires_exact_prior_image_and_cancel_drops_late_result() {
        let selection = StandardSelection {
            sequence: 3,
            provider_generation: 8,
            target: UninstallPreflightTarget {
                application_id: ApplicationId::new(),
                version: PlanVersion {
                    id: PlanId::new(),
                    revision: PlanRevision::new(1).unwrap(),
                },
                kind: UninstallProviderKind::ArpStandard,
                graph_id: Some(EvidenceScanId::new()),
            },
            object: ObjectId::new(),
        };
        let endpoint = r"C:\Fixture\uninstall.exe";
        let now = TimestampMs::new(1).unwrap();
        let mut report = StandardUninstallReviewReport {
            target: selection.target,
            expected_object: selection.object,
            review: StandardProviderReview {
                status: StandardPreparationStatus::VerifiedImage,
                image: Some(StandardImageObservation {
                    matched_object: selection.object,
                    endpoint: endpoint.into(),
                    signer: "Fixture signer".into(),
                    started_at: now,
                    finished_at: now,
                }),
            },
            launch_qualified: false,
        };
        assert!(report_consistent(&report, selection, endpoint));
        assert!(!report_consistent(
            &report,
            selection,
            r"C:\Other\uninstall.exe"
        ));
        report.launch_qualified = true;
        assert!(!report_consistent(&report, selection, endpoint));
        report.launch_qualified = false;
        report.expected_object = ObjectId::new();
        assert!(!report_consistent(&report, selection, endpoint));
        report.expected_object = selection.object;
        let mut view = StandardView::default();
        assert!(view.open(selection, endpoint.into()));
        let stamp = StandardStamp {
            selection,
            generation: view.generation(),
        };
        view.pending = Some((stamp, Arc::new(AtomicBool::new(false))));
        view.phase = StandardPhase::Working;
        assert!(view.cancel(stamp.generation));
        assert!(!view.accept(
            StandardCompletion {
                stamp,
                result: Ok(report)
            },
            Some(selection)
        ));
        assert!(!view.busy());
        assert!(matches!(
            view.phase,
            StandardPhase::Error(ProviderFailure::Cancelled)
        ));
    }
}
