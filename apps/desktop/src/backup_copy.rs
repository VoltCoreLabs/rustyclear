//! Explicit metadata-only proof of a single prior selected file. Production
//! cannot turn this review into a copy, intent, or source modification.
use rustyclear_domain::{
    ApplicationId, CandidateId, EvidenceScanId, MAX_QUARANTINE_COPY_BYTES, ObjectId,
    QuarantineCopyReviewStatus, WindowsText, quarantine_copy_path_safe,
};
use rustyclear_storage::{
    PlanVersion, QuarantineCopyRequest, QuarantineCopyReviewReport, StorageError, Store,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BackupSelection {
    pub evidence_generation: u64,
    pub review_sequence: u64,
    pub application_id: ApplicationId,
    pub version: PlanVersion,
    pub graph_id: EvidenceScanId,
    pub candidate_id: CandidateId,
    pub object_id: ObjectId,
    pub bytes: u64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BackupStamp {
    selection: BackupSelection,
    generation: u64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackupFailure {
    Stale,
    Owner,
    Cancelled,
    Ineligible,
    Limit,
    Unavailable,
}
impl BackupFailure {
    fn from_storage(error: StorageError) -> Self {
        match error {
            StorageError::QuarantineCopyStale => Self::Stale,
            StorageError::QuarantineCopyOwnerUnavailable => Self::Owner,
            StorageError::QuarantineCopyCancelled => Self::Cancelled,
            StorageError::QuarantineCopyIneligible => Self::Ineligible,
            StorageError::Limit(_) => Self::Limit,
            _ => Self::Unavailable,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Stale => "Выбранное наблюдение или проверка изменились.",
            Self::Owner => "Текущий владелец не подтверждён.",
            Self::Cancelled => "Отмена запрошена; результат проверки не принят.",
            Self::Ineligible => "Выбранный объект или его прежняя область не допущены к проверке.",
            Self::Limit => "Достигнут предел проверки или резервирования.",
            Self::Unavailable => "Предварительная проверка метаданных недоступна.",
        }
    }
}
pub(crate) fn safe_source_label(value: &str) -> bool {
    WindowsText::new(value.encode_utf16().collect())
        .is_ok_and(|text| quarantine_copy_path_safe(&text))
}
fn request_matches(
    request: &QuarantineCopyRequest,
    selection: BackupSelection,
    label: &str,
) -> bool {
    selection.bytes <= MAX_QUARANTINE_COPY_BYTES
        && request.review.application_id == selection.application_id
        && request.version == selection.version
        && request.graph_id == selection.graph_id
        && request.object_id == selection.object_id
        && request.expected_source == label
        && request.expected_bytes == selection.bytes
        && safe_source_label(label)
}
fn report_matches(
    report: &QuarantineCopyReviewReport,
    selection: BackupSelection,
    label: &str,
) -> bool {
    report.target.application_id == selection.application_id
        && report.target.review_plan_id == selection.version.id
        && report.target.review_revision == selection.version.revision
        && report.target.graph_id == selection.graph_id
        && report.target.object_id == selection.object_id
        && report.source_label == label
        && report.expected_bytes == selection.bytes
        && report.settings.revision != 0
        && !report.launch_qualified
        && report.review.validate().is_ok()
        && (report.review.status != QuarantineCopyReviewStatus::QualifiedMetadata
            || report
                .reserved_bytes
                .checked_add(selection.bytes)
                .is_some_and(|total| total <= report.settings.quota.bytes()))
}
pub(crate) struct BackupJob {
    pub stamp: BackupStamp,
    request: QuarantineCopyRequest,
    label: String,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct BackupCompletion {
    stamp: BackupStamp,
    result: Result<QuarantineCopyReviewReport, BackupFailure>,
}
impl BackupCompletion {
    pub fn failed(stamp: BackupStamp) -> Self {
        Self {
            stamp,
            result: Err(BackupFailure::Unavailable),
        }
    }
}
impl BackupJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> BackupCompletion {
        let result = opened
            .map_err(|_| BackupFailure::Unavailable)
            .and_then(|store| {
                if self.cancel.load(Ordering::Acquire) {
                    return Err(BackupFailure::Cancelled);
                }
                if !request_matches(&self.request, self.stamp.selection, &self.label) {
                    return Err(BackupFailure::Stale);
                }
                let report =
                    rustyclear_engine::review_quarantine_copy(store, &self.request, &self.cancel)
                        .map_err(BackupFailure::from_storage)?;
                if !report_matches(&report, self.stamp.selection, &self.label) {
                    return Err(BackupFailure::Stale);
                }
                if report.review.status == QuarantineCopyReviewStatus::OwnerChanged {
                    return Err(BackupFailure::Owner);
                }
                if self.cancel.load(Ordering::Acquire)
                    || report.review.status == QuarantineCopyReviewStatus::Cancelled
                {
                    return Err(BackupFailure::Cancelled);
                }
                Ok(report)
            });
        BackupCompletion {
            stamp: self.stamp,
            result,
        }
    }
}
#[derive(Default)]
pub(crate) enum BackupPhase {
    #[default]
    Idle,
    Consent,
    Checking,
    Result(Box<QuarantineCopyReviewReport>),
    Error(BackupFailure),
}
#[derive(Default)]
pub(crate) struct BackupView {
    generation: u64,
    pub selection: Option<BackupSelection>,
    pub label: Option<String>,
    pub phase: BackupPhase,
    pending: Option<(BackupStamp, Arc<AtomicBool>)>,
}
impl BackupView {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn visible(&self) -> bool {
        !matches!(self.phase, BackupPhase::Idle)
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn cancelling(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|(_, cancel)| cancel.load(Ordering::Acquire))
    }
    pub fn open(&mut self, selection: BackupSelection, label: String) -> bool {
        if self.visible()
            || self.busy()
            || !safe_source_label(&label)
            || selection.bytes > MAX_QUARANTINE_COPY_BYTES
        {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        self.selection = Some(selection);
        self.label = Some(label);
        self.phase = BackupPhase::Consent;
        true
    }
    pub fn close(&mut self) {
        if let Some((_, cancel)) = &self.pending {
            cancel.store(true, Ordering::Release);
        }
        self.generation = self.generation.wrapping_add(1);
        self.selection = None;
        self.label = None;
        self.phase = BackupPhase::Idle;
    }
    pub fn begin(
        &mut self,
        generation: u64,
        selection: BackupSelection,
        request: QuarantineCopyRequest,
    ) -> Option<BackupJob> {
        if self.generation != generation
            || self.selection != Some(selection)
            || self.busy()
            || !matches!(self.phase, BackupPhase::Consent)
        {
            return None;
        }
        let label = self.label.clone()?;
        if !request_matches(&request, selection, &label) {
            return None;
        }
        self.generation = self.generation.wrapping_add(1);
        let stamp = BackupStamp {
            selection,
            generation: self.generation,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some((stamp, cancel.clone()));
        self.phase = BackupPhase::Checking;
        Some(BackupJob {
            stamp,
            request,
            label,
            cancel,
        })
    }
    pub fn cancel(&mut self, generation: u64) -> bool {
        if generation != self.generation || !matches!(self.phase, BackupPhase::Checking) {
            return false;
        }
        let Some((_, cancel)) = &self.pending else {
            return false;
        };
        cancel.store(true, Ordering::Release);
        self.generation = self.generation.wrapping_add(1);
        self.phase = BackupPhase::Error(BackupFailure::Cancelled);
        true
    }
    pub fn accept(
        &mut self,
        completion: BackupCompletion,
        current: Option<BackupSelection>,
    ) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|(stamp, _)| *stamp != completion.stamp)
        {
            return false;
        }
        let (_, cancel) = self.pending.take().expect("checked review request");
        if self.selection != Some(completion.stamp.selection)
            || current != self.selection
            || self.generation != completion.stamp.generation
            || cancel.load(Ordering::Acquire)
            || !matches!(self.phase, BackupPhase::Checking)
        {
            return false;
        }
        self.phase = match completion.result {
            Ok(report)
                if self.label.as_ref().is_some_and(|label| {
                    report_matches(&report, completion.stamp.selection, label)
                }) =>
            {
                BackupPhase::Result(Box::new(report))
            }
            Ok(_) => BackupPhase::Error(BackupFailure::Stale),
            Err(error) => BackupPhase::Error(error),
        };
        true
    }
    pub fn binding_lost(&self) -> bool {
        matches!(
            self.phase,
            BackupPhase::Error(BackupFailure::Stale | BackupFailure::Owner)
        ) || matches!(&self.phase, BackupPhase::Result(report) if matches!(report.review.status, QuarantineCopyReviewStatus::Changed | QuarantineCopyReviewStatus::OwnerChanged))
    }
}
impl Drop for BackupView {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{PlanId, PlanRevision};
    #[test]
    fn exact_consent_and_cancelled_review_never_publish_an_old_completion() {
        let selection = BackupSelection {
            evidence_generation: 2,
            review_sequence: 4,
            application_id: ApplicationId::new(),
            version: PlanVersion {
                id: PlanId::new(),
                revision: PlanRevision::new(1).unwrap(),
            },
            graph_id: EvidenceScanId::new(),
            candidate_id: CandidateId::new(),
            object_id: ObjectId::new(),
            bytes: 42,
        };
        let mut view = BackupView::default();
        assert!(!view.open(selection, r"C:\Synthetic\App\NUL.txt".into()));
        assert!(!view.open(selection, r"C:\Synthetic\App\a%z".into()));
        assert!(view.open(selection, r"C:\Synthetic\App\sample.bin".into()));
        assert!(!view.open(selection, r"C:\Synthetic\App\other.bin".into()));
        let stamp = BackupStamp {
            selection,
            generation: view.generation,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        view.pending = Some((stamp, cancel.clone()));
        view.phase = BackupPhase::Checking;
        assert!(view.cancel(stamp.generation));
        assert!(cancel.load(Ordering::Acquire));
        assert!(!view.accept(BackupCompletion::failed(stamp), Some(selection)));
        assert!(!view.busy() && matches!(view.phase, BackupPhase::Error(BackupFailure::Cancelled)));
        view.close();
        assert!(view.selection.is_none() && view.label.is_none() && !view.visible());
    }
}
