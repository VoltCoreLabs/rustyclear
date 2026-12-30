//! Selected own-package read-only preflight. The ordinary UI has no dispatch
//! command; the backend's future qualified attempt is a separate capability.
use super::{PackagePage, PackageState, PackageStorageJob, Stage, StorageKind};
use rustyclear_domain::{
    PackageDependencyTarget, PackageIdentity, PackageRemovalReviewStatus as PackageRemovalStatus,
    package_removal_saved_eligible,
};
use rustyclear_storage::{PackageRemovalReviewReport, StorageError, Store};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct RemovalRequest {
    pub target: PackageDependencyTarget,
    pub identity: PackageIdentity,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RemovalFailure {
    Owner,
    Stale,
    Cancelled,
    Ineligible,
    Unavailable,
}
impl From<StorageError> for RemovalFailure {
    fn from(value: StorageError) -> Self {
        match value {
            StorageError::PackageOwnerUnavailable => Self::Owner,
            StorageError::PackageStale => Self::Stale,
            StorageError::PackageCancelled => Self::Cancelled,
            StorageError::PackageRemovalIneligible => Self::Ineligible,
            _ => Self::Unavailable,
        }
    }
}
pub(super) struct RemovalResponse {
    request: RemovalRequest,
    result: Result<PackageRemovalReviewReport, RemovalFailure>,
}
impl RemovalRequest {
    fn accepts(&self, report: &PackageRemovalReviewReport) -> bool {
        report.target == self.target
            && report.identity == self.identity
            && !report.launch_qualified
            && report.review.validate().is_ok()
            && (report.review.status != PackageRemovalStatus::StandaloneObserved
                || report
                    .review
                    .samples
                    .iter()
                    .all(|sample| sample.standalone(&self.identity)))
    }
    pub(super) fn run(self, store: &mut Store, cancel: &AtomicBool) -> RemovalResponse {
        let result = if cancel.load(Ordering::Acquire) {
            Err(RemovalFailure::Cancelled)
        } else {
            // The Engine privately binds Store owner/current snapshot, performs
            // only the bounded native observations, and rechecks after them.
            // No deployment call or durable attempt is exposed here.
            rustyclear_engine::review_package_removal(store, self.target, &self.identity, cancel)
                .map_err(RemovalFailure::from)
                .and_then(|report| {
                    if !self.accepts(&report) {
                        return Err(RemovalFailure::Stale);
                    }
                    if report.review.status == PackageRemovalStatus::OwnerChanged {
                        return Err(RemovalFailure::Owner);
                    }
                    if cancel.load(Ordering::Acquire)
                        || report.review.status == PackageRemovalStatus::Cancelled
                    {
                        return Err(RemovalFailure::Cancelled);
                    }
                    Ok(report)
                })
        };
        RemovalResponse {
            request: self,
            result,
        }
    }
}
#[derive(Default)]
pub(crate) struct RemovalView {
    binding: Option<RemovalRequest>,
    pub consent: bool,
    pub report: Option<Box<PackageRemovalReviewReport>>,
    pub error: Option<&'static str>,
}
impl RemovalView {
    pub fn open(&self) -> bool {
        self.binding.is_some()
    }
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
    pub(super) fn cancel(&mut self) {
        self.consent = false;
        self.report = None;
        self.error = Some(
            "Проверка отменена; новый результат не принят. Запрос удаления Windows не выполнялся.",
        );
    }
}
impl PackageState {
    pub fn removal_target(&self) -> Option<PackageDependencyTarget> {
        let PackagePage::Detail(id) = self.page else {
            return None;
        };
        if !self.loaded || self.selected != Some(id) {
            return None;
        }
        let target = self.dependency_target()?;
        let entry = target.entry(self.snapshot.as_ref()?).ok()?;
        (entry.metadata.identity.validate().is_ok()
            && package_removal_saved_eligible(&entry.metadata))
        .then_some(target)
    }
    fn removal_request(&self, target: PackageDependencyTarget) -> Option<RemovalRequest> {
        if self.removal_target() != Some(target) {
            return None;
        }
        Some(RemovalRequest {
            target,
            identity: self.detail(target.selected_id)?.metadata.identity.clone(),
        })
    }
    pub fn removal_open(&mut self, generation: u64, target: PackageDependencyTarget) -> bool {
        if !self.current(generation)
            || self.removal.open()
            || self.family_data.open
            || self.dependencies.consent
            || self.dependencies.invalidated
        {
            return false;
        }
        let Some(binding) = self.removal_request(target) else {
            return false;
        };
        self.removal.clear();
        self.removal.binding = Some(binding);
        self.removal.consent = true;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn removal_start(
        &mut self,
        generation: u64,
        target: PackageDependencyTarget,
    ) -> Option<PackageStorageJob> {
        if !self.current(generation)
            || !self.removal.consent
            || self.family_data.open
            || self.dependencies.consent
            || self.dependencies.invalidated
        {
            return None;
        }
        let request = self.removal_request(target)?;
        if self.removal.binding.as_ref() != Some(&request) {
            return None;
        }
        self.removal.consent = false;
        self.removal.report = None;
        self.removal.error = None;
        let (generation, cancel) = self.issue(Stage::RemovalInspect);
        Some(PackageStorageJob {
            generation,
            kind: StorageKind::Removal(Box::new(request)),
            cancel,
        })
    }
    pub(super) fn removal_failure(&mut self, failure: RemovalFailure) {
        self.removal.report = None;
        self.removal.consent = false;
        if failure == RemovalFailure::Owner {
            self.invalidate_view();
            self.snapshot = None;
            self.loaded = false;
            self.visible.clear();
            self.last_attempt = None;
            self.error = Some("Текущая учётная запись не подтверждена; прежний снимок скрыт.");
            return;
        }
        if matches!(failure, RemovalFailure::Stale | RemovalFailure::Ineligible) {
            self.dependencies.invalidated = true;
            self.current_session = false;
            self.paths.clear();
        }
        self.removal.error = Some(match failure {
            RemovalFailure::Owner => unreachable!(),
            RemovalFailure::Stale => {
                "Выбранная регистрация или её сведения изменились. Обновите регистрации Windows."
            }
            RemovalFailure::Cancelled => "Проверка отменена; новый результат не принят.",
            RemovalFailure::Ineligible => {
                "Допустимость по сохранённой регистрации больше не подтверждена."
            }
            RemovalFailure::Unavailable => "Локальная предварительная проверка недоступна.",
        });
    }
    pub(super) fn accept_removal(&mut self, response: RemovalResponse) {
        // An owner failure is not safe to retain even if the latest snapshot
        // witness differs; all other mismatched responses remain unavailable.
        if matches!(&response.result, Err(RemovalFailure::Owner)) {
            self.removal_failure(RemovalFailure::Owner);
            return;
        }
        if self.removal.binding.as_ref() != Some(&response.request)
            || self.removal_request(response.request.target).as_ref() != Some(&response.request)
        {
            self.removal_failure(RemovalFailure::Stale);
            return;
        }
        match response.result {
            Ok(report) if response.request.accepts(&report) => {
                if report.review.status == PackageRemovalStatus::OwnerChanged {
                    self.removal_failure(RemovalFailure::Owner);
                    return;
                }
                if report.review.status == PackageRemovalStatus::Cancelled {
                    self.removal_failure(RemovalFailure::Cancelled);
                    return;
                }
                if matches!(
                    report.review.status,
                    PackageRemovalStatus::Changed
                        | PackageRemovalStatus::NotRegistered
                        | PackageRemovalStatus::ProtectedOrUnknown
                ) {
                    self.dependencies.invalidated = true;
                    self.current_session = false;
                    self.paths.clear();
                }
                self.removal.report = Some(Box::new(report));
            }
            Ok(_) => self.removal_failure(RemovalFailure::Stale),
            Err(error) => self.removal_failure(error),
        }
    }
}
