//! Worker-only immediate package-family aggregate. No paths, child names,
//! contents, owner SID or native head flags cross the foreground boundary.
use rustyclear_domain::{
    PackageDataCategoryObservation, PackageDataNative, PackageDataReport, PackageDataScope,
    PackageDataStatus, PackageDataTarget, TimestampMs,
};
use rustyclear_storage::{StorageError, Store};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(crate) struct FamilyDataAttempt {
    pub scope: PackageDataScope,
    pub status: PackageDataStatus,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub categories: Option<[PackageDataCategoryObservation; 4]>,
}
impl From<&PackageDataNative> for FamilyDataAttempt {
    fn from(value: &PackageDataNative) -> Self {
        Self {
            scope: value.scope,
            status: value.status,
            started_at: value.started_at,
            finished_at: value.finished_at,
            categories: if value.status == PackageDataStatus::Observed {
                value.categories
            } else {
                None
            },
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FamilyDataFailure {
    Owner,
    Stale,
    Cancelled,
    Limit,
    Ineligible,
    Unavailable,
}
impl From<StorageError> for FamilyDataFailure {
    fn from(value: StorageError) -> Self {
        match value {
            StorageError::PackageOwnerUnavailable => Self::Owner,
            StorageError::PackageStale => Self::Stale,
            StorageError::PackageCancelled => Self::Cancelled,
            StorageError::Limit(_) => Self::Limit,
            StorageError::PackageDataIneligible => Self::Ineligible,
            _ => Self::Unavailable,
        }
    }
}
pub(super) enum FamilyDataResponse {
    Loaded {
        target: PackageDataTarget,
        result: Result<Option<PackageDataReport>, FamilyDataFailure>,
    },
    Inspected {
        target: PackageDataTarget,
        scope: PackageDataScope,
        attempt: Option<Box<FamilyDataAttempt>>,
        result: Result<Option<PackageDataReport>, FamilyDataFailure>,
    },
}
impl FamilyDataResponse {
    pub(super) fn target(&self) -> PackageDataTarget {
        match self {
            Self::Loaded { target, .. } | Self::Inspected { target, .. } => *target,
        }
    }
}
pub(super) enum FamilyDataRequest {
    Load(PackageDataTarget),
    Inspect {
        target: PackageDataTarget,
        scope: PackageDataScope,
        expected_revision: Option<u32>,
    },
}
impl FamilyDataRequest {
    pub(super) fn run(self, store: &mut Store, cancel: &AtomicBool) -> FamilyDataResponse {
        match self {
            Self::Load(target) => FamilyDataResponse::Loaded {
                target,
                result: if cancel.load(Ordering::Acquire) {
                    Err(FamilyDataFailure::Cancelled)
                } else {
                    store.load_package_family_data(target).map_err(Into::into)
                },
            },
            Self::Inspect {
                target,
                scope,
                expected_revision,
            } => {
                let mut attempt = None;
                let result = (|| {
                    if cancel.load(Ordering::Acquire) {
                        return Err(FamilyDataFailure::Cancelled);
                    }
                    scope.validate().map_err(|_| FamilyDataFailure::Stale)?;
                    let anchor = store
                        .prepare_package_family_data(target, scope, cancel)
                        .map_err(FamilyDataFailure::from)?;
                    if anchor.target() != target
                        || anchor.scope() != scope
                        || anchor.expected_revision() != expected_revision
                    {
                        return Err(FamilyDataFailure::Stale);
                    }
                    if cancel.load(Ordering::Acquire) {
                        return Err(FamilyDataFailure::Cancelled);
                    }
                    // Store prepare has closed its SQLite transaction. Native
                    // work takes place on this same dedicated off-UI actor.
                    let native = rustyclear_windows::appx::inspect_package_family_data(
                        anchor.owner(),
                        anchor.identity(),
                        anchor.scope(),
                        cancel,
                    );
                    let deadline = Instant::now() + Duration::from_secs(300);
                    if native.status == PackageDataStatus::OwnerChanged
                        || (native.status != PackageDataStatus::Cancelled
                            && native.owner.as_ref() != Some(anchor.owner()))
                    {
                        return Err(FamilyDataFailure::Owner);
                    }
                    if cancel.load(Ordering::Acquire)
                        || native.status == PackageDataStatus::Cancelled
                    {
                        return Err(FamilyDataFailure::Cancelled);
                    }
                    if native.scope != scope
                        || (native.status == PackageDataStatus::Observed)
                            != native.categories.is_some()
                    {
                        return Err(FamilyDataFailure::Stale);
                    }
                    attempt = Some(Box::new(FamilyDataAttempt::from(&native)));
                    if native.status != PackageDataStatus::Observed {
                        return Ok(None);
                    }
                    let report = store
                        .commit_package_family_data(&anchor, &native, deadline, cancel)
                        .map_err(FamilyDataFailure::from)?;
                    let revision = expected_revision
                        .unwrap_or(0)
                        .checked_add(1)
                        .ok_or(FamilyDataFailure::Stale)?;
                    if report.source != target
                        || report.scope != scope
                        || report.revision != revision
                        || &report.source_identity != anchor.identity()
                    {
                        return Err(FamilyDataFailure::Stale);
                    }
                    Ok(Some(report))
                })();
                FamilyDataResponse::Inspected {
                    target,
                    scope,
                    attempt,
                    result,
                }
            }
        }
    }
}
#[derive(Default)]
pub(crate) struct FamilyDataView {
    pub open: bool,
    pub loaded: bool,
    pub consent: bool,
    pub invalidated: bool,
    pub scope: PackageDataScope,
    pub report: Option<PackageDataReport>,
    pub attempt: Option<FamilyDataAttempt>,
    pub current_session: bool,
    pub error: Option<&'static str>,
    pub notice: Option<&'static str>,
}
impl FamilyDataView {
    pub(super) fn clear(&mut self) {
        *self = Self::default()
    }
    pub(super) fn cancel(&mut self, writing: bool) {
        self.consent = false;
        self.loaded = false;
        self.current_session = false;
        self.scope = PackageDataScope::default();
        self.notice = Some(if writing {
            "Отмена запрошена; переданное сохранение могло завершиться. Перечитайте локальный отчёт перед новой проверкой."
        } else {
            "Чтение отчёта отменено; новый результат не принят."
        });
    }
    pub(super) fn failed(&mut self, failure: FamilyDataFailure) {
        self.loaded = false;
        self.current_session = false;
        self.consent = false;
        self.scope = PackageDataScope::default();
        if failure == FamilyDataFailure::Ineligible {
            self.invalidated = true;
        }
        self.error = Some(match failure {
            FamilyDataFailure::Owner => "Учётная запись не подтверждена.",
            FamilyDataFailure::Stale => {
                "Снимок, согласованная область или отчёт изменились; перечитайте локальные сведения."
            }
            FamilyDataFailure::Cancelled => {
                "Запрос отменён; перечитайте отчёт перед следующей проверкой."
            }
            FamilyDataFailure::Limit => {
                "Достигнут предел локальных отчётов или проверки; новая запись не подтверждена."
            }
            FamilyDataFailure::Ineligible => {
                "Допустимость регистрации не подтверждена; обновите регистрации Windows."
            }
            FamilyDataFailure::Unavailable => {
                "Локальный отчёт не подтверждён; перечитайте сведения."
            }
        });
    }
}

use super::{PackagePage, PackageState, PackageStorageJob, Stage, StorageKind};
use rustyclear_domain::PackageDataCategory;
impl PackageState {
    pub fn family_data_target(&self) -> Option<PackageDataTarget> {
        let PackagePage::Detail(selected_id) = self.page else {
            return None;
        };
        let snapshot = self.snapshot.as_ref()?;
        let target = PackageDataTarget {
            scan_id: snapshot.summary.id,
            catalogue_revision: snapshot.revision,
            selected_id,
        };
        target
            .entry(snapshot)
            .ok()?
            .metadata
            .family_data_eligible()
            .then_some(target)
    }
    pub fn family_data_open(
        &mut self,
        generation: u64,
        target: PackageDataTarget,
    ) -> Option<PackageStorageJob> {
        if !self.current(generation)
            || self.removal.open()
            || self.family_data.open
            || self.dependencies.consent
            || self.dependencies.invalidated
            || self.family_data_target() != Some(target)
        {
            return None;
        }
        self.family_data.clear();
        self.family_data.open = true;
        self.family_data_load(generation, target)
    }
    pub fn family_data_load(
        &mut self,
        generation: u64,
        target: PackageDataTarget,
    ) -> Option<PackageStorageJob> {
        if !self.current(generation)
            || self.removal.open()
            || !self.family_data.open
            || self.family_data_target() != Some(target)
        {
            return None;
        }
        self.family_data.loaded = false;
        self.family_data.consent = false;
        self.family_data.current_session = false;
        self.family_data.scope = PackageDataScope::default();
        self.family_data.error = None;
        self.family_data.notice = None;
        let (generation, cancel) = self.issue(Stage::FamilyDataLoad);
        Some(PackageStorageJob {
            generation,
            kind: StorageKind::FamilyData(FamilyDataRequest::Load(target)),
            cancel,
        })
    }
    pub fn family_data_review(&mut self, generation: u64, target: PackageDataTarget) -> bool {
        if !self.current(generation)
            || self.removal.open()
            || !self.family_data.open
            || self.family_data_target() != Some(target)
            || !self.family_data.loaded
            || self.family_data.consent
            || self.family_data.invalidated
        {
            return false;
        }
        self.family_data.consent = true;
        self.family_data.scope = PackageDataScope::default();
        self.family_data.error = None;
        self.family_data.notice = None;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn family_data_toggle(
        &mut self,
        generation: u64,
        target: PackageDataTarget,
        category: PackageDataCategory,
    ) -> bool {
        if !self.current(generation)
            || self.removal.open()
            || !self.family_data.open
            || self.family_data_target() != Some(target)
            || !self.family_data.consent
            || self.family_data.invalidated
        {
            return false;
        }
        let field = match category {
            PackageDataCategory::LocalState => &mut self.family_data.scope.local_state,
            PackageDataCategory::LocalCache => &mut self.family_data.scope.local_cache,
            PackageDataCategory::RoamingState => &mut self.family_data.scope.roaming_state,
            PackageDataCategory::TempState => &mut self.family_data.scope.temp_state,
        };
        *field = !*field;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn family_data_start(
        &mut self,
        generation: u64,
        target: PackageDataTarget,
        scope: PackageDataScope,
    ) -> Option<PackageStorageJob> {
        if !self.current(generation)
            || self.removal.open()
            || !self.family_data.open
            || self.family_data_target() != Some(target)
            || !self.family_data.loaded
            || !self.family_data.consent
            || self.family_data.invalidated
            || self.family_data.scope != scope
            || scope.is_empty()
        {
            return None;
        }
        let expected_revision = self
            .family_data
            .report
            .as_ref()
            .map(|report| report.revision);
        self.family_data.consent = false;
        self.family_data.current_session = false;
        self.family_data.attempt = None;
        let (generation, cancel) = self.issue(Stage::FamilyDataInspect);
        Some(PackageStorageJob {
            generation,
            kind: StorageKind::FamilyData(FamilyDataRequest::Inspect {
                target,
                scope,
                expected_revision,
            }),
            cancel,
        })
    }
    pub(super) fn family_data_failure(&mut self, failure: FamilyDataFailure) {
        if failure == FamilyDataFailure::Owner {
            self.invalidate_view();
            self.snapshot = None;
            self.loaded = false;
            self.visible.clear();
            self.last_attempt = None;
            self.error = Some("Текущая учётная запись не подтверждена; прежний снимок скрыт.");
        } else {
            self.family_data.failed(failure)
        }
    }
    pub(super) fn accept_family_data(&mut self, response: FamilyDataResponse) {
        let target = response.target();
        if !self.family_data.open || self.family_data_target() != Some(target) {
            self.family_data_failure(FamilyDataFailure::Stale);
            return;
        }
        match response {
            FamilyDataResponse::Loaded { result, .. } => match result {
                Ok(report) => {
                    if report.as_ref().is_some_and(|report| {
                        self.snapshot.as_ref().is_none_or(|snapshot| {
                            report.validate_for_view(target, snapshot).is_err()
                        })
                    }) {
                        self.family_data_failure(FamilyDataFailure::Stale);
                        return;
                    }
                    self.family_data.report = report;
                    self.family_data.loaded = true;
                    self.family_data.current_session = false;
                }
                Err(failure) => self.family_data_failure(failure),
            },
            FamilyDataResponse::Inspected {
                scope,
                attempt,
                result,
                ..
            } => {
                if self.family_data.scope != scope || scope.is_empty() {
                    self.family_data_failure(FamilyDataFailure::Stale);
                    return;
                }
                let attempt = attempt.map(|value| *value);
                self.family_data.attempt = attempt;
                match result {
                    Ok(Some(report)) => {
                        let previous = self.family_data.report.as_ref().map_or(0, |r| r.revision);
                        if attempt.is_none_or(|attempt| {
                            attempt.status != PackageDataStatus::Observed
                                || attempt.scope != scope
                                || attempt.started_at != Some(report.started_at)
                                || attempt.finished_at != Some(report.finished_at)
                                || attempt.categories != Some(report.categories)
                        }) || report.source != target
                            || report.scope != scope
                            || previous.checked_add(1) != Some(report.revision)
                            || self.snapshot.as_ref().is_none_or(|snapshot| {
                                report.validate_for_view(target, snapshot).is_err()
                            })
                        {
                            self.family_data.attempt = None;
                            self.family_data_failure(FamilyDataFailure::Stale);
                            return;
                        }
                        self.family_data.report = Some(report);
                        self.family_data.loaded = true;
                        self.family_data.current_session = true;
                        self.family_data.notice = Some(
                            "Отчёт выбранных категорий сохранён. Размеры известных непосредственных файлов не равны размеру семейства или освобождаемому месту.",
                        );
                    }
                    Ok(None) => {
                        if attempt.is_none_or(|attempt| {
                            attempt.scope != scope
                                || attempt.status == PackageDataStatus::Observed
                                || attempt.categories.is_some()
                        }) {
                            self.family_data.attempt = None;
                            self.family_data_failure(FamilyDataFailure::Stale);
                            return;
                        }
                        self.family_data.notice = Some(
                            "Новый отчёт не сохранён; предыдущий, если есть, остаётся историческим.",
                        );
                        if attempt.is_some_and(|attempt| {
                            matches!(
                                attempt.status,
                                PackageDataStatus::Changed
                                    | PackageDataStatus::NotRegistered
                                    | PackageDataStatus::ProtectedOrUnknown
                            )
                        }) {
                            self.family_data.invalidated = true;
                            self.current_session = false;
                            self.paths.clear();
                            self.dependencies.current_session = false;
                            self.dependencies.invalidated = true;
                            self.family_data.notice = Some(
                                "Регистрация или допустимость выбранной области изменились. Обновите регистрации Windows; старые сведения не подтверждают текущее состояние.",
                            );
                        }
                    }
                    Err(failure) => self.family_data_failure(failure),
                }
                self.family_data.scope = PackageDataScope::default();
            }
        }
    }
}
