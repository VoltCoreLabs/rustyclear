//! Worker-only dependency inspection: unmatched raw identities never cross
//! the foreground boundary. SQLite prepare ends before package provider calls.
use rustyclear_domain::{
    PackageDependencyNative, PackageDependencyReport, PackageDependencyStatus,
    PackageDependencyTarget, TimestampMs,
};
use rustyclear_storage::{StorageError, Store};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(crate) struct DependencyAttempt {
    pub status: PackageDependencyStatus,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub first_examined: u32,
    pub second_examined: u32,
    pub first_duplicates: u32,
    pub second_duplicates: u32,
}
impl From<&PackageDependencyNative> for DependencyAttempt {
    fn from(value: &PackageDependencyNative) -> Self {
        Self {
            status: value.status,
            started_at: value.started_at,
            finished_at: value.finished_at,
            first_examined: value.first_examined,
            second_examined: value.second_examined,
            first_duplicates: value.first_duplicates,
            second_duplicates: value.second_duplicates,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DependencyFailure {
    Owner,
    Stale,
    Cancelled,
    Limit,
    Unavailable,
}
impl From<StorageError> for DependencyFailure {
    fn from(value: StorageError) -> Self {
        match value {
            StorageError::PackageOwnerUnavailable => Self::Owner,
            StorageError::PackageStale => Self::Stale,
            StorageError::PackageCancelled => Self::Cancelled,
            StorageError::Limit(_) => Self::Limit,
            _ => Self::Unavailable,
        }
    }
}
pub(super) enum DependencyResponse {
    Loaded {
        target: PackageDependencyTarget,
        result: Result<Option<PackageDependencyReport>, DependencyFailure>,
    },
    Inspected {
        target: PackageDependencyTarget,
        attempt: Option<DependencyAttempt>,
        result: Result<Option<PackageDependencyReport>, DependencyFailure>,
    },
}
impl DependencyResponse {
    pub(super) fn target(&self) -> PackageDependencyTarget {
        match self {
            Self::Loaded { target, .. } | Self::Inspected { target, .. } => *target,
        }
    }
}
pub(super) enum DependencyRequest {
    Load(PackageDependencyTarget),
    Inspect {
        target: PackageDependencyTarget,
        expected_revision: Option<u32>,
    },
}
impl DependencyRequest {
    pub(super) fn run(self, store: &mut Store, cancel: &AtomicBool) -> DependencyResponse {
        match self {
            Self::Load(target) => DependencyResponse::Loaded {
                target,
                result: if cancel.load(Ordering::Acquire) {
                    Err(DependencyFailure::Cancelled)
                } else {
                    store.load_package_dependencies(target).map_err(Into::into)
                },
            },
            Self::Inspect {
                target,
                expected_revision,
            } => {
                let mut attempt = None;
                let result = (|| {
                    if cancel.load(Ordering::Acquire) {
                        return Err(DependencyFailure::Cancelled);
                    }
                    let anchor = store
                        .prepare_package_dependencies(target, cancel)
                        .map_err(DependencyFailure::from)?;
                    // Exact rendered report revision as well as catalogue/selected target.
                    // Another writer may have changed the report after the UI read.
                    if anchor.target() != target || anchor.expected_revision() != expected_revision
                    {
                        return Err(DependencyFailure::Stale);
                    }
                    if cancel.load(Ordering::Acquire) {
                        return Err(DependencyFailure::Cancelled);
                    }
                    // No transaction is held here. The native object is never
                    // placed in a completion: only bounded counters and IDs
                    // already matched by Store to the same catalogue.
                    let native = rustyclear_windows::appx::inspect_package_dependencies(
                        anchor.owner(),
                        anchor.identity(),
                        cancel,
                    );
                    let deadline = Instant::now() + Duration::from_secs(300);
                    attempt = Some(DependencyAttempt::from(&native));
                    if native.status == PackageDependencyStatus::OwnerChanged
                        || (native.status != PackageDependencyStatus::Cancelled
                            && native.owner.as_ref() != Some(anchor.owner()))
                    {
                        return Err(DependencyFailure::Owner);
                    }
                    if cancel.load(Ordering::Acquire)
                        || native.status == PackageDependencyStatus::Cancelled
                    {
                        return Err(DependencyFailure::Cancelled);
                    }
                    if native.status != PackageDependencyStatus::Complete {
                        return Ok(None);
                    }
                    let report = store
                        .commit_package_dependencies(&anchor, &native, deadline, cancel)
                        .map_err(DependencyFailure::from)?;
                    let revision = expected_revision
                        .unwrap_or(0)
                        .checked_add(1)
                        .ok_or(DependencyFailure::Stale)?;
                    if report.target != target || report.revision != revision {
                        return Err(DependencyFailure::Stale);
                    }
                    Ok(Some(report))
                })();
                DependencyResponse::Inspected {
                    target,
                    attempt,
                    result,
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct DependencyView {
    pub loaded: bool,
    pub invalidated: bool,
    pub consent: bool,
    pub report: Option<PackageDependencyReport>,
    pub attempt: Option<DependencyAttempt>,
    pub current_session: bool,
    pub error: Option<&'static str>,
    pub notice: Option<&'static str>,
}
impl DependencyView {
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }
    pub(super) fn failed(&mut self, failure: DependencyFailure) {
        self.loaded = false;
        self.current_session = false;
        self.consent = false;
        self.error = Some(match failure {
            DependencyFailure::Owner => "Учётная запись не подтверждена; прежние сведения скрыты.",
            DependencyFailure::Stale => {
                "Снимок или отчёт изменился; перечитайте локальные сведения."
            }
            DependencyFailure::Cancelled => {
                "Запрос отменён; перечитайте сохранённый отчёт перед повторной проверкой."
            }
            DependencyFailure::Limit => {
                "Достигнут предел локальных отчётов или проверки; новая запись не подтверждена."
            }
            DependencyFailure::Unavailable => {
                "Локальный отчёт не подтверждён; перечитайте сведения."
            }
        });
    }
}
