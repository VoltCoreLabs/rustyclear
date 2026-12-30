//! Read-only current-own startup catalogue. The owner is held only in
//! the native/engine response, never projected into an application record.
use rustyclear_domain::{
    StartupCatalogueNative, StartupCatalogueReport, StartupCatalogueStatus as Status, UserSid,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
const WORK_LIMIT: Duration = Duration::from_secs(20);

fn accept(
    mut native: StartupCatalogueNative,
    deadline: Instant,
    cancel: &AtomicBool,
    final_owner: impl FnOnce() -> Option<UserSid>,
) -> StartupCatalogueReport {
    if native.validate().is_err() {
        return StartupCatalogueReport::unobserved(Status::InvalidMetadata);
    }
    if native.report.status.usable() {
        let reject = if cancel.load(Ordering::Acquire) {
            Some(Status::Cancelled)
        } else if Instant::now() >= deadline {
            Some(Status::Limit)
        } else {
            let actual_owner = final_owner();
            if cancel.load(Ordering::Acquire) {
                Some(Status::Cancelled)
            } else if Instant::now() >= deadline {
                Some(Status::Limit)
            } else if actual_owner != native.owner {
                Some(Status::OwnerChanged)
            } else {
                None
            }
        };
        if let Some(status) = reject
            && native.report.discard(status).is_err()
        {
            return StartupCatalogueReport::unobserved(Status::InvalidMetadata);
        }
    }
    native.report
}

/// Called only after explicit fixed-scope consent. Native owns all transient
/// raw names and returns only a conservative label projection/metadata.
pub fn inspect_startup_catalogue(cancel: &AtomicBool) -> StartupCatalogueReport {
    if cancel.load(Ordering::Acquire) {
        return StartupCatalogueReport::unobserved(Status::Cancelled);
    }
    let Some(deadline) = Instant::now().checked_add(WORK_LIMIT) else {
        return StartupCatalogueReport::unobserved(Status::Limit);
    };
    let native = rustyclear_windows::startup::inspect_startup_catalogue(cancel);
    accept(native, deadline, cancel, || {
        rustyclear_windows::uninstall::current_uninstall_owner()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{StartupSource, StartupSourceReport, StartupSourceStatus, TimestampMs};

    #[test]
    fn owner_reproof_and_cancel_are_not_empty_startup_catalogues() {
        let owner = UserSid::new("S-1-5-21-99".into()).expect("synthetic owner");
        let at = TimestampMs::new(1).expect("sample time");
        let native = || StartupCatalogueNative {
            owner: Some(owner.clone()),
            report: StartupCatalogueReport {
                status: Status::Observed,
                sources: StartupSource::ALL.map(|source| {
                    StartupSourceReport::unobserved(source, StartupSourceStatus::Absent)
                }),
                rows: vec![],
                started_at: Some(at),
                finished_at: Some(at),
            },
        };
        let deadline = Instant::now() + WORK_LIMIT;
        let cancel = AtomicBool::new(false);
        let actual = accept(native(), deadline, &cancel, || Some(owner.clone()));
        assert_eq!(actual.status, Status::Observed);
        let rejected = accept(native(), deadline, &cancel, || None);
        assert_eq!(rejected.status, Status::OwnerChanged);
        assert!(
            rejected
                .sources
                .iter()
                .all(|s| s.status == StartupSourceStatus::OwnerChanged)
        );
        cancel.store(true, Ordering::Release);
        let cancelled = accept(native(), deadline, &cancel, || {
            panic!("no token query after cancellation")
        });
        assert_eq!(cancelled.status, Status::Cancelled);
        cancel.store(false, Ordering::Release);
        let expired = accept(native(), Instant::now(), &cancel, || {
            panic!("no token query after deadline")
        });
        assert_eq!(expired.status, Status::Limit);
    }
}
