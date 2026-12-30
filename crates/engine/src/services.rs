//! Explicit local machine service catalogue and selected configuration. The
//! private current-owner session is a read boundary only, not service ownership,
//! persistence or a capability to execute a service operation.
use rustyclear_domain::{
    ServiceCatalogueNative, ServiceCatalogueReport, ServiceCatalogueStatus as CatalogueStatus,
    ServiceConfigNative, ServiceConfigReport, ServiceConfigStatus as ConfigStatus, UserSid,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const CATALOGUE_WINDOW: Duration = Duration::from_secs(5 * 60);

/// Only a validated actual native observation can produce this session.
/// No raw SID/API selector, wire format, DB ID or action authority exposed.
pub struct ServiceCatalogueSession {
    owner: UserSid,
    report: Arc<ServiceCatalogueReport>,
    deadline: Instant,
}
impl ServiceCatalogueSession {
    pub fn report(&self) -> &ServiceCatalogueReport {
        &self.report
    }

    /// The local five-minute monotonic selection window only. This is not a
    /// token query, a freshness assertion about SCM or continuous monitoring.
    pub fn is_current(&self) -> bool {
        Instant::now() < self.deadline
    }
}
pub struct ServiceCatalogueAttempt {
    pub report: Arc<ServiceCatalogueReport>,
    pub session: Option<Arc<ServiceCatalogueSession>>,
}

fn rejected_catalogue(status: CatalogueStatus) -> ServiceCatalogueAttempt {
    ServiceCatalogueAttempt {
        report: Arc::new(ServiceCatalogueReport::unobserved(status)),
        session: None,
    }
}
fn actual_owner() -> Option<UserSid> {
    rustyclear_windows::uninstall::current_uninstall_owner()
}

/// Validate the native-safe rows and status, reprove the actual current user
/// before retaining any usable catalogue, and keep the original monotonic
/// window (not reset by clicks in the foreground).
fn accept_catalogue(
    mut native: ServiceCatalogueNative,
    owner: Option<UserSid>,
    deadline: Instant,
    cancel: &AtomicBool,
) -> ServiceCatalogueAttempt {
    if native.validate().is_err() {
        return rejected_catalogue(CatalogueStatus::InvalidMetadata);
    }
    if native.report.status.usable() {
        let rejected = if cancel.load(Ordering::Acquire) {
            Some(CatalogueStatus::Cancelled)
        } else if Instant::now() >= deadline {
            Some(CatalogueStatus::Limit)
        } else if native.owner != owner {
            Some(CatalogueStatus::OwnerChanged)
        } else {
            None
        };
        if let Some(status) = rejected {
            if native.report.discard(status).is_err() {
                return rejected_catalogue(CatalogueStatus::InvalidMetadata);
            }
            native.owner = None;
        }
    }
    let report = Arc::new(native.report);
    let session = if report.status.usable() {
        native.owner.map(|owner| {
            Arc::new(ServiceCatalogueSession {
                owner,
                report: report.clone(),
                deadline,
            })
        })
    } else {
        None
    };
    ServiceCatalogueAttempt { report, session }
}

/// No database or live startup query. This function is called only from the
/// explicitly consented catalogue worker. Native returns no PID, account,
/// command, path or user-specific service-instance identity.
pub fn inspect_service_catalogue(cancel: &AtomicBool) -> ServiceCatalogueAttempt {
    if cancel.load(Ordering::Acquire) {
        return rejected_catalogue(CatalogueStatus::Cancelled);
    }
    let Some(deadline) = Instant::now().checked_add(CATALOGUE_WINDOW) else {
        return rejected_catalogue(CatalogueStatus::Limit);
    };
    let native = rustyclear_windows::services::inspect_service_catalogue(cancel);
    let owner = if native.report.status.usable()
        && !cancel.load(Ordering::Acquire)
        && Instant::now() < deadline
    {
        actual_owner()
    } else {
        None
    };
    accept_catalogue(native, owner, deadline, cancel)
}

fn accept_config(
    session: &ServiceCatalogueSession,
    index: u32,
    expected_key: &str,
    native: ServiceConfigNative,
    final_owner: Option<UserSid>,
    cancel: &AtomicBool,
) -> ServiceConfigReport {
    let Some(row) = session
        .report
        .rows
        .get(index as usize)
        .filter(|row| row.key == expected_key)
    else {
        return ServiceConfigReport::unobserved(None, ConfigStatus::Stale);
    };
    let key = Some(row.key.clone());
    if native.validate_for(&session.owner, row).is_err() {
        return ServiceConfigReport::unobserved(key, ConfigStatus::InvalidMetadata);
    }
    let mut report = native.report;
    // The sample never survives changed/unavailable ordinary owner even
    // when the OS provider failed earlier. A cancellation discards details
    // but does not invent an actual native error or remove a service.
    if cancel.load(Ordering::Acquire) {
        report.discard(ConfigStatus::Cancelled);
    } else if !session.is_current() {
        report.discard(ConfigStatus::Stale);
    } else if final_owner.as_ref() != Some(&session.owner) {
        report.discard(ConfigStatus::OwnerChanged);
    }
    report
}

/// One independently consented previously returned exact key. The key
/// string passed by the foreground is an equality check, not a selector;
/// the actual retained row is the only name sent to the native provider.
pub fn inspect_service_config(
    session: &ServiceCatalogueSession,
    selected_index: u32,
    expected_key: &str,
    cancel: &AtomicBool,
) -> ServiceConfigReport {
    let Some(row) = session
        .report
        .rows
        .get(selected_index as usize)
        .filter(|row| row.key == expected_key)
    else {
        return ServiceConfigReport::unobserved(None, ConfigStatus::Stale);
    };
    let key = Some(row.key.clone());
    if cancel.load(Ordering::Acquire) {
        return ServiceConfigReport::unobserved(key, ConfigStatus::Cancelled);
    }
    if !session.is_current() {
        return ServiceConfigReport::unobserved(key, ConfigStatus::Stale);
    }
    if actual_owner().as_ref() != Some(&session.owner) {
        return ServiceConfigReport::unobserved(key, ConfigStatus::OwnerChanged);
    }
    let native = rustyclear_windows::services::inspect_selected_service(
        &session.owner,
        row,
        session.deadline,
        cancel,
    );
    let final_owner = if cancel.load(Ordering::Acquire) || !session.is_current() {
        None
    } else {
        actual_owner()
    };
    accept_config(
        session,
        selected_index,
        expected_key,
        native,
        final_owner,
        cancel,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        EvidenceServiceState, ServiceCatalogueCoverage, ServiceCatalogueRow,
        ServiceConfigObservation, ServiceKind, TimestampMs,
    };
    #[test]
    fn actual_catalogue_session_rejects_stale_selection_owner_and_late_sample() {
        let owner = UserSid::new("S-1-5-21-99".into()).unwrap();
        let other = UserSid::new("S-1-5-21-100".into()).unwrap();
        let t = TimestampMs::new(1).unwrap();
        let report = ServiceCatalogueReport {
            status: CatalogueStatus::Complete,
            coverage: ServiceCatalogueCoverage {
                enum_calls: 1,
                examined: 1,
                emitted: 1,
                exhausted: true,
                ..Default::default()
            },
            rows: vec![ServiceCatalogueRow {
                key: "Fixture".into(),
                display_name: Some("Synthetic fixture".into()),
                kind: ServiceKind::OwnProcess,
                state: EvidenceServiceState::Running,
            }],
            started_at: Some(t),
            finished_at: Some(t),
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        let cancel = AtomicBool::new(false);
        let attempt = accept_catalogue(
            ServiceCatalogueNative {
                owner: Some(owner.clone()),
                report: report.clone(),
            },
            Some(other.clone()),
            deadline,
            &cancel,
        );
        assert!(attempt.session.is_none());
        assert_eq!(attempt.report.coverage.discarded, 1);
        let mut attempt = accept_catalogue(
            ServiceCatalogueNative {
                owner: Some(owner.clone()),
                report,
            },
            Some(owner.clone()),
            deadline,
            &cancel,
        );
        let session = attempt.session.take().expect("synthetic accepted snapshot");
        let observed = ServiceConfigNative {
            owner: Some(owner.clone()),
            report: ServiceConfigReport {
                key: Some("Fixture".into()),
                status: ConfigStatus::Observed,
                started_at: Some(t),
                finished_at: Some(t),
                status_calls: 2,
                config_calls: 2,
                observation: Some(ServiceConfigObservation {
                    kind: ServiceKind::OwnProcess,
                    state_before: EvidenceServiceState::Running,
                    state_after: EvidenceServiceState::Stopped,
                    startup: None,
                    account: None,
                    dependency_count: 0,
                    binary_leaf: None,
                    arguments_present: None,
                }),
            },
        };
        let actual = accept_config(&session, 0, "Different", observed, Some(owner), &cancel);
        assert_eq!(actual.status, ConfigStatus::Stale);
        assert!(actual.observation.is_none());
        let rejected = inspect_service_config(&session, 0, "Different", &cancel);
        assert_eq!(
            rejected.status,
            ConfigStatus::Stale,
            "wrong key before any native call"
        );
    }
}
