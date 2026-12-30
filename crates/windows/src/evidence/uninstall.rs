//! Selected, sealed, explicit read-only provider method inspection. The
//! result is typed metadata, never authorization, raw commands or execution.
mod arp;
mod command;
mod msi;
mod physical;
pub(crate) mod standard;
use super::limits::observed_now;
use crate::uninstall::current_uninstall_owner;
use rustyclear_domain::{
    UninstallProviderBinding, UninstallProviderKind, UninstallProviderNative,
    UninstallProviderObservation, UninstallProviderStatus as Status, UserSid,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_WORK: Duration = Duration::from_secs(20);
const QA_PROFILE: &str = "RUSTYCLEAR_QA_PROFILE";
struct Budget<'a> {
    cancel: &'a AtomicBool,
    end: Instant,
}
impl<'a> Budget<'a> {
    fn new(cancel: &'a AtomicBool, deadline: Instant) -> Result<Self, Status> {
        let local = Instant::now().checked_add(MAX_WORK).ok_or(Status::Limit)?;
        let budget = Self {
            cancel,
            end: deadline.min(local),
        };
        budget.check()?;
        Ok(budget)
    }
    fn check(&self) -> Result<(), Status> {
        if self.cancel.load(Ordering::Acquire) {
            Err(Status::Cancelled)
        } else if Instant::now() >= self.end {
            Err(Status::Limit)
        } else {
            Ok(())
        }
    }
    fn active(&self) -> bool {
        self.check().is_ok()
    }
    fn failure(&self, fallback: Status) -> Status {
        self.check().err().unwrap_or(fallback)
    }
    fn call<T>(&self, action: impl FnOnce() -> T) -> Result<T, Status> {
        self.check()?;
        let result = action();
        self.check()?;
        Ok(result)
    }
    fn owner(&self, expected: &UserSid, initial: bool) -> Result<UserSid, Status> {
        match self.call(current_uninstall_owner)? {
            Some(actual) if &actual == expected => Ok(actual),
            Some(_) => Err(Status::OwnerChanged),
            None if initial => Err(Status::Unavailable),
            None => Err(Status::OwnerChanged),
        }
    }
}
fn collect(
    binding: &UninstallProviderBinding,
    budget: &Budget<'_>,
    report: &mut UninstallProviderNative,
) -> Result<(), Status> {
    binding.validate().map_err(|_| Status::InvalidMetadata)?;
    report.owner = Some(budget.owner(&binding.owner, true)?);
    let (observation, identity) = match binding.kind {
        UninstallProviderKind::MsiProductState => (
            UninstallProviderObservation::Msi(msi::inspect(binding, budget)?),
            None,
        ),
        UninstallProviderKind::ArpStandard => {
            let (arp, identity) = arp::inspect(binding, budget)?;
            (UninstallProviderObservation::Arp(arp), identity)
        }
    };
    budget.owner(&binding.owner, false)?;
    report.observation = Some(observation);
    report.matched_identity = identity;
    Ok(())
}
pub(crate) fn inspect(
    binding: &UninstallProviderBinding,
    deadline: Instant,
    cancel: &AtomicBool,
) -> UninstallProviderNative {
    let mut report = UninstallProviderNative {
        owner: None,
        started_at: observed_now(),
        finished_at: None,
        status: Status::Unavailable,
        observation: None,
        matched_identity: None,
    };
    let mut status = if cancel.load(Ordering::Acquire) {
        Status::Cancelled
    } else if report.started_at.is_none() || std::env::var_os(QA_PROFILE).is_some() {
        // An isolated QA-profile Store never authorizes querying live provider data.
        Status::Unavailable
    } else {
        match Budget::new(cancel, deadline) {
            Ok(budget) => match collect(binding, &budget, &mut report) {
                Ok(()) => Status::Observed,
                Err(status) => status,
            },
            Err(status) => status,
        }
    };
    if cancel.load(Ordering::Acquire) {
        status = Status::Cancelled;
    }
    if report.started_at.is_some() {
        report.finished_at = observed_now();
    }
    report.status = status;
    if status == Status::Observed && report.validate_for_binding(binding).is_err() {
        report.status = Status::InvalidMetadata;
    }
    if report.status != Status::Observed {
        report.observation = None;
        report.matched_identity = None;
        if report.status == Status::OwnerChanged {
            report.owner = None;
        }
    }
    report
}
