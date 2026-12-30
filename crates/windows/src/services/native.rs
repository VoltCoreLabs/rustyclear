//! Bounded local read-only service worker. Never an SCM action or proof of
//! ownership, complete machine visibility, or current running image.
mod catalogue;
mod config;
use rustyclear_domain::{
    EvidenceServiceState, ServiceCatalogueNative, ServiceCatalogueRow, ServiceCatalogueStatus as C,
    ServiceConfigNative, ServiceConfigStatus as S, ServiceKind, TimestampMs, UserSid,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows::{
    Win32::System::Services::{
        CloseServiceHandle, ENUM_SERVICE_TYPE, SC_HANDLE, SERVICE_CONTINUE_PENDING,
        SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS,
    },
    core::PWSTR,
};

const MAX_WORK: Duration = Duration::from_secs(20);
const FINAL_RESERVE: Duration = Duration::from_secs(2);
const QA_PROFILE: &str = "RUSTYCLEAR_QA_PROFILE";

fn now() -> Option<TimestampMs> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis();
    TimestampMs::new(i64::try_from(millis).ok()?).ok()
}
fn finish(start: Option<TimestampMs>) -> Option<TimestampMs> {
    start.and_then(|start| now().filter(|end| *end >= start))
}
fn owner() -> Option<UserSid> {
    crate::uninstall::current_uninstall_owner()
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    Cancelled,
    Limit,
    Stale,
}
impl Stop {
    fn catalogue(self) -> C {
        match self {
            Self::Cancelled => C::Cancelled,
            Self::Limit | Self::Stale => C::Limit,
        }
    }
    fn config(self) -> S {
        match self {
            Self::Cancelled => S::Cancelled,
            Self::Limit => S::Limit,
            Self::Stale => S::Stale,
        }
    }
}
struct Budget<'a> {
    cancel: &'a AtomicBool,
    end: Instant,
    work_end: Instant,
    external: Option<Instant>,
}
impl<'a> Budget<'a> {
    fn new(cancel: &'a AtomicBool, external: Option<Instant>) -> Result<Self, Stop> {
        let local = Instant::now().checked_add(MAX_WORK).ok_or(Stop::Limit)?;
        let end = external.map_or(local, |ext| local.min(ext));
        let work_end = end.checked_sub(FINAL_RESERVE).ok_or(Stop::Limit)?;
        let budget = Self {
            cancel,
            end,
            work_end,
            external,
        };
        budget.final_check()?;
        Ok(budget)
    }
    fn final_check(&self) -> Result<(), Stop> {
        if self.cancel.load(Ordering::Acquire) {
            Err(Stop::Cancelled)
        } else if self.external.is_some_and(|ext| Instant::now() >= ext) {
            Err(Stop::Stale)
        } else if Instant::now() >= self.end {
            Err(Stop::Limit)
        } else {
            Ok(())
        }
    }
    fn work_check(&self) -> Result<(), Stop> {
        self.final_check()?;
        if Instant::now() >= self.work_end {
            Err(Stop::Limit)
        } else {
            Ok(())
        }
    }
}
struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: exactly one actual owned SCM/service handle, no mutation.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}
fn kind(native: ENUM_SERVICE_TYPE) -> Option<ServiceKind> {
    match native {
        SERVICE_WIN32_OWN_PROCESS => Some(ServiceKind::OwnProcess),
        SERVICE_WIN32_SHARE_PROCESS => Some(ServiceKind::SharedProcess),
        // Reject combined interactive, per-user/instance/driver or unknown flags.
        _ => None,
    }
}
fn state(native: SERVICE_STATUS_CURRENT_STATE) -> Option<EvidenceServiceState> {
    use EvidenceServiceState as E;
    Some(match native {
        SERVICE_STOPPED => E::Stopped,
        SERVICE_RUNNING => E::Running,
        SERVICE_START_PENDING => E::StartPending,
        SERVICE_STOP_PENDING => E::StopPending,
        SERVICE_CONTINUE_PENDING => E::ContinuePending,
        SERVICE_PAUSE_PENDING => E::PausePending,
        SERVICE_PAUSED => E::Paused,
        _ => return None,
    })
}
/// Derive offsets into this initialized owned UTF-16 allocation only,
/// excluding the entire returned header array. Never follow native pointers.
fn tail(base: &[u16], header_bytes: usize, pointer: PWSTR) -> Option<Option<&[u16]>> {
    if pointer.is_null() {
        return Some(None);
    }
    let offset = pointer.0.addr().checked_sub(base.as_ptr().addr())?;
    if offset < header_bytes || !offset.is_multiple_of(2) {
        return None;
    }
    Some(Some(
        base.get(offset / 2..).filter(|tail| !tail.is_empty())?,
    ))
}
fn string(
    base: &[u16],
    header_bytes: usize,
    pointer: PWSTR,
    max_units: usize,
) -> Option<Option<Vec<u16>>> {
    let Some(tail) = tail(base, header_bytes, pointer)? else {
        return Some(None);
    };
    let end = tail
        .iter()
        .take(max_units.saturating_add(1))
        .position(|&u| u == 0)?;
    let units = &tail[..end];
    char::decode_utf16(units.iter().copied())
        .all(|u| u.is_ok())
        .then(|| Some(units.to_vec()))
}
pub(super) fn catalogue(cancel: &AtomicBool) -> ServiceCatalogueNative {
    catalogue::inspect(cancel)
}
pub(super) fn selected(
    expected: &UserSid,
    row: &ServiceCatalogueRow,
    deadline: Instant,
    cancel: &AtomicBool,
) -> ServiceConfigNative {
    config::inspect(expected, row, deadline, cancel)
}
