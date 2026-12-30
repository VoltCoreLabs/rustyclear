//! Shared private single-dispatch primitive. Production qualification is
//! separately immutable-gated; the isolated test child uses the same code.
//! No shell, PATH, caller arguments, elevation, inherited handles or PID open.
use super::super::Budget;
use super::{
    blocker, budget_error,
    image::{Image, WorkingDirectory},
};
use crate::helper::StandardIdentity;
use rustyclear_domain::{
    NativeErrorCode, StandardPrelaunchBlocker as B, StandardPreparationStatus as E,
    StandardProcessOutcome as O, StandardUncertainReason as U,
};
use std::{
    os::windows::ffi::OsStrExt,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, GetLastError, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{
            CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetExitCodeProcess,
            PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
        },
    },
    core::{PCWSTR, PWSTR},
};

const MAX_WAIT: Duration = Duration::from_secs(10 * 60);
const POLL: u32 = 250;
const STOP_WAIT: u32 = 2000;
struct Owned(HANDLE);
impl Owned {
    fn new(raw: HANDLE) -> Option<Self> {
        (!raw.is_invalid()).then(|| Self(raw))
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: exactly one actual handle returned by our CreateProcessW.
        let _ = unsafe { CloseHandle(self.0) };
    }
}
pub(super) struct Running(Owned);

fn error(error: windows::core::Error) -> NativeErrorCode {
    NativeErrorCode::HResult(error.code().0)
}
fn last() -> NativeErrorCode {
    // SAFETY: only called immediately after documented native failure.
    NativeErrorCode::Win32(unsafe { GetLastError() }.0)
}
fn uncertain(reason: U, error: Option<NativeErrorCode>) -> O {
    O::Uncertain { reason, error }
}

fn abort_before_resume(process: &Owned, reason: B) -> O {
    // SAFETY: only called before any resume attempt on our exact newly
    // created suspended child, not by PID, not on any running/unconfirmed
    // process. Never called by a destructor or after ResumeThread.
    if let Err(e) = unsafe { TerminateProcess(process.0, 1) } {
        return uncertain(U::SuspendedStopUncertain, Some(error(e)));
    }
    // SAFETY: same retained actual process handle, bounded wait for stop.
    let wait = unsafe { WaitForSingleObject(process.0, STOP_WAIT) };
    if wait == WAIT_OBJECT_0 {
        O::StoppedBeforeResume(reason)
    } else {
        uncertain(U::SuspendedStopUncertain, (wait == WAIT_FAILED).then(last))
    }
}

struct Parameters {
    application: Vec<u16>,
    command: Vec<u16>,
    directory: Vec<u16>,
    environment: Vec<u16>,
}
fn fixed_arguments(image: &Image, cwd: &WorkingDirectory) -> Option<Parameters> {
    let app: Vec<u16> = image.path().as_os_str().encode_wide().collect();
    let dir: Vec<u16> = cwd.path().as_os_str().encode_wide().collect();
    let valid = |path: &[u16]| {
        path.len() > 3
            && path.len() <= 259
            && matches!(path[0],65..=90|97..=122)
            && path[1..3] == [58, 92]
            && !path.iter().any(|&u| matches!(u, 0 | 34))
    };
    if !valid(&app) || !valid(&dir) {
        return None;
    }
    // Only argv0, always quoted, no raw command string and no arguments.
    let mut command = Vec::with_capacity(app.len() + 3);
    command.push(34);
    command.extend_from_slice(&app);
    command.extend([34, 0]);
    let application = app.into_iter().chain([0]).collect();
    let directory = dir.iter().copied().chain([0]).collect();
    // Fixed explicit sorted UTF-16 block, no inherited PATH/COMSPEC/profile/
    // TEMP/etc. This is not a sandbox and the child can query its environment.
    let mut environment = Vec::new();
    for var in ["SystemRoot=", "windir="] {
        environment.extend(var.encode_utf16());
        environment.extend_from_slice(&dir);
        environment.push(0);
    }
    environment.push(0);
    Some(Parameters {
        application,
        command,
        directory,
        environment,
    })
}

/// No side effect before the exact actor's durable permit in production.
/// The supplied callback repeats the already retained selected binding only.
/// No automatic process retries or alternate launcher.
pub(super) fn start(
    image: &mut Image,
    cwd: &WorkingDirectory,
    identity: &StandardIdentity,
    budget: &Budget<'_>,
    reproof: impl FnOnce() -> Result<(), E>,
) -> Result<Running, O> {
    if !budget.active() {
        return Err(O::NotAttempted(blocker(budget_error(budget))));
    }
    if !identity.still_current() {
        return Err(O::NotAttempted(B::UnsafeToken));
    }
    cwd.current(budget)
        .map_err(|e| O::NotAttempted(blocker(e)))?;
    image
        .current(budget)
        .map_err(|e| O::NotAttempted(blocker(e)))?;
    let Parameters {
        application,
        mut command,
        directory,
        environment,
    } = fixed_arguments(image, cwd).ok_or(O::NotAttempted(B::Unavailable))?;
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut created = PROCESS_INFORMATION::default();
    if !budget.active() {
        return Err(O::NotAttempted(blocker(budget_error(budget))));
    }
    // SAFETY: exact already verified absolute selected image, fixed argv0
    // only, writable command/bounded double-NUL env, protected Windows cwd,
    // FALSE handle inheritance and CREATE_SUSPENDED. No shell/elevation.
    let create = unsafe {
        CreateProcessW(
            PCWSTR(application.as_ptr()),
            Some(PWSTR(command.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            Some(environment.as_ptr().cast()),
            PCWSTR(directory.as_ptr()),
            &startup,
            &mut created,
        )
    };
    if let Err(e) = create {
        return Err(O::CreateFailed(error(e)));
    }
    let process = Owned::new(created.hProcess);
    let thread = Owned::new(created.hThread);
    let (Some(process), Some(thread)) = (process, thread) else {
        return Err(uncertain(U::SuspendedStopUncertain, None));
    };
    // Only before this first (and only) resume attempt. Exact process
    // image name corroboration is not atomic proof of mapped FileID/loader.
    let verified = (|| {
        if !budget.active() {
            return Err(budget_error(budget));
        }
        if !identity.matches_owned_child(process.0) {
            return Err(E::UnsafeToken);
        }
        cwd.current(budget)?;
        image.corroborate(process.0, budget)?;
        image.same_bytes(budget)?;
        // The last full digest can be lengthy; repeat the selected registry
        // and physical binding after it, immediately before final resume.
        reproof()?;
        image.corroborate(process.0, budget)?;
        if !budget.active() {
            return Err(budget_error(budget));
        }
        if !identity.matches_owned_child(process.0) {
            return Err(E::UnsafeToken);
        }
        Ok(())
    })();
    if let Err(e) = verified {
        return Err(abort_before_resume(&process, blocker(e)));
    }
    if !budget.active() {
        return Err(abort_before_resume(&process, blocker(budget_error(budget))));
    }
    // SAFETY: our actual newly created primary suspended thread. Exactly
    // one call; expect previous suspension count == 1. Never terminate
    // the child after ANY resume attempt, even if its effect is uncertain.
    let previous = unsafe { ResumeThread(thread.0) };
    if previous != 1 {
        return Err(uncertain(
            U::ResumeUncertain,
            (previous == u32::MAX).then(last),
        ));
    }
    drop(thread);
    Ok(Running(process))
}

impl Running {
    /// Separate observation budget, not the prelaunch seal. Cancellation or
    /// timeout stops observing, never stops execution or children.
    pub(super) fn wait(self, cancel: &AtomicBool) -> O {
        let Some(end) = Instant::now().checked_add(MAX_WAIT) else {
            return uncertain(U::WaitLimit, None);
        };
        loop {
            if cancel.load(Ordering::Acquire) {
                return uncertain(U::WaitCancelled, None);
            }
            let Some(left) = end.checked_duration_since(Instant::now()) else {
                return uncertain(U::WaitLimit, None);
            };
            if left.is_zero() {
                return uncertain(U::WaitLimit, None);
            }
            let millis = left.as_millis().min(u128::from(POLL)).max(1) as u32;
            // SAFETY: retained actual process handle, bounded observation wait.
            let wait = unsafe { WaitForSingleObject(self.0.0, millis) };
            if wait == WAIT_TIMEOUT {
                continue;
            }
            if wait == WAIT_FAILED {
                return uncertain(U::WaitFailed, Some(last()));
            }
            if wait != WAIT_OBJECT_0 {
                return uncertain(U::WaitFailed, None);
            }
            if cancel.load(Ordering::Acquire) {
                return uncertain(U::WaitCancelled, None);
            }
            let mut code = 0;
            // SAFETY: same actual *signalled* process handle, actual exit code
            // even if numeric 259. No inference of uninstall completion.
            return match unsafe { GetExitCodeProcess(self.0.0, &mut code) } {
                Ok(()) => O::Exited { code },
                Err(e) => uncertain(U::ExitUnavailable, Some(error(e))),
            };
        }
    }
}
