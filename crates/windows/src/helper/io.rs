//! One overlapped named-pipe operation at a time; never free live I/O buffers.
use super::{HelperError, OwnedHandle, native_error};
use rustyclear_domain::{
    CapabilityFrame, CapabilityProtocolError, ElevatedCapabilityFrame, HELPER_FRAME_BYTES,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_INVALID_HANDLE, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_MORE_DATA,
            ERROR_PIPE_CONNECTED, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Storage::FileSystem::{ReadFile, WriteFile},
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Pipes::ConnectNamedPipe,
            Threading::{CreateEventW, WaitForSingleObject},
        },
    },
    core::{HRESULT, PCWSTR},
};

const TIME_BUDGET: Duration = Duration::from_secs(5);

pub(super) struct Deadline<'a> {
    started: Instant,
    budget: Duration,
    cancel: &'a AtomicBool,
}

impl<'a> Deadline<'a> {
    pub(super) fn new(cancel: &'a AtomicBool) -> Self {
        Self {
            started: Instant::now(),
            budget: TIME_BUDGET,
            cancel,
        }
    }

    #[cfg(test)]
    pub(super) fn fixture(cancel: &'a AtomicBool, budget: Duration) -> Self {
        Self {
            started: Instant::now(),
            budget,
            cancel,
        }
    }

    pub(super) fn check(&self) -> Result<(), HelperError> {
        self.wait_slice().map(|_| ())
    }

    fn wait_slice(&self) -> Result<u32, HelperError> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(HelperError::Cancelled);
        }
        let remaining = self
            .budget
            .checked_sub(self.started.elapsed())
            .ok_or(HelperError::Timeout)?;
        if remaining.is_zero() {
            return Err(HelperError::Timeout);
        }
        Ok(remaining.as_millis().clamp(1, 50) as u32)
    }
}

struct Pending {
    pipe: HANDLE,
    overlapped: *mut OVERLAPPED,
    active: bool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        // SAFETY: this operation is the only pending I/O on the still-owned
        // pipe. The OVERLAPPED, its event, and all caller buffers remain live.
        let _ = unsafe { CancelIoEx(self.pipe, Some(self.overlapped.cast_const())) };
        let mut transferred = 0u32;
        // SAFETY: cancellation may be asynchronous. Wait for actual completion
        // before any associated buffer/event/OVERLAPPED can be dropped. This
        // mandatory drain can exceed the logical timeout; never promise otherwise.
        let result = unsafe {
            GetOverlappedResult(
                self.pipe,
                self.overlapped.cast_const(),
                &mut transferred,
                true,
            )
        };
        if let Err(error) = result
            && (error.code() == HRESULT::from_win32(ERROR_IO_INCOMPLETE.0)
                || error.code() == HRESULT::from_win32(ERROR_INVALID_HANDLE.0))
        {
            // Impossible under the handle/operation ownership contract. Do not
            // free memory the OS might still access.
            std::process::abort();
        }
    }
}

fn io_error(operation: &'static str, error: windows::core::Error) -> HelperError {
    if error.code() == HRESULT::from_win32(ERROR_MORE_DATA.0) {
        HelperError::Protocol(CapabilityProtocolError::InvalidLength)
    } else {
        native_error(operation, error)
    }
}

fn run(
    pipe: HANDLE,
    deadline: &Deadline<'_>,
    operation: &'static str,
    connect: bool,
    start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
) -> Result<u32, HelperError> {
    deadline.check()?;
    // SAFETY: unnamed non-inheritable manual-reset event used for this I/O only.
    let event = OwnedHandle::new(
        unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|error| native_error("CreateEventW", error))?,
    )?;
    let mut overlapped = OVERLAPPED {
        hEvent: event.0,
        ..Default::default()
    };
    // Use a raw pointer throughout the asynchronous operation: Windows can
    // write OVERLAPPED while I/O is pending, so do not hold Rust references.
    let pointer = &raw mut overlapped;
    let pending = match start(pointer) {
        Ok(()) if connect => return deadline.check().map(|_| 0),
        Ok(()) => false,
        Err(error) if connect && error.code() == HRESULT::from_win32(ERROR_PIPE_CONNECTED.0) => {
            // Client connected between CreateNamedPipeW and ConnectNamedPipe.
            return deadline.check().map(|_| 0);
        }
        Err(error) if error.code() == HRESULT::from_win32(ERROR_IO_PENDING.0) => true,
        Err(error) => return Err(io_error(operation, error)),
    };
    // This guard is created before any potentially failing waits; caller buffers
    // outlive this function. On every error it cancels/drains a pending I/O.
    let mut guard = Pending {
        pipe,
        overlapped: pointer,
        active: true,
    };
    if pending {
        loop {
            let wait = deadline.wait_slice()?;
            // SAFETY: live event associated only with this pending operation.
            match unsafe { WaitForSingleObject(event.0, wait) } {
                WAIT_OBJECT_0 => break,
                WAIT_TIMEOUT => continue,
                WAIT_FAILED => {
                    return Err(native_error(
                        "WaitForSingleObject",
                        windows::core::Error::from_win32(),
                    ));
                }
                _ => return Err(HelperError::MalformedNativeResponse),
            }
        }
    }
    let mut transferred = 0u32;
    // SAFETY: original pipe and OVERLAPPED, writable result count, event signaled
    // (or start completed synchronously). No second operation can be outstanding.
    unsafe { GetOverlappedResult(pipe, pointer.cast_const(), &mut transferred, false) }
        .map_err(|error| io_error(operation, error))?;
    guard.active = false;
    deadline.check()?;
    Ok(transferred)
}

pub(super) fn connect(pipe: HANDLE, deadline: &Deadline<'_>) -> Result<(), HelperError> {
    run(pipe, deadline, "ConnectNamedPipe", true, |overlapped| {
        // SAFETY: live server handle created overlapped, operation-scoped
        // initialized OVERLAPPED with event is kept until completion.
        unsafe { ConnectNamedPipe(pipe, Some(overlapped)) }
    })
    .map(|_| ())
}

fn read_exact_frame(
    pipe: HANDLE,
    deadline: &Deadline<'_>,
) -> Result<[u8; HELPER_FRAME_BYTES], HelperError> {
    let mut bytes = [0u8; HELPER_FRAME_BYTES];
    let actual = run(
        pipe,
        deadline,
        "ReadFile(capability)",
        false,
        |overlapped| {
            // SAFETY: fixed initialized output buffer remains allocated until run
            // has completed/drained the overlapped read. Message mode rejects excess.
            unsafe { ReadFile(pipe, Some(&mut bytes), None, Some(overlapped)) }
        },
    )?;
    if actual as usize != bytes.len() {
        return Err(CapabilityProtocolError::InvalidLength.into());
    }
    Ok(bytes)
}
pub(super) fn read(pipe: HANDLE, deadline: &Deadline<'_>) -> Result<CapabilityFrame, HelperError> {
    CapabilityFrame::decode(&read_exact_frame(pipe, deadline)?).map_err(Into::into)
}
pub(super) fn read_elevated(
    pipe: HANDLE,
    deadline: &Deadline<'_>,
) -> Result<ElevatedCapabilityFrame, HelperError> {
    ElevatedCapabilityFrame::decode(&read_exact_frame(pipe, deadline)?).map_err(Into::into)
}

fn write_exact_frame(
    pipe: HANDLE,
    deadline: &Deadline<'_>,
    bytes: [u8; HELPER_FRAME_BYTES],
) -> Result<(), HelperError> {
    let actual = run(
        pipe,
        deadline,
        "WriteFile(capability)",
        false,
        |overlapped| {
            // SAFETY: fixed immutable input remains valid until run completed or
            // drained the operation. No arbitrary data or operation is serialized.
            unsafe { WriteFile(pipe, Some(&bytes), None, Some(overlapped)) }
        },
    )?;
    if actual as usize != bytes.len() {
        return Err(CapabilityProtocolError::InvalidLength.into());
    }
    Ok(())
}

pub(super) fn write(
    pipe: HANDLE,
    deadline: &Deadline<'_>,
    frame: CapabilityFrame,
) -> Result<(), HelperError> {
    write_exact_frame(pipe, deadline, frame.encode())
}
pub(super) fn write_elevated(
    pipe: HANDLE,
    deadline: &Deadline<'_>,
    frame: ElevatedCapabilityFrame,
) -> Result<(), HelperError> {
    write_exact_frame(pipe, deadline, frame.encode())
}

#[cfg(test)]
pub(super) fn write_oversize_fixture(
    pipe: HANDLE,
    deadline: &Deadline<'_>,
) -> Result<(), HelperError> {
    let bytes = [0u8; HELPER_FRAME_BYTES + 1];
    let actual = run(pipe, deadline, "WriteFile(fixture)", false, |overlapped| {
        // SAFETY: synthetic fixed-size message remains allocated until operation completes.
        unsafe { WriteFile(pipe, Some(&bytes), None, Some(overlapped)) }
    })?;
    if actual as usize == bytes.len() {
        Ok(())
    } else {
        Err(CapabilityProtocolError::InvalidLength.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_deadline_refuses_io_before_start() {
        let cancelled = AtomicBool::new(true);
        assert_eq!(
            Deadline::new(&cancelled).check(),
            Err(HelperError::Cancelled)
        );
    }
}
