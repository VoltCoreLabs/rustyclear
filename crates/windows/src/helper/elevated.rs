//! RCH2 is a separate capability-only exchange: a medium server first owns
//! the fresh local pipe, the fixed high helper connects with identification QoS.
//! No process launcher, object operation, privilege grant or execution protocol.
use super::{
    HelperError as E, OwnedHandle,
    io::{self, Deadline},
    native_error, pipe, protected_install, release_identity,
    token::{self, PairedIdentity, PairedRole, SplitPair},
};
use rustyclear_domain::{
    ElevatedCapabilityFrame as Frame, ElevatedCapabilityPhase as Phase, HandshakeNonce,
};
use std::sync::atomic::AtomicBool;
use windows::Win32::{
    Foundation::HANDLE,
    System::{
        Pipes::GetNamedPipeClientProcessId,
        SystemInformation::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_UNKNOWN},
        Threading::{
            GetProcessId, IsWow64Process2, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

fn x64(process: HANDLE) -> Result<(), E> {
    let mut machine = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut native = IMAGE_FILE_MACHINE_UNKNOWN;
    // SAFETY: retained actual peer/owned child process query handle, initialized outputs.
    unsafe { IsWow64Process2(process, &mut machine, Some(&mut native)) }
        .map_err(|error| native_error("IsWow64Process2(capability peer)", error))?;
    if native != IMAGE_FILE_MACHINE_AMD64 || machine != IMAGE_FILE_MACHINE_UNKNOWN {
        return Err(E::ScopeMismatch);
    }
    Ok(())
}
fn verify_process(process: HANDLE, expected: &PairedIdentity, role: PairedRole) -> Result<u32, E> {
    // SAFETY: live retained query handle, never a request-supplied PID.
    let pid = unsafe { GetProcessId(process) };
    if pid == 0 {
        return Err(E::ScopeMismatch);
    }
    x64(process)?;
    if token::paired_primary_for_process(process, role)? != *expected {
        return Err(E::ScopeMismatch);
    }
    Ok(pid)
}
fn verify_medium_server(pipe: HANDLE, server: HANDLE, expected: &PairedIdentity) -> Result<(), E> {
    let pid = verify_process(server, expected, PairedRole::MediumLimited)?;
    if pipe::server_pid(pipe)? != pid {
        return Err(E::ScopeMismatch);
    }
    Ok(())
}
fn open_actual_medium_server(pipe: HANDLE, expected: &PairedIdentity) -> Result<OwnedHandle, E> {
    let pid = pipe::server_pid(pipe)?;
    // SAFETY: actual current local pipe server PID from Windows, query only.
    let process = OwnedHandle::new(
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .map_err(|error| native_error("OpenProcess(elevated capability server)", error))?,
    )?;
    verify_medium_server(pipe, process.0, expected)?;
    if pipe::server_pid(pipe)? != pid {
        return Err(E::ScopeMismatch);
    }
    Ok(process)
}

/// The exact installed high helper's internal mode. Never elevates or launches
/// any process. A matching ordinary linked primary must already own the pipe.
pub(super) fn serve_high_client(nonce: HandshakeNonce, cancel: &AtomicBool) -> Result<(), E> {
    // No manual entry, unsigned/developer build or alternate launch can open the
    // elevated mode while protected release/cross-logon qualification is absent.
    release_identity::require_high_qualification()?;
    let pair = token::current_pair(PairedRole::HighFull)?;
    // Independently inspect only our fixed protected installed signed image.
    // This is self-location evidence, not proof of the caller's release pin.
    protected_install::verify_current_high_image(cancel)?;
    let deadline = Deadline::new(cancel);
    let pipe = pipe::open_elevated(nonce, &deadline)?;
    let server = open_actual_medium_server(pipe.0, &pair.linked)?;
    io::write_elevated(pipe.0, &deadline, Frame::new(Phase::Hello, nonce))?;
    io::read_elevated(pipe.0, &deadline)?.require(Phase::Request, nonce)?;
    // Reverify actual server process and linked primary before responding.
    verify_medium_server(pipe.0, server.0, &pair.linked)?;
    io::write_elevated(
        pipe.0,
        &deadline,
        Frame::new(Phase::ReadOnlyCapabilities, nonce),
    )?;
    io::read_elevated(pipe.0, &deadline)?.require(Phase::Acknowledge, nonce)?;
    verify_medium_server(pipe.0, server.0, &pair.linked)?;
    deadline.check()
}

/// Real medium-side transport, deliberately not wired to a launcher in this
/// revision: release and cross-logon image/dependency launch qualification are
/// absent. Future activation must retain the exact approved launch's hProcess;
/// no public arbitrary process/PID/pipe endpoint accepts this handle.
#[allow(
    dead_code,
    reason = "protected launch is explicitly blocked pending signed release and VM qualification"
)]
struct PreparedElevatedServer {
    nonce: HandshakeNonce,
    pair: SplitPair,
    pipe: OwnedHandle,
    approved_image: protected_install::ProtectedImage,
}
#[allow(
    dead_code,
    reason = "protected launch is explicitly blocked pending signed release and VM qualification"
)]
impl PreparedElevatedServer {
    fn before_launch(cancel: &AtomicBool) -> Result<Self, E> {
        // No pipe or child can be authorized unless the approved artifact is
        // physically verified and retained, with immutable release gates passed.
        let approved_image = protected_install::prepare_pinned_release(cancel)?;
        let deadline = Deadline::new(cancel);
        deadline.check()?;
        let pair = token::current_pair(PairedRole::MediumLimited)?;
        let nonce = HandshakeNonce::new();
        let pipe = pipe::create_elevated(nonce, &pair, &deadline)?;
        Ok(Self {
            nonce,
            pair,
            pipe,
            approved_image,
        })
    }
    fn peer_pid(&self) -> Result<u32, E> {
        let mut pid = 0u32;
        // SAFETY: actual connected local pipe, writable initialized PID slot.
        unsafe { GetNamedPipeClientProcessId(self.pipe.0, &mut pid) }
            .map_err(|error| native_error("GetNamedPipeClientProcessId", error))?;
        if pid == 0 {
            return Err(E::ScopeMismatch);
        }
        Ok(pid)
    }
    fn verify_launched_message(&self, launched: HANDLE, cancel: &AtomicBool) -> Result<(), E> {
        let expected = &self.pair.linked;
        let pid = verify_process(launched, expected, PairedRole::HighFull)?;
        if self.peer_pid()? != pid
            || token::paired_message_peer(self.pipe.0, PairedRole::HighFull)? != *expected
            || self.peer_pid()? != pid
        {
            return Err(E::ScopeMismatch);
        }
        self.approved_image.verify_launched(launched, cancel)
    }
    fn complete(self, launched: OwnedHandle, cancel: &AtomicBool) -> Result<(), E> {
        // Consent prompt/launch time is distinct from this bounded pipe exchange.
        // No guessed PID or separately opened arbitrary process handle accepted.
        let deadline = Deadline::new(cancel);
        io::connect(self.pipe.0, &deadline)?;
        io::read_elevated(self.pipe.0, &deadline)?.require(Phase::Hello, self.nonce)?;
        self.verify_launched_message(launched.0, cancel)?;
        io::write_elevated(
            self.pipe.0,
            &deadline,
            Frame::new(Phase::Request, self.nonce),
        )?;
        io::read_elevated(self.pipe.0, &deadline)?
            .require(Phase::ReadOnlyCapabilities, self.nonce)?;
        self.verify_launched_message(launched.0, cancel)?;
        // ACK is just transport coordination. The public nonce is not a secret,
        // proof of receipt, release identity, authorization or durable replay protection.
        io::write_elevated(
            self.pipe.0,
            &deadline,
            Frame::new(Phase::Acknowledge, self.nonce),
        )?;
        deadline.check()
    }
}
