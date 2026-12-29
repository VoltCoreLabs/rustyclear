//! One-instance local diagnostic pipe, exact per-logon ACL and actual token scope.
use super::{
    HelperCapabilities, HelperError, OwnedHandle,
    io::{self, Deadline},
    native_error, token,
};
use rustyclear_domain::{
    CapabilityFrame, CapabilityPhase, HELPER_FRAME_BYTES, HELPER_PROTOCOL_VERSION, HandshakeNonce,
};
use std::sync::atomic::AtomicBool;
use windows::{
    Win32::{
        Foundation::{HANDLE, HLOCAL, LocalFree},
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE,
            OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_EFFECTIVE_ONLY, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT,
        },
        System::{
            Pipes::{
                CreateNamedPipeW, GetNamedPipeServerProcessId, PIPE_READMODE_MESSAGE,
                PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PIPE_WAIT, SetNamedPipeHandleState,
            },
            Threading::{GetProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    },
    core::{BOOL, PCWSTR},
};

// FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES |
// FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, explicitly excluding append/create-pipe-
// instance and all generic or ownership-control access.
const CLIENT_IO_RIGHTS: u32 = 0x0010_0183;

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);
impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: ConvertStringSecurityDescriptorToSecurityDescriptorW allocates
        // this descriptor with LocalAlloc; the guard owns it on every exit.
        if !self.0.is_invalid() {
            let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }
}

fn name(nonce: HandshakeNonce) -> Vec<u16> {
    format!(r"\\.\pipe\RustyClear-handshake-{nonce}")
        .encode_utf16()
        .chain([0])
        .collect()
}

fn descriptor_for_logons(
    logon: &rustyclear_domain::UserSid,
    linked: Option<&rustyclear_domain::UserSid>,
) -> Result<SecurityDescriptor, HelperError> {
    // Canonical validated logon SID and literal SYSTEM ACE only. A logon SID
    // scopes DACL access to this logon, before the independent peer token check.
    let mut sddl = format!(
        "D:P(A;;0x{CLIENT_IO_RIGHTS:08x};;;{})(A;;GA;;;SY)",
        logon.as_str()
    );
    if let Some(linked) = linked.filter(|linked| *linked != logon) {
        sddl.push_str(&format!(
            "(A;;0x{CLIENT_IO_RIGHTS:08x};;;{})",
            linked.as_str()
        ));
    }
    let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = SecurityDescriptor(PSECURITY_DESCRIPTOR::default());
    // SAFETY: fixed SDDL with canonical SID, writable initialized descriptor
    // pointer owned by a LocalFree guard; SDDL revision 1.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            1,
            &mut descriptor.0,
            None,
        )
    }
    .map_err(|error| {
        native_error(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            error,
        )
    })?;
    if descriptor.0.is_invalid() {
        return Err(HelperError::MalformedNativeResponse);
    }
    Ok(descriptor)
}

fn create_named(
    name: &[u16],
    logon: &rustyclear_domain::UserSid,
    linked: Option<&rustyclear_domain::UserSid>,
    deadline: &Deadline<'_>,
) -> Result<OwnedHandle, HelperError> {
    deadline.check()?;
    let security = descriptor_for_logons(logon, linked)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.0.0,
        bInheritHandle: BOOL(0),
    };
    // SAFETY: fixed local NUL-terminated pipe name, non-inheritable attributes
    // with an owned protected DACL, one instance, message framing, remote reject.
    // FIRST_PIPE_INSTANCE rejects squatting rather than opening an existing pipe.
    let raw = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            (HELPER_FRAME_BYTES * 2) as u32,
            (HELPER_FRAME_BYTES * 2) as u32,
            5000,
            Some(&attributes),
        )
    };
    if raw.is_invalid() {
        return Err(native_error(
            "CreateNamedPipeW",
            windows::core::Error::from_win32(),
        ));
    }
    OwnedHandle::new(raw)
}

fn open_named(name: &[u16], deadline: &Deadline<'_>) -> Result<OwnedHandle, HelperError> {
    deadline.check()?;
    // SAFETY: exact fixed local pipe name, OPEN_EXISTING, individual I/O rights,
    // noninherit and identification-only client security QoS; no process launch.
    let raw = unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            CLIENT_IO_RIGHTS,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED
                | SECURITY_SQOS_PRESENT
                | SECURITY_IDENTIFICATION
                | SECURITY_EFFECTIVE_ONLY,
            None,
        )
    }
    .map_err(|error| native_error("CreateFileW(capability pipe)", error))?;
    let pipe = OwnedHandle::new(raw)?;
    // SAFETY: live connected client pipe with FILE_WRITE_ATTRIBUTES. Refuse to
    // downgrade framing or broaden access if message-mode setup is unavailable.
    unsafe { SetNamedPipeHandleState(pipe.0, Some(&PIPE_READMODE_MESSAGE), None, None) }
        .map_err(|error| native_error("SetNamedPipeHandleState", error))?;
    Ok(pipe)
}

fn create(
    nonce: HandshakeNonce,
    owner: &token::Identity,
    deadline: &Deadline<'_>,
) -> Result<OwnedHandle, HelperError> {
    create_named(&name(nonce), &owner.logon, None, deadline)
}
fn open(nonce: HandshakeNonce, deadline: &Deadline<'_>) -> Result<OwnedHandle, HelperError> {
    open_named(&name(nonce), deadline)
}
fn elevated_name(nonce: HandshakeNonce) -> Vec<u16> {
    format!(r"\\.\pipe\RustyClear-elevated-capability-{nonce}")
        .encode_utf16()
        .chain([0])
        .collect()
}
/// Only the private medium-side coordinator can precreate this separate pipe.
pub(super) fn create_elevated(
    nonce: HandshakeNonce,
    pair: &token::SplitPair,
    deadline: &Deadline<'_>,
) -> Result<OwnedHandle, HelperError> {
    create_named(
        &elevated_name(nonce),
        pair.own.logon(),
        Some(pair.linked.logon()),
        deadline,
    )
}
pub(super) fn open_elevated(
    nonce: HandshakeNonce,
    deadline: &Deadline<'_>,
) -> Result<OwnedHandle, HelperError> {
    open_named(&elevated_name(nonce), deadline)
}
pub(super) fn server_pid(pipe: HANDLE) -> Result<u32, HelperError> {
    let mut pid = 0u32;
    // SAFETY: actual live connected client pipe, writable initialized PID.
    // This is OS transport metadata, never a request-supplied process ID.
    unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) }
        .map_err(|error| native_error("GetNamedPipeServerProcessId", error))?;
    if pid == 0 {
        return Err(HelperError::ScopeMismatch);
    }
    Ok(pid)
}

struct PeerProcess {
    handle: OwnedHandle,
    pid: u32,
}
impl PeerProcess {
    fn verify(&self, pipe: HANDLE, owner: &token::Identity) -> Result<(), HelperError> {
        // SAFETY: retained process handle acquired from actual OS pipe peer PID.
        let actual = unsafe { GetProcessId(self.handle.0) };
        if actual != self.pid
            || server_pid(pipe)? != self.pid
            || token::primary_for_process(self.handle.0)? != *owner
            || server_pid(pipe)? != self.pid
        {
            return Err(HelperError::ScopeMismatch);
        }
        Ok(())
    }
}

fn authenticate_server(pipe: HANDLE, owner: &token::Identity) -> Result<PeerProcess, HelperError> {
    let pid = server_pid(pipe)?;
    // SAFETY: PID was obtained from this connected pipe by Windows, not supplied
    // by caller; query-only process access, no handle inheritance or mutation.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|error| native_error("OpenProcess(pipe peer)", error))?;
    let peer = PeerProcess {
        handle: OwnedHandle::new(raw)?,
        pid,
    };
    peer.verify(pipe, owner)?;
    Ok(peer)
}

fn serve_opened(
    pipe: OwnedHandle,
    owner: &token::Identity,
    nonce: HandshakeNonce,
    deadline: &Deadline<'_>,
) -> Result<(), HelperError> {
    io::connect(pipe.0, deadline)?;
    let request = io::read(pipe.0, deadline)?;
    request.require(CapabilityPhase::RequestCapabilities, nonce)?;
    if token::message_peer(pipe.0)? != *owner {
        return Err(HelperError::ScopeMismatch);
    }
    io::write(pipe.0, deadline, CapabilityFrame::response(nonce))?;
    // A fixed transport acknowledgement avoids blocking FlushFileBuffers.
    // The public nonce permits prequeued ACKs, so this is not proof of receipt,
    // application identity or durable replay protection. Recheck peer scope.
    let ack = io::read(pipe.0, deadline)?;
    ack.require(CapabilityPhase::Acknowledge, nonce)?;
    if token::message_peer(pipe.0)? != *owner {
        return Err(HelperError::ScopeMismatch);
    }
    deadline.check()
    // Close only our one-shot handle. No DisconnectNamedPipe/reconnect loop.
}

pub(super) fn serve(nonce: HandshakeNonce, cancel: &AtomicBool) -> Result<(), HelperError> {
    let deadline = Deadline::new(cancel);
    deadline.check()?;
    let owner = token::current_identity()?;
    let pipe = create(nonce, &owner, &deadline)?;
    serve_opened(pipe, &owner, nonce, &deadline)
}

pub(super) fn query(
    nonce: HandshakeNonce,
    cancel: &AtomicBool,
) -> Result<HelperCapabilities, HelperError> {
    let deadline = Deadline::new(cancel);
    deadline.check()?;
    let owner = token::current_identity()?;
    let pipe = open(nonce, &deadline)?;
    let peer = authenticate_server(pipe.0, &owner)?;
    io::write(pipe.0, &deadline, CapabilityFrame::request(nonce))?;
    let reply = io::read(pipe.0, &deadline)?;
    reply.require(CapabilityPhase::ReadOnlyCapabilities, nonce)?;
    peer.verify(pipe.0, &owner)?;
    io::write(pipe.0, &deadline, CapabilityFrame::ack(nonce))?;
    Ok(HelperCapabilities {
        protocol_version: HELPER_PROTOCOL_VERSION,
        read_only: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc::sync_channel, thread, time::Duration};

    /// Isolated ordinary-user kernel pipe only. QA explicitly runs this after
    /// code review; no helper process, elevation, filesystem or registry writes.
    #[test]
    #[ignore = "requires explicitly approved ordinary-user named-pipe fixture"]
    fn own_process_capability_pipe_one_shot() {
        let nonce = HandshakeNonce::new();
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        let server = thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            let deadline = Deadline::new(&cancel);
            let owner = token::current_identity()?;
            let pipe = create(nonce, &owner, &deadline)?;
            ready_tx.send(()).map_err(|_| HelperError::Cancelled)?;
            serve_opened(pipe, &owner, nonce, &deadline)
        });
        let result = if ready_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
            query(nonce, &AtomicBool::new(false))
        } else {
            Err(HelperError::Timeout)
        };
        let served = server.join().expect("fixture server");
        assert_eq!(served, Ok(()));
        assert_eq!(
            result,
            Ok(HelperCapabilities {
                protocol_version: 1,
                read_only: true
            })
        );
        // No reusable server instance remains after the single transaction.
        assert!(query(nonce, &AtomicBool::new(false)).is_err());
    }
    fn rejected_fixture(case: u8, expected: rustyclear_domain::CapabilityProtocolError) {
        let nonce = HandshakeNonce::new();
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        let server = thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            let deadline = Deadline::new(&cancel);
            let owner = token::current_identity()?;
            let pipe = create(nonce, &owner, &deadline)?;
            ready_tx.send(()).map_err(|_| HelperError::Cancelled)?;
            serve_opened(pipe, &owner, nonce, &deadline)
        });
        let result = if ready_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
            let cancel = AtomicBool::new(false);
            let deadline = Deadline::new(&cancel);
            let pipe = open(nonce, &deadline).expect("fixture client");
            match case {
                0 => io::write(pipe.0, &deadline, CapabilityFrame::ack(nonce)),
                1 => io::write(
                    pipe.0,
                    &deadline,
                    CapabilityFrame::request(HandshakeNonce::new()),
                ),
                _ => io::write_oversize_fixture(pipe.0, &deadline),
            }
            .expect("fixture request");
            // Bad requests receive no valid capability response.
            io::read(pipe.0, &deadline)
        } else {
            Err(HelperError::Timeout)
        };
        let served = server.join().expect("fixture server");
        assert_eq!(served, Err(HelperError::Protocol(expected)));
        assert!(result.is_err());
    }

    #[test]
    #[ignore = "requires explicitly approved ordinary-user named-pipe fixture"]
    fn own_process_pipe_rejects_malformed_phase_nonce_oversize_and_times_out() {
        use rustyclear_domain::CapabilityProtocolError as ProtocolError;
        rejected_fixture(0, ProtocolError::UnexpectedPhase);
        rejected_fixture(1, ProtocolError::NonceMismatch);
        rejected_fixture(2, ProtocolError::InvalidLength);

        let nonce = HandshakeNonce::new();
        let cancel = AtomicBool::new(false);
        let deadline = Deadline::fixture(&cancel, Duration::from_millis(100));
        let owner = token::current_identity().expect("fixture own token");
        let pipe = create(nonce, &owner, &deadline).expect("fixture server");
        assert_eq!(
            serve_opened(pipe, &owner, nonce, &deadline),
            Err(HelperError::Timeout)
        );
        assert!(query(nonce, &AtomicBool::new(false)).is_err());

        let nonce = HandshakeNonce::new();
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let server_cancel = cancel.clone();
        let (ready_tx, ready_rx) = sync_channel::<()>(1);
        let server = thread::spawn(move || {
            let deadline = Deadline::new(&server_cancel);
            let owner = token::current_identity()?;
            let pipe = create(nonce, &owner, &deadline)?;
            ready_tx.send(()).map_err(|_| HelperError::Cancelled)?;
            serve_opened(pipe, &owner, nonce, &deadline)
        });
        if ready_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
            // No client connects; the server's pending connect can be cancelled.
            thread::sleep(Duration::from_millis(30));
            cancel.store(true, std::sync::atomic::Ordering::Release);
        }
        assert_eq!(
            server.join().expect("fixture server"),
            Err(HelperError::Cancelled)
        );
        assert!(query(nonce, &AtomicBool::new(false)).is_err());
    }
}
