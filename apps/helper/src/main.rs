//! F04 capability-only diagnostic. No elevation, arbitrary arguments, or
//! removal operations; desktop does not launch this binary automatically.
use rustyclear_domain::HandshakeNonce;
use std::{process::ExitCode, sync::atomic::AtomicBool};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(argument) = args.next() else {
        return ExitCode::FAILURE;
    };
    if args.next().is_some() {
        return ExitCode::FAILURE;
    }
    let Some(text) = argument.to_str() else {
        return ExitCode::FAILURE;
    };
    let Ok(nonce) = HandshakeNonce::parse_canonical(text) else {
        return ExitCode::FAILURE;
    };
    // A one-shot local handshake with an internal finite deadline. No UAC,
    // shell, path, process termination, or system mutation functions.
    match rustyclear_windows::helper::serve_capabilities_once(nonce, &AtomicBool::new(false)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
