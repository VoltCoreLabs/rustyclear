//! Capability-only diagnostic. No self-elevation, arbitrary arguments or
//! removal operations. The desktop has no qualified launcher in this revision.
use rustyclear_domain::HandshakeNonce;
use std::{process::ExitCode, sync::atomic::AtomicBool};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(argument) = args.next() else {
        return ExitCode::FAILURE;
    };
    let (elevated, nonce_arg) = if argument == "--capabilities-v2" {
        let Some(nonce_arg) = args.next() else {
            return ExitCode::FAILURE;
        };
        (true, nonce_arg)
    } else {
        (false, argument)
    };
    if args.next().is_some() {
        return ExitCode::FAILURE;
    }
    let Some(text) = nonce_arg.to_str() else {
        return ExitCode::FAILURE;
    };
    let Ok(nonce) = HandshakeNonce::parse_canonical(text) else {
        return ExitCode::FAILURE;
    };
    // Internal closed mode, not a feature flag or elevation request. The high
    // mode requires an already-elevated, fixed installed signed helper and its
    // actual linked medium peer; neither branch launches another process.
    let cancel = AtomicBool::new(false);
    let result = if elevated {
        rustyclear_windows::helper::connect_elevated_capability_once(nonce, &cancel)
    } else {
        rustyclear_windows::helper::serve_capabilities_once(nonce, &cancel)
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
