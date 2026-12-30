//! Isolated hosted QA token probe only. No inventory, fixture or provider I/O.
fn main() -> std::process::ExitCode {
    if rustyclear_windows::uninstall::current_uninstall_owner().is_some() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(41)
    }
}
