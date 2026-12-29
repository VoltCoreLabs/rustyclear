//! Explicit selected-provider inspection. No plan is promoted and no operation
//! is created. The worker keeps native material off the UI and never executes it.
use rustyclear_storage::{StorageError, Store, UninstallPreflightReport, UninstallProviderRequest};
use std::sync::atomic::{AtomicBool, Ordering};

pub fn inspect_uninstall_provider(
    store: &mut Store,
    request: &UninstallProviderRequest,
    cancel: &AtomicBool,
) -> Result<UninstallPreflightReport, StorageError> {
    let anchor = store.prepare_uninstall_preflight(request, cancel)?;
    if cancel.load(Ordering::Acquire) {
        return Err(StorageError::UninstallPreflightCancelled);
    }
    let native = rustyclear_windows::uninstall::inspect_uninstall_provider(
        anchor.binding(),
        anchor.deadline(),
        cancel,
    );
    store.finish_uninstall_preflight(&anchor, &native, cancel)
}
