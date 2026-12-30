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

use rustyclear_domain::{ObjectId, StandardAttemptRecord};
use rustyclear_storage::{
    StandardActionConfirmation, StandardAttemptDraft, StandardUninstallReviewReport,
};
use rustyclear_windows::standard_uninstall::{StandardNativePreparation, StandardPrepared};

/// Kept solely on the dedicated worker. No wire format, clone, or restart
/// recovery constructor exists. The native production gate is currently off.
pub struct StandardExecutionSession {
    draft: StandardAttemptDraft,
    prepared: StandardPrepared,
}

impl StandardExecutionSession {
    pub fn draft(&self) -> &StandardAttemptDraft {
        &self.draft
    }

    /// The separate exact action confirmation consumes this session. The
    /// durable intent must commit before the native attempt. Even if waiting is
    /// interrupted, commit the actual observation, never replay the provider.
    pub fn confirm_and_attempt(
        self,
        store: &mut Store,
        confirmation: StandardActionConfirmation,
        cancel: &AtomicBool,
    ) -> Result<StandardAttemptRecord, StorageError> {
        let permit =
            store.begin_standard_attempt(self.draft, confirmation, &self.prepared, cancel)?;
        let observed = self.prepared.run(cancel);
        // Deliberately do not consult cancellation after the intent committed:
        // recording the actual result is required even if waiting was cancelled.
        store.finish_standard_attempt(permit, observed)
    }
}

/// Fresh explicit own selected image/signature inspection. The earlier F07A
/// metadata-only report is not reused as authority; its exact selected known
/// object is only the consent boundary for this additional content read.
pub fn prepare_standard_uninstall(
    store: &mut Store,
    request: &UninstallProviderRequest,
    expected_object: ObjectId,
    expected_endpoint: &str,
    cancel: &AtomicBool,
) -> Result<
    (
        StandardUninstallReviewReport,
        Option<StandardExecutionSession>,
    ),
    StorageError,
> {
    let anchor =
        store.prepare_standard_review(request, expected_object, expected_endpoint, cancel)?;
    let StandardNativePreparation { review, prepared } =
        rustyclear_windows::standard_uninstall::prepare_standard_provider(
            anchor.binding(),
            expected_object,
            anchor.deadline(),
            cancel,
        );
    let report = store.finish_standard_review(
        &anchor,
        expected_object,
        review,
        prepared.as_ref(),
        cancel,
    )?;
    let session = if report.launch_qualified {
        let prepared = prepared.ok_or(StorageError::InvalidRecord("standard capability absent"))?;
        let draft = store.prepare_standard_attempt(anchor, &prepared, cancel)?;
        Some(StandardExecutionSession { draft, prepared })
    } else {
        // Release all retained native handles promptly. A blocked image
        // review must never prevent an independent application update.
        None
    };
    Ok((report, session))
}

/// Ordinary currently available product action: read-only actual proof review.
/// It never inserts a standard plan, operation or step when launching is blocked.
pub fn review_standard_uninstall(
    store: &mut Store,
    request: &UninstallProviderRequest,
    expected_object: ObjectId,
    expected_endpoint: &str,
    cancel: &AtomicBool,
) -> Result<StandardUninstallReviewReport, StorageError> {
    let (report, session) =
        prepare_standard_uninstall(store, request, expected_object, expected_endpoint, cancel)?;
    drop(session);
    Ok(report)
}
