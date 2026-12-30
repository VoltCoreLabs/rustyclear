//! Selected backup-only review and future actual one-shot durable copy path.
//! The ordinary qualification remains unavailable in this build.
use rustyclear_domain::QuarantineCopyAttemptRecord;
use rustyclear_storage::{
    QuarantineCopyConfirmation, QuarantineCopyDraft, QuarantineCopyRequest,
    QuarantineCopyReviewReport, StorageError, Store,
};
use rustyclear_windows::quarantine_copy::{QuarantineCopyPreparation, QuarantineCopyPrepared};
use std::sync::atomic::AtomicBool;

pub struct QuarantineCopySession {
    draft: QuarantineCopyDraft,
    prepared: QuarantineCopyPrepared,
}
impl QuarantineCopySession {
    pub fn draft(&self) -> &QuarantineCopyDraft {
        &self.draft
    }
    pub fn confirm_and_copy(
        self,
        store: &mut Store,
        confirmation: QuarantineCopyConfirmation,
        cancel: &AtomicBool,
    ) -> Result<QuarantineCopyAttemptRecord, StorageError> {
        let permit =
            store.begin_quarantine_copy(self.draft, confirmation, &self.prepared, cancel)?;
        let observed = self.prepared.run(permit.manifest(), cancel);
        // Keep actual outcome even if cancelled after the durable intent. No
        // replay, source write, cleanup or pretend rollback on uncertainty.
        store.finish_quarantine_copy(permit, observed)
    }
}
pub fn prepare_quarantine_copy(
    store: &mut Store,
    request: &QuarantineCopyRequest,
    cancel: &AtomicBool,
) -> Result<(QuarantineCopyReviewReport, Option<QuarantineCopySession>), StorageError> {
    let anchor = store.prepare_quarantine_copy(request, cancel)?;
    let QuarantineCopyPreparation { review, prepared } =
        rustyclear_windows::quarantine_copy::prepare_quarantine_copy(
            anchor.binding(),
            anchor.deadline(),
            cancel,
        );
    let report = store.finish_quarantine_copy_review(&anchor, review, prepared.as_ref(), cancel)?;
    let session = if report.launch_qualified {
        let prepared = prepared.ok_or(StorageError::InvalidRecord("backup capability"))?;
        let draft = store.prepare_quarantine_copy_draft(anchor, &prepared, cancel)?;
        Some(QuarantineCopySession { draft, prepared })
    } else {
        None
    };
    Ok((report, session))
}
pub fn review_quarantine_copy(
    store: &mut Store,
    request: &QuarantineCopyRequest,
    cancel: &AtomicBool,
) -> Result<QuarantineCopyReviewReport, StorageError> {
    let (report, session) = prepare_quarantine_copy(store, request, cancel)?;
    drop(session);
    Ok(report)
}
