//! Exact selected own package inspection and future one-shot durable provider
//! pipeline. Production removal qualification is currently withheld.
use rustyclear_domain::{PackageDependencyTarget, PackageIdentity, PackageRemovalAttemptRecord};
use rustyclear_storage::{
    PackageRemovalActionConfirmation, PackageRemovalAttemptDraft, PackageRemovalReviewReport,
    StorageError, Store,
};
use rustyclear_windows::package_removal::{PackageRemovalPreparation, PackageRemovalPrepared};
use std::sync::atomic::AtomicBool;

pub struct PackageRemovalExecutionSession {
    draft: PackageRemovalAttemptDraft,
    prepared: PackageRemovalPrepared,
}
impl PackageRemovalExecutionSession {
    pub fn draft(&self) -> &PackageRemovalAttemptDraft {
        &self.draft
    }
    pub fn confirm_and_attempt(
        self,
        store: &mut Store,
        confirmation: PackageRemovalActionConfirmation,
        cancel: &AtomicBool,
    ) -> Result<PackageRemovalAttemptRecord, StorageError> {
        let permit = store.begin_package_removal_attempt(
            self.draft,
            confirmation,
            &self.prepared,
            cancel,
        )?;
        let observed = self.prepared.run(cancel);
        // Durable intent is already committed. Cancellation cannot promise
        // aborting the platform request; record actual observation once.
        store.finish_package_removal_attempt(permit, observed)
    }
}
pub fn prepare_package_removal(
    store: &mut Store,
    target: PackageDependencyTarget,
    expected_identity: &PackageIdentity,
    cancel: &AtomicBool,
) -> Result<
    (
        PackageRemovalReviewReport,
        Option<PackageRemovalExecutionSession>,
    ),
    StorageError,
> {
    let anchor = store.prepare_package_removal_review(target, expected_identity, cancel)?;
    let PackageRemovalPreparation { native, prepared } =
        rustyclear_windows::package_removal::prepare_package_removal(
            anchor.owner(),
            anchor.identity(),
            anchor.deadline(),
            cancel,
        );
    let report = store.finish_package_removal_review(&anchor, native, prepared.as_ref(), cancel)?;
    let session = if report.launch_qualified {
        let prepared = prepared.ok_or(StorageError::InvalidRecord("package removal capability"))?;
        let draft = store.prepare_package_removal_attempt(anchor, &prepared, cancel)?;
        Some(PackageRemovalExecutionSession { draft, prepared })
    } else {
        None
    };
    Ok((report, session))
}
pub fn review_package_removal(
    store: &mut Store,
    target: PackageDependencyTarget,
    expected_identity: &PackageIdentity,
    cancel: &AtomicBool,
) -> Result<PackageRemovalReviewReport, StorageError> {
    let (report, session) = prepare_package_removal(store, target, expected_identity, cancel)?;
    drop(session);
    Ok(report)
}
