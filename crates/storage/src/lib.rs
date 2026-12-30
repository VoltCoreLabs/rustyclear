//! Local, typed SQLite persistence. This crate never executes an uninstall,
//! a cleanup plan or an interrupted operation.
mod application;
mod codec;
mod error;
mod history;
mod inventory;
mod journal;
mod packages;
mod portable;
mod preferences;
mod profile;
mod quarantine;
mod review;
mod schema;
mod shell_preferences;

#[cfg(test)]
mod tests;

use rusqlite::{Connection, OpenFlags, params};
use rustyclear_domain::ThemePreference;

pub use error::StorageError;
pub use history::{
    HistoryApplicationName, HistoryAuditPage, HistoryCursor, HistoryDetail, HistoryEntry,
    HistoryPage, HistoryReadStamp, HistoryScope, HistoryStep, HistoryStepPage, StorageSnapshot,
    UnresolvedStep,
};
pub use inventory::{
    ArchitectureOrigin, EmbeddedSignatureState, ExecutableOrigin, InventoryCommit,
    InventoryCoverage, InventoryCoverageStatus, InventoryDetails, InventoryItem,
    InventoryObservation, InventoryObservationToken, InventoryRecord, InventorySource,
    ObservedExecutable, RegistrationField, RegistrationFieldValue, RegistrationFlag,
    RegistrationMetadata, RegistrationState, arp_product_code,
};
pub use packages::{
    PackageDataAnchor, PackageDependencyAnchor, PackageRemovalActionConfirmation,
    PackageRemovalAnchor, PackageRemovalAttemptDraft, PackageRemovalDurableAttempt,
    PackageRemovalReviewReport,
};
pub use portable::{PortableEntry, PortableRefreshResult};
pub use preferences::{CatalogDensity, CatalogSortColumn, ProgramTablePreferences};
pub use quarantine::{
    QuarantineAccounting, QuarantineCatalogPage, QuarantineCursor, QuarantineDetail,
    QuarantineExpiryStatus, QuarantineGap, QuarantineGapSummary, QuarantineInspectionMaterial,
    QuarantineListEntry, RecoveryArtifactEvidence, RecoveryManifestEvidence,
    RecoveryRestoreEvidence, RecoveryReviewReason, RecoverySourceEvidence, RecoveryWorklistCursor,
    RecoveryWorklistPage, RecoveryWorklistRow, RecoveryWorklistStamp,
};
pub use rustyclear_domain::{PackageCatalogEntry, PackageCatalogSnapshot};
pub use shell_preferences::{ShellPreferences, SidebarPreference, WindowGeometry};

pub use review::{
    DRY_RUN_REVIEW_WINDOW_MS, DiskAnalysisReport, DiskAnalysisRequest, DryRunRequest,
    EvidencePrepareRequest, EvidenceScanAnchor, EvidenceScanHeader, EvidenceScanPage,
    ManualSnapshotPurpose, ManualSnapshotSession, ManualSnapshotSessions, ManualSnapshotState,
    ManualSnapshotTarget, PlanVersion, PreparedSnapshotExport, QuarantineCopyAnchor,
    QuarantineCopyConfirmation, QuarantineCopyDraft, QuarantineCopyDurableAttempt,
    QuarantineCopyRequest, QuarantineCopyReviewReport, ReviewSeal, RuleActivationRequest,
    RuleAuthorRequest, RuleCatalog, RuleChange, RuleChangeKind, RuleDetail, RuleDraft,
    RuleSaveMode, RuleSummary, SnapshotChoice, SnapshotCompareReport, SnapshotCompareRequest,
    SnapshotCoverage, SnapshotExportRequest, SnapshotHistoryCursor, SnapshotHistoryPage,
    SnapshotHistoryRequest, StandardActionConfirmation, StandardAttemptDraft,
    StandardDurableAttempt, StandardUninstallReviewReport, StoredDryRun, UninstallPreflightAnchor,
    UninstallPreflightReport, UninstallPreflightTarget, UninstallProviderRequest,
    UninstallProviderRequestScope, evidence_app_paths_key, evidence_path_contains,
    evidence_same_declared_path, project_snapshot_export,
};

pub struct Store {
    // Drop the database connection before the profile's held handles.
    connection: Connection,
    _profile: profile::Profile,
    review_clock: review::ReviewClock,
}

impl Store {
    pub fn open_current_user() -> Result<Self, StorageError> {
        Self::open_profile(profile::Profile::current_user()?)
    }

    fn open_profile(mut profile: profile::Profile) -> Result<Self, StorageError> {
        use error::sql;
        // The profile creates a dedicated staging file or validates an existing
        // branded canonical file. No URI interpretation or automatic creation.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut prepared = profile.prepare()?;
        let mut connection = sql("open", Connection::open_with_flags(prepared.path(), flags))?;
        schema::configure(&connection)?;
        schema::initialize(&mut connection, prepared.staging())?;
        if prepared.staging() {
            sql(
                "close staging",
                connection.close().map_err(|(_, error)| error),
            )?;
            prepared = profile.publish(prepared)?;
            connection = sql(
                "open published",
                Connection::open_with_flags(prepared.path(), flags),
            )?;
            schema::configure(&connection)?;
            schema::initialize(&mut connection, false)?;
        }
        profile.hold_existing(prepared)?;
        Ok(Self {
            connection,
            _profile: profile,
            review_clock: review::ReviewClock::new(),
        })
    }
    pub const fn schema_version(&self) -> u32 {
        schema::SCHEMA_VERSION
    }

    pub fn load_theme(&self) -> Result<ThemePreference, StorageError> {
        let mode: i64 = error::sql(
            "load_theme",
            self.connection
                .query_row("SELECT theme FROM settings WHERE singleton=1", [], |row| {
                    row.get(0)
                }),
        )?;
        match mode {
            0 => Ok(ThemePreference::System),
            1 => Ok(ThemePreference::Light),
            2 => Ok(ThemePreference::Dark),
            _ => Err(StorageError::CorruptDatabase),
        }
    }

    pub fn save_theme(&mut self, theme: ThemePreference) -> Result<(), StorageError> {
        let mode = match theme {
            ThemePreference::System => 0,
            ThemePreference::Light => 1,
            ThemePreference::Dark => 2,
        };
        let count = error::sql(
            "save_theme",
            self.connection.execute(
                "UPDATE settings SET theme=?1 WHERE singleton=1",
                params![mode],
            ),
        )?;
        if count != 1 {
            return Err(StorageError::CorruptDatabase);
        }
        Ok(())
    }
}
