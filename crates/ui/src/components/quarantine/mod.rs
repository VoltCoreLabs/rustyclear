//! Local quarantine manifest and receipt presentation. A stored record is
//! neither a current verified payload nor an authority to alter the original.
//! Only the owning screen may request a separately consented copy verification.

mod backup_only;
mod detail;
mod lifecycle;
mod policy;
mod recovery;
mod registry_lifecycle;
mod table;
mod verification;

pub use backup_only::{
    QuarantineCopyAttemptData, QuarantineCopyDisposition, QuarantineCopyIoData,
    QuarantineCopyObservationData, QuarantineCopyPayloadEffect, QuarantineCopyReason,
    QuarantineCopyReviewData, QuarantineCopyReviewStatus, QuarantineCopySettingsData,
    QuarantineCopyVaultEffect, QuarantineCopyVaultStatus, quarantine_copy_attempt_panel,
    quarantine_copy_review_consent_panel, quarantine_copy_review_panel,
};
pub use detail::quarantine_detail_panel;
pub use lifecycle::{
    QuarantineFileLifecycleData, QuarantineRestoreCopyDisposition, QuarantineRestoreCopyIntentData,
    QuarantineRestoreCopyOutcomeData,
};
pub use policy::quarantine_policy_panel;
pub use recovery::{
    RecoveryArtifactEvidence, RecoveryFailureData, RecoveryJournalOutcome, RecoveryManifestData,
    RecoveryRecordedChange, RecoveryRestoreEvidence, RecoveryReviewReason, RecoverySkipReason,
    RecoverySourceEvidence, RecoveryWorklistDetailData, RecoveryWorklistRowData,
    recovery_worklist_detail_panel, recovery_worklist_page_notice, recovery_worklist_row,
    recovery_worklist_table,
};
pub use registry_lifecycle::{
    QuarantineRegistryLifecycleData, QuarantineRestoreRegistryDisposition,
    QuarantineRestoreRegistryIntentData, QuarantineRestoreRegistryOutcomeData,
};
pub use table::{quarantine_row, quarantine_table};
pub use verification::quarantine_verify_consent_panel;

use gpui::{Div, ElementId, ParentElement, SharedString, Styled, div};

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

pub const QUARANTINE_PAGE_LIMIT: usize = 100;
pub const QUARANTINE_EVENT_LIMIT: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineRetention {
    Days7,
    Days14,
    Days30,
    Days90,
    Forever,
}

impl QuarantineRetention {
    const fn label(self) -> &'static str {
        match self {
            Self::Days7 => "7 дней",
            Self::Days14 => "14 дней",
            Self::Days30 => "30 дней",
            Self::Days90 => "90 дней",
            Self::Forever => "Без срока",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineQuota {
    MiB512,
    GiB1,
    GiB2,
    GiB5,
    GiB10,
}

impl QuarantineQuota {
    const fn label(self) -> &'static str {
        match self {
            Self::MiB512 => "512 МиБ",
            Self::GiB1 => "1 ГиБ",
            Self::GiB2 => "2 ГиБ",
            Self::GiB5 => "5 ГиБ",
            Self::GiB10 => "10 ГиБ",
        }
    }

    const fn bytes(self) -> u64 {
        match self {
            Self::MiB512 => 512 * 1024 * 1024,
            Self::GiB1 => 1024 * 1024 * 1024,
            Self::GiB2 => 2 * 1024 * 1024 * 1024,
            Self::GiB5 => 5 * 1024 * 1024 * 1024,
            Self::GiB10 => 10 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineManifestStatus {
    PendingVerification,
    Verified,
    NeedsReconciliation,
    Restored,
    Purged,
}

impl QuarantineManifestStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::PendingVerification => "Квитанция ожидается",
            Self::Verified => "Квитанция записана",
            Self::NeedsReconciliation => "Требуется сверка",
            Self::Restored => "В журнале: восстановлено",
            Self::Purged => "В журнале: очищено",
        }
    }

    const fn role(self) -> C {
        match self {
            Self::PendingVerification | Self::NeedsReconciliation => C::Warning,
            Self::Verified => C::Info,
            Self::Restored | Self::Purged => C::TextSecondary,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantinePayloadKind {
    File,
    RegistryValue,
}

impl QuarantinePayloadKind {
    const fn label(self) -> &'static str {
        match self {
            Self::File => "Файл",
            Self::RegistryValue => "Значение реестра",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineExpiryStatus {
    NotScheduled,
    NotDue,
    Due,
    BlockedUnresolved,
    UnknownClock,
}

impl QuarantineExpiryStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::NotScheduled => "Не назначен",
            Self::NotDue => "Не наступил",
            Self::Due => "Срок наступил",
            Self::BlockedUnresolved => "Срок заблокирован до сверки",
            Self::UnknownClock => "Время не подтверждено",
        }
    }

    const fn role(self) -> C {
        match self {
            Self::NotScheduled | Self::NotDue => C::TextSecondary,
            Self::Due | Self::BlockedUnresolved | Self::UnknownClock => C::Warning,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineSourceDisposition {
    NotAttempted,
    Unknown,
    Retained,
    Removed,
}

impl QuarantineSourceDisposition {
    const fn label(self) -> &'static str {
        match self {
            Self::NotAttempted => "Изменение не предпринималось по журналу",
            Self::Unknown => "Нет подтверждённого результата изменения",
            Self::Retained => "В журнале: сохранён",
            Self::Removed => "В журнале: удалён",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineRestoreResult {
    NotAttempted,
    Completed,
    PartiallyCompleted,
    Failed,
}

impl QuarantineRestoreResult {
    const fn label(self) -> &'static str {
        match self {
            Self::NotAttempted => "Не предпринималось",
            Self::Completed => "В журнале: завершено",
            Self::PartiallyCompleted => "В журнале: частично завершено",
            Self::Failed => "В журнале: ошибка",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineMetadataStatus {
    PreservedSupportedSubset,
    Partial,
    Unavailable,
    NotApplicable,
}

impl QuarantineMetadataStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::PreservedSupportedSubset => "Сохранён поддерживаемый поднабор",
            Self::Partial => "Сохранены частично",
            Self::Unavailable => "Недоступны",
            Self::NotApplicable => "Не применимо",
        }
    }
}

#[derive(Clone)]
pub struct QuarantineRowData {
    /// Stable local record id for UI selection, not a payload ref or source path.
    pub key: ElementId,
    pub title: SharedString,
    pub application: SharedString,
    pub kind: QuarantinePayloadKind,
    pub status: QuarantineManifestStatus,
    /// Actual typed BackupOnly outcome, present only for a recorded observation.
    pub copy_disposition: Option<QuarantineCopyDisposition>,
    /// The linked durable BackUp step remains unresolved, independently of receipt.
    pub journal_unresolved: bool,
    /// Recorded separate-copy intent is unresolved, independent of BackUp.
    pub restore_unresolved: bool,
    pub expected_bytes: u64,
    pub recorded_bytes: Option<u64>,
    pub created_at: SharedString,
    pub retention: QuarantineRetention,
    pub expiry: QuarantineExpiryStatus,
    pub expires_at: Option<SharedString>,
}

impl QuarantineRowData {
    /// The raw manifest may still be PendingVerification without a receipt.
    /// A known terminal copy-only result is not an active pending attempt.
    fn known_no_new_copy(&self) -> bool {
        self.status == QuarantineManifestStatus::PendingVerification
            && self.recorded_bytes.is_none()
            && matches!(
                self.copy_disposition,
                Some(
                    QuarantineCopyDisposition::NotAttempted
                        | QuarantineCopyDisposition::CollisionNoWrite
                        | QuarantineCopyDisposition::NoOutput
                )
            )
    }
    fn presentation_status(&self) -> &'static str {
        if self.known_no_new_copy() {
            "Завершено без новой копии"
        } else {
            self.status.label()
        }
    }
    fn presentation_status_role(&self) -> C {
        if self.known_no_new_copy() {
            C::TextSecondary
        } else {
            self.status.role()
        }
    }
    fn presentation_expiry(&self) -> &'static str {
        if self.known_no_new_copy()
            && self.expiry == QuarantineExpiryStatus::BlockedUnresolved
            && !self.journal_unresolved
            && !self.restore_unresolved
        {
            "Срок заблокирован: нет квитанции"
        } else {
            self.expiry.label()
        }
    }
}

#[derive(Clone)]
pub struct QuarantineReceiptData {
    pub bytes: u64,
    pub verified_at: SharedString,
    pub metadata: QuarantineMetadataStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineEventKind {
    IntentRecorded,
    ReceiptRecorded,
    NeedsReconciliation,
}

impl QuarantineEventKind {
    const fn label(self) -> &'static str {
        match self {
            Self::IntentRecorded => "Манифест записан",
            Self::ReceiptRecorded => "Квитанция записана",
            Self::NeedsReconciliation => "Отмечена необходимость сверки",
        }
    }
}

#[derive(Clone)]
pub struct QuarantineEventData {
    pub revision: u32,
    pub at: SharedString,
    pub kind: QuarantineEventKind,
}

#[derive(Clone)]
pub struct QuarantineDetailData {
    pub row: QuarantineRowData,
    pub revision: u32,
    pub updated_at: SharedString,
    pub operation: SharedString,
    pub application_provenance: SharedString,
    /// Optional sanitized location from the actual selected persisted manifest,
    /// never read from the source now and never raw payload data.
    pub original_location: Option<SharedString>,
    pub receipt: Option<QuarantineReceiptData>,
    pub source: QuarantineSourceDisposition,
    pub restore_result: QuarantineRestoreResult,
    pub events: Vec<QuarantineEventData>,
    pub file_lifecycle: Option<QuarantineFileLifecycleData>,
    pub registry_lifecycle: Option<QuarantineRegistryLifecycleData>,
    /// Actual selected BackupOnly attempt sidecar exists, even if no result yet.
    pub copy_attempt_recorded: bool,
}

#[derive(Clone, Copy)]
pub struct QuarantinePolicyData {
    pub revision: u32,
    pub retention: QuarantineRetention,
    pub quota: QuarantineQuota,
    pub items: u32,
    pub pending: u32,
    pub verified: u32,
    pub needs_reconciliation: u32,
    pub reserved_bytes: u64,
    pub recorded_backup_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineVaultStatus {
    Qualified,
    Absent,
    UnsafeOrUnavailable,
    Cancelled,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineArtifactStatus {
    PresentUnverified,
    BytesMatched,
    Absent,
    IdentityMismatch,
    MetadataMismatch,
    DigestMismatch,
    UnsafeOrUnavailable,
    Cancelled,
    Unsupported,
    Limit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineRecoveryAssessment {
    NoReceiptRecorded,
    RecordedReceiptNotChecked,
    PayloadPresentUnverified,
    RecordedBytesMatched,
    BackupMissingOrChanged,
    Unavailable,
    Historical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineCheckMode {
    InspectMetadata,
    VerifyBytes,
}

#[derive(Clone)]
pub struct QuarantineCheckData {
    pub mode: QuarantineCheckMode,
    pub assessment: QuarantineRecoveryAssessment,
    pub vault: Option<QuarantineVaultStatus>,
    pub artifact: Option<QuarantineArtifactStatus>,
    pub checked_at: Option<SharedString>,
}

#[derive(Clone, Copy)]
pub enum QuarantineCheckState<'a> {
    NotRequested,
    Inspecting,
    Verifying,
    Cancelling,
    Cancelled,
    Error,
    Ready(&'a QuarantineCheckData),
}

fn byte_label(bytes: u64) -> SharedString {
    let (unit, divisor) = if bytes >= 1024 * 1024 * 1024 {
        ("ГиБ", 1024u64 * 1024 * 1024)
    } else if bytes >= 1024 * 1024 {
        ("МиБ", 1024u64 * 1024)
    } else if bytes >= 1024 {
        ("КиБ", 1024u64)
    } else {
        return format!("{bytes} Б").into();
    };
    let whole = bytes / divisor;
    let tenth = (bytes % divisor) * 10 / divisor;
    format!("{whole},{tenth} {unit} ({bytes} Б)").into()
}

fn notice(
    title: &'static str,
    detail: impl Into<SharedString>,
    warning: bool,
    palette: Palette,
) -> Div {
    let (symbol, fg, bg) = if warning {
        (IconName::Warning, C::Warning, C::WarningSoft)
    } else {
        (IconName::Info, C::Info, C::InfoSoft)
    };
    div()
        .min_w_0()
        .flex()
        .items_start()
        .gap(Spacing::S8.px())
        .rounded(Radius::Panel.px())
        .p(Spacing::S12.px())
        .bg(palette.color(bg))
        .child(icon(symbol, IconSize::Toolbar, palette.color(fg)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(title)))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail.into()))),
        )
}

fn section(label: &'static str, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(C::Surface))
        .border_1()
        .border_color(palette.color(C::Border))
        .child(TextStyle::SectionTitle.apply(div().whitespace_normal().child(label)))
}

fn fact(label: &'static str, value: impl Into<SharedString>, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(C::TextSecondary))
                    .whitespace_normal()
                    .child(label),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(value.into())))
}

#[cfg(test)]
mod copy_projection_tests {
    use super::*;

    #[test]
    fn known_copy_only_no_output_does_not_hide_unresolved_or_legacy_pending() {
        let mut row = QuarantineRowData {
            key: ElementId::Name("synthetic".into()),
            title: "Synthetic".into(),
            application: "Synthetic".into(),
            kind: QuarantinePayloadKind::File,
            status: QuarantineManifestStatus::PendingVerification,
            copy_disposition: None,
            journal_unresolved: false,
            restore_unresolved: false,
            expected_bytes: 0,
            recorded_bytes: None,
            created_at: "synthetic".into(),
            retention: QuarantineRetention::Days30,
            expiry: QuarantineExpiryStatus::BlockedUnresolved,
            expires_at: None,
        };
        assert_eq!(
            row.presentation_status(),
            QuarantineManifestStatus::PendingVerification.label()
        );
        row.copy_disposition = Some(QuarantineCopyDisposition::NoOutput);
        assert_eq!(row.presentation_status(), "Завершено без новой копии");
        assert_eq!(
            row.presentation_expiry(),
            "Срок заблокирован: нет квитанции"
        );
        row.journal_unresolved = true;
        assert_eq!(
            row.presentation_expiry(),
            QuarantineExpiryStatus::BlockedUnresolved.label()
        );
        row.copy_disposition = Some(QuarantineCopyDisposition::CreatedUnverified);
        assert!(!row.known_no_new_copy());
    }
}
