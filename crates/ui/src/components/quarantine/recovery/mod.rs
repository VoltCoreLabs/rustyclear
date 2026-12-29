//! Bounded read-only recovery worklist from actual durable journal evidence.
//! Review reasons are not recovery commands, and absence from a page is not
//! proof of healthy state, existence/absence of a payload or source ownership.

mod detail;
mod table;

pub use detail::{recovery_worklist_detail_panel, recovery_worklist_page_notice};
pub use table::{recovery_worklist_row, recovery_worklist_table};

use gpui::{ElementId, SharedString};

use super::QuarantineManifestStatus;

pub const RECOVERY_WORKLIST_PAGE_LIMIT: usize = 100;
pub const RECOVERY_REASON_LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryJournalOutcome {
    Missing,
    Completed,
    Skipped,
    Failed,
    Cancelled,
    RebootRequired,
    Uncertain,
}

impl RecoveryJournalOutcome {
    const fn label(self) -> &'static str {
        match self {
            Self::Missing => "Результат не записан",
            Self::Completed => "Записано: завершён",
            Self::Skipped => "Записано: пропущен",
            Self::Failed => "Записано: ошибка",
            Self::Cancelled => "Записано: отменён",
            Self::RebootRequired => "Записано: требуется перезагрузка",
            Self::Uncertain => "Записано: неопределённый результат",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryRecordedChange {
    NotRecorded,
    Changed,
    Unchanged,
    Unknown,
}

impl RecoveryRecordedChange {
    const fn label(self) -> &'static str {
        match self {
            Self::NotRecorded => "Не записано",
            Self::Changed => "Изменение зафиксировано",
            Self::Unchanged => "По журналу без изменений",
            Self::Unknown => "Неизвестно",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverySkipReason {
    NotApplicable,
    Protected,
    NotConfirmed,
    PreconditionsChanged,
    Cancelled,
}

impl RecoverySkipReason {
    const fn label(self) -> &'static str {
        match self {
            Self::NotApplicable => "Не применимо",
            Self::Protected => "Защищён",
            Self::NotConfirmed => "Не подтверждено",
            Self::PreconditionsChanged => "Предусловия изменились",
            Self::Cancelled => "Отменено",
        }
    }
}

#[derive(Clone, Copy)]
pub struct RecoveryManifestData {
    pub revision: u32,
    pub status: QuarantineManifestStatus,
    pub receipt_recorded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryRestoreEvidence {
    NotRecorded,
    IntentWithoutOutcome,
    VerifiedSeparateFile,
    VerifiedSeparateRegistry,
    SkippedConflict,
    Uncertain,
}

impl RecoveryRestoreEvidence {
    const fn label(self) -> &'static str {
        match self {
            Self::NotRecorded => "Не записано",
            Self::IntentWithoutOutcome => "Намерение без результата",
            Self::VerifiedSeparateFile => "Отдельный файл был сверён",
            Self::VerifiedSeparateRegistry => "Отдельное значение было сверено",
            Self::SkippedConflict => "Пропущено: конфликт",
            Self::Uncertain => "Неопределённый результат",
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::NotRecorded => {
                "Нет записанной истории отдельного копирования. Это не подтверждает наличие исходника или копии."
            }
            Self::IntentWithoutOutcome => {
                "Записано намерение создать отдельную копию, но результат не записан; требуется сверка, не автоматический повтор."
            }
            Self::VerifiedSeparateFile | Self::VerifiedSeparateRegistry => {
                "Исторически подтверждена отдельная копия в изолированном тестовом сценарии. Это не восстановление исходного расположения или проверка текущего состояния."
            }
            Self::SkippedConflict => {
                "По журналу отдельное копирование пропущено из-за конфликта назначения. Исходный объект не восстанавливался."
            }
            Self::Uncertain => {
                "Итог отдельного копирования не подтверждён; требуется сверка, не автоматический повтор."
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryArtifactEvidence {
    NotChecked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverySourceEvidence {
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryReviewReason {
    LegacyJournal,
    BackupOutcomeMissing,
    BackupOutcomeRequiresReconciliation,
    MissingManifestForPossibleCopy,
    ManifestReceiptMissing,
    RecordedReconciliation,
    RestoreOutcomeMissing,
    RestoreOutcomeUncertain,
}

impl RecoveryReviewReason {
    const fn label(self) -> &'static str {
        match self {
            Self::LegacyJournal => "Исторический журнал",
            Self::BackupOutcomeMissing => "Резервирование без результата",
            Self::BackupOutcomeRequiresReconciliation => "Результат требует сверки",
            Self::MissingManifestForPossibleCopy => "Нет манифеста возможной копии",
            Self::ManifestReceiptMissing => "Нет квитанции манифеста",
            Self::RecordedReconciliation => "Записана необходимость сверки",
            Self::RestoreOutcomeMissing => "Отдельная копия без результата",
            Self::RestoreOutcomeUncertain => "Отдельная копия: результат неопределён",
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::LegacyJournal => {
                "Сведения происходят из исторического формата журнала. Недостающие подтверждения не реконструируются."
            }
            Self::BackupOutcomeMissing => {
                "Записан шаг резервирования, но его результат отсутствует. Это не подтверждает создание или отсутствие копии."
            }
            Self::BackupOutcomeRequiresReconciliation => {
                "Записанный результат шага требует отдельной сверки. Повтор шага не предписывается."
            }
            Self::MissingManifestForPossibleCopy => {
                "Для возможного резервирования нет связанного манифеста. Нельзя считать копию существующей или отсутствующей."
            }
            Self::ManifestReceiptMissing => {
                "Связанный манифест есть, но подтверждённая квитанция не записана. Запись манифеста не доказывает наличие байтов."
            }
            Self::RecordedReconciliation => {
                "В журнале манифеста прямо отмечена необходимость сверки."
            }
            Self::RestoreOutcomeMissing => {
                "Намерение отдельного копирования записано, результат отсутствует."
            }
            Self::RestoreOutcomeUncertain => {
                "Записанный результат отдельного копирования не подтверждён."
            }
        }
    }
}

#[derive(Clone)]
pub struct RecoveryWorklistRowData {
    /// Actual stable journal step key, not an original location or selector.
    pub key: ElementId,
    pub application: SharedString,
    pub step: SharedString,
    pub intent_at: SharedString,
    pub legacy: bool,
    pub journal: RecoveryJournalOutcome,
    pub change: RecoveryRecordedChange,
    pub skip_reason: Option<RecoverySkipReason>,
    pub outcome_at: Option<SharedString>,
    pub manifest: Option<RecoveryManifestData>,
    pub restore: RecoveryRestoreEvidence,
    pub artifact: RecoveryArtifactEvidence,
    pub source: RecoverySourceEvidence,
    pub reasons: Vec<RecoveryReviewReason>,
}

#[derive(Clone)]
pub struct RecoveryFailureData {
    pub kind: SharedString,
    pub stage: SharedString,
    pub code: Option<SharedString>,
}

#[derive(Clone)]
pub struct RecoveryWorklistDetailData {
    pub row: RecoveryWorklistRowData,
    pub application_provenance: SharedString,
    pub operation: SharedString,
    pub plan: SharedString,
    pub plan_revision: u32,
    pub failure: Option<RecoveryFailureData>,
}
