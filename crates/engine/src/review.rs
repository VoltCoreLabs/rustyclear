//! Read-only F04 review. Local catalogue consistency and plan provenance are
//! checked; no physical target is claimed verified or authorized for mutation.
use rustyclear_domain::{Application, IdentityKey, Plan, Precondition, Protection, TimestampMs};
use rustyclear_storage::{
    DryRunRequest, InventoryCoverageStatus, StorageError, Store, StoredDryRun,
};

pub use rustyclear_storage::DRY_RUN_REVIEW_WINDOW_MS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewDisposition {
    ReviewOnly,
    Blocked,
    NeedsEvidence,
}
impl ReviewDisposition {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReviewOnly => "Только предварительная проверка",
            Self::Blocked => "Изменение заблокировано",
            Self::NeedsEvidence => "Нужна дополнительная проверка",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyCheckKind {
    LocalIdentity,
    Scope,
    Freshness,
    Coverage,
    Protection,
    PhysicalIdentity,
    Ownership,
    Backup,
    Confirmation,
    Helper,
    Executor,
}
impl PolicyCheckKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::LocalIdentity => "Локальная идентичность",
            Self::Scope => "Область записи",
            Self::Freshness => "Актуальность наблюдения",
            Self::Coverage => "Покрытие источников",
            Self::Protection => "Защита",
            Self::PhysicalIdentity => "Физическая идентичность",
            Self::Ownership => "Принадлежность объектов",
            Self::Backup => "Резервная копия",
            Self::Confirmation => "Подтверждение",
            Self::Helper => "Привилегированный помощник",
            Self::Executor => "Исполнение",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyStatus {
    LocalRecordConfirmed,
    Blocked,
    NotEvaluated,
}
impl PolicyStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::LocalRecordConfirmed => "Локальная запись проверена",
            Self::Blocked => "Заблокировано",
            Self::NotEvaluated => "Не проверено",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyReason {
    StoredObservationMatches,
    RecordedScopeMatches,
    WithinReviewWindow,
    CompleteSourceCoverageRecorded,
    PartialSourceCoverage,
    ProtectedRegistration,
    ProtectionUnknown,
    ProtectionFlagNotAuthority,
    PhysicalIdentityNotRevalidated,
    ObjectOwnershipNotEvaluated,
    BackupNotAvailable,
    ConfirmationNotIssued,
    HelperNotQualified,
    ExecutorUnavailable,
}
impl PolicyReason {
    pub const fn label(self) -> &'static str {
        match self {
            Self::StoredObservationMatches => {
                "ID и точная регистрация совпали с последним сохранённым наблюдением; это не проверка физического объекта."
            }
            Self::RecordedScopeMatches => {
                "Область совпадает с локальной записью; права на изменение Windows не проверены."
            }
            Self::WithinReviewWindow => {
                "Локальная запись укладывается в срок предварительной проверки."
            }
            Self::CompleteSourceCoverageRecorded => {
                "Записано завершение обхода фиксированных источников. Пропуски и неоднозначности каталога не доказаны отсутствующими; полнота и принадлежность не подтверждены."
            }
            Self::PartialSourceCoverage => {
                "Покрытие источников неполное, содержит пропуски/конфликты или неизвестно; отсутствие объекта не доказано."
            }
            Self::ProtectedRegistration => {
                "В регистрации есть признак защиты. Изменение недоступно."
            }
            Self::ProtectionUnknown => {
                "Защита не подтверждена. Отсутствие известного флага не разрешает изменение."
            }
            Self::ProtectionFlagNotAuthority => {
                "Метаданные защиты не заменяют проверки системных корней, ACL и владельца."
            }
            Self::PhysicalIdentityNotRevalidated => {
                "Связанные файлы и ключи ещё не обследованы, физические идентификаторы не сверены."
            }
            Self::ObjectOwnershipNotEvaluated => {
                "Эксклюзивное владение, общие компоненты и личные данные не проверены."
            }
            Self::BackupNotAvailable => "Карантин и проверенная резервная копия ещё не подключены.",
            Self::ConfirmationNotIssued => {
                "Это только обзор. Подтверждение изменения для этой ревизии не выдавалось."
            }
            Self::HelperNotQualified => {
                "Помощник не квалифицирован для привилегированного исполнения."
            }
            Self::ExecutorUnavailable => {
                "Исполнитель удаления не подключён. Ни одна системная операция не запускалась."
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyCheck {
    pub kind: PolicyCheckKind,
    pub status: PolicyStatus,
    pub reason: PolicyReason,
}
impl PolicyCheck {
    const fn new(kind: PolicyCheckKind, status: PolicyStatus, reason: PolicyReason) -> Self {
        Self {
            kind,
            status,
            reason,
        }
    }
}

/// Only an actual persisted/current comparison can be Matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewComparison {
    Matched,
    NotAvailable,
}

pub struct DryRunReview {
    pub plan: Plan,
    pub application: Application,
    pub observed_identity: IdentityKey,
    pub observed_at: TimestampMs,
    pub evaluated_at: TimestampMs,
    pub disposition: ReviewDisposition,
    pub checks: Vec<PolicyCheck>,
    pub remaining_preconditions: Vec<Precondition>,
    pub comparison: ReviewComparison,
}

/// Explicit UI request, exclusively on the existing SQLite actor. The only
/// persistent change is a non-executable DryRun plan plus exact observation
/// provenance. No OperationHeader is created and no helper is started.
pub fn preview(store: &mut Store, request: &DryRunRequest) -> Result<DryRunReview, StorageError> {
    let stored = store.create_dry_run_plan(request)?;
    use crate::security::{ReviewPlanDecision, assess_review_plan};
    let version = rustyclear_storage::PlanVersion {
        id: stored.plan.id(),
        revision: stored.plan.revision(),
    };
    if assess_review_plan(
        &stored.plan,
        version,
        request.application_id,
        &request.expected_scope,
        stored.plan.created_at(),
    ) != ReviewPlanDecision::ReviewOnly
    {
        return Err(StorageError::Conflict("review policy structure"));
    }
    store.verify_dry_run_seal(request, version, stored.seal)?;
    Ok(review(stored.into(), ReviewComparison::Matched))
}

struct ReviewInput {
    plan: Plan,
    application: Application,
    observed_identity: IdentityKey,
    coverage: Vec<rustyclear_storage::InventoryCoverage>,
    scan_conflicts: u32,
}
impl From<StoredDryRun> for ReviewInput {
    fn from(stored: StoredDryRun) -> Self {
        Self {
            plan: stored.plan,
            application: stored.application,
            observed_identity: stored.observed_identity,
            coverage: stored.coverage,
            scan_conflicts: stored.scan_conflicts,
        }
    }
}
fn review(stored: ReviewInput, comparison: ReviewComparison) -> DryRunReview {
    use PolicyCheckKind as K;
    use PolicyReason as R;
    use PolicyStatus as S;
    let traversal_complete = stored.scan_conflicts == 0
        && stored.coverage.len() == 7
        && stored.coverage.iter().all(|row| {
            matches!(
                row.status,
                InventoryCoverageStatus::Complete | InventoryCoverageStatus::AliasSatisfied
            ) && row.issue_count == 0
                && row.skipped == 0
        });
    let protection = stored.application.protection;
    let disposition = match protection {
        Protection::Protected => ReviewDisposition::Blocked,
        Protection::Unknown | Protection::NotProtected => ReviewDisposition::NeedsEvidence,
    };
    let checks = vec![
        PolicyCheck::new(
            K::LocalIdentity,
            S::LocalRecordConfirmed,
            R::StoredObservationMatches,
        ),
        PolicyCheck::new(K::Scope, S::LocalRecordConfirmed, R::RecordedScopeMatches),
        PolicyCheck::new(K::Freshness, S::LocalRecordConfirmed, R::WithinReviewWindow),
        // F03 did not persist engine-level omissions/ambiguity; even a
        // complete native traversal cannot establish catalogue completeness.
        if traversal_complete {
            PolicyCheck::new(
                K::Coverage,
                S::NotEvaluated,
                R::CompleteSourceCoverageRecorded,
            )
        } else {
            PolicyCheck::new(K::Coverage, S::NotEvaluated, R::PartialSourceCoverage)
        },
        match protection {
            Protection::Protected => {
                PolicyCheck::new(K::Protection, S::Blocked, R::ProtectedRegistration)
            }
            Protection::Unknown => {
                PolicyCheck::new(K::Protection, S::NotEvaluated, R::ProtectionUnknown)
            }
            Protection::NotProtected => PolicyCheck::new(
                K::Protection,
                S::NotEvaluated,
                R::ProtectionFlagNotAuthority,
            ),
        },
        PolicyCheck::new(
            K::PhysicalIdentity,
            S::NotEvaluated,
            R::PhysicalIdentityNotRevalidated,
        ),
        PolicyCheck::new(
            K::Ownership,
            S::NotEvaluated,
            R::ObjectOwnershipNotEvaluated,
        ),
        PolicyCheck::new(K::Backup, S::Blocked, R::BackupNotAvailable),
        PolicyCheck::new(K::Confirmation, S::Blocked, R::ConfirmationNotIssued),
        PolicyCheck::new(K::Helper, S::Blocked, R::HelperNotQualified),
        PolicyCheck::new(K::Executor, S::Blocked, R::ExecutorUnavailable),
    ];
    // The local checks above never discharge a live execution precondition.
    let remaining_preconditions = vec![
        Precondition::ScopeVerified,
        Precondition::IdentityRevalidated,
        Precondition::ProtectionChecked,
        Precondition::OwnershipExclusive,
        Precondition::BackupVerified,
        Precondition::ConfirmationBoundToRevision,
    ];
    DryRunReview {
        observed_at: stored.application.observed_at,
        evaluated_at: stored.plan.created_at(),
        plan: stored.plan,
        application: stored.application,
        observed_identity: stored.observed_identity,
        disposition,
        checks,
        remaining_preconditions,
        comparison,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        ApplicationId, ApplicationScope, Architecture, InstallationSource, InstallationType,
        MsiContext, PlanAction, PlanId, PlanMode, PlanRevision, PlanStep, PlanTarget,
        SignatureStatus,
    };
    use rustyclear_storage::{InventoryCoverage, InventorySource};
    fn time(value: i64) -> TimestampMs {
        TimestampMs::new(value).expect("fixture time")
    }
    fn stored(protection: Protection) -> ReviewInput {
        let id = ApplicationId::new();
        let identity = IdentityKey::Msi {
            product_code: uuid::Uuid::new_v4(),
            context: MsiContext::Machine,
        };
        let application = Application {
            id,
            identity: identity.clone(),
            name: "Fixture".into(),
            version: None,
            publisher: None,
            architecture: Architecture::Unknown,
            installation_source: InstallationSource::WindowsInstaller,
            installation_type: InstallationType::Msi,
            scope: ApplicationScope::Machine,
            install_location: None,
            executable: None,
            signature: SignatureStatus::Unknown,
            estimated_size: None,
            installation_date: None,
            observed_at: time(1),
            protection,
            claims: vec![],
            dependencies: vec![],
        };
        let plan = Plan::new(
            PlanId::new(),
            PlanRevision::new(1).expect("revision"),
            id,
            application.scope.clone(),
            PlanMode::DryRun,
            time(2),
            time(20),
            vec![
                PlanStep {
                    index: 0,
                    action: PlanAction::Review,
                    target: PlanTarget::Application(id),
                    preconditions: vec![],
                },
                PlanStep {
                    index: 1,
                    action: PlanAction::Verify,
                    target: PlanTarget::Application(id),
                    preconditions: vec![],
                },
            ],
        )
        .expect("read-only plan");
        use InventorySource as S;
        let coverage = [
            S::ArpMachine32,
            S::ArpMachine64,
            S::ArpCurrentUser,
            S::ArpLoadedCurrentUser,
            S::MsiMachine,
            S::MsiUserManaged,
            S::MsiUserUnmanaged,
        ]
        .into_iter()
        .map(|source| InventoryCoverage {
            source,
            status: InventoryCoverageStatus::Complete,
            observed: 0,
            emitted: 0,
            skipped: 0,
            issue_count: 0,
        })
        .collect();
        ReviewInput {
            plan,
            application,
            observed_identity: identity,
            coverage,
            scan_conflicts: 0,
        }
    }

    #[test]
    fn native_complete_and_unprotected_metadata_never_prove_catalog_or_permission() {
        let review = review(
            stored(Protection::NotProtected),
            ReviewComparison::NotAvailable,
        );
        assert_eq!(review.disposition, ReviewDisposition::NeedsEvidence);
        let coverage = review
            .checks
            .iter()
            .find(|row| row.kind == PolicyCheckKind::Coverage)
            .expect("coverage");
        assert_eq!(coverage.status, PolicyStatus::NotEvaluated);
        assert!(review.checks.iter().any(
            |row| row.kind == PolicyCheckKind::Executor && row.status == PolicyStatus::Blocked
        ));
        assert_eq!(review.remaining_preconditions.len(), 6);
        assert!(
            review
                .plan
                .steps()
                .iter()
                .all(|step| !step.action.may_mutate())
        );
        assert_eq!(
            super::review(
                stored(Protection::Protected),
                ReviewComparison::NotAvailable
            )
            .disposition,
            ReviewDisposition::Blocked
        );
    }
}
