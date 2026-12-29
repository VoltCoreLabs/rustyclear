//! Fail-closed policy decisions used by the read-only reviewer and future
//! object scanners. No function in this module grants authority to mutate.
use rustyclear_domain::{
    Application, ApplicationId, ApplicationScope, Candidate, DataCategory, ObjectLocation,
    Ownership, Plan, PlanAction, PlanMode, PlanTarget, Protection, RegistryHive, ReviewSuggestion,
    TimestampMs, WindowsText,
};
use rustyclear_storage::PlanVersion;
use rustyclear_windows::{
    discovery::registry_key_order,
    security::{FileSecurityError, FileSecurityObservation, observe_file_target},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewBlocker {
    InvalidPlan,
    BindingChanged,
    ClockRollback,
    Expired,
    MutationUnavailable,
    ObjectScanRequired,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewPlanDecision {
    ReviewOnly,
    Blocked(ReviewBlocker),
}

/// Verify immutable review-only structure, version, application scope and UTC
/// freshness from current caller evidence. Never turn a plan into permission.
pub fn assess_review_plan(
    plan: &Plan,
    expected: PlanVersion,
    application_id: ApplicationId,
    scope: &ApplicationScope,
    now: TimestampMs,
) -> ReviewPlanDecision {
    use ReviewBlocker as B;
    use ReviewPlanDecision as D;
    if plan.validate().is_err() {
        return D::Blocked(B::InvalidPlan);
    }
    if plan.id() != expected.id
        || plan.revision() != expected.revision
        || plan.application_id() != application_id
        || plan.scope() != scope
    {
        return D::Blocked(B::BindingChanged);
    }
    if now < plan.created_at() {
        return D::Blocked(B::ClockRollback);
    }
    if now >= plan.expires_at() {
        return D::Blocked(B::Expired);
    }
    if plan.mode() != PlanMode::DryRun
        || plan
            .steps()
            .iter()
            .any(|step| !matches!(step.action, PlanAction::Review | PlanAction::Verify))
    {
        return D::Blocked(B::MutationUnavailable);
    }
    if plan
        .steps()
        .iter()
        .any(|step| !matches!(step.target,PlanTarget::Application(id) if id==application_id))
    {
        return D::Blocked(B::ObjectScanRequired);
    }
    D::ReviewOnly
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateBlocker {
    InvalidRecord,
    ScopeUnverified,
    Protected,
    ProtectionUnknown,
    Shared,
    OwnershipUnknown,
    UserOrSystemData,
    UnknownData,
    InsufficientEvidence,
    BackupNotVerified,
    PhysicalIdentityNotRevalidated,
    ProtectedRegistry,
    RegistryPolicyUnavailable,
    NativeRequiresSupportedApi,
    PhysicalValidatorRejected,
    ExecutorUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateAssessment {
    pub suggestion: ReviewSuggestion,
    pub blockers: Vec<CandidateBlocker>,
}

/// Candidate data is supplied by a scanner, not authority. Preserve the domain
/// review suggestion but explicitly explain blockers, even at confidence 100.
pub fn assess_candidate(candidate: &Candidate, scope: &ApplicationScope) -> CandidateAssessment {
    use CandidateBlocker as B;
    let mut blockers = Vec::new();
    if candidate.validate().is_err() {
        blockers.push(B::InvalidRecord);
    }
    match candidate.protection {
        Protection::Protected => blockers.push(B::Protected),
        Protection::Unknown => blockers.push(B::ProtectionUnknown),
        Protection::NotProtected => {}
    }
    match candidate.ownership {
        Ownership::Shared => blockers.push(B::Shared),
        Ownership::Unknown => blockers.push(B::OwnershipUnknown),
        Ownership::ExclusiveVerified => {}
    }
    match candidate.category {
        DataCategory::UserDocument | DataCategory::UserProfile | DataCategory::System => {
            blockers.push(B::UserOrSystemData)
        }
        DataCategory::Unknown => blockers.push(B::UnknownData),
        _ => {}
    }
    // BackupPossible is not a recorded successful backup.
    blockers.push(B::BackupNotVerified);
    blockers.push(B::PhysicalIdentityNotRevalidated);
    match &candidate.object.location {
        ObjectLocation::RegistryKey { hive, key, .. }
        | ObjectLocation::RegistryValue { hive, key, .. } => {
            if !matches!(
                (scope, hive),
                (ApplicationScope::Machine, RegistryHive::Machine)
            ) && !matches!((scope,hive),(ApplicationScope::User(expected),RegistryHive::User(actual)) if expected==actual)
            {
                blockers.push(B::ScopeUnverified);
            }
            match protected_registry(hive, key) {
                RegistryProtection::Protected => blockers.push(B::ProtectedRegistry),
                RegistryProtection::Unknown => blockers.push(B::RegistryPolicyUnavailable),
                RegistryProtection::NotMatched => {}
            }
        }
        ObjectLocation::File { owner_sid, .. } => {
            if !matches!((scope,owner_sid),(ApplicationScope::User(expected),Some(actual)) if expected==actual)
            {
                blockers.push(B::ScopeUnverified);
            }
            // Native metadata verifier must confirm handle identity/ACL and roots.
        }
        ObjectLocation::Native { .. } => {
            blockers.push(B::NativeRequiresSupportedApi);
            blockers.push(B::ScopeUnverified);
        }
    }
    let raw = candidate.review_suggestion();
    if raw != ReviewSuggestion::StrongEvidence {
        blockers.push(B::InsufficientEvidence);
    }
    let hard = blockers.iter().any(|blocker| {
        matches!(
            blocker,
            B::InvalidRecord
                | B::ScopeUnverified
                | B::Protected
                | B::ProtectionUnknown
                | B::Shared
                | B::OwnershipUnknown
                | B::UserOrSystemData
                | B::UnknownData
                | B::ProtectedRegistry
                | B::RegistryPolicyUnavailable
                | B::NativeRequiresSupportedApi
        )
    });
    blockers.push(B::ExecutorUnavailable);
    CandidateAssessment {
        suggestion: if hard {
            ReviewSuggestion::DoNotSelect
        } else {
            raw
        },
        blockers,
    }
}

/// Native physical validation is only requested for an actual qualifying
/// user file Candidate supplied by a future scanner, never from an app-only
/// review. A successful native observation is metadata evidence, not authority.
pub enum PhysicalCheck {
    NotEligible,
    Matched(FileSecurityObservation),
    Rejected(FileSecurityError),
}
pub struct PhysicalCandidateAssessment {
    pub policy: CandidateAssessment,
    pub physical: PhysicalCheck,
}
pub fn assess_file_candidate(
    application: &Application,
    candidate: &Candidate,
) -> PhysicalCandidateAssessment {
    let mut policy = assess_candidate(candidate, &application.scope);
    if application.protection != Protection::NotProtected {
        let blocker = if application.protection == Protection::Protected {
            CandidateBlocker::Protected
        } else {
            CandidateBlocker::ProtectionUnknown
        };
        if !policy.blockers.contains(&blocker) {
            policy.blockers.push(blocker);
        }
        policy.suggestion = ReviewSuggestion::DoNotSelect;
    }
    if application.validate().is_err()
        || !matches!(candidate.object.location, ObjectLocation::File { .. })
        || policy.suggestion != ReviewSuggestion::StrongEvidence
    {
        return PhysicalCandidateAssessment {
            policy,
            physical: PhysicalCheck::NotEligible,
        };
    }
    match observe_file_target(application, &candidate.object) {
        Ok(evidence) => {
            policy
                .blockers
                .retain(|blocker| *blocker != CandidateBlocker::PhysicalIdentityNotRevalidated);
            PhysicalCandidateAssessment {
                policy,
                physical: PhysicalCheck::Matched(evidence),
            }
        }
        Err(error) => {
            policy.suggestion = ReviewSuggestion::DoNotSelect;
            policy
                .blockers
                .push(CandidateBlocker::PhysicalValidatorRejected);
            PhysicalCandidateAssessment {
                policy,
                physical: PhysicalCheck::Rejected(error),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryProtection {
    Protected,
    NotMatched,
    Unknown,
}

/// Static deny roots, compared by exact Windows ordinal components. A miss
/// never means safe, and no caller may implement arbitrary registry deletion.
pub fn protected_registry(hive: &RegistryHive, key: &WindowsText) -> RegistryProtection {
    if key
        .as_wide()
        .split(|unit| *unit == 92)
        .any(|part| part.is_empty())
    {
        return RegistryProtection::Unknown;
    }
    let shared = [
        r"Software\Microsoft\Windows NT",
        r"Software\Microsoft\Windows",
        r"Software\Classes",
        r"Software\Microsoft\Installer",
    ];
    let machine = [
        r"SYSTEM",
        r"SAM",
        r"SECURITY",
        r"HARDWARE",
        r"BCD00000000",
        r"COMPONENTS",
        r"DRIVERS",
    ];
    let machine_roots: &[&str] = if matches!(hive, RegistryHive::Machine) {
        &machine
    } else {
        &[]
    };
    let roots = shared.iter().chain(machine_roots.iter());
    // Sweeping a hive's Software root or Microsoft root is itself unsafe.
    for root in [r"Software", r"Software\Microsoft"] {
        let expected = match WindowsText::new(root.encode_utf16().collect()) {
            Ok(value) => value,
            Err(_) => return RegistryProtection::Unknown,
        };
        match registry_key_order(key, &expected) {
            Ok(std::cmp::Ordering::Equal) => return RegistryProtection::Protected,
            Ok(_) => {}
            Err(_) => return RegistryProtection::Unknown,
        }
    }
    for root in roots {
        match registry_prefix(key, root) {
            Some(true) => return RegistryProtection::Protected,
            Some(false) => {}
            None => return RegistryProtection::Unknown,
        }
    }
    RegistryProtection::NotMatched
}

fn registry_prefix(key: &WindowsText, root: &str) -> Option<bool> {
    let expected = WindowsText::new(root.encode_utf16().collect()).ok()?;
    let units = key.as_wide();
    let len = expected.as_wide().len();
    if units.len() < len || (units.len() > len && units[len] != 92) {
        return Some(false);
    }
    let prefix = WindowsText::new(units[..len].to_vec()).ok()?;
    registry_key_order(&prefix, &expected)
        .ok()
        .map(|ordering| ordering == std::cmp::Ordering::Equal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        CandidateId, Confidence, Evidence, EvidenceKind, EvidencePolarity, EvidenceSource,
        ObjectId, ObjectRef, ObjectSnapshot, PlanId, PlanRevision, PlanStep, RegistryView,
        RestoreCapability,
    };
    fn time(value: i64) -> TimestampMs {
        TimestampMs::new(value).expect("fixture time")
    }
    fn text(value: &str) -> WindowsText {
        WindowsText::new(value.encode_utf16().collect()).expect("fixture")
    }
    #[test]
    fn stale_wrong_and_mutating_plan_blocked_and_protected_registry_not_selected() {
        let app = ApplicationId::new();
        let scope = ApplicationScope::Machine;
        let id = PlanId::new();
        let rev = PlanRevision::new(1).expect("revision");
        let preview = Plan::new(
            id,
            rev,
            app,
            scope.clone(),
            PlanMode::DryRun,
            time(1),
            time(10),
            vec![PlanStep {
                index: 0,
                action: PlanAction::Review,
                target: PlanTarget::Application(app),
                preconditions: vec![],
            }],
        )
        .expect("review");
        let binding = PlanVersion { id, revision: rev };
        assert_eq!(
            assess_review_plan(&preview, binding, app, &scope, time(2)),
            ReviewPlanDecision::ReviewOnly
        );
        assert_eq!(
            assess_review_plan(&preview, binding, app, &scope, time(10)),
            ReviewPlanDecision::Blocked(ReviewBlocker::Expired)
        );
        assert_eq!(
            assess_review_plan(&preview, binding, app, &scope, time(0)),
            ReviewPlanDecision::Blocked(ReviewBlocker::ClockRollback)
        );
        assert_eq!(
            assess_review_plan(
                &preview,
                PlanVersion {
                    id,
                    revision: PlanRevision::new(2).expect("revision")
                },
                app,
                &scope,
                time(2)
            ),
            ReviewPlanDecision::Blocked(ReviewBlocker::BindingChanged)
        );
        let other = Plan::new(
            id,
            rev,
            app,
            scope.clone(),
            PlanMode::Standard,
            time(1),
            time(10),
            preview.steps().to_vec(),
        )
        .expect("non-preview");
        assert_eq!(
            assess_review_plan(&other, binding, app, &scope, time(2)),
            ReviewPlanDecision::Blocked(ReviewBlocker::MutationUnavailable)
        );

        let candidate = Candidate {
            id: CandidateId::new(),
            object: ObjectRef {
                id: ObjectId::new(),
                location: ObjectLocation::RegistryKey {
                    hive: RegistryHive::Machine,
                    view: RegistryView::View64,
                    key: text("sYsTeM\\Fixture"),
                },
                snapshot: ObjectSnapshot {
                    observed_at: time(1),
                    logical_bytes: None,
                    allocated_bytes: None,
                    content_sha256: None,
                },
            },
            evidence: vec![Evidence {
                source: EvidenceSource::Registry,
                kind: EvidenceKind::VerifiedExclusiveOwnership,
                polarity: EvidencePolarity::Positive,
                observed_at: time(1),
                explanation: "synthetic".into(),
            }],
            confidence: Confidence::new(100).expect("confidence"),
            ownership: Ownership::ExclusiveVerified,
            protection: Protection::NotProtected,
            category: DataCategory::ProgramFile,
            size_bytes: None,
            restore: RestoreCapability::BackupPossible,
        };
        assert_eq!(
            candidate.review_suggestion(),
            ReviewSuggestion::StrongEvidence
        );
        let assessment = assess_candidate(&candidate, &scope);
        assert_eq!(assessment.suggestion, ReviewSuggestion::DoNotSelect);
        assert!(
            assessment
                .blockers
                .contains(&CandidateBlocker::ProtectedRegistry)
        );
        assert!(
            assessment
                .blockers
                .contains(&CandidateBlocker::ExecutorUnavailable)
        );
        assert_eq!(
            protected_registry(&RegistryHive::Machine, &text("Systematic\\Fixture")),
            RegistryProtection::NotMatched
        );
    }
}
