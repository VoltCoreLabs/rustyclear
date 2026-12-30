use crate::{
    ApplicationId, ApplicationScope, DomainError, ObjectLocation, ObjectRef, PlanId, PlanRevision,
    RegistryHive, TimestampMs,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanMode {
    DryRun,
    Standard,
    Advanced,
    Deep,
    Forced,
    BackupOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanAction {
    Review,
    CloseProcesses,
    Uninstall,
    BackUp,
    Clean,
    Verify,
}

impl PlanAction {
    pub const fn may_mutate(self) -> bool {
        matches!(
            self,
            Self::CloseProcesses | Self::Uninstall | Self::BackUp | Self::Clean
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanTarget {
    Application(ApplicationId),
    Object(ObjectRef),
}

/// Recorded requirements that a future security engine must actually revalidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Precondition {
    ScopeVerified,
    IdentityRevalidated,
    OwnershipExclusive,
    ProtectionChecked,
    BackupVerified,
    ConfirmationBoundToRevision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub index: u32,
    pub action: PlanAction,
    pub target: PlanTarget,
    pub preconditions: Vec<Precondition>,
}

/// Immutable record, not execution authority. Replanning creates a new revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PlanWire")]
pub struct Plan {
    id: PlanId,
    revision: PlanRevision,
    application_id: ApplicationId,
    scope: ApplicationScope,
    mode: PlanMode,
    created_at: TimestampMs,
    expires_at: TimestampMs,
    steps: Vec<PlanStep>,
}

#[derive(Deserialize)]
struct PlanWire {
    id: PlanId,
    revision: PlanRevision,
    application_id: ApplicationId,
    scope: ApplicationScope,
    mode: PlanMode,
    created_at: TimestampMs,
    expires_at: TimestampMs,
    steps: Vec<PlanStep>,
}

impl TryFrom<PlanWire> for Plan {
    type Error = DomainError;

    fn try_from(wire: PlanWire) -> Result<Self, Self::Error> {
        Self::new(
            wire.id,
            wire.revision,
            wire.application_id,
            wire.scope,
            wire.mode,
            wire.created_at,
            wire.expires_at,
            wire.steps,
        )
    }
}

impl Plan {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: PlanId,
        revision: PlanRevision,
        application_id: ApplicationId,
        scope: ApplicationScope,
        mode: PlanMode,
        created_at: TimestampMs,
        expires_at: TimestampMs,
        steps: Vec<PlanStep>,
    ) -> Result<Self, DomainError> {
        let plan = Self {
            id,
            revision,
            application_id,
            scope,
            mode,
            created_at,
            expires_at,
            steps,
        };
        plan.validate()?;
        Ok(plan)
    }

    pub const fn id(&self) -> PlanId {
        self.id
    }
    pub const fn revision(&self) -> PlanRevision {
        self.revision
    }
    pub const fn application_id(&self) -> ApplicationId {
        self.application_id
    }
    pub fn scope(&self) -> &ApplicationScope {
        &self.scope
    }
    pub const fn mode(&self) -> PlanMode {
        self.mode
    }
    pub const fn created_at(&self) -> TimestampMs {
        self.created_at
    }
    pub const fn expires_at(&self) -> TimestampMs {
        self.expires_at
    }
    pub fn steps(&self) -> &[PlanStep] {
        &self.steps
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.expires_at <= self.created_at || self.steps.is_empty() || self.steps.len() > 100_000
        {
            return Err(DomainError::InvalidPlan);
        }
        if self.mode == PlanMode::BackupOnly {
            let ApplicationScope::User(owner) = &self.scope else {
                return Err(DomainError::InvalidPlan);
            };
            let [step] = self.steps.as_slice() else {
                return Err(DomainError::InvalidPlan);
            };
            let PlanTarget::Object(object) = &step.target else {
                return Err(DomainError::InvalidPlan);
            };
            if step.action != PlanAction::BackUp
                || !matches!(&object.location,ObjectLocation::File{path,identity:Some(id),owner_sid:Some(actual)}
                    if id.file_id!=[0;16] && owner==actual && crate::quarantine_copy_path_safe(path))
                || object
                    .snapshot
                    .logical_bytes
                    .is_none_or(|n| n > crate::MAX_QUARANTINE_COPY_BYTES)
                || object.snapshot.allocated_bytes.is_none()
                || object.snapshot.content_sha256.is_some()
                || step.preconditions
                    != [
                        Precondition::ScopeVerified,
                        Precondition::IdentityRevalidated,
                        Precondition::ProtectionChecked,
                        Precondition::ConfirmationBoundToRevision,
                    ]
            {
                return Err(DomainError::InvalidPlan);
            }
        }
        for (index, step) in self.steps.iter().enumerate() {
            if usize::try_from(step.index).ok() != Some(index)
                || (self.mode == PlanMode::DryRun && step.action.may_mutate())
                || (self.scope == ApplicationScope::Unknown && step.action.may_mutate())
                || step.preconditions.len() > 16
            {
                return Err(DomainError::InvalidPlan);
            }
            match &step.target {
                PlanTarget::Application(id) => {
                    if *id != self.application_id
                        || matches!(step.action, PlanAction::BackUp | PlanAction::Clean)
                    {
                        return Err(DomainError::InvalidPlan);
                    }
                }
                PlanTarget::Object(object) => {
                    object.validate()?;
                    if step.action.may_mutate()
                        && !object_scope_consistent(&self.scope, &object.location)
                    {
                        return Err(DomainError::ScopeMismatch);
                    }
                    if matches!(
                        step.action,
                        PlanAction::CloseProcesses | PlanAction::Uninstall
                    ) {
                        return Err(DomainError::InvalidPlan);
                    }
                }
            }
            if step.action.may_mutate() {
                let required = [
                    Precondition::ScopeVerified,
                    Precondition::IdentityRevalidated,
                    Precondition::ProtectionChecked,
                    Precondition::ConfirmationBoundToRevision,
                ];
                if required
                    .iter()
                    .any(|condition| !step.preconditions.contains(condition))
                {
                    return Err(DomainError::InvalidPlan);
                }
            }
            if step.action == PlanAction::Clean
                && (!step
                    .preconditions
                    .contains(&Precondition::OwnershipExclusive)
                    || !step.preconditions.contains(&Precondition::BackupVerified))
            {
                return Err(DomainError::InvalidPlan);
            }
        }
        Ok(())
    }
}
/// Reject an explicit conflict in a recorded object scope. Missing owner data
/// is not ownership evidence; a future security engine must independently verify it.
fn object_scope_consistent(scope: &ApplicationScope, location: &ObjectLocation) -> bool {
    match location {
        ObjectLocation::RegistryKey { hive, .. } | ObjectLocation::RegistryValue { hive, .. } => {
            match (scope, hive) {
                (ApplicationScope::Machine, RegistryHive::Machine) => true,
                (ApplicationScope::User(expected), RegistryHive::User(actual)) => {
                    expected == actual
                }
                _ => false,
            }
        }
        ObjectLocation::File { owner_sid, .. } | ObjectLocation::Native { sid: owner_sid, .. } => {
            match (scope, owner_sid) {
                (ApplicationScope::User(expected), Some(actual)) => expected == actual,
                (ApplicationScope::Provisioned, Some(_)) => false,
                _ => true,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ObjectId, ObjectSnapshot, RegistryView, UserSid, WindowsText};

    #[test]
    fn mutating_plan_cannot_cross_explicit_registry_scopes() {
        let own = UserSid::new("S-1-5-21-1".into()).expect("SID");
        let other = UserSid::new("S-1-5-21-2".into()).expect("SID");
        let timestamp = TimestampMs::new(1).expect("time");
        let app = ApplicationId::new();
        let create = |hive| {
            Plan::new(
                PlanId::new(),
                PlanRevision::new(1).expect("revision"),
                app,
                ApplicationScope::User(own.clone()),
                PlanMode::Advanced,
                timestamp,
                TimestampMs::new(2).expect("expiration"),
                vec![PlanStep {
                    index: 0,
                    action: PlanAction::Clean,
                    target: PlanTarget::Object(ObjectRef {
                        id: ObjectId::new(),
                        location: ObjectLocation::RegistryKey {
                            hive,
                            view: RegistryView::View64,
                            key: WindowsText::new(vec![65]).expect("key"),
                        },
                        snapshot: ObjectSnapshot {
                            observed_at: timestamp,
                            logical_bytes: None,
                            allocated_bytes: None,
                            content_sha256: None,
                        },
                    }),
                    preconditions: vec![
                        Precondition::ScopeVerified,
                        Precondition::IdentityRevalidated,
                        Precondition::ProtectionChecked,
                        Precondition::ConfirmationBoundToRevision,
                        Precondition::OwnershipExclusive,
                        Precondition::BackupVerified,
                    ],
                }],
            )
        };
        assert!(create(RegistryHive::User(own.clone())).is_ok());
        assert_eq!(
            create(RegistryHive::User(other)),
            Err(DomainError::ScopeMismatch)
        );
        assert_eq!(
            create(RegistryHive::Machine),
            Err(DomainError::ScopeMismatch)
        );
    }
}
