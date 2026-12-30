//! Own package provider review. The common journal bridge is created only on
//! the future qualified, separately confirmed intent, never on a read.
use super::{own, owner_now, read_catalogue};
use crate::{
    PlanVersion, Store,
    application::read_plan,
    codec::{decode, encode},
    error::{StorageError, sql},
    inventory::{MAX_IDENTITIES, MAX_IDENTITY_BYTES},
    journal::{
        begin_operation_in, operation, record_intent_in, record_outcome_in,
        transition_operation_with_failure_in,
    },
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use rustyclear_domain::*;
use rustyclear_windows::package_removal::PackageRemovalPrepared;
use serde::Serialize;
use std::{
    num::NonZeroU32,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_ATTEMPTS: u32 = 1024;
const MAX_RECORD: usize = 4096;

pub struct PackageRemovalAnchor {
    owner: UserSid,
    target: PackageDependencyTarget,
    metadata: PackageMetadata,
    prepared_at: TimestampMs,
    expires_at: TimestampMs,
    deadline: Instant,
}
impl PackageRemovalAnchor {
    pub fn owner(&self) -> &UserSid {
        &self.owner
    }
    pub fn identity(&self) -> &PackageIdentity {
        &self.metadata.identity
    }
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct PackageRemovalReviewReport {
    pub target: PackageDependencyTarget,
    pub identity: PackageIdentity,
    pub review: PackageRemovalReview,
    pub launch_qualified: bool,
}
pub struct PackageRemovalAttemptDraft {
    anchor: PackageRemovalAnchor,
    version: PlanVersion,
    proof: PackageRemovalProof,
}
impl PackageRemovalAttemptDraft {
    pub const fn version(&self) -> PlanVersion {
        self.version
    }
    pub const fn target(&self) -> PackageDependencyTarget {
        self.anchor.target
    }
    pub fn proof(&self) -> &PackageRemovalProof {
        &self.proof
    }
}
pub struct PackageRemovalActionConfirmation {
    pub version: PlanVersion,
    pub target: PackageDependencyTarget,
    pub proof: PackageRemovalProof,
    pub effects: PackageRemovalEffectsConsent,
}
pub struct PackageRemovalDurableAttempt {
    origin: PackageRemovalAttemptOrigin,
    owner: UserSid,
}
impl PackageRemovalDurableAttempt {
    pub const fn operation_id(&self) -> OperationId {
        self.origin.key.operation_id
    }
}
fn check_cancel(cancel: &AtomicBool) -> Result<(), StorageError> {
    if cancel.load(Ordering::Acquire) {
        Err(StorageError::PackageCancelled)
    } else {
        Ok(())
    }
}
fn invalid() -> StorageError {
    StorageError::CorruptDatabase
}
fn small<T: Serialize>(v: &T) -> Result<Vec<u8>, StorageError> {
    let bytes = encode(v)?;
    if bytes.len() > MAX_RECORD {
        return Err(StorageError::Limit("package attempt"));
    }
    Ok(bytes)
}
fn canonical<T: Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, StorageError> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD {
        return Err(invalid());
    }
    let v = decode(bytes)?;
    if small(&v)? != bytes {
        return Err(invalid());
    }
    Ok(v)
}
fn counts(connection: &Connection) -> Result<(u32, u32), StorageError> {
    let counts:(u32,u32)=sql("package_attempt_counts",connection.query_row(
        "SELECT (SELECT COUNT(*) FROM package_operation_applications),(SELECT COUNT(*) FROM package_removal_attempts)",[],|r|Ok((r.get(0)?,r.get(1)?))))?;
    if counts.0 > MAX_ATTEMPTS || counts.1 > MAX_ATTEMPTS || counts.0 > counts.1 {
        return Err(invalid());
    }
    Ok(counts)
}
fn read_anchor(
    connection: &Connection,
    owner: UserSid,
    target: PackageDependencyTarget,
    expected: &PackageIdentity,
    wall: TimestampMs,
    effective: TimestampMs,
    mono: Instant,
) -> Result<PackageRemovalAnchor, StorageError> {
    let snapshot = read_catalogue(connection, &owner)?.ok_or(StorageError::PackageStale)?;
    if snapshot.summary.finished_at.is_none_or(|at| at > wall) {
        return Err(StorageError::PackageStale);
    }
    let metadata = &target
        .entry(&snapshot)
        .map_err(|_| StorageError::PackageStale)?
        .metadata;
    if &metadata.identity != expected {
        return Err(StorageError::PackageStale);
    }
    if !package_removal_saved_eligible(metadata) {
        return Err(StorageError::PackageRemovalIneligible);
    }
    let expires_at = TimestampMs::new(
        effective
            .get()
            .checked_add(300_000)
            .ok_or(StorageError::PackageStale)?,
    )
    .map_err(|_| StorageError::PackageStale)?;
    Ok(PackageRemovalAnchor {
        owner,
        target,
        metadata: metadata.clone(),
        prepared_at: wall,
        expires_at,
        deadline: mono + Duration::from_secs(300),
    })
}
fn verify_anchor(
    connection: &Connection,
    a: &PackageRemovalAnchor,
    owner: &UserSid,
    wall: TimestampMs,
    effective: TimestampMs,
    cancel: &AtomicBool,
) -> Result<(), StorageError> {
    check_cancel(cancel)?;
    own(&a.owner, owner)?;
    if wall < a.prepared_at || effective >= a.expires_at || Instant::now() >= a.deadline {
        return Err(StorageError::PackageStale);
    }
    let snapshot = read_catalogue(connection, owner)?.ok_or(StorageError::PackageStale)?;
    let entry = a
        .target
        .entry(&snapshot)
        .map_err(|_| StorageError::PackageStale)?;
    if entry.metadata != a.metadata
        || snapshot
            .summary
            .finished_at
            .is_none_or(|at| at > a.prepared_at)
        || !package_removal_saved_eligible(&entry.metadata)
    {
        return Err(StorageError::PackageStale);
    }
    check_cancel(cancel)
}
fn verify_proof(
    a: &PackageRemovalAnchor,
    p: &PackageRemovalProof,
    wall: TimestampMs,
) -> Result<(), StorageError> {
    p.validate_owner(&a.owner)
        .map_err(|_| StorageError::InvalidRecord("package removal proof"))?;
    if &p.identity != a.identity()
        || p.started_at < a.prepared_at
        || p.finished_at > wall
        || p.finished_at >= a.expires_at
    {
        return Err(StorageError::PackageStale);
    }
    Ok(())
}
fn new_version() -> Result<PlanVersion, StorageError> {
    Ok(PlanVersion {
        id: PlanId::new(),
        revision: PlanRevision::new(1).map_err(|_| invalid())?,
    })
}
impl Store {
    pub fn prepare_package_removal_review(
        &mut self,
        target: PackageDependencyTarget,
        expected: &PackageIdentity,
        cancel: &AtomicBool,
    ) -> Result<PackageRemovalAnchor, StorageError> {
        check_cancel(cancel)?;
        let owner = owner_now()?;
        let mono = Instant::now();
        let (wall, effective) = self.review_clock.now()?;
        let txn = sql(
            "package_removal_review_begin",
            self.connection.unchecked_transaction(),
        )?;
        let anchor = read_anchor(&txn, owner.clone(), target, expected, wall, effective, mono)?;
        own(&owner, &owner_now()?)?;
        check_cancel(cancel)?;
        sql("package_removal_review_end", txn.commit())?;
        Ok(anchor)
    }
    pub fn finish_package_removal_review(
        &mut self,
        a: &PackageRemovalAnchor,
        native: PackageRemovalNative,
        prepared: Option<&PackageRemovalPrepared>,
        cancel: &AtomicBool,
    ) -> Result<PackageRemovalReviewReport, StorageError> {
        check_cancel(cancel)?;
        let owner = owner_now()?;
        let (wall, effective) = self.review_clock.now()?;
        native
            .review
            .validate()
            .map_err(|_| StorageError::InvalidRecord("package removal observation"))?;
        if native.review.status == PackageRemovalReviewStatus::OwnerChanged {
            return Err(StorageError::PackageOwnerUnavailable);
        }
        let positive = native.review.status == PackageRemovalReviewStatus::StandaloneObserved;
        let owner_bound = positive
            || matches!(
                native.review.status,
                PackageRemovalReviewStatus::NotRegistered
                    | PackageRemovalReviewStatus::FamilyNotUnique
                    | PackageRemovalReviewStatus::RelatedPackages
            );
        if positive != prepared.is_some()
            || owner_bound && native.owner.as_ref() != Some(&a.owner)
            || native.owner.as_ref().is_some_and(|o| o != &a.owner)
            || native.identity.as_ref().is_some_and(|i| i != a.identity())
            || native
                .review
                .started_at
                .is_some_and(|at| at < a.prepared_at)
            || native
                .review
                .finished_at
                .is_some_and(|at| at > wall || at >= a.expires_at)
        {
            return Err(StorageError::InvalidRecord("package removal binding"));
        }
        let launch_qualified = if let Some(prepared) = prepared {
            let proof = prepared.proof();
            verify_proof(a, proof, wall)?;
            if native.owner.as_ref() != Some(&a.owner)
                || native.identity.as_ref() != Some(a.identity())
                || !prepared.matches_binding(&a.owner, a.identity())
                || native.review.samples != proof.samples
                || native.review.started_at != Some(proof.started_at)
                || native.review.finished_at != Some(proof.finished_at)
            {
                return Err(StorageError::InvalidRecord("package removal capability"));
            }
            prepared.launch_qualified()
        } else {
            false
        };
        let txn = sql(
            "package_removal_review_recheck",
            self.connection.unchecked_transaction(),
        )?;
        verify_anchor(&txn, a, &owner, wall, effective, cancel)?;
        own(&owner, &owner_now()?)?;
        check_cancel(cancel)?;
        if Instant::now() >= a.deadline {
            return Err(StorageError::PackageStale);
        }
        sql("package_removal_review_recheck_end", txn.commit())?;
        Ok(PackageRemovalReviewReport {
            target: a.target,
            identity: a.identity().clone(),
            review: native.review,
            launch_qualified,
        })
    }
    pub fn prepare_package_removal_attempt(
        &mut self,
        anchor: PackageRemovalAnchor,
        prepared: &PackageRemovalPrepared,
        cancel: &AtomicBool,
    ) -> Result<PackageRemovalAttemptDraft, StorageError> {
        if !prepared.launch_qualified()
            || !prepared.matches_binding(&anchor.owner, anchor.identity())
        {
            return Err(StorageError::Conflict(
                "package removal qualification unavailable",
            ));
        }
        let owner = owner_now()?;
        let (wall, effective) = self.review_clock.now()?;
        let proof = prepared.proof().clone();
        verify_proof(&anchor, &proof, wall)?;
        let txn = sql(
            "package_removal_draft",
            self.connection.unchecked_transaction(),
        )?;
        verify_anchor(&txn, &anchor, &owner, wall, effective, cancel)?;
        own(&owner, &owner_now()?)?;
        sql("package_removal_draft_end", txn.commit())?;
        Ok(PackageRemovalAttemptDraft {
            anchor,
            version: new_version()?,
            proof,
        })
    }
    pub fn begin_package_removal_attempt(
        &mut self,
        draft: PackageRemovalAttemptDraft,
        confirmation: PackageRemovalActionConfirmation,
        prepared: &PackageRemovalPrepared,
        cancel: &AtomicBool,
    ) -> Result<PackageRemovalDurableAttempt, StorageError> {
        if !prepared.launch_qualified()
            || !prepared.matches_binding(&draft.anchor.owner, draft.anchor.identity())
            || prepared.proof() != &draft.proof
        {
            return Err(StorageError::Conflict(
                "package removal qualification unavailable",
            ));
        }
        let owner = owner_now()?;
        let (wall, effective) = self.review_clock.now()?;
        self.begin_package_at(
            draft,
            confirmation,
            &owner,
            (wall, effective),
            cancel,
            || own(&owner, &owner_now()?),
        )
    }
    fn begin_package_at(
        &mut self,
        draft: PackageRemovalAttemptDraft,
        confirmation: PackageRemovalActionConfirmation,
        owner: &UserSid,
        times: (TimestampMs, TimestampMs),
        cancel: &AtomicBool,
        recheck: impl FnOnce() -> Result<(), StorageError>,
    ) -> Result<PackageRemovalDurableAttempt, StorageError> {
        let a = &draft.anchor;
        let (wall, effective) = times;
        if confirmation.version != draft.version
            || confirmation.target != a.target
            || confirmation.proof != draft.proof
            || !confirmation.effects.complete()
        {
            return Err(StorageError::Conflict("package confirmation"));
        }
        verify_proof(a, &draft.proof, wall)?;
        let txn = sql(
            "package_intent_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        verify_anchor(&txn, a, owner, wall, effective, cancel)?;
        crate::review::ensure_no_unresolved_standard(&txn)?;
        let (bridges, attempts) = counts(&txn)?;
        if attempts >= MAX_ATTEMPTS {
            return Err(StorageError::Limit("package attempts"));
        }
        let prior:bool=sql("package_attempt_once",txn.query_row(
            "SELECT EXISTS(SELECT 1 FROM package_removal_attempts WHERE package_id=?1 AND scan_id=?2 AND catalogue_revision=?3)",
            params![a.target.selected_id.to_string(),a.target.scan_id.to_string(),a.target.catalogue_revision],|r|r.get(0)))?;
        if prior {
            return Err(StorageError::Conflict(
                "package confirmation already consumed",
            ));
        }
        let (app, new_bridge) = ensure_bridge(&txn, a, &draft.proof, bridges, cancel)?;
        let plan = Plan::new(
            draft.version.id,
            draft.version.revision,
            app,
            ApplicationScope::User(owner.clone()),
            PlanMode::Standard,
            wall,
            a.expires_at,
            vec![package_step(app)],
        )
        .map_err(|_| StorageError::InvalidRecord("package removal plan"))?;
        sql(
            "package_plan_insert",
            txn.execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,?2,?3,?4)",
                params![
                    plan.id().to_string(),
                    plan.revision().get(),
                    app.to_string(),
                    encode(&plan)?
                ],
            ),
        )?;
        let header = OperationHeader::new(OperationId::new(), &plan, wall)
            .map_err(|_| StorageError::InvalidRecord("package operation"))?;
        begin_operation_in(&txn, &header)?;
        if new_bridge {
            sql("package_bridge_insert",txn.execute("INSERT INTO package_operation_applications(package_id,application_id) VALUES(?1,?2)",
                params![a.target.selected_id.to_string(),app.to_string()]))?;
        }
        bridge_binding(&txn, a.target.selected_id, owner, &draft.proof, app)?;
        for phase in [
            OperationStatus::Preparing,
            OperationStatus::AwaitingConfirmation,
            OperationStatus::Uninstalling,
        ] {
            transition_operation_with_failure_in(&txn, header.id(), phase, wall, None)?;
        }
        let key = StepKey {
            operation_id: header.id(),
            step_index: 0,
            attempt: NonZeroU32::MIN,
        };
        let origin = PackageRemovalAttemptOrigin {
            key,
            plan_id: plan.id(),
            plan_revision: plan.revision(),
            application_id: app,
            target: a.target,
            proof: draft.proof,
            confirmed_at: wall,
            effects: confirmation.effects,
        };
        origin
            .validate()
            .map_err(|_| StorageError::InvalidRecord("package origin"))?;
        record_intent_in(
            &txn,
            &StepIntent {
                key,
                recorded_at: wall,
            },
        )?;
        sql("package_origin_insert",txn.execute(
            "INSERT INTO package_removal_attempts(operation_id,step_index,package_id,application_id,scan_id,catalogue_revision,origin) VALUES(?1,0,?2,?3,?4,?5,?6)",
            params![header.id().to_string(),origin.target.selected_id.to_string(),app.to_string(),origin.target.scan_id.to_string(),origin.target.catalogue_revision,small(&origin)?]))?;
        recheck()?;
        check_cancel(cancel)?;
        if Instant::now() >= a.deadline {
            return Err(StorageError::PackageStale);
        }
        sql("package_intent_commit", txn.commit())?;
        Ok(PackageRemovalDurableAttempt {
            origin,
            owner: owner.clone(),
        })
    }
    pub fn finish_package_removal_attempt(
        &mut self,
        attempt: PackageRemovalDurableAttempt,
        mut observed: PackageRemovalExecutionObservation,
    ) -> Result<PackageRemovalAttemptRecord, StorageError> {
        // After the call the journal must preserve uncertainty even if the
        // current token is lost; never infer exact absence under another owner.
        if owner_now().ok().as_ref() != Some(&attempt.owner)
            && observed.api_attempts != 0
            && observed.post_attempts != 0
        {
            observed.post_state = PackageRemovalPostState::Unavailable;
        }
        let (now, _) = self.review_clock.now()?;
        self.finish_package_at(attempt, observed, now)
    }
    fn finish_package_at(
        &mut self,
        attempt: PackageRemovalDurableAttempt,
        observed: PackageRemovalExecutionObservation,
        now: TimestampMs,
    ) -> Result<PackageRemovalAttemptRecord, StorageError> {
        let origin = attempt.origin;
        let (Some(started), Some(finished)) = (observed.started_at, observed.finished_at) else {
            return Err(StorageError::InvalidRecord("package outcome clock"));
        };
        if started < origin.confirmed_at || finished > now {
            return Err(StorageError::InvalidRecord("package outcome chronology"));
        }
        let disposition = observed
            .journal_disposition()
            .map_err(|_| StorageError::InvalidRecord("package outcome"))?;
        let status = observed
            .final_status()
            .map_err(|_| StorageError::InvalidRecord("package outcome"))?;
        let txn = sql(
            "package_outcome_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let old = read_package_attempt(&txn, origin.key.operation_id)?.ok_or(invalid())?;
        if old.origin != origin || old.observation.is_some() || !old.reconciliation_required {
            return Err(StorageError::Conflict("package outcome already recorded"));
        }
        record_outcome_in(
            &txn,
            &StepOutcome {
                key: origin.key,
                recorded_at: now,
                disposition,
            },
        )?;
        if sql("package_outcome_insert",txn.execute("UPDATE package_removal_attempts SET observation=?2 WHERE operation_id=?1 AND observation IS NULL",
            params![origin.key.operation_id.to_string(),small(&observed)?]))?!=1{
            return Err(StorageError::Conflict("package outcome"));
        }
        if status != OperationStatus::Uninstalling {
            transition_operation_with_failure_in(&txn, origin.key.operation_id, status, now, None)?;
        }
        let actual = read_package_attempt(&txn, origin.key.operation_id)?.ok_or(invalid())?;
        sql("package_outcome_commit", txn.commit())?;
        Ok(actual)
    }

    #[cfg(test)]
    pub(crate) fn fixture_package_removal_begin(
        &mut self,
        owner: &UserSid,
        target: PackageDependencyTarget,
        proof: PackageRemovalProof,
        effects: PackageRemovalEffectsConsent,
        now: TimestampMs,
        cancel: &AtomicBool,
    ) -> Result<PackageRemovalDurableAttempt, StorageError> {
        let anchor = read_anchor(
            &self.connection,
            owner.clone(),
            target,
            &proof.identity,
            proof.started_at,
            proof.started_at,
            Instant::now(),
        )?;
        let version = new_version()?;
        let confirmation = PackageRemovalActionConfirmation {
            version,
            target,
            proof: proof.clone(),
            effects,
        };
        self.begin_package_at(
            PackageRemovalAttemptDraft {
                anchor,
                version,
                proof,
            },
            confirmation,
            owner,
            (now, now),
            cancel,
            || Ok(()),
        )
    }
    #[cfg(test)]
    pub(crate) fn fixture_package_removal_finish(
        &mut self,
        attempt: PackageRemovalDurableAttempt,
        observation: PackageRemovalExecutionObservation,
        now: TimestampMs,
    ) -> Result<PackageRemovalAttemptRecord, StorageError> {
        self.finish_package_at(attempt, observation, now)
    }
}

fn package_step(app: ApplicationId) -> PlanStep {
    PlanStep {
        index: 0,
        action: PlanAction::Uninstall,
        target: PlanTarget::Application(app),
        preconditions: vec![
            Precondition::ScopeVerified,
            Precondition::IdentityRevalidated,
            Precondition::ProtectionChecked,
            Precondition::ConfirmationBoundToRevision,
        ],
    }
}
fn bridge_identity(owner: &UserSid, identity: &PackageIdentity) -> IdentityKey {
    IdentityKey::Msix {
        package_full_name: identity.full_name.clone(),
        scope: MsixScope::User(owner.clone()),
    }
}
fn bridge_record(
    id: ApplicationId,
    owner: &UserSid,
    proof: &PackageRemovalProof,
) -> Result<Application, StorageError> {
    let facts = proof.samples[0].facts.as_ref().ok_or(invalid())?;
    let version = facts.version.ok_or(invalid())?;
    let architecture = match facts.architecture {
        PackageArchitecture::X86 => Architecture::X86,
        PackageArchitecture::X64 => Architecture::X64,
        PackageArchitecture::Arm => Architecture::Arm,
        PackageArchitecture::Arm64 => Architecture::Arm64,
        PackageArchitecture::Neutral => Architecture::Neutral,
        _ => Architecture::Unknown,
    };
    Ok(Application {
        id,
        identity: bridge_identity(owner, &proof.identity),
        name: proof.identity.name.clone(),
        version: Some(format!(
            "{}.{}.{}.{}",
            version.major, version.minor, version.build, version.revision
        )),
        architecture,
        installation_type: InstallationType::Msix,
        installation_source: InstallationSource::PackageManager,
        scope: ApplicationScope::User(owner.clone()),
        observed_at: proof.finished_at,
        publisher: None,
        install_location: None,
        executable: None,
        signature: SignatureStatus::Unknown,
        estimated_size: None,
        installation_date: None,
        protection: Protection::Unknown,
        claims: vec![],
        dependencies: vec![],
    })
}
fn bridge_binding(
    connection: &Connection,
    package: RegisteredPackageId,
    owner: &UserSid,
    proof: &PackageRemovalProof,
    app: ApplicationId,
) -> Result<(), StorageError> {
    proof.validate_owner(owner).map_err(|_| invalid())?;
    let mapped:bool=sql("package_bridge_binding",connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM package_operation_applications b JOIN package_identities p ON p.id=b.package_id WHERE b.package_id=?1 AND b.application_id=?2 AND p.owner_sid=?3 AND p.logical_full_name=?4)",
        params![package.to_string(),app.to_string(),owner.as_str(),proof.identity.logical_full_name()],|r|r.get(0)))?;
    if !mapped {
        return Err(invalid());
    }
    type BoundedBridgeRow = (Option<Vec<u8>>, Option<Vec<u8>>);
    let raw:Option<BoundedBridgeRow>=sql("package_bridge_record_bound",connection.query_row(
        "SELECT CASE WHEN typeof(a.record)='blob' AND length(a.record) BETWEEN 1 AND 4096 THEN a.record END,CASE WHEN typeof(i.identity)='blob' AND length(i.identity) BETWEEN 1 AND 4096 THEN i.identity END FROM applications a JOIN identities i ON i.application_id=a.id WHERE a.id=?1",
        [app.to_string()],|r|Ok((r.get(0)?,r.get(1)?))).optional())?;
    let Some((Some(record), Some(raw_identity))) = raw else {
        return Err(invalid());
    };
    let actual: Application = canonical(&record)?;
    actual.validate().map_err(|_| invalid())?;
    if encode(&actual.identity)? != raw_identity {
        return Err(invalid());
    }
    let expected = bridge_record(app, owner, proof)?;
    if !matches!(&actual.identity,IdentityKey::Msix{package_full_name,scope:MsixScope::User(sid)}
        if sid==owner&&package_full_name.eq_ignore_ascii_case(&proof.identity.full_name))
        || !actual.name.eq_ignore_ascii_case(&expected.name)
        || actual.version != expected.version
        || actual.architecture != expected.architecture
        || actual.observed_at > proof.finished_at
    {
        return Err(invalid());
    }
    // First actual spelling and timestamp are immutable; compare all other
    // metadata to the narrow genuine bridge shape, with no imported claims.
    let mut same = expected;
    same.identity = actual.identity.clone();
    same.name = actual.name.clone();
    same.observed_at = actual.observed_at;
    if same != actual {
        return Err(invalid());
    }
    let unrelated:bool=sql("package_bridge_no_other_sources",connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM identity_aliases WHERE application_id=?1) OR EXISTS(SELECT 1 FROM sources WHERE application_id=?1)",
        [app.to_string()],|r|r.get(0)))?;
    if unrelated {
        return Err(invalid());
    }
    Ok(())
}
fn ensure_bridge(
    connection: &Connection,
    a: &PackageRemovalAnchor,
    proof: &PackageRemovalProof,
    bridges: u32,
    cancel: &AtomicBool,
) -> Result<(ApplicationId, bool), StorageError> {
    let prior: Option<String> = sql(
        "package_bridge_lookup",
        connection
            .query_row(
                "SELECT application_id FROM package_operation_applications WHERE package_id=?1",
                [a.target.selected_id.to_string()],
                |r| r.get(0),
            )
            .optional(),
    )?;
    let prior = prior
        .map(|raw| {
            let id = ApplicationId::parse_str(&raw).map_err(|_| invalid())?;
            if id.to_string() != raw {
                return Err(invalid());
            }
            Ok(id)
        })
        .transpose()?;
    // Preflight exact shared F03 primary+alias capacity before fetching any
    // blob, then reject all unbound exact/logical matches. No identity merge.
    let (n,bytes,bad):(i64,i64,i64)=sql("package_bridge_identity_caps",connection.query_row(
        "SELECT COUNT(*),COALESCE(SUM(length(identity)),0),COALESCE(SUM(CASE WHEN typeof(identity)<>'blob' OR length(identity) NOT BETWEEN 1 AND 2097152 OR typeof(application_id)<>'text' OR length(CAST(application_id AS BLOB))<>36 THEN 1 ELSE 0 END),0) FROM (SELECT identity,application_id FROM identities UNION ALL SELECT identity,application_id FROM identity_aliases)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
    let count = usize::try_from(n).map_err(|_| invalid())?;
    let bytes = usize::try_from(bytes).map_err(|_| invalid())?;
    if bad != 0 || count > MAX_IDENTITIES || bytes > MAX_IDENTITY_BYTES {
        return Err(invalid());
    }
    let mut matched = 0;
    let mut stmt=sql("package_bridge_identity_scan",connection.prepare(
        "SELECT identity,application_id,0 FROM identities UNION ALL SELECT identity,application_id,1 FROM identity_aliases"))?;
    let mut rows = sql("package_bridge_identity_rows", stmt.query([]))?;
    while let Some(row) = sql("package_bridge_identity_row", rows.next())? {
        check_cancel(cancel)?;
        if Instant::now() >= a.deadline {
            return Err(StorageError::PackageStale);
        }
        let raw: Vec<u8> = sql("package_bridge_identity_bytes", row.get(0))?;
        let key: IdentityKey = decode(&raw)?;
        key.validate().map_err(|_| invalid())?;
        if let IdentityKey::Msix {
            package_full_name,
            scope: MsixScope::User(sid),
        } = key
            && sid == a.owner
            && package_full_name.eq_ignore_ascii_case(&proof.identity.full_name)
        {
            let owner: String = sql("package_bridge_identity_owner", row.get(1))?;
            let alias: bool = sql("package_bridge_identity_alias", row.get(2))?;
            if alias || prior.is_none_or(|id| id.to_string() != owner) {
                return Err(StorageError::Conflict("unbound package identity"));
            }
            matched += 1;
        }
    }
    if let Some(app) = prior {
        if matched != 1 {
            return Err(invalid());
        }
        bridge_binding(connection, a.target.selected_id, &a.owner, proof, app)?;
        return Ok((app, false));
    }
    if matched != 0 {
        return Err(invalid());
    }
    if bridges >= MAX_ATTEMPTS || count >= MAX_IDENTITIES {
        return Err(StorageError::Limit("package bridge"));
    }
    let app = ApplicationId::new();
    let record = bridge_record(app, &a.owner, proof)?;
    record
        .validate()
        .map_err(|_| StorageError::InvalidRecord("package bridge"))?;
    let identity = encode(&record.identity)?;
    if bytes
        .checked_add(identity.len())
        .is_none_or(|v| v > MAX_IDENTITY_BYTES)
    {
        return Err(StorageError::Limit("package bridge identity bytes"));
    }
    sql(
        "package_bridge_application",
        connection.execute(
            "INSERT INTO applications(id,record) VALUES(?1,?2)",
            params![app.to_string(), small(&record)?],
        ),
    )?;
    sql(
        "package_bridge_identity",
        connection.execute(
            "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
            params![identity, app.to_string()],
        ),
    )?;
    Ok((app, true))
}

pub(crate) fn reject_package_application(
    connection: &Connection,
    app: ApplicationId,
) -> Result<(), StorageError> {
    let exists: bool = sql(
        "package_bridge_guard",
        connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM package_operation_applications WHERE application_id=?1)",
            [app.to_string()],
            |r| r.get(0),
        ),
    )?;
    if exists {
        Err(StorageError::Conflict("dedicated package application"))
    } else {
        Ok(())
    }
}
pub(crate) fn reject_package_operation(
    connection: &Connection,
    id: OperationId,
) -> Result<(), StorageError> {
    let exists:bool=sql("package_operation_guard",connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM operations o JOIN package_operation_applications b ON b.application_id=o.application_id WHERE o.id=?1) OR EXISTS(SELECT 1 FROM package_removal_attempts WHERE operation_id=?1)",[id.to_string()],|r|r.get(0)))?;
    if exists {
        Err(StorageError::Conflict("dedicated package attempt"))
    } else {
        Ok(())
    }
}
pub(crate) fn reject_package_plan(connection: &Connection, id: PlanId) -> Result<(), StorageError> {
    let exists:bool=sql("package_plan_guard",connection.query_row("SELECT EXISTS(SELECT 1 FROM plans p JOIN package_operation_applications b ON b.application_id=p.application_id WHERE p.id=?1)",[id.to_string()],|r|r.get(0)))?;
    if exists {
        Err(StorageError::Conflict("dedicated package plan"))
    } else {
        Ok(())
    }
}
pub(crate) fn ensure_no_unresolved_package(connection: &Connection) -> Result<(), StorageError> {
    counts(connection)?;
    let unresolved:bool=sql("package_unresolved_guard",connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM package_removal_attempts a LEFT JOIN steps s ON s.operation_id=a.operation_id AND s.step_index=a.step_index WHERE a.observation IS NULL OR s.outcome IS NULL OR s.reconciliation<>0) OR EXISTS(SELECT 1 FROM operations o JOIN package_operation_applications b ON b.application_id=o.application_id WHERE NOT EXISTS(SELECT 1 FROM package_removal_attempts a WHERE a.operation_id=o.id)) OR EXISTS(SELECT 1 FROM package_operation_applications b WHERE NOT EXISTS(SELECT 1 FROM package_removal_attempts a WHERE a.package_id=b.package_id AND a.application_id=b.application_id))",[],|r|r.get(0)))?;
    if unresolved {
        return Err(StorageError::Conflict(
            "package attempt requires reconciliation",
        ));
    }
    let latest: Option<String> = sql(
        "package_latest_attempt",
        connection
            .query_row(
                "SELECT operation_id FROM package_removal_attempts ORDER BY rowid DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional(),
    )?;
    if let Some(raw) = latest {
        let id = OperationId::parse_str(&raw).map_err(|_| invalid())?;
        if id.to_string() != raw
            || read_package_attempt(connection, id)?
                .is_none_or(|r| r.reconciliation_required || r.observation.is_none())
        {
            return Err(invalid());
        }
    }
    Ok(())
}
type AttemptRow = (u32, String, String, String, u32, Vec<u8>, Option<Vec<u8>>);
pub(crate) fn read_package_attempt(
    connection: &Connection,
    id: OperationId,
) -> Result<Option<PackageRemovalAttemptRecord>, StorageError> {
    let row:Option<AttemptRow>=sql("package_attempt_read",connection.query_row(
        "SELECT step_index,package_id,application_id,scan_id,catalogue_revision,origin,observation FROM package_removal_attempts WHERE operation_id=?1",
        [id.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional())?;
    let Some((index, package, app, scan, revision, raw, observed)) = row else {
        return Ok(None);
    };
    let origin: PackageRemovalAttemptOrigin = canonical(&raw)?;
    origin.validate().map_err(|_| invalid())?;
    if origin.key.operation_id != id
        || origin.key.step_index != index
        || origin.target.selected_id.to_string() != package
        || origin.application_id.to_string() != app
        || origin.target.scan_id.to_string() != scan
        || origin.target.catalogue_revision != revision
    {
        return Err(invalid());
    }
    let (header, effective) = operation(connection, id)?;
    let plan = read_plan(connection, header.plan_id(), header.plan_revision())?.ok_or(invalid())?;
    let ApplicationScope::User(owner) = plan.scope() else {
        return Err(invalid());
    };
    if plan.mode() != PlanMode::Standard
        || plan.revision().get() != 1
        || plan.id() != origin.plan_id
        || plan.revision() != origin.plan_revision
        || plan.application_id() != origin.application_id
        || header.application_id() != origin.application_id
        || plan.steps() != [package_step(origin.application_id)]
        || header.created_at() != origin.confirmed_at
        || plan.created_at() != origin.confirmed_at
        || origin.confirmed_at >= plan.expires_at()
    {
        return Err(invalid());
    }
    bridge_binding(
        connection,
        origin.target.selected_id,
        owner,
        &origin.proof,
        origin.application_id,
    )?;
    let(intent,outcome,reconciliation):(Vec<u8>,Option<Vec<u8>>,bool)=sql("package_attempt_step",connection.query_row(
        "SELECT intent,outcome,reconciliation FROM steps WHERE operation_id=?1 AND step_index=0",[id.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
    let intent: StepIntent = decode(&intent)?;
    intent.validate().map_err(|_| invalid())?;
    if intent.key != origin.key || intent.recorded_at != origin.confirmed_at {
        return Err(invalid());
    }
    let observation = observed
        .as_deref()
        .map(canonical::<PackageRemovalExecutionObservation>)
        .transpose()?;
    match (observation, outcome) {
        (None, None)
            if reconciliation
                && header.status() == OperationStatus::Uninstalling
                && effective >= intent.recorded_at => {}
        (Some(observed), Some(raw)) => {
            let outcome: StepOutcome = decode(&raw)?;
            outcome.validate_against(&intent).map_err(|_| invalid())?;
            let (Some(started), Some(finished)) = (observed.started_at, observed.finished_at)
            else {
                return Err(invalid());
            };
            if started < intent.recorded_at
                || finished > outcome.recorded_at
                || outcome.recorded_at != effective
                || observed.journal_disposition().map_err(|_| invalid())? != outcome.disposition
                || observed.final_status().map_err(|_| invalid())? != header.status()
                || reconciliation != outcome.disposition.requires_reconciliation()
            {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    }
    crate::journal::verify_provider_attempt_audit(
        connection,
        origin.key,
        origin.confirmed_at,
        observation.and_then(|o| o.finished_at),
        header.status(),
        effective,
    )?;
    Ok(Some(PackageRemovalAttemptRecord {
        origin,
        observation,
        reconciliation_required: reconciliation,
    }))
}
