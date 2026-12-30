//! One exact current own registered provider. Durable intent and outcome are
//! atomic with their sidecar; no SQLite transaction is held during execution.
use super::*;
use crate::{
    application::read_plan,
    journal::{
        begin_operation_in, operation, record_intent_in, record_outcome_in,
        transition_operation_with_failure_in,
    },
};
use rustyclear_domain::{
    ObjectId, OperationHeader, OperationId, OperationPhaseTransition, OperationStatus,
    StandardAttemptOrigin, StandardAttemptRecord, StandardExecutionObservation,
    StandardImageObservation, StandardPreparationStatus, StandardProviderReview, StepIntent,
    StepKey, StepOutcome,
};
use rustyclear_windows::standard_uninstall::StandardPrepared;
use std::num::NonZeroU32;

const RECORD_BOUND: usize = 4096;

#[derive(Clone, PartialEq, Eq)]
pub struct StandardUninstallReviewReport {
    pub target: UninstallPreflightTarget,
    pub expected_object: ObjectId,
    pub review: StandardProviderReview,
    pub launch_qualified: bool,
}

/// A possible future exact action, not saved on mere review. Only an opaque
/// qualified native image can prepare it. Never clone or deserialize it.
pub struct StandardAttemptDraft {
    anchor: UninstallPreflightAnchor,
    version: PlanVersion,
    image: StandardImageObservation,
}
impl StandardAttemptDraft {
    pub const fn version(&self) -> PlanVersion {
        self.version
    }
    pub fn target(&self) -> UninstallPreflightTarget {
        self.anchor.target()
    }
    pub fn image(&self) -> &StandardImageObservation {
        &self.image
    }
}

/// Explicit second gesture must cover the exact new plan and actual reviewed
/// endpoint/signer. This request is not an executable capability.
pub struct StandardActionConfirmation {
    pub version: PlanVersion,
    pub target: UninstallPreflightTarget,
    pub image: StandardImageObservation,
}

/// Created only by a successful committed intent transaction. Consumed on
/// outcome, never restored from a database on restart.
pub struct StandardDurableAttempt {
    origin: StandardAttemptOrigin,
}

impl StandardDurableAttempt {
    pub const fn operation_id(&self) -> OperationId {
        self.origin.key.operation_id
    }
}

fn encode_small<T: Serialize>(value: &T) -> Result<Vec<u8>, StorageError> {
    let bytes = encode(value)?;
    if bytes.len() > RECORD_BOUND {
        return Err(StorageError::Limit("standard attempt"));
    }
    Ok(bytes)
}
fn decode_small<T: serde::de::DeserializeOwned + Serialize>(
    bytes: &[u8],
) -> Result<T, StorageError> {
    if bytes.is_empty() || bytes.len() > RECORD_BOUND {
        return Err(StorageError::CorruptDatabase);
    }
    let value = decode(bytes)?;
    if encode_small(&value)? != bytes {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(value)
}

fn eligible_binding(
    binding: &UninstallProviderBinding,
    expected: ObjectId,
) -> Result<(), StorageError> {
    if !matches!(
        (&binding.scope, &binding.selected),
        (ApplicationScope::User(owner), IdentityKey::Arp {hive: RegistryHive::User(sid),view:RegistryView::Shared,..})
        if owner == sid && owner == &binding.owner
    ) || binding
        .arp
        .as_ref()
        .is_none_or(|arp| !arp.files.iter().any(|file| file.object_id == expected))
    {
        return Err(StorageError::UninstallPreflightIneligible);
    }
    Ok(())
}

/// The UI's displayed endpoint is an equality guard, never a path selector.
fn verify_displayed_endpoint(
    binding: &UninstallProviderBinding,
    expected: ObjectId,
    endpoint: &str,
) -> Result<(), StorageError> {
    eligible_binding(binding, expected)?;
    let file = binding
        .arp
        .as_ref()
        .and_then(|arp| arp.files.iter().find(|file| file.object_id == expected))
        .ok_or(StorageError::UninstallPreflightIneligible)?;
    if !rustyclear_domain::standard_review_label_safe(endpoint, 4096)
        || !endpoint
            .encode_utf16()
            .eq(file.path.as_wide().iter().copied())
    {
        return Err(StorageError::UninstallPreflightStale);
    }
    Ok(())
}

fn exact_image(
    binding: &UninstallProviderBinding,
    anchor: &UninstallPreflightAnchor,
    expected: ObjectId,
    image: &StandardImageObservation,
    now: TimestampMs,
) -> Result<(), StorageError> {
    verify_displayed_endpoint(binding, expected, &image.endpoint)?;
    image
        .validate()
        .map_err(|_| StorageError::InvalidRecord("standard image observation"))?;
    if image.matched_object != expected
        || image.started_at < anchor.prepared_at
        || image.finished_at > now
        || image.finished_at >= anchor.expires_at
    {
        return Err(StorageError::UninstallPreflightStale);
    }
    Ok(())
}

fn verify_anchor(
    connection: &Connection,
    anchor: &UninstallPreflightAnchor,
    owner: &UserSid,
    times: &ReadTimes,
    cancel: &AtomicBool,
) -> Result<(), StorageError> {
    check_cancel(cancel)?;
    if owner != &anchor.binding.owner {
        return Err(StorageError::UninstallPreflightOwnerUnavailable);
    }
    if times.effective >= anchor.expires_at
        || times.now < anchor.prepared_at
        || Instant::now() >= anchor.deadline
    {
        return Err(StorageError::UninstallPreflightStale);
    }
    let (actual, seal, expires) = read_binding(connection, &anchor.request, owner, times, cancel)?;
    if expires != anchor.expires_at || seal != anchor.seal || !actual.same_binding(&anchor.binding)
    {
        return Err(StorageError::UninstallPreflightStale);
    }
    check_cancel(cancel)?;
    if Instant::now() >= anchor.deadline {
        return Err(StorageError::UninstallPreflightStale);
    }
    Ok(())
}

fn current_owner() -> Result<UserSid, StorageError> {
    rustyclear_windows::uninstall::current_uninstall_owner()
        .ok_or(StorageError::UninstallPreflightOwnerUnavailable)
}
fn same_current_owner(owner: &UserSid) -> Result<(), StorageError> {
    if &current_owner()? != owner {
        return Err(StorageError::UninstallPreflightOwnerUnavailable);
    }
    Ok(())
}

impl Store {
    pub fn prepare_standard_review(
        &mut self,
        request: &UninstallProviderRequest,
        expected: ObjectId,
        expected_endpoint: &str,
        cancel: &AtomicBool,
    ) -> Result<UninstallPreflightAnchor, StorageError> {
        let anchor = self.prepare_uninstall_preflight(request, cancel)?;
        verify_displayed_endpoint(anchor.binding(), expected, expected_endpoint)?;
        Ok(anchor)
    }

    pub fn finish_standard_review(
        &mut self,
        anchor: &UninstallPreflightAnchor,
        expected: ObjectId,
        review: StandardProviderReview,
        prepared: Option<&StandardPrepared>,
        cancel: &AtomicBool,
    ) -> Result<StandardUninstallReviewReport, StorageError> {
        check_cancel(cancel)?;
        let owner = current_owner()?;
        let monotonic = Instant::now();
        let (now, effective) = self.review_clock.now().map_err(stale)?;
        review
            .validate()
            .map_err(|_| StorageError::InvalidRecord("standard review"))?;
        eligible_binding(anchor.binding(), expected)?;
        if let Some(image) = &review.image {
            exact_image(anchor.binding(), anchor, expected, image, now)?;
        }
        if (review.status == StandardPreparationStatus::VerifiedImage) != prepared.is_some() {
            return Err(StorageError::InvalidRecord(
                "standard native proof absent or contradictory",
            ));
        }
        let launch_qualified = if let Some(prepared) = prepared {
            if review.image.as_ref() != Some(prepared.observation())
                || !prepared.matches_binding(anchor.binding())
            {
                return Err(StorageError::InvalidRecord("standard native capability"));
            }
            prepared.launch_qualified()
        } else {
            false
        };
        let txn = sql(
            "standard_review_read",
            self.connection.unchecked_transaction(),
        )?;
        verify_anchor(
            &txn,
            anchor,
            &owner,
            &ReadTimes {
                now,
                effective,
                monotonic,
            },
            cancel,
        )?;
        same_current_owner(&owner)?;
        check_cancel(cancel)?;
        if Instant::now() >= anchor.deadline {
            return Err(StorageError::UninstallPreflightStale);
        }
        sql("standard_review_end", txn.commit())?;
        Ok(StandardUninstallReviewReport {
            target: anchor.target(),
            expected_object: expected,
            review,
            launch_qualified,
        })
    }

    /// The current build cannot make this draft: the native launch gate is
    /// immutable false. Keep the actual future pipeline and tested transaction
    /// separate from the ordinary read-only review.
    pub fn prepare_standard_attempt(
        &mut self,
        anchor: UninstallPreflightAnchor,
        prepared: &StandardPrepared,
        cancel: &AtomicBool,
    ) -> Result<StandardAttemptDraft, StorageError> {
        if !prepared.launch_qualified() || !prepared.matches_binding(anchor.binding()) {
            return Err(StorageError::Conflict(
                "standard launch qualification unavailable",
            ));
        }
        let image = prepared.observation().clone();
        let review = StandardProviderReview {
            status: StandardPreparationStatus::VerifiedImage,
            image: Some(image.clone()),
        };
        let verified = self.finish_standard_review(
            &anchor,
            image.matched_object,
            review,
            Some(prepared),
            cancel,
        )?;
        if !verified.launch_qualified {
            return Err(StorageError::Conflict(
                "standard launch qualification unavailable",
            ));
        }
        Ok(StandardAttemptDraft {
            anchor,
            image,
            version: new_standard_version()?,
        })
    }

    /// Consume the exact second confirmation and native capability reference.
    /// No system effect until this transaction has committed successfully.
    pub fn begin_standard_attempt(
        &mut self,
        draft: StandardAttemptDraft,
        confirmation: StandardActionConfirmation,
        prepared: &StandardPrepared,
        cancel: &AtomicBool,
    ) -> Result<StandardDurableAttempt, StorageError> {
        if !prepared.launch_qualified()
            || !prepared.matches_binding(draft.anchor.binding())
            || prepared.observation() != &draft.image
        {
            return Err(StorageError::Conflict(
                "standard launch qualification unavailable",
            ));
        }
        let owner = current_owner()?;
        let monotonic = Instant::now();
        let (now, effective) = self.review_clock.now().map_err(stale)?;
        self.begin_standard_times(
            draft,
            confirmation,
            &owner,
            ReadTimes {
                now,
                effective,
                monotonic,
            },
            cancel,
            || same_current_owner(&owner),
        )
    }

    /// Outcome recording is not cancelled after the intent committed. Actual
    /// missing/invalid clock or a failed write leaves the durable intent open.
    pub fn finish_standard_attempt(
        &mut self,
        attempt: StandardDurableAttempt,
        observation: StandardExecutionObservation,
    ) -> Result<StandardAttemptRecord, StorageError> {
        let (now, _) = self.review_clock.now().map_err(stale)?;
        self.finish_standard_at(attempt, observation, now)
    }

    pub fn standard_attempt(
        &self,
        id: OperationId,
    ) -> Result<Option<StandardAttemptRecord>, StorageError> {
        let txn = sql(
            "standard_read_begin",
            self.connection.unchecked_transaction(),
        )?;
        let record = read_standard_attempt(&txn, id)?;
        sql("standard_read_end", txn.commit())?;
        Ok(record)
    }

    fn begin_standard_times(
        &mut self,
        draft: StandardAttemptDraft,
        confirmation: StandardActionConfirmation,
        owner: &UserSid,
        times: ReadTimes,
        cancel: &AtomicBool,
        recheck_owner: impl FnOnce() -> Result<(), StorageError>,
    ) -> Result<StandardDurableAttempt, StorageError> {
        check_cancel(cancel)?;
        if confirmation.version != draft.version
            || confirmation.target != draft.target()
            || confirmation.image != draft.image
        {
            return Err(StorageError::UninstallPreflightStale);
        }
        let anchor = &draft.anchor;
        exact_image(
            anchor.binding(),
            anchor,
            draft.image.matched_object,
            &draft.image,
            times.now,
        )?;
        let txn = sql(
            "standard_intent_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        // The reused begin-operation transaction helper enforces the global
        // unresolved guard for all non-DryRun plans before commit.
        verify_anchor(&txn, anchor, owner, &times, cancel)?;
        let plan = standard_plan(draft.version, anchor, times.now)?;
        // This is a new non-preview PlanId. Never revise or promote the
        // read-only sealed family; one attempt per exact prior review.
        let prior:bool=sql("standard_plan_unique",txn.query_row(
            "SELECT EXISTS(SELECT 1 FROM plans WHERE id=?1) OR EXISTS(SELECT 1 FROM standard_uninstall_attempts WHERE review_plan_id=?2 AND review_revision=?3)",
            params![plan.id().to_string(),anchor.request.version.id.to_string(),anchor.request.version.revision.get()],|r|r.get(0)))?;
        if prior {
            return Err(StorageError::Conflict(
                "standard confirmation already consumed",
            ));
        }
        sql(
            "standard_plan_insert",
            txn.execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,?2,?3,?4)",
                params![
                    plan.id().to_string(),
                    plan.revision().get(),
                    plan.application_id().to_string(),
                    encode(&plan)?
                ],
            ),
        )?;
        let header = OperationHeader::new(OperationId::new(), &plan, times.now)
            .map_err(|_| StorageError::InvalidRecord("standard operation"))?;
        begin_operation_in(&txn, &header)?;
        for phase in [
            OperationStatus::Preparing,
            OperationStatus::AwaitingConfirmation,
            OperationStatus::Uninstalling,
        ] {
            transition_operation_with_failure_in(&txn, header.id(), phase, times.now, None)?;
        }
        let key = StepKey {
            operation_id: header.id(),
            step_index: 0,
            attempt: NonZeroU32::MIN,
        };
        let origin = StandardAttemptOrigin {
            key,
            review_plan_id: anchor.request.version.id,
            review_revision: anchor.request.version.revision,
            graph_id: anchor
                .binding
                .arp
                .as_ref()
                .ok_or(StorageError::UninstallPreflightIneligible)?
                .scan_id,
            matched_object: draft.image.matched_object,
            proof_at: draft.image.finished_at,
            confirmed_at: times.now,
        };
        origin
            .validate()
            .map_err(|_| StorageError::InvalidRecord("standard origin"))?;
        record_intent_in(
            &txn,
            &StepIntent {
                key,
                recorded_at: times.now,
            },
        )?;
        sql("standard_origin_insert",txn.execute(
            "INSERT INTO standard_uninstall_attempts(operation_id,step_index,review_plan_id,review_revision,graph_id,matched_object,origin) VALUES(?1,0,?2,?3,?4,?5,?6)",
            params![header.id().to_string(),origin.review_plan_id.to_string(),origin.review_revision.get(),origin.graph_id.to_string(),origin.matched_object.to_string(),encode_small(&origin)?]))?;
        recheck_owner()?;
        check_cancel(cancel)?;
        if Instant::now() >= anchor.deadline {
            return Err(StorageError::UninstallPreflightStale);
        }
        sql("standard_intent_commit", txn.commit())?;
        Ok(StandardDurableAttempt { origin })
    }

    fn finish_standard_at(
        &mut self,
        attempt: StandardDurableAttempt,
        observation: StandardExecutionObservation,
        now: TimestampMs,
    ) -> Result<StandardAttemptRecord, StorageError> {
        let origin = attempt.origin;
        let (Some(started), Some(finished)) = (observation.started_at, observation.finished_at)
        else {
            return Err(StorageError::InvalidRecord("standard observation clock"));
        };
        if started < origin.confirmed_at || finished > now {
            return Err(StorageError::InvalidRecord(
                "standard observation chronology",
            ));
        }
        let disposition = observation
            .journal_disposition()
            .map_err(|_| StorageError::InvalidRecord("standard outcome"))?;
        let final_status = observation
            .final_status()
            .map_err(|_| StorageError::InvalidRecord("standard outcome"))?;
        let txn = sql(
            "standard_outcome_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let old = read_standard_attempt(&txn, origin.key.operation_id)?
            .ok_or(StorageError::NotFound("standard intent"))?;
        if old.origin != origin || old.observation.is_some() || !old.reconciliation_required {
            return Err(StorageError::Conflict("standard outcome already recorded"));
        }
        record_outcome_in(
            &txn,
            &StepOutcome {
                key: origin.key,
                recorded_at: now,
                disposition,
            },
        )?;
        let changed=sql("standard_observation_insert",txn.execute(
            "UPDATE standard_uninstall_attempts SET observation=?2 WHERE operation_id=?1 AND observation IS NULL",
            params![origin.key.operation_id.to_string(),encode_small(&observation)?]))?;
        if changed != 1 {
            return Err(StorageError::Conflict("standard observation"));
        }
        if final_status != OperationStatus::Uninstalling {
            transition_operation_with_failure_in(
                &txn,
                origin.key.operation_id,
                final_status,
                now,
                None,
            )?;
        }
        let actual = read_standard_attempt(&txn, origin.key.operation_id)?
            .ok_or(StorageError::CorruptDatabase)?;
        sql("standard_outcome_commit", txn.commit())?;
        Ok(actual)
    }

    #[cfg(test)]
    pub(crate) fn fixture_standard_begin(
        &mut self,
        anchor: UninstallPreflightAnchor,
        image: StandardImageObservation,
        owner: &UserSid,
        now: TimestampMs,
        cancel: &AtomicBool,
    ) -> Result<StandardDurableAttempt, StorageError> {
        let draft = StandardAttemptDraft {
            anchor,
            image: image.clone(),
            version: new_standard_version()?,
        };
        let confirmation = StandardActionConfirmation {
            version: draft.version,
            target: draft.target(),
            image,
        };
        self.begin_standard_times(
            draft,
            confirmation,
            owner,
            ReadTimes {
                now,
                effective: now,
                monotonic: Instant::now(),
            },
            cancel,
            || Ok(()),
        )
    }
    #[cfg(test)]
    pub(crate) fn fixture_standard_finish(
        &mut self,
        attempt: StandardDurableAttempt,
        observation: StandardExecutionObservation,
        now: TimestampMs,
    ) -> Result<StandardAttemptRecord, StorageError> {
        self.finish_standard_at(attempt, observation, now)
    }
}

fn new_standard_version() -> Result<PlanVersion, StorageError> {
    Ok(PlanVersion {
        id: PlanId::new(),
        revision: PlanRevision::new(1).map_err(|_| StorageError::CorruptDatabase)?,
    })
}
fn standard_step(app: ApplicationId) -> PlanStep {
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
fn standard_plan(
    version: PlanVersion,
    anchor: &UninstallPreflightAnchor,
    now: TimestampMs,
) -> Result<Plan, StorageError> {
    Plan::new(
        version.id,
        version.revision,
        anchor.request.review.application_id,
        anchor.binding.scope.clone(),
        PlanMode::Standard,
        now,
        anchor.expires_at,
        vec![standard_step(anchor.request.review.application_id)],
    )
    .map_err(|_| StorageError::InvalidRecord("standard plan"))
}

pub(crate) fn ensure_no_unresolved_standard(connection: &Connection) -> Result<(), StorageError> {
    let unresolved:bool=sql("standard_unresolved_guard",connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM standard_uninstall_attempts a LEFT JOIN steps s ON s.operation_id=a.operation_id AND s.step_index=a.step_index WHERE a.observation IS NULL OR s.outcome IS NULL OR s.reconciliation<>0)",
        [],|r|r.get(0)))?;
    if unresolved {
        Err(StorageError::Conflict(
            "standard attempt requires reconciliation",
        ))
    } else {
        let latest:Option<String>=sql("standard_latest_attempt_guard",connection.query_row(
            "SELECT operation_id FROM standard_uninstall_attempts ORDER BY rowid DESC LIMIT 1",[],|r|r.get(0)).optional())?;
        if let Some(raw) = latest {
            let id = OperationId::parse_str(&raw).map_err(|_| StorageError::CorruptDatabase)?;
            if id.to_string() != raw
                || read_standard_attempt(connection, id)?.is_none_or(|record| {
                    record.reconciliation_required || record.observation.is_none()
                })
            {
                return Err(StorageError::CorruptDatabase);
            }
        }
        Ok(())
    }
}
pub(crate) fn reject_standard_operation(
    connection: &Connection,
    id: OperationId,
) -> Result<(), StorageError> {
    let exists: bool = sql(
        "standard_operation_guard",
        connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM standard_uninstall_attempts WHERE operation_id=?1)",
            [id.to_string()],
            |r| r.get(0),
        ),
    )?;
    if exists {
        Err(StorageError::Conflict("dedicated standard attempt"))
    } else {
        Ok(())
    }
}
pub(crate) fn reject_standard_plan(
    connection: &Connection,
    id: PlanId,
) -> Result<(), StorageError> {
    let exists:bool=sql("standard_plan_guard",connection.query_row("SELECT EXISTS(SELECT 1 FROM standard_uninstall_attempts a JOIN operations o ON o.id=a.operation_id WHERE o.plan_id=?1)",[id.to_string()],|r|r.get(0)))?;
    if exists {
        Err(StorageError::Conflict("dedicated standard plan"))
    } else {
        Ok(())
    }
}

type AttemptRow = (u32, String, u32, String, String, Vec<u8>, Option<Vec<u8>>);
pub(crate) fn read_standard_attempt(
    connection: &Connection,
    id: OperationId,
) -> Result<Option<StandardAttemptRecord>, StorageError> {
    let row:Option<AttemptRow>=sql("standard_record_read",connection.query_row(
        "SELECT step_index,review_plan_id,review_revision,graph_id,matched_object,origin,observation FROM standard_uninstall_attempts WHERE operation_id=?1",
        [id.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional())?;
    let Some((index, parent, revision, graph, matched, raw, observed)) = row else {
        return Ok(None);
    };
    let origin: StandardAttemptOrigin = decode_small(&raw)?;
    origin
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    if origin.key.operation_id != id
        || origin.key.step_index != index
        || origin.review_plan_id.to_string() != parent
        || origin.review_revision.get() != revision
        || origin.graph_id.to_string() != graph
        || origin.matched_object.to_string() != matched
    {
        return Err(StorageError::CorruptDatabase);
    }
    let (header, effective) = operation(connection, id)?;
    let plan = read_plan(connection, header.plan_id(), header.plan_revision())?
        .ok_or(StorageError::CorruptDatabase)?;
    if plan.mode() != PlanMode::Standard
        || plan.revision().get() != 1
        || plan.id() == origin.review_plan_id
        || plan.application_id() != header.application_id()
        || !matches!(plan.scope(), ApplicationScope::User(_))
        || plan.steps() != [standard_step(plan.application_id())]
        || header.created_at() != origin.confirmed_at
        || plan.created_at() != origin.confirmed_at
    {
        return Err(StorageError::CorruptDatabase);
    }
    let parent = seal::read(
        connection,
        PlanVersion {
            id: origin.review_plan_id,
            revision: origin.review_revision,
        },
    )?;
    let identity: IdentityKey = decode(&parent.identity)?;
    if parent.sealed.is_none()
        || parent.plan.scope() != plan.scope()
        || parent.plan.application_id() != plan.application_id()
        || parent.plan.expires_at() != plan.expires_at()
        || origin.proof_at < parent.plan.created_at()
        || !matches!((&identity,plan.scope()),(IdentityKey::Arp{hive:RegistryHive::User(a),view:RegistryView::Shared,..},ApplicationScope::User(b)) if a==b)
    {
        return Err(StorageError::CorruptDatabase);
    }
    let graph_header = read_header(connection, origin.graph_id)?;
    if graph_header.version
        != (PlanVersion {
            id: origin.review_plan_id,
            revision: origin.review_revision,
        })
        || graph_header.application_id != plan.application_id()
        || graph_header.finished_at > origin.proof_at
        || graph_header.mode.is_none()
        || graph_header.file_scope.is_none()
    {
        return Err(StorageError::CorruptDatabase);
    }
    let (root_ordinal,ordinal):(u32,u32)=sql("standard_graph_refs",connection.query_row(
        "SELECT (SELECT MIN(e.ordinal) FROM evidence_objects e JOIN evidence_file_object_provenance f ON f.scan_id=e.scan_id AND f.ordinal=e.ordinal WHERE e.scan_id=?1 AND e.source=1 AND f.origin<>4),ordinal FROM evidence_objects WHERE scan_id=?1 AND object_id=?2",
        params![&graph,&matched],|r|Ok((r.get(0)?,r.get(1)?))))?;
    if root_ordinal >= ordinal || ordinal >= graph_header.row_count {
        return Err(StorageError::CorruptDatabase);
    }
    let root = read_object(connection, &graph_header, root_ordinal)?;
    root_witness(&root, &graph_header, plan.scope(), &[])
        .map_err(|_| StorageError::CorruptDatabase)?;
    let file = read_object(connection, &graph_header, ordinal)?;
    if file_witness(&root, &file, plan.application_id(), plan.scope(), &[])?.is_none() {
        return Err(StorageError::CorruptDatabase);
    }
    let (intent,outcome,reconciliation):(Vec<u8>,Option<Vec<u8>>,bool)=sql("standard_journal_step",connection.query_row(
        "SELECT intent,outcome,reconciliation FROM steps WHERE operation_id=?1 AND step_index=0",[id.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))))?;
    let intent: StepIntent = decode(&intent)?;
    intent
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    if intent.key != origin.key || intent.recorded_at != origin.confirmed_at {
        return Err(StorageError::CorruptDatabase);
    }
    let observation = observed
        .as_deref()
        .map(decode_small::<StandardExecutionObservation>)
        .transpose()?;
    match (observation, outcome) {
        (None, None)
            if reconciliation
                && header.status() == OperationStatus::Uninstalling
                && effective >= intent.recorded_at => {}
        (Some(observation), Some(raw)) => {
            let outcome: StepOutcome = decode(&raw)?;
            outcome
                .validate_against(&intent)
                .map_err(|_| StorageError::CorruptDatabase)?;
            let (Some(started), Some(finished)) = (observation.started_at, observation.finished_at)
            else {
                return Err(StorageError::CorruptDatabase);
            };
            if started < intent.recorded_at
                || finished > outcome.recorded_at
                || outcome.recorded_at > effective
                || observation
                    .journal_disposition()
                    .map_err(|_| StorageError::CorruptDatabase)?
                    != outcome.disposition
                || observation
                    .final_status()
                    .map_err(|_| StorageError::CorruptDatabase)?
                    != header.status()
                || reconciliation != outcome.disposition.requires_reconciliation()
            {
                return Err(StorageError::CorruptDatabase);
            }
        }
        _ => return Err(StorageError::CorruptDatabase),
    }
    verify_attempt_audit(
        connection,
        &origin,
        observation.as_ref(),
        header.status(),
        effective,
    )?;
    Ok(Some(StandardAttemptRecord {
        origin,
        observation,
        reconciliation_required: reconciliation,
    }))
}

// Exact post-v6 phase/intent/outcome chronology, including the missing-outcome
// interruption. No legacy phase or synthetic terminal state is reconstructed.
fn verify_attempt_audit(
    connection: &Connection,
    origin: &StandardAttemptOrigin,
    observed: Option<&StandardExecutionObservation>,
    status: OperationStatus,
    effective: TimestampMs,
) -> Result<(), StorageError> {
    let terminal = status != OperationStatus::Uninstalling;
    let expected = 5 + usize::from(observed.is_some()) + usize::from(terminal);
    let mut statement = sql("standard_audit_rows",connection.prepare(
        "SELECT a.event,a.step_index,a.recorded_at,p.record,a.sequence,(SELECT legacy_audit_through FROM history_version WHERE singleton=1) FROM audit a LEFT JOIN audit_phase_transitions p ON p.audit_sequence=a.sequence WHERE a.operation_id=?1 ORDER BY a.sequence LIMIT 8"))?;
    let rows = sql(
        "standard_audit_query",
        statement.query_map([origin.key.operation_id.to_string()], |r| {
            Ok((
                r.get::<_, u8>(0)?,
                r.get::<_, Option<u32>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        }),
    )?;
    let mut count = 0usize;
    for row in rows {
        let (event, index, at, phase, seq, watermark) = sql("standard_audit_row", row)?;
        if count >= expected || seq <= watermark || watermark < 0 {
            return Err(StorageError::CorruptDatabase);
        }
        let at = TimestampMs::new(at).map_err(|_| StorageError::CorruptDatabase)?;
        match count {
            0 if event == 1 && index.is_none() && phase.is_none() && at == origin.confirmed_at => {}
            1..=3 if event == 4 && index.is_none() && at == origin.confirmed_at => {
                let (from, to) = match count {
                    1 => (OperationStatus::Pending, OperationStatus::Preparing),
                    2 => (
                        OperationStatus::Preparing,
                        OperationStatus::AwaitingConfirmation,
                    ),
                    _ => (
                        OperationStatus::AwaitingConfirmation,
                        OperationStatus::Uninstalling,
                    ),
                };
                let actual: OperationPhaseTransition =
                    decode(phase.as_deref().ok_or(StorageError::CorruptDatabase)?)?;
                let expected = OperationPhaseTransition::new(from, to, at, None)
                    .map_err(|_| StorageError::CorruptDatabase)?;
                if actual != expected {
                    return Err(StorageError::CorruptDatabase);
                }
            }
            4 if event == 2 && index == Some(0) && phase.is_none() && at == origin.confirmed_at => {
            }
            5 if event == 3
                && index == Some(0)
                && phase.is_none()
                && at == effective
                && observed
                    .is_some_and(|o| o.finished_at.is_some_and(|finished| finished <= at)) => {}
            6 if terminal && event == 4 && index.is_none() && at == effective => {
                let actual: OperationPhaseTransition =
                    decode(phase.as_deref().ok_or(StorageError::CorruptDatabase)?)?;
                let expected =
                    OperationPhaseTransition::new(OperationStatus::Uninstalling, status, at, None)
                        .map_err(|_| StorageError::CorruptDatabase)?;
                if actual != expected {
                    return Err(StorageError::CorruptDatabase);
                }
            }
            _ => return Err(StorageError::CorruptDatabase),
        }
        count += 1;
    }
    if count != expected {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
