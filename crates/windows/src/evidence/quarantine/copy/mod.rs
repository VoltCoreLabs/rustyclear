//! Explicit selected BackupOnly metadata review and exact one-file private
//! copy capability. No execution/source mutation or restoration authority.
//! Ordinary production effect is hard gated pending isolated qualification
//! and authenticated durable Store permit integration.
mod destination;
mod source;
use super::{Base, Budget, Failure, QA_ENV};
use crate::{
    evidence::{limits::observed_now, relative::backup, scope::wide},
    helper::{HelperError, review_owner},
    storage_guard::native::HeldPath,
};
use destination::Destination;
use rustyclear_domain::{
    ApplicationScope, MAX_QUARANTINE_COPY_BYTES, QuarantineCopyDisposition as D,
    QuarantineCopyIo as Io, QuarantineCopyNative, QuarantineCopyObservation as Observation,
    QuarantineCopyPayloadEffect as P, QuarantineCopyReason as Why, QuarantineCopyReview,
    QuarantineCopyReviewStatus as Review, QuarantineCopyVaultEffect as V,
    QuarantineFileCopyBinding, QuarantineFileSourceSample, QuarantineManifest,
    QuarantineMetadataStatus, QuarantinePayloadKind, QuarantinePayloadReceipt, TimestampMs,
    UserSid,
};
use source::SourceProof;
use std::{
    marker::PhantomData,
    os::windows::io::AsRawHandle,
    rc::Rc,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS, GetFinalPathNameByHandleW,
        VOLUME_NAME_DOS,
    },
};

const LIMIT: Duration = Duration::from_secs(30);
// No environment/feature flag, UI or fixture override. The ordinary native
// effect remains inaccessible until actual isolated medium-user qualification
// and independently authenticated Store permit integration are reviewed.
const COPY_QUALIFIED: bool = false;

pub struct QuarantineCopyPreparation {
    pub review: QuarantineCopyReview,
    pub prepared: Option<QuarantineCopyPrepared>,
}
/// Nonclone same-actor held metadata proof. No source/payload bytes before
/// the separately committed, explicitly consented BackupOnly action.
pub struct QuarantineCopyPrepared {
    binding: QuarantineFileCopyBinding,
    source: SourceProof,
    destination: Destination,
    review: QuarantineCopyReview,
    deadline: Instant,
    _actor: PhantomData<Rc<()>>,
}
impl QuarantineCopyPrepared {
    pub fn observation(&self) -> &QuarantineCopyReview {
        &self.review
    }
    pub fn matches_binding(&self, binding: &QuarantineFileCopyBinding) -> bool {
        self.binding.same_binding(binding)
    }
    pub fn launch_qualified(&self) -> bool {
        COPY_QUALIFIED
    }
    pub fn run(self, manifest: &QuarantineManifest, cancel: &AtomicBool) -> QuarantineCopyNative {
        run(self, manifest, cancel)
    }
}
fn budget(cancel: &AtomicBool, deadline: Instant) -> Result<Budget<'_>, Review> {
    let end = Instant::now()
        .checked_add(LIMIT)
        .ok_or(Review::Limit)?
        .min(deadline);
    let budget = Budget { cancel, end };
    check(&budget)?;
    if std::env::var_os(QA_ENV).is_some() {
        return Err(Review::Unsupported);
    }
    Ok(budget)
}
fn review_failure(failure: Failure) -> Review {
    match failure {
        Failure::Cancelled => Review::Cancelled,
        Failure::Limit => Review::Limit,
        Failure::Unsupported => Review::Unsupported,
        Failure::Identity | Failure::Metadata | Failure::Digest => Review::Changed,
        Failure::Unsafe | Failure::Absent => Review::UnsafeOrUnavailable,
    }
}
fn check(budget: &Budget<'_>) -> Result<(), Review> {
    budget.check().map_err(review_failure)
}
fn owner_current(owner: &UserSid, budget: &Budget<'_>) -> Result<(), Review> {
    check(budget)?;
    let actual = review_owner();
    check(budget)?;
    match actual {
        Ok(actual) if &actual == owner => Ok(()),
        Ok(_) => Err(Review::OwnerChanged),
        Err(HelperError::Unsupported) => Err(Review::Unsupported),
        Err(_) => Err(Review::UnsafeOrUnavailable),
    }
}
fn why(review: Review) -> Why {
    match review {
        Review::Cancelled => Why::Cancelled,
        Review::Limit => Why::Limit,
        Review::Changed | Review::OwnerChanged => Why::Changed,
        _ => Why::UnsafeOrUnavailable,
    }
}
fn action_check(budget: &Budget<'_>) -> Result<(), Why> {
    budget.check().map_err(|status| match status {
        Failure::Cancelled => Why::Cancelled,
        Failure::Limit => Why::Expired,
        _ => Why::UnsafeOrUnavailable,
    })
}
fn action_failure(budget: &Budget<'_>) -> Why {
    action_check(budget)
        .err()
        .unwrap_or(Why::UnsafeOrUnavailable)
}
/// Actual normalized DOS spelling must match the retained exact direct
/// physical metadata path (only fixed OS verbatim prefix is stripped). No
/// case-folding, alternate alias, path search or file content.
fn exact_canonical(item: &HeldPath, budget: &Budget<'_>) -> Result<(), Review> {
    check(budget)?;
    let expected = wide(&item.path);
    let capacity = expected
        .len()
        .checked_add(5)
        .filter(|&n| n <= 32768)
        .ok_or(Review::UnsafeOrUnavailable)?;
    let mut buffer = vec![0u16; capacity];
    // SAFETY: held qualified exact metadata/data handle and bounded output.
    let count = unsafe {
        GetFinalPathNameByHandleW(
            HANDLE(item.file.as_raw_handle()),
            &mut buffer,
            GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
        )
    } as usize;
    check(budget)?;
    if count == 0
        || count >= buffer.len()
        || buffer[count] != 0
        || buffer[..count].contains(&0)
        || buffer[..count].strip_prefix(&[92, 92, 63, 92]) != Some(expected.as_slice())
    {
        return Err(Review::UnsafeOrUnavailable);
    }
    Ok(())
}
fn finish_time(started: Option<TimestampMs>) -> Option<TimestampMs> {
    observed_now().filter(|end| started.is_some_and(|start| start <= *end))
}
fn prepare_inner(
    binding: &QuarantineFileCopyBinding,
    started: TimestampMs,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<QuarantineCopyPrepared, Review> {
    let budget = budget(cancel, deadline)?;
    binding
        .validate()
        .map_err(|_| Review::UnsafeOrUnavailable)?;
    owner_current(&binding.owner, &budget)?;
    let mut source = SourceProof::open(binding, &budget)?;
    let destination = Destination::open(&binding.owner, source.stamp().identity, &budget)?;
    // Second fresh exact singleton selected ARP sample and actual same held
    // source+vault existence/scope, still metadata only.
    source.current(binding, &budget)?;
    destination.current(&budget)?;
    destination.same_source_profile(&source)?;
    owner_current(&binding.owner, &budget)?;
    let finished = finish_time(Some(started)).ok_or(Review::UnsafeOrUnavailable)?;
    check(&budget)?;
    let review = QuarantineCopyReview {
        status: Review::QualifiedMetadata,
        started_at: Some(started),
        finished_at: Some(finished),
        vault: Some(destination.status()),
    };
    review.validate().map_err(|_| Review::UnsafeOrUnavailable)?;
    Ok(QuarantineCopyPrepared {
        binding: binding.clone(),
        source,
        destination,
        review,
        deadline,
        _actor: PhantomData,
    })
}
pub fn prepare_quarantine_copy(
    binding: &QuarantineFileCopyBinding,
    deadline: Instant,
    cancel: &AtomicBool,
) -> QuarantineCopyPreparation {
    let started = observed_now();
    match started
        .ok_or(Review::UnsafeOrUnavailable)
        .and_then(|start| prepare_inner(binding, start, deadline, cancel))
    {
        Ok(prepared) => QuarantineCopyPreparation {
            review: prepared.review,
            prepared: Some(prepared),
        },
        Err(status) => QuarantineCopyPreparation {
            review: QuarantineCopyReview {
                status,
                started_at: started,
                finished_at: finish_time(started),
                vault: None,
            },
            prepared: None,
        },
    }
}
fn default_observation(started_at: Option<TimestampMs>, reason: Why) -> Observation {
    Observation {
        started_at,
        finished_at: None,
        vault_effect: V::NotAttempted,
        payload_effect: P::NotAttempted,
        disposition: D::NotAttempted,
        reason: Some(reason),
        io: Io::default(),
    }
}
fn no_attempt(reason: Why) -> QuarantineCopyNative {
    QuarantineCopyNative {
        observation: default_observation(None, reason),
        receipt: None,
        source: None,
    }
}
fn manifest_matches(prepared: &QuarantineCopyPrepared, manifest: &QuarantineManifest) -> bool {
    manifest.validate().is_ok()
        && prepared.binding.validate().is_ok()
        && prepared.review.validate().is_ok()
        && manifest.application_id == prepared.binding.target.application_id
        && manifest.scope == ApplicationScope::User(prepared.binding.owner.clone())
        && manifest.original == prepared.binding.source
        && manifest.kind == QuarantinePayloadKind::File
        && Some(manifest.expected_bytes) == prepared.binding.source.snapshot.logical_bytes
        && manifest.expected_bytes <= MAX_QUARANTINE_COPY_BYTES
        && prepared
            .review
            .finished_at
            .is_some_and(|time| time <= manifest.intent_at)
}
fn chronology(started: TimestampMs, budget: &Budget<'_>) -> Result<TimestampMs, Why> {
    action_check(budget)?;
    observed_now()
        .filter(|time| *time >= started)
        .ok_or(Why::Changed)
}
fn effect(
    prepared: &mut QuarantineCopyPrepared,
    manifest: &QuarantineManifest,
    obs: &mut Observation,
    budget: &Budget<'_>,
) -> Result<(QuarantinePayloadReceipt, QuarantineFileSourceSample), Why> {
    let started = obs.started_at.ok_or(Why::UnsafeOrUnavailable)?;
    let bytes = manifest.expected_bytes;
    let source_stamp = prepared.source.stamp();
    let source_id = source_stamp.identity;
    // Third actual exact selected-key sample after the independently committed
    // Store intent. No changed registration, owner, path or source substitution.
    prepared
        .source
        .current(&prepared.binding, budget)
        .map_err(why)?;
    prepared.destination.current(budget).map_err(why)?;
    prepared
        .destination
        .same_source_profile(&prepared.source)
        .map_err(why)?;
    let mut source = prepared
        .source
        .data(&prepared.binding, budget)
        .map_err(why)?;
    chronology(started, budget)?;
    prepared
        .destination
        .ensure_vault(source_id, &mut obs.vault_effect, budget)?;
    prepared
        .source
        .data_current(&source, &prepared.binding, budget)
        .map_err(why)?;
    chronology(started, budget)?;
    let mut writer =
        prepared
            .destination
            .new_payload(manifest.backup_ref, &mut obs.payload_effect, budget)?;
    // Actual FILE_CREATED and exact confidential new output proof before any
    // source bytes, plus exact held unchanged actual source current metadata.
    let empty = prepared
        .destination
        .output_stamp(&writer, 0, source_id, budget)?;
    prepared
        .source
        .data_current(&source, &prepared.binding, budget)
        .map_err(why)?;
    let sha = backup::copy_flush(
        &mut source.file,
        &mut writer.file,
        bytes,
        &mut obs.io,
        || action_check(budget),
    )?;
    prepared
        .source
        .data_current(&source, &prepared.binding, budget)
        .map_err(why)?;
    let written = prepared
        .destination
        .output_stamp(&writer, bytes, source_id, budget)?;
    if written.identity != empty.identity {
        return Err(Why::Changed);
    }
    drop(writer); // same actual new output, reopen after close/write-time update
    let mut payload = prepared.destination.reopen_payload(
        manifest.backup_ref,
        written.identity,
        bytes,
        source_id,
        budget,
    )?;
    let readback = backup::stream(
        &mut payload.data.file,
        None,
        backup::Input::Payload,
        bytes,
        &mut obs.io,
        || action_check(budget),
    )?;
    if readback != sha {
        return Err(Why::Io);
    }
    payload.current(&prepared.destination, bytes, source_id, budget)?;
    // Actual payload receipt time after successful flush/close/reopen, full
    // digest+EOF and same exact metadata. Source sample is later, never a
    // historical stamp fabricated from the prior F05 observation.
    let verified_at = chronology(started, budget)?;
    let receipt = QuarantinePayloadReceipt {
        backup_ref: manifest.backup_ref,
        vault_identity: prepared.destination.vault_id()?,
        payload_identity: payload.stamp.identity,
        bytes,
        payload_last_write: payload.stamp.last_write().ok_or(Why::UnsafeOrUnavailable)?,
        sha256: sha,
        verified_at,
        metadata: QuarantineMetadataStatus::Partial,
    };
    prepared
        .source
        .data_current(&source, &prepared.binding, budget)
        .map_err(why)?;
    let repeated = backup::stream(
        &mut source.file,
        None,
        backup::Input::Source,
        bytes,
        &mut obs.io,
        || action_check(budget),
    )?;
    if repeated != sha {
        return Err(Why::Changed);
    }
    // Fourth and final fresh selected ARP sample, final same actual retained
    // physical source/payload stamps, owner/ACL/root/mappings. No retries.
    prepared
        .source
        .current(&prepared.binding, budget)
        .map_err(why)?;
    prepared
        .source
        .data_current(&source, &prepared.binding, budget)
        .map_err(why)?;
    payload.current(&prepared.destination, bytes, source_id, budget)?;
    prepared
        .destination
        .same_source_profile(&prepared.source)
        .map_err(why)?;
    owner_current(&prepared.binding.owner, budget).map_err(why)?;
    let observed_at = chronology(started, budget)?;
    if observed_at < verified_at || observed_at < manifest.original.snapshot.observed_at {
        return Err(Why::Changed);
    }
    let sample = QuarantineFileSourceSample {
        identity: source_id,
        bytes,
        last_write: source_stamp.last_write().ok_or(Why::UnsafeOrUnavailable)?,
        sha256: repeated,
        observed_at,
    };
    Ok((receipt, sample))
}
fn unresolved(obs: &mut Observation, reason: Why) {
    let created = obs.vault_effect == V::Created || obs.payload_effect == P::Created;
    let uncertain =
        obs.vault_effect == V::CreationUnconfirmed || obs.payload_effect == P::CreationUnconfirmed;
    let collision =
        obs.vault_effect == V::CollisionNoWrite || obs.payload_effect == P::CollisionNoWrite;
    obs.disposition = if created {
        D::CreatedUnverified
    } else if uncertain {
        D::CreationUnconfirmed
    } else if collision {
        D::CollisionNoWrite
    } else if obs.vault_effect == V::NotAttempted && obs.payload_effect == P::NotAttempted {
        D::NotAttempted
    } else {
        D::NoOutput
    };
    obs.reason = Some(if obs.disposition == D::CollisionNoWrite {
        Why::Collision
    } else {
        reason
    });
}
fn run(
    mut prepared: QuarantineCopyPrepared,
    manifest: &QuarantineManifest,
    cancel: &AtomicBool,
) -> QuarantineCopyNative {
    if !prepared.launch_qualified() {
        return no_attempt(Why::GateUnavailable);
    }
    // Future Store must independently authenticate the exact durable permit;
    // manifest type/equality here alone is not DB commit authority.
    if !manifest_matches(&prepared, manifest) {
        return no_attempt(Why::Changed);
    }
    let Some(started) = observed_now().filter(|time| {
        *time >= manifest.created_at && *time >= manifest.original.snapshot.observed_at
    }) else {
        return no_attempt(Why::Changed);
    };
    let budget = match budget(cancel, prepared.deadline) {
        Ok(value) => value,
        Err(status) => {
            let mut observation = default_observation(Some(started), why(status));
            observation.finished_at = finish_time(Some(started));
            return QuarantineCopyNative {
                observation,
                receipt: None,
                source: None,
            };
        }
    };
    let mut obs = default_observation(Some(started), Why::UnsafeOrUnavailable);
    let result = effect(&mut prepared, manifest, &mut obs, &budget);
    obs.finished_at = finish_time(Some(started));
    let mut native = QuarantineCopyNative {
        observation: obs,
        receipt: None,
        source: None,
    };
    match result {
        Ok((receipt, source))
            if native
                .observation
                .finished_at
                .is_some_and(|time| time >= source.observed_at)
                && budget.active() =>
        {
            native.observation.disposition = D::Verified;
            native.observation.reason = None;
            native.receipt = Some(receipt);
            native.source = Some(source);
            if native.validate_manifest(manifest).is_err() {
                native.receipt = None;
                native.source = None;
                unresolved(&mut native.observation, Why::UnsafeOrUnavailable);
            }
        }
        Ok(_) => unresolved(
            &mut native.observation,
            action_check(&budget).err().unwrap_or(Why::Changed),
        ),
        Err(reason) => unresolved(&mut native.observation, reason),
    }
    native
}
