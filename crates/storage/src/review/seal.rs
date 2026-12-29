//! Versioned local review comparison fingerprints. Not a signature, MAC,
//! protected secret, trusted installer identity or execution authorization.
use super::{DRY_RUN_REVIEW_WINDOW_MS, DryRunRequest, PlanVersion};
use crate::{
    codec::decode,
    error::{StorageError, sql},
};
use rusqlite::{Connection, OptionalExtension, params};
use rustyclear_domain::{
    ApplicationScope, IdentityKey, Plan, PlanAction, PlanMode, PlanTarget, TimestampMs,
};
use sha2::{Digest, Sha256};
use std::fmt;
use uuid::Uuid;

const VERSION: u8 = 1;
type Hash = [u8; 32];
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReviewSeal(Hash);
impl ReviewSeal {
    pub const fn version(self) -> u8 {
        VERSION
    }
}
impl fmt::Debug for ReviewSeal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReviewSeal(v1, [redacted])")
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Material {
    application: Hash,
    observation: Hash,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Sealed {
    pub seal: ReviewSeal,
    material: Material,
}
pub(super) struct BoundReview {
    pub plan: Plan,
    pub scan: String,
    pub identity: Vec<u8>,
    pub observed: TimestampMs,
    pub sealed: Option<Sealed>,
}

/// Each field carries its tag and exact little-endian length. Fixed domains
/// separate application, observation, and final review material, and all
/// numeric fields have an explicit binary encoding.
struct Framed(Sha256);
impl Framed {
    fn new(domain: &[u8]) -> Self {
        let mut this = Self(Sha256::new());
        this.field(0, domain);
        this.field(1, &[VERSION]);
        this
    }
    fn field(&mut self, tag: u8, bytes: &[u8]) {
        self.0.update([tag]);
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }
    fn finish(self) -> Hash {
        self.0.finalize().into()
    }
}
fn scan_uuid(scan: &str) -> Result<Uuid, StorageError> {
    let uuid = Uuid::parse_str(scan).map_err(|_| StorageError::CorruptDatabase)?;
    if uuid.is_nil() || uuid.hyphenated().to_string() != scan {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(uuid)
}
/// Application and observation are already validated by the owned Store read.
/// Persist their fingerprints, not copies of registration or name data.
pub(super) fn material(
    application: &[u8],
    primary: &[u8],
    scan: &str,
    committed: TimestampMs,
    coverage: &[u8],
    conflicts: u32,
    sources: &[u8],
) -> Result<Material, StorageError> {
    let mut app = Framed::new(b"RustyClear/review/application");
    app.field(2, application);
    app.field(3, primary);
    let mut observed = Framed::new(b"RustyClear/review/observation");
    observed.field(2, scan_uuid(scan)?.as_bytes());
    observed.field(3, &committed.get().to_le_bytes());
    observed.field(4, coverage);
    observed.field(5, &conflicts.to_le_bytes());
    observed.field(6, sources);
    Ok(Material {
        application: app.finish(),
        observation: observed.finish(),
    })
}
fn scope(h: &mut Framed, scope: &ApplicationScope) -> Result<(), StorageError> {
    match scope {
        ApplicationScope::Machine => h.field(7, &[1]),
        ApplicationScope::User(sid) => {
            h.field(7, &[2]);
            h.field(8, sid.as_str().as_bytes());
        }
        _ => return Err(StorageError::CorruptDatabase),
    }
    Ok(())
}
fn check_scope(
    plan: &Plan,
    raw_identity: &[u8],
    observed: TimestampMs,
) -> Result<(), StorageError> {
    plan.validate().map_err(|_| StorageError::CorruptDatabase)?;
    let identity: IdentityKey = decode(raw_identity)?;
    identity
        .validate()
        .map_err(|_| StorageError::CorruptDatabase)?;
    let expires = observed
        .get()
        .checked_add(DRY_RUN_REVIEW_WINDOW_MS)
        .ok_or(StorageError::CorruptDatabase)?;
    if plan.mode() != PlanMode::DryRun
        || !identity.matches_scope(plan.scope())
        || !matches!(
            plan.scope(),
            ApplicationScope::Machine | ApplicationScope::User(_)
        )
        || plan.created_at() < observed
        || plan.expires_at().get() != expires
        || plan.steps().iter().any(|step| {
            !matches!(step.action, PlanAction::Review | PlanAction::Verify)
                || step.target != PlanTarget::Application(plan.application_id())
        })
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
pub(super) fn create(
    plan: &Plan,
    raw_plan: &[u8],
    scan: &str,
    identity: &[u8],
    observed: TimestampMs,
    material: Material,
) -> Result<Sealed, StorageError> {
    check_scope(plan, identity, observed)?;
    let mut h = Framed::new(b"RustyClear/review/seal");
    h.field(2, raw_plan);
    h.field(3, plan.id().as_uuid().as_bytes());
    h.field(4, &plan.revision().get().to_le_bytes());
    h.field(5, plan.application_id().as_uuid().as_bytes());
    h.field(6, identity);
    scope(&mut h, plan.scope())?;
    h.field(9, scan_uuid(scan)?.as_bytes());
    h.field(10, &observed.get().to_le_bytes());
    h.field(11, &plan.created_at().get().to_le_bytes());
    h.field(12, &plan.expires_at().get().to_le_bytes());
    h.field(13, &material.application);
    h.field(14, &material.observation);
    Ok(Sealed {
        seal: ReviewSeal(h.finish()),
        material,
    })
}
pub(super) fn insert(
    connection: &Connection,
    version: PlanVersion,
    sealed: Sealed,
) -> Result<(), StorageError> {
    let count=sql("review_seal_insert",connection.execute(
        "INSERT INTO dry_run_review_seals(plan_id,revision,seal_version,digest,application_digest,observation_digest) VALUES(?1,?2,1,?3,?4,?5)",
        params![version.id.to_string(),version.revision.get(),sealed.seal.0.as_slice(),sealed.material.application.as_slice(),sealed.material.observation.as_slice()],
    ))?;
    if count != 1 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
type Row = (
    String,
    Vec<u8>,
    String,
    Vec<u8>,
    i64,
    Option<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);
fn digest_bytes(bytes: Vec<u8>) -> Result<Hash, StorageError> {
    bytes.try_into().map_err(|_| StorageError::CorruptDatabase)
}
/// Verifies immutable stored bytes with the original fingerprints even when a
/// newer catalogue legitimately makes the old observation stale. This is not a
/// check of current evidence; that is separately required for a live review.
pub(super) fn read(
    connection: &Connection,
    version: PlanVersion,
) -> Result<BoundReview, StorageError> {
    let row:Option<Row>=sql("review_seal_read",connection.query_row(
        "SELECT p.application_id,p.record,r.scan_id,r.observed_identity,r.observed_at,s.seal_version,s.digest,s.application_digest,s.observation_digest FROM plans p JOIN dry_run_reviews r ON r.plan_id=p.id AND r.revision=p.revision LEFT JOIN dry_run_review_seals s ON s.plan_id=r.plan_id AND s.revision=r.revision WHERE p.id=?1 AND p.revision=?2",
        params![version.id.to_string(),version.revision.get()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?)),
    ).optional())?;
    let (owner, bytes, scan, identity, observed, kind, digest, app, observation) =
        row.ok_or(StorageError::NotFound("review binding"))?;
    let plan: Plan = decode(&bytes)?;
    let observed = TimestampMs::new(observed).map_err(|_| StorageError::CorruptDatabase)?;
    if plan.id() != version.id
        || plan.revision() != version.revision
        || plan.application_id().to_string() != owner
    {
        return Err(StorageError::CorruptDatabase);
    }
    check_scope(&plan, &identity, observed)?;
    scan_uuid(&scan)?;
    let sealed = match (kind, digest, app, observation) {
        (Some(0), None, None, None) => None, // explicit legacy marker, not a seal
        (Some(VERSION), Some(digest), Some(app), Some(observation)) => {
            let stored = ReviewSeal(digest_bytes(digest)?);
            let material = Material {
                application: digest_bytes(app)?,
                observation: digest_bytes(observation)?,
            };
            let computed = create(&plan, &bytes, &scan, &identity, observed, material)?;
            if computed.seal != stored {
                return Err(StorageError::Conflict("review seal changed"));
            }
            Some(computed)
        }
        // A missing sidecar for any review is corruption, not 'legacy'.
        _ => return Err(StorageError::CorruptDatabase),
    };
    Ok(BoundReview {
        plan,
        scan,
        identity,
        observed,
        sealed,
    })
}
impl BoundReview {
    pub(super) fn compare_current(
        &self,
        request: &DryRunRequest,
        scan: &str,
        identity: &[u8],
        material: Material,
        now: TimestampMs,
        effective: TimestampMs,
    ) -> Result<ReviewSeal, StorageError> {
        if self.plan.application_id() != request.application_id
            || self.plan.scope() != &request.expected_scope
            || self.scan != scan
            || self.identity != identity
            || self.observed != request.expected_observed_at
            || now < self.plan.created_at()
            || effective >= self.plan.expires_at()
        {
            return Err(StorageError::Conflict("review binding changed/expired"));
        }
        let sealed = self.sealed.ok_or(StorageError::Conflict(
            "legacy review unsealed; create new preview",
        ))?;
        if sealed.material != material {
            return Err(StorageError::Conflict("review material changed"));
        }
        Ok(sealed.seal)
    }
}
/// Generic plan reads of F04 revisions verify stored immutability but do not
/// claim current freshness, availability or permission. Explicit legacy rows
/// remain readable as unsealed historical data.
pub(crate) fn checked_plan_read(
    connection: &Connection,
    version: PlanVersion,
) -> Result<Option<Plan>, StorageError> {
    let exact: bool = sql(
        "review_plan_binding_exists",
        connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM dry_run_reviews WHERE plan_id=?1 AND revision=?2)",
            params![version.id.to_string(), version.revision.get()],
            |r| r.get(0),
        ),
    )?;
    if exact {
        return read(connection, version).map(|bound| Some(bound.plan));
    }
    let plan = crate::application::read_plan(connection, version.id, version.revision)?;
    if plan.is_some() {
        let review_family: bool = sql(
            "review_plan_family",
            connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM dry_run_reviews WHERE plan_id=?1)",
                [version.id.to_string()],
                |r| r.get(0),
            ),
        )?;
        if review_family {
            return Err(StorageError::CorruptDatabase);
        }
    }
    Ok(plan)
}
