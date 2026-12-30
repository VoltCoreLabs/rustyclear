//! Explicit current-owner selected MSIX removal-method review. Actual repeated
//! standalone observations are not proof of NonRemovable policy, universal
//! graph independence, installation provenance, or permission to remove.
//! The single native dispatch path remains hard gated pending qualification.
mod dispatch;
use super::{
    PackageError, current_package_owner,
    dependencies::removal as package_info,
    native::{Apartment, architecture, ascii_identity, signature, timestamp},
};
use rustyclear_domain::{
    PackageArchitecture, PackageIdentity, PackageRemovalExecutionObservation, PackageRemovalFacts,
    PackageRemovalNative, PackageRemovalProof, PackageRemovalRegistration as Registration,
    PackageRemovalReview, PackageRemovalReviewStatus as R, PackageRemovalSample,
    PackageSignatureKind, PackageVersion, UserSid, package_removal_store_family,
};
use std::{
    marker::PhantomData,
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::{
    ApplicationModel::{Package, PackageId},
    Management::Deployment::{PackageManager, PackageTypes},
    Win32::{Foundation::ERROR_ACCESS_DENIED, Storage::Packaging::Appx::PACKAGE_PROPERTY_STATIC},
    core::{HRESULT, HSTRING},
};

const QA_PROFILE: &str = "RUSTYCLEAR_QA_PROFILE";
const MAX_WORK: Duration = Duration::from_secs(20);
const FAMILY_TYPES: PackageTypes = PackageTypes(
    PackageTypes::Main.0
        | PackageTypes::Framework.0
        | PackageTypes::Resource.0
        | PackageTypes::Bundle.0
        | PackageTypes::Xap.0
        | PackageTypes::Optional.0,
);
// Immutable source gate: no feature flag, environment or UI bypass. An
// observed standalone registration is not a general unprotected/removable
// package proof. Separate isolated signed fixture/OS-policy qualification
// and review of data/dependency effects are required before enabling.
const REMOVAL_QUALIFIED: bool = false;

pub struct PackageRemovalPreparation {
    pub native: PackageRemovalNative,
    pub prepared: Option<PackageRemovalPrepared>,
}
/// Exact same-actor single-use proof. No provider/COM interface retained during
/// human review and no Send/Clone or public construction/launch path from text.
pub struct PackageRemovalPrepared {
    owner: UserSid,
    proof: PackageRemovalProof,
    deadline: Instant,
    _actor: PhantomData<Rc<()>>,
}
impl PackageRemovalPrepared {
    pub fn proof(&self) -> &PackageRemovalProof {
        &self.proof
    }
    pub fn matches_binding(&self, owner: &UserSid, identity: &PackageIdentity) -> bool {
        &self.owner == owner && &self.proof.identity == identity
    }
    pub fn launch_qualified(&self) -> bool {
        REMOVAL_QUALIFIED
    }
    pub fn run(self, cancel: &AtomicBool) -> PackageRemovalExecutionObservation {
        dispatch::run(self, cancel)
    }
}

struct Budget<'a> {
    cancel: &'a AtomicBool,
    deadline: Instant,
}
impl<'a> Budget<'a> {
    fn new(deadline: Instant, cancel: &'a AtomicBool) -> Option<Self> {
        Some(Self {
            cancel,
            deadline: deadline.min(Instant::now().checked_add(MAX_WORK)?),
        })
    }
    fn check(&self) -> Result<(), R> {
        if self.cancel.load(Ordering::Acquire) {
            Err(R::Cancelled)
        } else if Instant::now() >= self.deadline {
            Err(R::Limit)
        } else {
            Ok(())
        }
    }
    fn call<T>(&self, action: impl FnOnce() -> T) -> Result<T, R> {
        self.check()?;
        let answer = action();
        // Reject late observations; live WinRT guards/interfaces drop on this
        // same worker. Native calls are not forcibly interrupted.
        self.check()?;
        Ok(answer)
    }
    fn required<T>(&self, action: impl FnOnce() -> windows::core::Result<T>) -> Result<T, R> {
        self.call(action)?.map_err(api_error)
    }
    fn optional<T>(
        &self,
        action: impl FnOnce() -> windows::core::Result<T>,
    ) -> Result<Option<T>, R> {
        self.call(action).map(|answer| answer.ok())
    }
}
fn api_error(error: windows::core::Error) -> R {
    if error.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
        R::AccessDenied
    } else {
        R::Unavailable
    }
}
fn owner_current(expected: &UserSid, initial: bool, budget: &Budget<'_>) -> Result<UserSid, R> {
    match budget.call(current_package_owner)? {
        Ok(actual) if &actual == expected => Ok(actual),
        Ok(_) => Err(R::OwnerChanged),
        Err(PackageError::Unsupported) if initial => Err(R::Unsupported),
        Err(_) if initial => Err(R::Unavailable),
        Err(_) => Err(R::OwnerChanged),
    }
}

/// The exact raw actual Name/FullName/PFN from an actual Package, not a
/// synthesized name or an ordinal alias. No resource/publisher/path getters.
fn identity_of(
    package: &Package,
    owner: &UserSid,
    expected: &PackageIdentity,
    budget: &Budget<'_>,
) -> Result<PackageId, R> {
    let id = budget.required(|| package.Id())?;
    let name = budget.required(|| id.Name())?;
    let full = budget.required(|| id.FullName())?;
    let family = budget.required(|| id.FamilyName())?;
    let actual = PackageIdentity {
        name: ascii_identity(&name, 3, 50).ok_or(R::InvalidMetadata)?,
        full_name: ascii_identity(&full, 30, 127).ok_or(R::InvalidMetadata)?,
        family_name: ascii_identity(&family, 17, 64).ok_or(R::InvalidMetadata)?,
    };
    actual
        .validate_owner(owner)
        .map_err(|_| R::InvalidMetadata)?;
    if &actual != expected {
        return Err(R::Changed);
    }
    Ok(id)
}
fn facts_of(
    package: &Package,
    id: &PackageId,
    budget: &Budget<'_>,
) -> Result<PackageRemovalFacts, R> {
    let version = budget.optional(|| id.Version())?.map(|v| PackageVersion {
        major: v.Major,
        minor: v.Minor,
        build: v.Build,
        revision: v.Revision,
    });
    let architecture = budget
        .optional(|| id.Architecture())?
        .map_or(PackageArchitecture::Unknown, architecture);
    let framework = budget.optional(|| package.IsFramework())?;
    let resource = budget.optional(|| package.IsResourcePackage())?;
    let bundle = budget.optional(|| package.IsBundle())?;
    let optional = budget.optional(|| package.IsOptional())?;
    let development = budget.optional(|| package.IsDevelopmentMode())?;
    let stub = budget.optional(|| package.IsStub())?;
    let signature = budget
        .optional(|| package.SignatureKind())?
        .map_or(PackageSignatureKind::Unknown, signature);
    let (status_ok, partially_staged, deployment_in_progress, servicing) =
        match budget.optional(|| package.Status())? {
            Some(status) => (
                budget.optional(|| status.VerifyIsOK())?,
                budget.optional(|| status.IsPartiallyStaged())?,
                budget.optional(|| status.DeploymentInProgress())?,
                budget.optional(|| status.Servicing())?,
            ),
            None => (None, None, None, None),
        };
    Ok(PackageRemovalFacts {
        version,
        architecture,
        framework,
        resource,
        bundle,
        optional,
        development,
        stub,
        partially_staged,
        deployment_in_progress,
        servicing,
        status_ok,
        signature,
    })
}
fn family(
    manager: &PackageManager,
    owner: &UserSid,
    expected: &PackageIdentity,
    sid: &HSTRING,
    sample: &mut PackageRemovalSample,
    budget: &Budget<'_>,
) -> Result<(), R> {
    let family = HSTRING::from(expected.family_name.as_str());
    // Exact current SID and exact selected family only, six documented named
    // types. No all-user, broad inventory, related-set or reverse API fallback.
    let packages = budget.required(|| {
        manager.FindPackagesByUserSecurityIdPackageFamilyNameWithPackageTypes(
            sid,
            &family,
            FAMILY_TYPES,
        )
    })?;
    let iterator = budget.required(|| packages.First())?;
    if !budget.required(|| iterator.HasCurrent())? {
        return Err(R::Changed);
    }
    let first = budget.required(|| iterator.Current())?;
    sample.family_examined = 1;
    identity_of(&first, owner, expected, budget)?;
    let more = budget.required(|| iterator.MoveNext())?;
    if budget.required(|| iterator.HasCurrent())? != more {
        return Err(R::InvalidMetadata);
    }
    if more {
        // An actual second row already prevents exact sole-row proof. Do
        // not inspect any peer Id/name/status/paths or continue the family.
        let _second = budget.required(|| iterator.Current())?;
        sample.family_examined = 2;
        return Err(R::FamilyNotUnique);
    }
    sample.family_complete = true;
    Ok(())
}
fn head_sample(
    owner: &UserSid,
    identity: &PackageIdentity,
    sample: &mut PackageRemovalSample,
    budget: &Budget<'_>,
) -> Result<(), R> {
    let result = package_info::head(owner, identity, sample, budget.deadline, budget.cancel);
    if let Err(status) = result {
        sample.registration = match status {
            R::Changed => Registration::Changed,
            R::Unavailable | R::AccessDenied | R::InvalidMetadata => Registration::Unavailable,
            _ => Registration::NotChecked,
        };
    }
    result
}
fn sample(
    owner: &UserSid,
    identity: &PackageIdentity,
    result: &mut PackageRemovalSample,
    budget: &Budget<'_>,
) -> Result<(), R> {
    owner_current(owner, false, budget)?;
    head_sample(owner, identity, result, budget)?;
    if result.registration == Registration::ExactAbsent {
        return Ok(());
    }
    if !matches!(result.head_flags, Some(0 | PACKAGE_PROPERTY_STATIC)) {
        return Err(R::ProtectedOrUnknown);
    }
    let _apartment = budget.required(Apartment::initialize)?;
    let manager = budget.required(PackageManager::new)?;
    let sid = HSTRING::from(owner.as_str());
    let full = HSTRING::from(identity.full_name.as_str());
    owner_current(owner, false, budget)?;
    let package =
        budget.required(|| manager.FindPackageByUserSecurityIdPackageFullName(&sid, &full))?;
    let id = identity_of(&package, owner, identity, budget)?;
    let facts = facts_of(&package, &id, budget)?;
    let eligible = facts.eligible_for(identity);
    result.facts = Some(facts);
    if !eligible {
        return Err(R::ProtectedOrUnknown);
    }
    owner_current(owner, false, budget)?;
    family(&manager, owner, identity, &sid, result, budget)?;
    package_info::graph(owner, identity, result, budget.deadline, budget.cancel)?;
    owner_current(owner, false, budget)?;
    Ok(())
}
fn collect(
    owner: &UserSid,
    identity: &PackageIdentity,
    native: &mut PackageRemovalNative,
    budget: &Budget<'_>,
) -> Result<R, R> {
    if identity.validate_owner(owner).is_err() {
        return Err(R::InvalidMetadata);
    }
    native.owner = Some(owner_current(owner, true, budget)?);
    if package_removal_store_family(identity) || identity.full_name.split('_').nth(3) != Some("") {
        return Err(R::ProtectedOrUnknown);
    }
    let [first, second] = &mut native.review.samples;
    sample(owner, identity, first, budget)?;
    if first.registration == Registration::ExactAbsent {
        // Independently repeat documented exact absence without a WinRT
        // fallback or reading any other package.
        head_sample(owner, identity, second, budget)?;
        return Ok(if second.registration == Registration::ExactAbsent {
            R::NotRegistered
        } else {
            R::Changed
        });
    }
    sample(owner, identity, second, budget)?;
    if first != second || !first.standalone(identity) {
        return Err(R::Changed);
    }
    Ok(R::StandaloneObserved)
}
fn review_native(
    owner: &UserSid,
    identity: &PackageIdentity,
    deadline: Instant,
    cancel: &AtomicBool,
) -> PackageRemovalNative {
    let mut native = PackageRemovalNative {
        owner: None,
        identity: None,
        review: PackageRemovalReview {
            status: R::Unavailable,
            started_at: timestamp(),
            finished_at: None,
            samples: std::array::from_fn(|_| PackageRemovalSample::default()),
        },
    };
    let Some(budget) = Budget::new(deadline, cancel) else {
        native.review.status = R::Limit;
        return native;
    };
    let mut status = if native.review.started_at.is_none() || std::env::var_os(QA_PROFILE).is_some()
    {
        R::Unavailable
    } else {
        collect(owner, identity, &mut native, &budget).unwrap_or_else(|status| status)
    };
    if native.owner.is_some()
        && !matches!(status, R::Cancelled | R::Limit | R::OwnerChanged)
        && let Err(reason) = owner_current(owner, false, &budget)
    {
        status = reason;
    }
    if status == R::OwnerChanged {
        native.owner = None;
        native.review.samples = std::array::from_fn(|_| PackageRemovalSample::default());
    }
    native.review.finished_at =
        timestamp().filter(|end| native.review.started_at.is_some_and(|start| start <= *end));
    if native.review.finished_at.is_none()
        && matches!(
            status,
            R::StandaloneObserved | R::NotRegistered | R::FamilyNotUnique | R::RelatedPackages
        )
    {
        status = R::Unavailable;
    }
    if !matches!(status, R::Cancelled | R::Limit | R::OwnerChanged)
        && let Err(reason) = budget.check()
    {
        status = reason;
    }
    if status == R::StandaloneObserved {
        // Every positive identity getter was exactly the actual selected
        // triplet. No alternate spelling or unverified peer is returned.
        native.identity = Some(identity.clone());
    }
    native.review.status = status;
    if native.review.validate().is_err() {
        native.identity = None;
        native.review.status = R::InvalidMetadata;
        native.review.samples = std::array::from_fn(|_| PackageRemovalSample::default());
    }
    native
}
fn actual_proof(
    native: &PackageRemovalNative,
    owner: &UserSid,
    identity: &PackageIdentity,
) -> Option<PackageRemovalProof> {
    if native.review.status != R::StandaloneObserved
        || native.owner.as_ref() != Some(owner)
        || native.identity.as_ref() != Some(identity)
    {
        return None;
    }
    let proof = PackageRemovalProof {
        identity: native.identity.clone()?,
        started_at: native.review.started_at?,
        finished_at: native.review.finished_at?,
        samples: native.review.samples.clone(),
    };
    proof.validate_owner(owner).ok()?;
    Some(proof)
}
/// Explicit read-only reviewed native sample; the returned proof is not a
/// permission, not a universal NonRemovable/graph/effects qualification.
pub fn prepare_package_removal(
    owner: &UserSid,
    identity: &PackageIdentity,
    deadline: Instant,
    cancel: &AtomicBool,
) -> PackageRemovalPreparation {
    let native = review_native(owner, identity, deadline, cancel);
    let prepared = actual_proof(&native, owner, identity).map(|proof| PackageRemovalPrepared {
        owner: owner.clone(),
        proof,
        deadline,
        _actor: PhantomData,
    });
    PackageRemovalPreparation { native, prepared }
}
