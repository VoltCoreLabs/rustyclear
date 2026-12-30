//! Fixed current owner's existing app directory and exact protected vault.
//! No listing, arbitrary path, orphan adoption or existing payload write.
use super::{
    Base, Budget, Failure, Review as R, check, exact_canonical, owner_current, review_failure,
};
use crate::{
    evidence::{
        relative::{
            self, QuarantineChild, QuarantineOpenError, Stamp,
            backup::{self, CreateFailure},
        },
        scope::wide,
    },
    security::acl,
    storage_guard::native::HeldPath,
};
use rustyclear_domain::{
    FileIdentity, QuarantineCopyPayloadEffect as P, QuarantineCopyReason as Why,
    QuarantineCopyVaultEffect as V, QuarantineCopyVaultStatus, UserSid,
};
use std::os::windows::io::AsRawHandle;
use uuid::Uuid;
use windows::Win32::Foundation::HANDLE;

fn owned(
    item: &HeldPath,
    directory: bool,
    owner: Option<&UserSid>,
    confidential: bool,
    budget: &Budget<'_>,
) -> Result<Stamp, R> {
    check(budget)?;
    let before = relative::recheck(item, directory).ok_or(R::UnsafeOrUnavailable)?;
    exact_canonical(item, budget)?;
    if before.links != 1 || owner.is_some() && !backup::ordinary(before) {
        return Err(R::UnsafeOrUnavailable);
    }
    if let Some(owner) = owner {
        check(budget)?;
        let actual = if confidential {
            acl::check_quarantine_confidential(HANDLE(item.file.as_raw_handle()), owner).is_ok()
        } else {
            acl::selected_candidate_owner(HANDLE(item.file.as_raw_handle()), Some(owner)).as_ref()
                == Ok(owner)
        };
        check(budget)?;
        if !actual {
            return Err(R::UnsafeOrUnavailable);
        }
    }
    if relative::recheck(item, directory) != Some(before) {
        return Err(R::Changed);
    }
    check(budget)?;
    Ok(before)
}
fn local_stamps(base: &Base, budget: &Budget<'_>) -> Result<Vec<Stamp>, R> {
    // Same physical Profile prefix was verified by the existing fixed Base.
    // Copy adds strict exact canonical spelling and actual own writer ACL at
    // and below Profile, not a weakening of read-only vault inspection.
    if wide(&base.profile.join("AppData").join("Local")) != wide(&base.local) {
        return Err(R::UnsafeOrUnavailable);
    }
    let profile_index = base
        .profile_chain
        .len()
        .checked_sub(1)
        .ok_or(R::UnsafeOrUnavailable)?;
    let mut stamps = Vec::with_capacity(base.local_chain.len());
    for (index, item) in base.local_chain.iter().enumerate() {
        stamps.push(owned(
            item,
            true,
            (index >= profile_index).then_some(&base.owner),
            false,
            budget,
        )?);
    }
    Ok(stamps)
}
struct VaultProof {
    root: HeldPath,
    stamp: Stamp,
}
pub(super) struct Destination {
    base: Base,
    local_stamps: Vec<Stamp>,
    vault: Option<VaultProof>,
}
impl Destination {
    pub(super) fn open(
        owner: &UserSid,
        source: FileIdentity,
        budget: &Budget<'_>,
    ) -> Result<Self, R> {
        let base = Base::open(budget, Some(owner)).map_err(review_failure)?;
        let local_stamps = local_stamps(&base, budget)?;
        let stamp = owned(&base.app, true, Some(owner), false, budget)?;
        if stamp != base.app_stamp
            || stamp.identity.volume_serial != source.volume_serial
            || stamp.identity == source
        {
            return Err(R::UnsafeOrUnavailable);
        }
        check(budget)?;
        let vault =
            match relative::quarantine_child(&base.app, QuarantineChild::Vault, || budget.active())
            {
                Ok(root) => {
                    let stamp = owned(&root, true, Some(owner), true, budget)?;
                    if stamp.identity.volume_serial != source.volume_serial
                        || stamp.identity == source
                        || stamp.identity == base.app_stamp.identity
                    {
                        return Err(R::UnsafeOrUnavailable);
                    }
                    Some(VaultProof { root, stamp })
                }
                Err(QuarantineOpenError::Missing) => {
                    if !backup::vault_absent(&base.app, || budget.active()) {
                        return Err(review_failure(budget.fail(Failure::Unsafe)));
                    }
                    None
                }
                Err(_) => return Err(review_failure(budget.fail(Failure::Unsafe))),
            };
        let result = Self {
            base,
            local_stamps,
            vault,
        };
        result.current(budget)?;
        Ok(result)
    }
    /// Independent actual source and destination physical/profile proofs must
    /// agree, including the direct drive/device label (serials aren't unique).
    pub(super) fn same_source_profile(&self, source: &super::SourceProof) -> Result<(), R> {
        let (profile, path, drive, mapping) = source.profile_binding()?;
        let own = self
            .base
            .profile_chain
            .last()
            .ok_or(R::UnsafeOrUnavailable)?;
        let local_drive = u16::from((self.base.letter as u8).to_ascii_uppercase());
        if relative::id(own) != profile
            || wide(&self.base.profile) != wide(path)
            || local_drive != drive
            || self.base.mapping != mapping
            || self.base.app_stamp.identity.volume_serial != source.stamp().identity.volume_serial
        {
            return Err(R::Changed);
        }
        Ok(())
    }
    pub(super) fn status(&self) -> QuarantineCopyVaultStatus {
        if self.vault.is_some() {
            QuarantineCopyVaultStatus::ExistingQualified
        } else {
            QuarantineCopyVaultStatus::Absent
        }
    }
    fn base_current(&self, budget: &Budget<'_>) -> Result<(), R> {
        self.base.current(budget).map_err(review_failure)?;
        if local_stamps(&self.base, budget)? != self.local_stamps
            || owned(&self.base.app, true, Some(&self.base.owner), false, budget)?
                != self.base.app_stamp
        {
            return Err(R::Changed);
        }
        owner_current(&self.base.owner, budget)
    }
    pub(super) fn current(&self, budget: &Budget<'_>) -> Result<(), R> {
        self.base_current(budget)?;
        match &self.vault {
            Some(vault) => {
                if owned(&vault.root, true, Some(&self.base.owner), true, budget)? != vault.stamp {
                    return Err(R::Changed);
                }
            }
            None => {
                check(budget)?;
                if !matches!(
                    relative::quarantine_child(&self.base.app, QuarantineChild::Vault, || budget
                        .active()),
                    Err(QuarantineOpenError::Missing)
                ) || !backup::vault_absent(&self.base.app, || budget.active())
                {
                    return Err(review_failure(budget.fail(Failure::Unsafe)));
                }
            }
        }
        self.base_current(budget)
    }
    pub(super) fn vault_id(&self) -> Result<FileIdentity, Why> {
        self.vault
            .as_ref()
            .map(|entry| entry.stamp.identity)
            .ok_or(Why::UnsafeOrUnavailable)
    }
    /// Existing accepted vault or actual one new fixed directory. No adopting
    /// a collision or changing existing DACL. Effects are recorded immediately
    /// from actual create result even if subsequent metadata proof fails.
    pub(super) fn ensure_vault(
        &mut self,
        source: FileIdentity,
        effect: &mut V,
        budget: &Budget<'_>,
    ) -> Result<(), Why> {
        self.current(budget).map_err(super::why)?;
        if self.vault.is_some() {
            *effect = V::ExistingQualified;
            return Ok(());
        }
        let root = match backup::create_fixed(
            &self.base.app,
            self.base.app_stamp,
            QuarantineChild::Vault,
            &self.base.owner,
            || super::action_check(budget),
        ) {
            Ok(root) => {
                *effect = V::Created;
                root
            }
            Err(CreateFailure::CreatedUnverified) => {
                *effect = V::Created;
                return Err(Why::UnsafeOrUnavailable);
            }
            Err(CreateFailure::Unconfirmed) => {
                *effect = V::CreationUnconfirmed;
                return Err(Why::Io);
            }
            Err(CreateFailure::Collision) => {
                *effect = V::CollisionNoWrite;
                return Err(Why::Collision);
            }
            Err(CreateFailure::NotAttempted(reason)) => return Err(reason),
        };
        let stamp = owned(&root, true, Some(&self.base.owner), true, budget).map_err(super::why)?;
        if stamp.identity.volume_serial != source.volume_serial
            || stamp.identity == source
            || stamp.identity == self.base.app_stamp.identity
        {
            return Err(Why::UnsafeOrUnavailable);
        }
        // A real known directory creation can change only its parent's stamp;
        // same retained parent physical ID, actual owner and ACL before reset.
        let actual_app = owned(&self.base.app, true, Some(&self.base.owner), false, budget)
            .map_err(super::why)?;
        if actual_app.identity != self.base.app_stamp.identity {
            return Err(Why::Changed);
        }
        self.base.app_stamp = actual_app;
        self.vault = Some(VaultProof { root, stamp });
        self.current(budget).map_err(super::why)
    }
    /// Only actual durable opaque UUID leaf under this retained vault. Existing
    /// payload never preopened; actual collision refuses without overwrite.
    pub(super) fn new_payload(
        &mut self,
        backup_ref: Uuid,
        effect: &mut P,
        budget: &Budget<'_>,
    ) -> Result<HeldPath, Why> {
        self.current(budget).map_err(super::why)?;
        let vault = self.vault.as_mut().ok_or(Why::UnsafeOrUnavailable)?;
        let item = match backup::create_fixed(
            &vault.root,
            vault.stamp,
            QuarantineChild::Payload(backup_ref),
            &self.base.owner,
            || super::action_check(budget),
        ) {
            Ok(item) => {
                *effect = P::Created;
                item
            }
            Err(CreateFailure::CreatedUnverified) => {
                *effect = P::Created;
                return Err(Why::UnsafeOrUnavailable);
            }
            Err(CreateFailure::Unconfirmed) => {
                *effect = P::CreationUnconfirmed;
                return Err(Why::Io);
            }
            Err(CreateFailure::Collision) => {
                *effect = P::CollisionNoWrite;
                return Err(Why::Collision);
            }
            Err(CreateFailure::NotAttempted(reason)) => return Err(reason),
        };
        let updated =
            owned(&vault.root, true, Some(&self.base.owner), true, budget).map_err(super::why)?;
        if updated.identity != vault.stamp.identity {
            return Err(Why::Changed);
        }
        vault.stamp = updated;
        self.current(budget).map_err(super::why)?;
        Ok(item)
    }
    pub(super) fn output_stamp(
        &self,
        item: &HeldPath,
        size: u64,
        source: FileIdentity,
        budget: &Budget<'_>,
    ) -> Result<Stamp, Why> {
        self.current(budget).map_err(super::why)?;
        let stamp = owned(item, false, Some(&self.base.owner), true, budget).map_err(super::why)?;
        let vault_id = self.vault_id()?;
        if stamp.logical != size
            || stamp.identity == source
            || stamp.identity == vault_id
            || stamp.identity == self.base.app_stamp.identity
            || stamp.identity.volume_serial != vault_id.volume_serial
            || stamp.last_write().is_none()
        {
            return Err(Why::UnsafeOrUnavailable);
        }
        Ok(stamp)
    }
    /// After actual known output writer close, reopen exact same new physical
    /// UUID payload. A different/unknown identity is never adopted or read.
    pub(super) fn reopen_payload(
        &self,
        backup_ref: Uuid,
        expected: FileIdentity,
        size: u64,
        source: FileIdentity,
        budget: &Budget<'_>,
    ) -> Result<Payload, Why> {
        self.current(budget).map_err(super::why)?;
        let vault = self.vault.as_ref().ok_or(Why::UnsafeOrUnavailable)?;
        let metadata =
            relative::quarantine_child(&vault.root, QuarantineChild::Payload(backup_ref), || {
                budget.active()
            })
            .map_err(|_| super::action_failure(budget))?;
        let stamp = self.output_stamp(&metadata, size, source, budget)?;
        if stamp.identity != expected {
            return Err(Why::Changed);
        }
        let data = relative::quarantine_payload(&vault.root, backup_ref, &metadata, stamp, || {
            budget.active()
        })
        .map_err(|_| super::action_failure(budget))?;
        let payload = Payload {
            metadata,
            data,
            stamp,
        };
        payload.current(self, size, source, budget)?;
        Ok(payload)
    }
}
pub(super) struct Payload {
    metadata: HeldPath,
    pub(super) data: HeldPath,
    pub(super) stamp: Stamp,
}
impl Payload {
    pub(super) fn current(
        &self,
        destination: &Destination,
        size: u64,
        source: FileIdentity,
        budget: &Budget<'_>,
    ) -> Result<(), Why> {
        if destination.output_stamp(&self.metadata, size, source, budget)? != self.stamp
            || destination.output_stamp(&self.data, size, source, budget)? != self.stamp
        {
            return Err(Why::Changed);
        }
        Ok(())
    }
}
