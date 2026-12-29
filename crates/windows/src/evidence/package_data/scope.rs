//! D-only fixed qualified own Profile/AppData/Local/Packages/PFN scope.
//! No enumeration of any ancestor, Packages or PFN. Only selected category
//! LIST after independent physical metadata and narrow current family ACL.
use super::super::{
    relative::{self, FamilyDataChild as Child, FamilyDataOpenError as OpenError, Stamp},
    scope::{equal, wide},
};
use super::{Budget, aggregate};
use crate::{
    data_path::package_family_base_unverified,
    security::acl::{self, PackageFamilyDataSid},
    storage_guard::native::{HeldPath, direct_volume_mapping, qualified_prefixes},
};
use rustyclear_domain::{
    PackageDataCategory as Category, PackageDataCategoryOutcome as Outcome,
    PackageDataStatus as Status, PackageIdentity, UserSid,
};
use std::{
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
};
use windows::Win32::Foundation::HANDLE;

fn direct_profile(profile: &Path, local: &Path) -> bool {
    let a = wide(profile);
    let b = wide(local);
    !a.iter().chain(&b).any(|&u| matches!(u, 37 | 126))
        && qualified_prefixes(profile).is_ok_and(|(_, prefixes)| prefixes.len() >= 2)
        && equal(&wide(&profile.join("AppData").join("Local")), &b)
}
fn ordinary(
    item: &HeldPath,
    directory: bool,
    checkpoint: &mut impl FnMut() -> bool,
) -> Option<Stamp> {
    if !checkpoint() {
        return None;
    }
    let stamp = relative::recheck(item, directory)?;
    if !checkpoint()
        || stamp.links != 1
        || stamp.attributes & 4 != 0
        || stamp.identity.file_id == [0; 16]
    {
        return None;
    }
    Some(stamp)
}
fn generic(
    item: &HeldPath,
    owner: &UserSid,
    checkpoint: &mut impl FnMut() -> bool,
) -> Option<Stamp> {
    let before = ordinary(item, true, checkpoint)?;
    let owned = acl::selected_candidate_owner(HANDLE(item.file.as_raw_handle()), Some(owner));
    if !checkpoint()
        || owned.as_ref() != Ok(owner)
        || relative::recheck(item, true) != Some(before)
        || !checkpoint()
    {
        return None;
    }
    Some(before)
}
fn family_item(
    item: &HeldPath,
    directory: bool,
    owner: &UserSid,
    sid: &PackageFamilyDataSid,
    checkpoint: &mut impl FnMut() -> bool,
) -> Option<Stamp> {
    let before = ordinary(item, directory, checkpoint)?;
    let accepted = acl::check_package_family_data(HANDLE(item.file.as_raw_handle()), owner, sid);
    if !checkpoint()
        || accepted.is_err()
        || relative::recheck(item, directory) != Some(before)
        || !checkpoint()
    {
        return None;
    }
    Some(before)
}

pub(super) struct Base {
    owner: UserSid,
    profile: PathBuf,
    local: PathBuf,
    drive: u16,
    mapping: String,
    profile_chain: Vec<HeldPath>,
    local_chain: Vec<HeldPath>,
    packages: HeldPath,
    pub(super) family: Option<Family>,
}
impl Base {
    pub(super) fn open(
        owner: &UserSid,
        head: &PackageIdentity,
        budget: &Budget<'_>,
    ) -> Result<Self, Status> {
        let (profile, local) = package_family_base_unverified(&mut || budget.work())
            .map_err(|_| budget.work_failure(Status::Unavailable))?;
        if !direct_profile(&profile, &local) {
            return Err(Status::Unavailable);
        }
        let (drive, _) = qualified_prefixes(&local).map_err(|_| Status::Unavailable)?;
        if !budget.work() {
            return Err(budget.work_failure(Status::Limit));
        }
        let mapping =
            direct_volume_mapping(drive).map_err(|_| budget.work_failure(Status::Unavailable))?;
        let profile_chain = relative::chain_exact(&profile, false, || budget.work())
            .ok_or_else(|| budget.work_failure(Status::Unavailable))?;
        let local_chain = relative::chain_exact(&local, false, || budget.work())
            .ok_or_else(|| budget.work_failure(Status::Unavailable))?;
        // Independently observed actual Profile identity must be the same
        // held prefix of LocalAppData, not only a similar lexical string.
        if local_chain.len() != profile_chain.len() + 2
            || !local_chain
                .iter()
                .zip(&profile_chain)
                .all(|(inside, base)| relative::id(inside) == relative::id(base))
        {
            return Err(Status::Unavailable);
        }
        for part in local_chain.iter().skip(profile_chain.len() - 1) {
            generic(part, owner, &mut || budget.work())
                .ok_or_else(|| budget.work_failure(Status::Unavailable))?;
        }
        let local_parent = local_chain.last().ok_or(Status::Unavailable)?;
        // The Packages parent itself uses the existing generic current-owner
        // policy. Missing/unqualified parent is unavailable, not guessed PFN absence.
        let packages = relative::family_data_child(local_parent, Child::Packages, || budget.work())
            .map_err(|_| budget.work_failure(Status::Unavailable))?;
        generic(&packages, owner, &mut || budget.work())
            .ok_or_else(|| budget.work_failure(Status::Unavailable))?;
        let family =
            match relative::family_data_child(&packages, Child::Family(head), || budget.work()) {
                Err(OpenError::Missing) => None,
                Err(_) => return Err(budget.work_failure(Status::Unavailable)),
                Ok(root) => {
                    if !budget.work() {
                        return Err(budget.work_failure(Status::Limit));
                    }
                    let sid = acl::derive_package_family_data_sid(head, owner)
                        .map_err(|_| budget.work_failure(Status::Unavailable))?;
                    let stamp = family_item(&root, true, owner, &sid, &mut || budget.work())
                        .ok_or_else(|| budget.work_failure(Status::Unavailable))?;
                    Some(Family {
                        root,
                        stamp,
                        owner: owner.clone(),
                        sid,
                    })
                }
            };
        Ok(Self {
            owner: owner.clone(),
            profile,
            local,
            drive,
            mapping,
            profile_chain,
            local_chain,
            packages,
            family,
        })
    }
    /// All held ancestors and exact configured known-folder/mapping reproof.
    /// Only actual root absence twice under the same parent is RootAbsent.
    pub(super) fn current(
        &self,
        head: &PackageIdentity,
        budget: &Budget<'_>,
    ) -> Result<(), Status> {
        budget.require()?;
        let (profile, local) = package_family_base_unverified(&mut || budget.active())
            .map_err(|_| budget.final_failure(Status::Changed))?;
        if profile != self.profile || local != self.local || !direct_profile(&profile, &local) {
            return Err(Status::Changed);
        }
        budget.require()?;
        if direct_volume_mapping(self.drive).as_ref() != Ok(&self.mapping) {
            return Err(budget.final_failure(Status::Changed));
        }
        for item in self.profile_chain.iter().chain(&self.local_chain) {
            budget.require()?;
            if relative::recheck(item, true).is_none() {
                return Err(budget.final_failure(Status::Changed));
            }
        }
        for item in self
            .local_chain
            .iter()
            .skip(self.profile_chain.len() - 1)
            .chain(std::iter::once(&self.packages))
        {
            generic(item, &self.owner, &mut || budget.active())
                .ok_or_else(|| budget.final_failure(Status::Changed))?;
        }
        if let Some(family) = &self.family {
            if !family.current(|| budget.active()) {
                return Err(budget.final_failure(Status::Changed));
            }
        } else {
            // No new path or enumeration on absence. Exact leaf metadata
            // recheck on held Packages, after rechecking parent owner/ACL.
            if !matches!(
                relative::family_data_child(&self.packages, Child::Family(head), || budget
                    .active()),
                Err(OpenError::Missing)
            ) {
                return Err(budget.final_failure(Status::Changed));
            }
        }
        budget.require()
    }
}
pub(super) struct Family {
    root: HeldPath,
    stamp: Stamp,
    owner: UserSid,
    sid: PackageFamilyDataSid,
}
pub(super) struct RetainedCategory {
    metadata: HeldPath,
    list: HeldPath,
    expected: Stamp,
}
pub(super) enum CategoryProof {
    Absent,
    Sampled(Box<RetainedCategory>),
}
impl Family {
    fn current(&self, mut checkpoint: impl FnMut() -> bool) -> bool {
        family_item(&self.root, true, &self.owner, &self.sid, &mut checkpoint) == Some(self.stamp)
    }
    pub(super) fn child_metadata(
        &self,
        item: &HeldPath,
        directory: bool,
        budget: &Budget<'_>,
    ) -> Option<Stamp> {
        family_item(item, directory, &self.owner, &self.sid, &mut || {
            budget.work()
        })
    }
    pub(super) fn sample_category(
        &self,
        category: Category,
        budget: &Budget<'_>,
    ) -> Result<(Outcome, Option<CategoryProof>), Status> {
        if budget.cancelled() {
            return Err(Status::Cancelled);
        }
        if !budget.work() {
            return Ok((Outcome::NotRunLimit, None));
        }
        if !self.current(|| budget.work()) {
            // A work checkpoint may have expired during the metadata query.
            // Preserve earlier actual results only if final root reproof
            // succeeds in the reserved interval; no more category reads.
            if budget.cancelled() {
                return Err(Status::Cancelled);
            }
            if !budget.work() {
                return Ok((Outcome::NotRunLimit, None));
            }
            return Err(Status::Changed);
        }
        let metadata =
            match relative::family_data_child(&self.root, Child::Category(category), || {
                budget.work()
            }) {
                Ok(item) => item,
                Err(error) => {
                    if budget.cancelled() {
                        return Err(Status::Cancelled);
                    }
                    if !budget.work() {
                        return Ok((Outcome::NotRunLimit, None));
                    }
                    return Ok(match error {
                        OpenError::Missing => (Outcome::Absent, Some(CategoryProof::Absent)),
                        OpenError::Unsafe => (Outcome::Unsafe, None),
                        OpenError::Unavailable => (Outcome::Unavailable, None),
                    });
                }
            };
        let Some(expected) = self.child_metadata(&metadata, true, budget) else {
            if budget.cancelled() {
                return Err(Status::Cancelled);
            }
            return Ok((
                if budget.work() {
                    Outcome::Unsafe
                } else {
                    Outcome::NotRunLimit
                },
                None,
            ));
        };
        // Existing exact same verified-directory list capability, only this
        // selected immediate category. No listing the family root or children.
        let Some(list) = relative::portable_list(&self.root, &metadata, expected, || budget.work())
        else {
            if budget.cancelled() {
                return Err(Status::Cancelled);
            }
            return Ok((
                if budget.work() {
                    Outcome::Unavailable
                } else {
                    Outcome::NotRunLimit
                },
                None,
            ));
        };
        if self.child_metadata(&list, true, budget) != Some(expected) {
            if budget.cancelled() {
                return Err(Status::Cancelled);
            }
            return Ok((
                if budget.work() {
                    Outcome::Changed
                } else {
                    Outcome::NotRunLimit
                },
                None,
            ));
        }
        let outcome = aggregate::scan(&list, expected, self, budget)?;
        let proof = if matches!(outcome, Outcome::Sampled(_)) {
            Some(CategoryProof::Sampled(Box::new(RetainedCategory {
                metadata,
                list,
                expected,
            })))
        } else {
            None
        };
        Ok((outcome, proof))
    }
    pub(super) fn reprove(
        &self,
        category: Category,
        proof: &CategoryProof,
        budget: &Budget<'_>,
    ) -> Result<bool, Status> {
        budget.require()?;
        let same = match proof {
            CategoryProof::Absent => matches!(
                relative::family_data_child(&self.root, Child::Category(category), || budget
                    .active()),
                Err(OpenError::Missing)
            ),
            CategoryProof::Sampled(retained) => {
                family_item(
                    &retained.metadata,
                    true,
                    &self.owner,
                    &self.sid,
                    &mut || budget.active(),
                ) == Some(retained.expected)
                    && family_item(&retained.list, true, &self.owner, &self.sid, &mut || {
                        budget.active()
                    }) == Some(retained.expected)
            }
        };
        budget.require()?;
        Ok(same)
    }
}
