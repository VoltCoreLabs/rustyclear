//! Preflight-only physical metadata, exact previously accepted graph row
//! witnesses. The caller must first verify live exact primary locator and
//! exact literal command token. Never open a command-derived arbitrary path.
use super::super::{
    app_paths,
    files::HeldTree,
    relative::{self, Stamp},
    scope::wide,
};
use super::Budget;
use crate::{security::acl, storage_guard::native::HeldPath};
use rustyclear_domain::{
    ApplicationScope, FileIdentity, UninstallArpBinding, UninstallFileWitness, UserSid,
};
use std::os::windows::io::AsRawHandle;
use windows::Win32::Foundation::HANDLE;

fn owner_policy<'a>(scope: &ApplicationScope, owner: &'a UserSid) -> Option<&'a UserSid> {
    matches!(scope, ApplicationScope::User(_)).then_some(owner)
}
fn observed(
    item: &HeldPath,
    directory: bool,
    expected: FileIdentity,
    expected_owner: &UserSid,
    own: Option<&UserSid>,
    budget: &Budget<'_>,
) -> Option<Stamp> {
    if !budget.active() {
        return None;
    }
    let stamp = relative::recheck(item, directory)?;
    if stamp.identity != expected
        || stamp.links != 1
        || stamp.attributes & 4 != 0
        || !budget.active()
    {
        return None;
    }
    // Actual current owner from the existing conservative F05 own/privileged
    // owner policy, exactly the owner on the prior accepted graph witness.
    let owner = acl::selected_candidate_owner(HANDLE(item.file.as_raw_handle()), own);
    if !budget.active()
        || owner.as_ref() != Ok(expected_owner)
        || relative::recheck(item, directory) != Some(stamp)
        || !budget.active()
    {
        return None;
    }
    Some(stamp)
}
pub(super) struct Proof {
    held: HeldTree,
    chain: Vec<HeldPath>,
    before_root: Stamp,
    before_file: Stamp,
    file: UninstallFileWitness,
}
impl Proof {
    pub(super) fn open(
        arp: &UninstallArpBinding,
        file: &UninstallFileWitness,
        owner: &UserSid,
        budget: &Budget<'_>,
    ) -> Option<Self> {
        // Request scope contains the current sealed singleton selected primary
        // and actual prior accepted root, no related source or extra path.
        let held =
            HeldTree::open_uninstall_preflight(&arp.scope, arp.root.origin, || budget.active())?;
        let root = held.root.last()?;
        if wide(&root.path) != arp.root.path.as_wide() {
            return None;
        }
        let own = owner_policy(&arp.scope.application.scope, owner);
        let before_root = observed(
            root,
            true,
            arp.root.identity,
            &arp.root.owner_sid,
            own,
            budget,
        )?;
        // Open only the exact prior file witness's literal path (not raw text).
        let path = app_paths::literal_path(&file.path)?;
        let chain = relative::exact_reference_chain(
            root,
            &path,
            file.identity,
            |path, name| !held.tree.competing(path) && !held.tree.excluded(name),
            || budget.active(),
        )?;
        let target = chain.last()?;
        let before_file = observed(target, false, file.identity, &file.owner_sid, own, budget)?;
        if before_file.logical != file.logical_bytes
            || before_file.allocated != file.allocated_bytes
        {
            return None;
        }
        Some(Self {
            held,
            chain,
            before_root,
            before_file,
            file: file.clone(),
        })
    }
    /// A separate explicit B content qualification begins from the same
    /// already held selected root/known file witness, not command text.
    pub(super) fn standard_data(&self, owner: &UserSid, budget: &Budget<'_>) -> Option<HeldPath> {
        let target = self.chain.last()?;
        let parent = self
            .chain
            .get(self.chain.len().saturating_sub(2))
            .filter(|_| self.chain.len() >= 2)
            .or_else(|| self.held.root.last())?;
        relative::standard_image(parent, target, self.before_file, owner, || budget.active())
    }
    pub(super) fn witness(&self) -> &UninstallFileWitness {
        &self.file
    }
    pub(super) fn current(
        &self,
        arp: &UninstallArpBinding,
        owner: &UserSid,
        budget: &Budget<'_>,
    ) -> bool {
        if !self
            .held
            .uninstall_preflight_current(&arp.scope, || budget.active())
        {
            return false;
        }
        let Some(root) = self.held.root.last() else {
            return false;
        };
        let Some(file) = self.chain.last() else {
            return false;
        };
        let own = owner_policy(&arp.scope.application.scope, owner);
        // Repeat exact current held identities/stamps/ACL, not a claim that
        // file bytes/signature have stayed unchanged since the prior graph.
        self.chain
            .iter()
            .take(self.chain.len() - 1)
            .all(|item| budget.active() && relative::recheck(item, true).is_some())
            && observed(
                root,
                true,
                arp.root.identity,
                &arp.root.owner_sid,
                own,
                budget,
            ) == Some(self.before_root)
            && observed(
                file,
                false,
                self.file.identity,
                &self.file.owner_sid,
                own,
                budget,
            ) == Some(self.before_file)
    }
}
