//! Read-only existing fixed current-user vault, no creation, listing, ACL
//! changes, original/source path input, orphan adoption or raw byte output.
//! Receipt comparison is a sampled observation, not an atomic security
//! boundary against same-SID/admin interference or a restore/purge authority.
use super::{
    relative::{self, QuarantineChild, QuarantineOpenError, Stamp},
    scope::{equal, wide},
};
use crate::{
    data_path::quarantine_base_unverified,
    helper::review_owner,
    security::acl,
    storage_guard::native::{HeldPath, direct_volume_mapping, qualified_prefixes},
};
use rustyclear_domain::{
    MAX_QUARANTINE_PAYLOAD_BYTES, QuarantineArtifactObservation as Artifact,
    QuarantinePayloadReceipt, QuarantineVaultObservation as VaultObservation, UserSid,
};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows::Win32::Foundation::HANDLE;

const DEADLINE: Duration = Duration::from_secs(30);
const CHUNK: usize = 64 * 1024;
const QA_ENV: &str = "RUSTYCLEAR_QA_PROFILE";

// Separate explicit BackupOnly review/effect capability; existing vault checks
// above/below remain read-only and never enter it.
pub(crate) mod copy;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    Absent,
    Identity,
    Metadata,
    Digest,
    Unsafe,
    Cancelled,
    Limit,
    Unsupported,
}
impl Failure {
    fn artifact(self) -> Artifact {
        match self {
            Self::Absent => Artifact::Absent,
            Self::Identity => Artifact::IdentityMismatch,
            Self::Metadata => Artifact::MetadataMismatch,
            Self::Digest => Artifact::DigestMismatch,
            Self::Unsafe => Artifact::UnsafeOrUnavailable,
            Self::Cancelled => Artifact::Cancelled,
            Self::Limit => Artifact::Limit,
            Self::Unsupported => Artifact::Unsupported,
        }
    }
    fn vault(self) -> VaultObservation {
        match self {
            Self::Absent => VaultObservation::Absent,
            Self::Cancelled => VaultObservation::Cancelled,
            Self::Unsupported => VaultObservation::Unsupported,
            _ => VaultObservation::UnsafeOrUnavailable,
        }
    }
}
struct Budget<'a> {
    cancel: &'a AtomicBool,
    end: Instant,
}
impl<'a> Budget<'a> {
    fn new(cancel: &'a AtomicBool) -> Result<Self, Failure> {
        let end = Instant::now().checked_add(DEADLINE).ok_or(Failure::Limit)?;
        let budget = Self { cancel, end };
        budget.check()?;
        // Never allow the ordinary product adapter to probe the live
        // per-user vault from a synthetic QA-profile Store. No path override.
        if std::env::var_os(QA_ENV).is_some() {
            return Err(Failure::Unsupported);
        }
        Ok(budget)
    }
    fn check(&self) -> Result<(), Failure> {
        if self.cancel.load(Ordering::Acquire) {
            Err(Failure::Cancelled)
        } else if Instant::now() >= self.end {
            Err(Failure::Limit)
        } else {
            Ok(())
        }
    }
    fn active(&self) -> bool {
        self.check().is_ok()
    }
    fn fail(&self, cause: Failure) -> Failure {
        self.check().err().unwrap_or(cause)
    }
}
fn checked_stamp(item: &HeldPath, directory: bool, budget: &Budget<'_>) -> Result<Stamp, Failure> {
    budget.check()?;
    let actual = relative::recheck(item, directory);
    budget.check()?;
    let stamp = actual.ok_or(Failure::Unsafe)?;
    // relative::recheck already refuses nonordinary type, reparse, hardlink
    // identity anomalies, cloud recall/offline/device. No system-marked vault
    // entries or shared links qualify in this fixed private scope.
    if stamp.attributes & 4 != 0 || stamp.links != 1 {
        return Err(Failure::Unsafe);
    }
    Ok(stamp)
}
fn app_owner(item: &HeldPath, owner: &UserSid, budget: &Budget<'_>) -> Result<(), Failure> {
    budget.check()?;
    let result = acl::selected_candidate_owner(HANDLE(item.file.as_raw_handle()), Some(owner));
    budget.check()?;
    if result.as_ref() != Ok(owner) {
        return Err(Failure::Unsafe);
    }
    Ok(())
}
fn confidential(item: &HeldPath, owner: &UserSid, budget: &Budget<'_>) -> Result<(), Failure> {
    budget.check()?;
    let result = acl::check_quarantine_confidential(HANDLE(item.file.as_raw_handle()), owner);
    budget.check()?;
    result.map_err(|_| Failure::Unsafe)
}
fn direct_profile(profile: &Path, local: &Path) -> bool {
    let a = wide(profile);
    let b = wide(local);
    !a.iter().chain(&b).any(|&u| matches!(u, 37 | 126))
        && qualified_prefixes(profile).is_ok_and(|(_, prefixes)| prefixes.len() >= 2)
        && equal(&wide(&profile.join("AppData").join("Local")), &b)
}
struct Base {
    owner: UserSid,
    profile: PathBuf,
    local: PathBuf,
    letter: u16,
    mapping: String,
    profile_chain: Vec<HeldPath>,
    local_chain: Vec<HeldPath>,
    app: HeldPath,
    app_stamp: Stamp,
}
impl Base {
    fn open(budget: &Budget<'_>, expected_owner: Option<&UserSid>) -> Result<Self, Failure> {
        budget.check()?;
        let owner = review_owner().map_err(|_| budget.fail(Failure::Unsafe))?;
        budget.check()?;
        // A reowned/copied stale catalogue must not permit reading the
        // new user's physical vault for a different manifest scope. Reject
        // before any KnownFolder or filesystem query, without exposing SID.
        if expected_owner.is_some_and(|expected| expected != &owner) {
            return Err(Failure::Unsafe);
        }
        let (profile, local) = quarantine_base_unverified(&mut || budget.active())
            .map_err(|_| budget.fail(Failure::Unsafe))?;
        if !direct_profile(&profile, &local) {
            return Err(Failure::Unsafe);
        }
        let (letter, _) = qualified_prefixes(&local).map_err(|_| Failure::Unsafe)?;
        budget.check()?;
        let mapping = direct_volume_mapping(letter).map_err(|_| budget.fail(Failure::Unsafe))?;
        budget.check()?;
        let profile_chain = relative::chain_exact(&profile, false, || budget.active())
            .ok_or_else(|| budget.fail(Failure::Unsafe))?;
        let local_chain = relative::chain_exact(&local, false, || budget.active())
            .ok_or_else(|| budget.fail(Failure::Unsafe))?;
        // Independently qualified actual Profile identity must be the same
        // held prefix of LocalAppData, not merely a lexical expected path.
        if local_chain.len() != profile_chain.len() + 2
            || !local_chain
                .iter()
                .zip(&profile_chain)
                .all(|(inside, base)| relative::id(inside) == relative::id(base))
        {
            return Err(Failure::Unsafe);
        }
        let base = local_chain.last().ok_or(Failure::Unsafe)?;
        budget.check()?;
        // Existing app parent only. A missing app parent is unavailable, not
        // an independently proven absent vault child.
        let app = relative::quarantine_child(base, QuarantineChild::App, || budget.active())
            .map_err(|_| budget.fail(Failure::Unsafe))?;
        let app_stamp = checked_stamp(&app, true, budget)?;
        app_owner(&app, &owner, budget)?;
        if checked_stamp(&app, true, budget)? != app_stamp {
            return Err(Failure::Unsafe);
        }
        Ok(Self {
            owner,
            profile,
            local,
            letter,
            mapping,
            profile_chain,
            local_chain,
            app,
            app_stamp,
        })
    }
    fn current(&self, budget: &Budget<'_>) -> Result<(), Failure> {
        budget.check()?;
        let actual_owner = review_owner();
        budget.check()?;
        if actual_owner.as_ref() != Ok(&self.owner) {
            return Err(Failure::Unsafe);
        }
        let (profile, local) = quarantine_base_unverified(&mut || budget.active())
            .map_err(|_| budget.fail(Failure::Unsafe))?;
        if !direct_profile(&profile, &local)
            || wide(&profile) != wide(&self.profile)
            || wide(&local) != wide(&self.local)
        {
            return Err(Failure::Unsafe);
        }
        budget.check()?;
        let mapping =
            direct_volume_mapping(self.letter).map_err(|_| budget.fail(Failure::Unsafe))?;
        budget.check()?;
        if mapping != self.mapping {
            return Err(Failure::Unsafe);
        }
        for item in self.profile_chain.iter().chain(&self.local_chain) {
            budget.check()?;
            let actual = relative::recheck(item, true);
            budget.check()?;
            if actual.is_none() {
                return Err(Failure::Unsafe);
            }
        }
        if checked_stamp(&self.app, true, budget)? != self.app_stamp {
            return Err(Failure::Unsafe);
        }
        app_owner(&self.app, &self.owner, budget)?;
        if checked_stamp(&self.app, true, budget)? != self.app_stamp {
            return Err(Failure::Unsafe);
        }
        Ok(())
    }
}
struct Vault {
    base: Base,
    root: HeldPath,
    stamp: Stamp,
}
impl Vault {
    fn open(budget: &Budget<'_>, expected_owner: Option<&UserSid>) -> Result<Self, Failure> {
        let base = Base::open(budget, expected_owner)?;
        budget.check()?;
        let opened =
            relative::quarantine_child(&base.app, QuarantineChild::Vault, || budget.active());
        budget.check()?;
        let root = match opened {
            Ok(root) => root,
            Err(QuarantineOpenError::Missing) => {
                // Only an actual single-component name-not-found under the
                // still confirmed app parent counts as absent.
                base.current(budget)?;
                return Err(Failure::Absent);
            }
            Err(_) => return Err(Failure::Unsafe),
        };
        let stamp = checked_stamp(&root, true, budget)?;
        confidential(&root, &base.owner, budget)?;
        if checked_stamp(&root, true, budget)? != stamp {
            return Err(Failure::Unsafe);
        }
        Ok(Self { base, root, stamp })
    }
    fn current(&self, budget: &Budget<'_>) -> Result<(), Failure> {
        self.base.current(budget)?;
        if checked_stamp(&self.root, true, budget)? != self.stamp {
            return Err(Failure::Unsafe);
        }
        confidential(&self.root, &self.base.owner, budget)?;
        if checked_stamp(&self.root, true, budget)? != self.stamp {
            return Err(Failure::Unsafe);
        }
        Ok(())
    }
}
fn receipt_stamp(stamp: Stamp, receipt: &QuarantinePayloadReceipt) -> Result<(), Failure> {
    if stamp.identity != receipt.payload_identity {
        return Err(Failure::Identity);
    }
    if stamp.logical != receipt.bytes || stamp.last_write() != Some(receipt.payload_last_write) {
        return Err(Failure::Metadata);
    }
    Ok(())
}
struct Payload {
    item: HeldPath,
    stamp: Stamp,
}
impl Payload {
    fn open(
        vault: &Vault,
        receipt: &QuarantinePayloadReceipt,
        budget: &Budget<'_>,
    ) -> Result<Self, Failure> {
        if vault.stamp.identity != receipt.vault_identity {
            return Err(Failure::Identity);
        }
        budget.check()?;
        let opened = relative::quarantine_child(
            &vault.root,
            QuarantineChild::Payload(receipt.backup_ref),
            || budget.active(),
        );
        budget.check()?;
        let item = match opened {
            Ok(item) => item,
            Err(QuarantineOpenError::Missing) => {
                vault.current(budget)?;
                return Err(Failure::Absent);
            }
            Err(_) => return Err(Failure::Unsafe),
        };
        let stamp = checked_stamp(&item, false, budget)?;
        receipt_stamp(stamp, receipt)?;
        confidential(&item, &vault.base.owner, budget)?;
        let current = checked_stamp(&item, false, budget)?;
        receipt_stamp(current, receipt)?;
        if current != stamp {
            return Err(Failure::Metadata);
        }
        Ok(Self { item, stamp })
    }
    fn current(
        &self,
        receipt: &QuarantinePayloadReceipt,
        vault: &Vault,
        budget: &Budget<'_>,
    ) -> Result<(), Failure> {
        let current = checked_stamp(&self.item, false, budget)?;
        receipt_stamp(current, receipt)?;
        if current != self.stamp {
            return Err(Failure::Metadata);
        }
        confidential(&self.item, &vault.base.owner, budget)?;
        let current = checked_stamp(&self.item, false, budget)?;
        receipt_stamp(current, receipt)?;
        if current != self.stamp {
            return Err(Failure::Metadata);
        }
        Ok(())
    }
}
/// Private bounded sequential hash comparison of the unnamed bytes only.
/// No retry/fallback, short or extra read is not a verified receipt. This
/// helper can be exercised on synthetic memory fixtures without filesystem.
fn compare_bytes(
    reader: &mut impl Read,
    bytes: u64,
    expected: &[u8; 32],
    mut checkpoint: impl FnMut() -> Result<(), Failure>,
) -> Result<bool, Failure> {
    if bytes > MAX_QUARANTINE_PAYLOAD_BYTES {
        return Err(Failure::Limit);
    }
    let mut buffer = vec![0u8; CHUNK];
    let mut remaining = bytes;
    let mut sha = Sha256::new();
    while remaining != 0 {
        checkpoint()?;
        let want = remaining.min(CHUNK as u64) as usize;
        let result = reader.read(&mut buffer[..want]);
        checkpoint()?;
        let read = result.map_err(|_| Failure::Unsafe)?;
        if read != want {
            // A stream response alone doesn't establish a changed metadata
            // stamp or a definitive size; no repeat/fallback.
            return Err(Failure::Unsafe);
        }
        sha.update(&buffer[..read]);
        remaining -= read as u64;
    }
    checkpoint()?;
    let eof = reader.read(&mut buffer[..1]);
    checkpoint()?;
    if eof.map_err(|_| Failure::Unsafe)? != 0 {
        return Err(Failure::Unsafe);
    }
    let digest: [u8; 32] = sha.finalize().into();
    buffer.fill(0); // no persistent content buffer
    Ok(&digest == expected)
}
/// Only the separately authorized isolated fixture exercises the exact
/// production byte comparison on its own synthetic payload handle.
#[cfg(all(windows, test))]
pub(super) fn fixture_compare_bytes(
    reader: &mut impl Read,
    bytes: u64,
    expected: &[u8; 32],
    mut active: impl FnMut() -> bool,
) -> bool {
    compare_bytes(reader, bytes, expected, || {
        if active() {
            Ok(())
        } else {
            Err(Failure::Limit)
        }
    })
    .is_ok_and(|matched| matched)
}
fn observe_vault(cancel: &AtomicBool) -> Result<VaultObservation, Failure> {
    let budget = Budget::new(cancel)?;
    let vault = Vault::open(&budget, None)?;
    vault.current(&budget)?;
    Ok(VaultObservation::Qualified {
        identity: vault.stamp.identity,
    })
}
pub(crate) fn check_vault(cancel: &AtomicBool) -> VaultObservation {
    observe_vault(cancel).unwrap_or_else(Failure::vault)
}
fn inspect_inner(
    receipt: &QuarantinePayloadReceipt,
    manifest_owner: &UserSid,
    cancel: &AtomicBool,
    verify: bool,
) -> Result<Artifact, Failure> {
    let budget = Budget::new(cancel)?;
    if receipt.bytes > MAX_QUARANTINE_PAYLOAD_BYTES {
        return Err(Failure::Limit);
    }
    receipt.validate().map_err(|_| Failure::Unsafe)?;
    let vault = Vault::open(&budget, Some(manifest_owner))?;
    vault.current(&budget)?;
    let payload = Payload::open(&vault, receipt, &budget)?;
    vault.current(&budget)?;
    payload.current(receipt, &vault, &budget)?;
    if !verify {
        return Ok(Artifact::PresentUnverified);
    }
    budget.check()?;
    // Only the explicit full-bytes request reaches this content-read-only
    // handle. Same retained parent and receipt-bound prior physical identity;
    // no WRITE/DELETE sharing, arbitrary source path, or general byte API.
    let opened = relative::quarantine_payload(
        &vault.root,
        receipt.backup_ref,
        &payload.item,
        payload.stamp,
        || budget.active(),
    );
    budget.check()?;
    let mut data = opened.map_err(|_| Failure::Unsafe)?;
    let stamp = checked_stamp(&data, false, &budget)?;
    receipt_stamp(stamp, receipt)?;
    if stamp != payload.stamp {
        return Err(Failure::Metadata);
    }
    confidential(&data, &vault.base.owner, &budget)?;
    if checked_stamp(&data, false, &budget)? != stamp {
        return Err(Failure::Metadata);
    }
    let matched = compare_bytes(&mut data.file, receipt.bytes, &receipt.sha256, || {
        budget.check()
    })?;
    // Even digest mismatch is only reported against a still verified sampled
    // physical object/ACL/length. No late success after cancellation.
    vault.current(&budget)?;
    payload.current(receipt, &vault, &budget)?;
    let actual = checked_stamp(&data, false, &budget)?;
    receipt_stamp(actual, receipt)?;
    if actual != stamp {
        return Err(Failure::Metadata);
    }
    confidential(&data, &vault.base.owner, &budget)?;
    if checked_stamp(&data, false, &budget)? != stamp {
        return Err(Failure::Metadata);
    }
    if matched {
        Ok(Artifact::BytesMatched)
    } else {
        Err(Failure::Digest)
    }
}
pub(crate) fn inspect(
    receipt: &QuarantinePayloadReceipt,
    manifest_owner: &UserSid,
    cancel: &AtomicBool,
    verify: bool,
) -> Artifact {
    inspect_inner(receipt, manifest_owner, cancel, verify).unwrap_or_else(Failure::artifact)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn exact_bounded_receipt_comparison_and_cancel_only_memory() {
        let source = b"synthetic vault artifact";
        let digest: [u8; 32] = Sha256::digest(source).into();
        assert!(matches!(
            compare_bytes(
                &mut Cursor::new(source),
                source.len() as u64,
                &digest,
                || Ok(())
            ),
            Ok(true)
        ));
        assert!(matches!(
            compare_bytes(
                &mut Cursor::new(source),
                source.len() as u64,
                &[0; 32],
                || Ok(())
            ),
            Ok(false)
        ));
        assert!(matches!(
            compare_bytes(
                &mut Cursor::new(source),
                source.len() as u64 - 1,
                &digest,
                || Ok(())
            ),
            Err(Failure::Unsafe)
        ));
        assert!(matches!(
            compare_bytes(
                &mut Cursor::new(source),
                source.len() as u64 + 1,
                &digest,
                || Ok(())
            ),
            Err(Failure::Unsafe)
        ));
        let empty: [u8; 32] = Sha256::digest([]).into();
        assert!(matches!(
            compare_bytes(&mut Cursor::new([]), 0, &empty, || Ok(())),
            Ok(true)
        ));
        assert!(matches!(
            compare_bytes(
                &mut Cursor::new(source),
                source.len() as u64,
                &digest,
                || Err(Failure::Cancelled)
            ),
            Err(Failure::Cancelled)
        ));
        assert!(matches!(
            compare_bytes(
                &mut Cursor::new(source),
                MAX_QUARANTINE_PAYLOAD_BYTES + 1,
                &digest,
                || Ok(())
            ),
            Err(Failure::Limit)
        ));
    }
}
