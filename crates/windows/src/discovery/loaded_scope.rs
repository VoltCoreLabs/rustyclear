//! Separate, explicit loaded-profile inventory. Default discovery never enters
//! this module's registry listing or foreign scan entrypoints. Only an actually
//! openable, already loaded, account-SID shaped HKEY_USERS key can be selected.
use super::{DiscoveryEvent, DiscoverySource, DiscoverySummary, SourceStatus};
#[cfg(not(windows))]
use super::{DiscoveryStatus, SourceCoverage};
use rustyclear_domain::UserSid;
use std::{
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub const MAX_LOADED_PROFILE_CHOICES: usize = 128;
#[cfg(windows)]
pub(super) const MAX_PROFILE_KEYS: u32 = 4096;
#[cfg(windows)]
pub(super) const LIST_BUDGET: Duration = Duration::from_secs(5);
#[cfg(any(windows, test))]
const CHOICE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadedProfileStatus {
    Complete,
    Partial,
    Unavailable,
    Cancelled,
    Truncated,
    Unsupported,
}

/// Session-local choice from an explicitly requested list. No Debug/serde, account
/// names, profile paths or remote lookup. A choice is not execution permission.
#[derive(Clone)]
pub struct LoadedProfileChoice {
    sid: UserSid,
    owner: UserSid,
    listed_at: Instant,
}
impl LoadedProfileChoice {
    pub fn sid(&self) -> &UserSid {
        &self.sid
    }
    /// Create only on the separate confirmed scan action for this exact choice.
    /// The native scan consumes the request, checks owner, expiry and SID again.
    pub fn request(&self) -> ExplicitLoadedProfileRequest {
        ExplicitLoadedProfileRequest {
            sid: self.sid.clone(),
            owner: self.owner.clone(),
            listed_at: self.listed_at,
        }
    }
}
/// Non-cloneable explicit one-scan request. No constructor from text, no
/// persistence or replay API. Product must ignore stale listing generations.
pub struct ExplicitLoadedProfileRequest {
    sid: UserSid,
    owner: UserSid,
    listed_at: Instant,
}
impl ExplicitLoadedProfileRequest {
    pub fn sid(&self) -> &UserSid {
        &self.sid
    }
    #[cfg(any(windows, test))]
    fn matches_owner_at(&self, owner: &UserSid, now: Instant) -> bool {
        &self.owner == owner
            && eligible_account(&self.sid, owner)
            && now
                .checked_duration_since(self.listed_at)
                .is_some_and(|age| age <= CHOICE_TTL)
    }
}

/// Results of an explicitly requested listing. Raw SID values are available
/// only as transient choices to the selecting UI, never in diagnostics/Debug.
pub struct LoadedProfileListing {
    pub status: LoadedProfileStatus,
    pub choices: Vec<LoadedProfileChoice>,
    pub observed: u32,
    pub issue_count: u32,
}
impl LoadedProfileListing {
    fn empty(status: LoadedProfileStatus) -> Self {
        Self {
            status,
            choices: Vec::new(),
            observed: 0,
            issue_count: 0,
        }
    }
}

/// Conservative SID shape filter, not an account-name/type/roaming lookup.
/// Local/domain account SIDs with non-built-in RID and Entra account SID shape
/// are supported; well-known system/service SID forms, unknown and arbitrary suffix
/// forms, including .DEFAULT/_Classes, are not candidates.
#[cfg(any(windows, test))]
fn eligible_account(sid: &UserSid, owner: &UserSid) -> bool {
    if sid == owner {
        return false;
    }
    let parts: Vec<&str> = sid.as_str().split('-').collect();
    matches!(parts.as_slice(),["S","1","5","21",_,_,_,rid]
        if rid.parse::<u32>().is_ok_and(|number|number>=1000))
        || matches!(parts.as_slice(), ["S", "1", "12", "1", _, _, _, _])
}
#[cfg(any(windows, test))]
pub(super) fn choice_from_key(
    key: &[u16],
    owner: &UserSid,
    listed_at: Instant,
) -> Option<LoadedProfileChoice> {
    let value = String::from_utf16(key).ok()?;
    let sid = UserSid::new(value).ok()?;
    eligible_account(&sid, owner).then(|| LoadedProfileChoice {
        sid,
        owner: owner.clone(),
        listed_at,
    })
}

/// Invoke only in response to a deliberate List loaded profiles action.
/// Bounded direct HKEY_USERS key names plus exact root accessibility/link
/// metadata checks; no profile contents, lookup names, filesystem or MSI.
#[cfg(windows)]
pub fn list_loaded_profiles(cancel: &AtomicBool) -> LoadedProfileListing {
    if cancel.load(Ordering::Acquire) {
        return LoadedProfileListing::empty(LoadedProfileStatus::Cancelled);
    }
    let owner = match crate::helper::review_owner() {
        Ok(owner) => owner,
        Err(crate::helper::HelperError::Unsupported) => {
            return LoadedProfileListing::empty(LoadedProfileStatus::Unsupported);
        }
        Err(_) => {
            return LoadedProfileListing {
                issue_count: 1,
                ..LoadedProfileListing::empty(LoadedProfileStatus::Unavailable)
            };
        }
    };
    super::registry::list_accessible_profiles(cancel, &owner)
}
#[cfg(not(windows))]
pub fn list_loaded_profiles(cancel: &AtomicBool) -> LoadedProfileListing {
    LoadedProfileListing::empty(if cancel.load(Ordering::Acquire) {
        LoadedProfileStatus::Cancelled
    } else {
        LoadedProfileStatus::Unsupported
    })
}

const SOURCE: DiscoverySource = DiscoverySource::ArpExplicitLoadedUser;
#[cfg(not(windows))]
fn empty_scan(status: DiscoveryStatus, source_status: SourceStatus) -> DiscoverySummary {
    DiscoverySummary {
        status,
        sources: vec![SourceCoverage {
            status: source_status,
            ..SourceCoverage::new(SOURCE)
        }],
        issues: vec![],
        records_emitted: 0,
    }
}

/// One selected existing HKEY_USERS account root; ARP only. No fallback to
/// HKCU/default/machine, no other root enumeration, no elevated launch, no hive
/// load/impersonation. Callback has the same bounded contract as default scan.
#[cfg(windows)]
pub fn discover_loaded_profile(
    request: ExplicitLoadedProfileRequest,
    cancel: &AtomicBool,
    emit: impl FnMut(DiscoveryEvent) -> ControlFlow<()>,
) -> DiscoverySummary {
    use super::{IssueKind, IssueStage, limits::Scan};
    let mut scan = Scan::explicit_loaded(cancel, emit);
    if !scan.checkpoint(SOURCE) {
        return scan.summary();
    }
    if !scan.start(SOURCE) {
        scan.finish(SOURCE, SourceStatus::NotRun);
        return scan.summary();
    }
    let status = match crate::helper::review_owner() {
        Ok(owner) if request.matches_owner_at(&owner, Instant::now()) => {
            super::registry::scan_selected_user(&mut scan, &request.sid)
        }
        Ok(_) => {
            scan.issue(SOURCE, IssueStage::Scope, IssueKind::ScopeMismatch, None);
            SourceStatus::Unavailable
        }
        Err(crate::helper::HelperError::Native { hresult, .. }) => {
            scan.issue(
                SOURCE,
                IssueStage::Scope,
                IssueKind::NativeFailure,
                Some(rustyclear_domain::NativeErrorCode::HResult(hresult)),
            );
            SourceStatus::Unavailable
        }
        Err(_) => {
            scan.issue(SOURCE, IssueStage::Scope, IssueKind::Unsupported, None);
            SourceStatus::Unavailable
        }
    };
    scan.finish(SOURCE, status);
    scan.summary()
}
#[cfg(not(windows))]
pub fn discover_loaded_profile(
    _: ExplicitLoadedProfileRequest,
    cancel: &AtomicBool,
    _: impl FnMut(DiscoveryEvent) -> ControlFlow<()>,
) -> DiscoverySummary {
    if cancel.load(Ordering::Acquire) {
        empty_scan(DiscoveryStatus::Cancelled, SourceStatus::Cancelled)
    } else {
        empty_scan(DiscoveryStatus::Unsupported, SourceStatus::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_other_account_sid_shapes_and_fresh_same_owner_selection() {
        let own = UserSid::new("S-1-5-21-1-2-3-1000".into()).unwrap();
        let other_owner = UserSid::new("S-1-5-21-1-2-3-1001".into()).unwrap();
        let now = Instant::now();
        let parse =
            |value: &str| choice_from_key(&value.encode_utf16().collect::<Vec<_>>(), &own, now);
        for rejected in [
            ".DEFAULT",
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-80-1-2-3-4-5",
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-1-2-3-1000",
            "S-1-5-21-1-2-3-1001_Classes",
            "S-1-5-21-1-2",
            "S-1-5-21-01-2-3-1001",
            "S-1-12-1-1-2-3",
        ] {
            assert!(parse(rejected).is_none());
        }
        for accepted in ["S-1-5-21-1-2-3-1001", "S-1-12-1-1-2-3-4"] {
            let choice = parse(accepted).unwrap();
            assert_eq!(choice.sid().as_str(), accepted);
            let request = choice.request();
            assert!(request.matches_owner_at(&own, now));
            assert!(!request.matches_owner_at(&other_owner, now));
            assert!(!request.matches_owner_at(&own, now + CHOICE_TTL + Duration::from_secs(1)));
        }
        assert!(choice_from_key(&[0xd800], &own, now).is_none());
        assert_eq!(DiscoverySource::ALL.len(), 7);
        assert!(!DiscoverySource::ALL.contains(&SOURCE));
    }
}
