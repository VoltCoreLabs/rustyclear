//! Explicit loaded-other-SID catalogue. All observations and stable-in-session
//! IDs are RAM only. This module never opens SQLite or produces an observation
//! token/authority for a plan. The native request is consumed once per action.
use super::{
    InventoryOmissions, InventoryProgress, coverage,
    reconcile::{Catalog, Observation},
};
use rustyclear_domain::{
    ApplicationId, ApplicationScope, Architecture, IdentityKey, InstallationType, RegistryHive,
    RegistryView, SignatureStatus, TimestampMs, UserSid, WindowsText,
};
use rustyclear_storage::{InventoryCoverage, InventoryItem, InventorySource};
use rustyclear_windows::discovery::{
    ArpProperty as P, ArpRecord, DiscoveryEvent, DiscoveryIssue, DiscoveryRecord, DiscoverySource,
    DiscoveryStatus, DiscoverySummary, ExplicitLoadedProfileRequest, IssueKind, IssueStage,
    SourceCoverage, SourceStatus, discover_loaded_profile, registry_key_order,
};
use std::{
    cmp::Ordering,
    collections::HashSet,
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
    time::{SystemTime, UNIX_EPOCH},
};

const SOURCE: DiscoverySource = DiscoverySource::ArpExplicitLoadedUser;
const MAX_SESSION_KEYS: usize = 40_000;
const MAX_SESSION_KEY_BYTES: usize = 32 * 1024 * 1024;
type Entry = (WindowsText, ApplicationId);

/// Kept only in an explicitly selected scope; the owner must drop it on leaving
/// the scope, selecting another SID, or discarding a cancelled/stale generation.
pub struct LoadedScopeSession {
    sid: UserSid,
    keys: Vec<Entry>,
    key_bytes: usize,
}
/// Current observations, not a persisted catalogue. Application IDs are stable
/// only within the selected session where the exact ordinal key was observed.
pub struct LoadedScopeScan {
    pub sid: UserSid,
    pub applications: Vec<InventoryItem>,
    pub discovery: DiscoverySummary,
    pub coverage: InventoryCoverage,
    pub omissions: InventoryOmissions,
    pub ambiguous_matches: u32,
    pub conflicts: u32,
}
impl LoadedScopeScan {
    pub fn has_usable_results(&self) -> bool {
        matches!(
            self.discovery.status,
            DiscoveryStatus::Complete | DiscoveryStatus::Partial | DiscoveryStatus::Truncated
        ) && self.coverage.status.usable()
    }
}
impl LoadedScopeSession {
    pub fn new(sid: UserSid) -> Self {
        Self {
            sid,
            keys: vec![],
            key_bytes: 0,
        }
    }
    pub fn sid(&self) -> &UserSid {
        &self.sid
    }
    pub fn scan(
        &mut self,
        request: ExplicitLoadedProfileRequest,
        cancel: &AtomicBool,
        mut emit: impl FnMut(InventoryProgress) -> ControlFlow<()>,
    ) -> LoadedScopeScan {
        if request.sid() != &self.sid {
            return failed(
                &self.sid,
                DiscoveryStatus::Partial,
                SourceStatus::Unavailable,
                Some(IssueKind::ScopeMismatch),
            );
        }
        if cancel.load(AtomicOrdering::Acquire) {
            return failed(
                &self.sid,
                DiscoveryStatus::Cancelled,
                SourceStatus::Cancelled,
                None,
            );
        }
        let Some(at) = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .and_then(|v| TimestampMs::new(v).ok())
        else {
            return failed(
                &self.sid,
                DiscoveryStatus::Unsupported,
                SourceStatus::NotRun,
                Some(IssueKind::Unsupported),
            );
        };
        let mut catalog = Catalog::default();
        let mut invalid_scope = false;
        let mut stopped = false;
        let mut observed = 0u32;
        let sid = &self.sid;
        let mut discovery = discover_loaded_profile(request, cancel, |event| {
            let progress = match event {
                DiscoveryEvent::SourceStarted(source) if source == SOURCE => {
                    InventoryProgress::SourceStarted(source)
                }
                DiscoveryEvent::SourceFinished(row) if row.source == SOURCE => {
                    InventoryProgress::SourceFinished(row)
                }
                DiscoveryEvent::Batch(batch) => {
                    observed = observed.saturating_add(batch.len() as u32);
                    for record in batch {
                        if cancel.load(AtomicOrdering::Acquire) {
                            stopped = true;
                            return ControlFlow::Break(());
                        }
                        let DiscoveryRecord::Arp(mut record) = record else {
                            invalid_scope = true;
                            return ControlFlow::Break(());
                        };
                        if !sanitize_record(sid, &mut record) {
                            invalid_scope = true;
                            return ControlFlow::Break(());
                        }
                        if let Some(record) =
                            Observation::from_native(DiscoveryRecord::Arp(record), at)
                        {
                            catalog.add(record);
                        } else {
                            catalog.omit_invalid(1);
                        }
                    }
                    InventoryProgress::Observed(observed)
                }
                _ => {
                    invalid_scope = true;
                    return ControlFlow::Break(());
                }
            };
            let result = emit(progress);
            stopped |= result.is_break();
            result
        });
        if invalid_scope || discovery.sources.len() != 1 || discovery.sources[0].source != SOURCE {
            return failed(
                &self.sid,
                DiscoveryStatus::Partial,
                SourceStatus::Unavailable,
                Some(IssueKind::ScopeMismatch),
            );
        }
        let reported = discovery.sources[0];
        let source_coverage = coverage(reported);
        if stopped
            || cancel.load(AtomicOrdering::Acquire)
            || discovery.status == DiscoveryStatus::Cancelled
        {
            discovery.status = DiscoveryStatus::Cancelled;
            return LoadedScopeScan {
                sid: self.sid.clone(),
                applications: vec![],
                discovery,
                coverage: source_coverage,
                omissions: InventoryOmissions::default(),
                ambiguous_matches: 0,
                conflicts: 0,
            };
        }
        if reported.emitted != observed
            || discovery.records_emitted != observed
            || reported.emitted > reported.observed
            || reported.skipped > reported.observed
        {
            return failed(
                &self.sid,
                DiscoveryStatus::Partial,
                SourceStatus::Unavailable,
                Some(IssueKind::ScopeMismatch),
            );
        }
        if !source_coverage.status.usable()
            || !matches!(
                discovery.status,
                DiscoveryStatus::Complete | DiscoveryStatus::Partial | DiscoveryStatus::Truncated
            )
        {
            return LoadedScopeScan {
                sid: self.sid.clone(),
                applications: vec![],
                discovery,
                coverage: source_coverage,
                omissions: InventoryOmissions::default(),
                ambiguous_matches: 0,
                conflicts: 0,
            };
        }
        // No MSI records are accepted. The catalog coalesces only exact ordinal
        // registry registration keys within the already matched SID/shared view.
        let (records, ambiguous_matches, omissions) = catalog.finish(cancel, false);
        let mut keys = self.keys.clone();
        let mut key_bytes = self.key_bytes;
        let mut used = HashSet::new();
        let mut applications = Vec::with_capacity(records.len());
        let mut conflicts = 0u32;
        for record in records {
            if cancel.load(AtomicOrdering::Acquire) {
                break;
            }
            let mut item = record.ram_item();
            // The ARP WindowsInstaller flag is only a registration claim,
            // never a verified MSI enumeration for a different account.
            item.application.installation_type = InstallationType::Win32;
            item.application.install_location = None;
            item.application.executable = None;
            item.application.architecture = Architecture::Unknown;
            item.application.signature = SignatureStatus::Unknown;
            item.details.display_icon_raw = None;
            item.details.executable = None;
            item.details.architecture_origin = None;
            item.details.msi_template_architecture = None;
            item.details.architecture_conflict = false;
            item.sources = vec![InventorySource::ArpExplicitLoadedUser];
            item.stable_id = false;
            item.observation = None;
            let Some(key) = qualified_key(&self.sid, &item.application.identity) else {
                return failed(
                    &self.sid,
                    DiscoveryStatus::Partial,
                    SourceStatus::Unavailable,
                    Some(IssueKind::ScopeMismatch),
                );
            };
            if item.application.scope != ApplicationScope::User(self.sid.clone()) {
                return failed(
                    &self.sid,
                    DiscoveryStatus::Partial,
                    SourceStatus::Unavailable,
                    Some(IssueKind::ScopeMismatch),
                );
            }
            if let Some(id) = session_id(&mut keys, &mut key_bytes, key)
                && used.insert(id)
            {
                item.application.id = id;
            } else {
                // Comparators/cap/ambiguous duplicate never authorize a merge;
                // keep independent actual row and report a RAM-only conflict.
                conflicts = conflicts.saturating_add(1);
                let mut id = ApplicationId::new();
                while !used.insert(id) {
                    id = ApplicationId::new();
                }
                item.application.id = id;
            }
            applications.push(item);
        }
        if cancel.load(AtomicOrdering::Acquire) {
            discovery.status = DiscoveryStatus::Cancelled;
            applications.clear();
        } else {
            self.keys = keys;
            self.key_bytes = key_bytes;
        }
        LoadedScopeScan {
            sid: self.sid.clone(),
            applications,
            discovery,
            coverage: source_coverage,
            omissions,
            ambiguous_matches,
            conflicts,
        }
    }
}
fn failed(
    sid: &UserSid,
    status: DiscoveryStatus,
    source_status: SourceStatus,
    kind: Option<IssueKind>,
) -> LoadedScopeScan {
    let source = SourceCoverage {
        source: SOURCE,
        status: source_status,
        observed: 0,
        emitted: 0,
        skipped: 0,
        issue_count: u32::from(kind.is_some()),
    };
    let discovery = DiscoverySummary {
        status,
        sources: vec![source],
        issues: kind
            .into_iter()
            .map(|kind| DiscoveryIssue {
                source: SOURCE,
                stage: IssueStage::Scope,
                kind,
                native_code: None,
                count: 1,
            })
            .collect(),
        records_emitted: 0,
    };
    LoadedScopeScan {
        sid: sid.clone(),
        applications: vec![],
        coverage: coverage(source),
        discovery,
        omissions: InventoryOmissions::default(),
        ambiguous_matches: 0,
        conflicts: 0,
    }
}
fn qualified_key<'a>(sid: &UserSid, identity: &'a IdentityKey) -> Option<&'a WindowsText> {
    let IdentityKey::Arp {
        hive: RegistryHive::User(actual),
        view: RegistryView::Shared,
        key,
    } = identity
    else {
        return None;
    };
    if actual != sid {
        return None;
    }
    const ROOT: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\";
    let prefix = WindowsText::new(ROOT.encode_utf16().collect()).ok()?;
    let n = prefix.as_wide().len();
    let actual_prefix = WindowsText::new(key.as_wide().get(..n)?.to_vec()).ok()?;
    let leaf = key.as_wide().get(n..)?;
    if leaf.is_empty()
        || leaf.contains(&92)
        || registry_key_order(&actual_prefix, &prefix).ok() != Some(Ordering::Equal)
    {
        return None;
    }
    Some(key)
}
fn allowed_property(property: P) -> bool {
    matches!(
        property,
        P::DisplayName
            | P::DisplayVersion
            | P::Publisher
            | P::InstallDate
            | P::EstimatedSize
            | P::WindowsInstaller
            | P::SystemComponent
            | P::NoRemove
    )
}
/// Even if a future adapter accidentally supplies an excluded value, it never
/// reaches the reconciler or display projection. Unqueried fields are unknown.
fn sanitize_record(sid: &UserSid, record: &mut ArpRecord) -> bool {
    if record.source != SOURCE || qualified_key(sid, &record.identity).is_none() {
        return false;
    }
    record
        .values
        .retain(|value| allowed_property(value.property));
    for field in P::ALL.into_iter().filter(|field| !allowed_property(*field)) {
        if !record.unavailable.contains(&field) {
            record.unavailable.push(field);
        }
    }
    true
}
fn session_id(
    keys: &mut Vec<Entry>,
    bytes: &mut usize,
    key: &WindowsText,
) -> Option<ApplicationId> {
    let (mut low, mut high) = (0, keys.len());
    while low < high {
        let mid = low + (high - low) / 2;
        match registry_key_order(&keys[mid].0, key).ok()? {
            Ordering::Less => low = mid + 1,
            Ordering::Greater => high = mid,
            Ordering::Equal => return Some(keys[mid].1),
        }
    }
    let size = key.as_wide().len().checked_mul(2)?;
    let next = bytes.checked_add(size)?;
    if keys.len() >= MAX_SESSION_KEYS || next > MAX_SESSION_KEY_BYTES {
        return None;
    }
    let id = ApplicationId::new();
    keys.insert(low, (key.clone(), id));
    *bytes = next;
    Some(id)
}
#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_windows::discovery::{ArpValue, RawRegistryValue};
    fn wide(text: &str) -> WindowsText {
        WindowsText::new(text.encode_utf16().collect()).expect("fixture")
    }
    fn key(sid: &UserSid, leaf: &str) -> IdentityKey {
        IdentityKey::Arp {
            hive: RegistryHive::User(sid.clone()),
            view: RegistryView::Shared,
            key: wide(&format!(
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{leaf}"
            )),
        }
    }
    #[test]
    fn selected_scope_rejects_other_sid_and_excluded_fields_and_ids_are_session_only() {
        let sid = UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("fixture");
        let other = UserSid::new("S-1-5-21-1-2-3-1002".into()).expect("fixture");
        let raw = |property, text: &str| ArpValue {
            property,
            value: RawRegistryValue::new(
                1,
                text.encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes)
                    .collect(),
            )
            .expect("fixture"),
        };
        let mut record = ArpRecord {
            source: SOURCE,
            identity: key(&sid, "App"),
            values: vec![
                raw(P::DisplayName, "Fixture"),
                raw(P::InstallLocation, "Private fixture location"),
                raw(P::UninstallString, "Private fixture command"),
            ],
            unavailable: vec![],
        };
        assert!(!sanitize_record(&other, &mut record));
        assert!(sanitize_record(&sid, &mut record));
        assert_eq!(record.values.len(), 1);
        assert!(
            record.unavailable.contains(&P::InstallLocation)
                && record.unavailable.contains(&P::UninstallString)
        );
        let mut first = LoadedScopeSession::new(sid.clone());
        let initial = qualified_key(&sid, &record.identity).expect("fixture");
        let id = session_id(&mut first.keys, &mut first.key_bytes, initial).expect("session id");
        let alternative = key(&sid, "aPP");
        let ordinal = qualified_key(&sid, &alternative).expect("case");
        assert_eq!(
            session_id(&mut first.keys, &mut first.key_bytes, ordinal),
            Some(id)
        );
        let mut second = LoadedScopeSession::new(other.clone());
        let other_identity = key(&other, "App");
        assert_ne!(
            session_id(
                &mut second.keys,
                &mut second.key_bytes,
                qualified_key(&other, &other_identity).expect("other")
            ),
            Some(id)
        );
        let mut reopened = LoadedScopeSession::new(sid);
        assert_ne!(
            session_id(&mut reopened.keys, &mut reopened.key_bytes, initial),
            Some(id)
        );
    }
}
