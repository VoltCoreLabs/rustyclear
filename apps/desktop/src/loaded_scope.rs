//! Explicit, RAM-only loaded account scope. No foreign record is sent to the
//! current catalogue, SQLite actor, icon, path, or plan APIs.
use std::{
    ops::ControlFlow,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use gpui::{ElementId, FocusHandle, UniformListScrollHandle};
use rustyclear_domain::{ApplicationId, ApplicationScope, Protection, UserSid};
use rustyclear_engine::inventory::{
    DiscoverySource, DiscoveryStatus, InventoryOmissions, LoadedScopeScan, LoadedScopeSession,
    SourceCoverage,
};
use rustyclear_storage::{InventoryItem, InventorySource, RegistrationFlag};
use rustyclear_ui::components::loaded_scope::LoadedRegistrationRow;
use rustyclear_windows::discovery::{
    ExplicitLoadedProfileRequest, LoadedProfileChoice, LoadedProfileListing, LoadedProfileStatus,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopePhase {
    Consent,
    Listing,
    Choose,
    Scanning,
    Ready,
    Cancelled,
    Error,
}

struct Pending {
    generation: u64,
    cancelled: Arc<AtomicBool>,
}

pub(crate) struct DisplayScan {
    pub rows: Arc<Vec<DisplayRow>>,
    pub status: DiscoveryStatus,
    pub coverage: Vec<SourceCoverage>,
    pub omissions: InventoryOmissions,
    pub ambiguous: u32,
    pub conflicts: u32,
    pub usable: bool,
}

impl DisplayScan {
    fn project(scan: LoadedScopeScan, sid: &UserSid) -> Option<Self> {
        if &scan.sid != sid
            || scan.coverage.source != InventorySource::ArpExplicitLoadedUser
            || scan.discovery.sources.len() != 1
            || scan
                .discovery
                .sources
                .iter()
                .any(|coverage| coverage.source != DiscoverySource::ArpExplicitLoadedUser)
            || scan.applications.iter().any(|item| {
                item.application.scope != ApplicationScope::User(sid.clone())
                    || item.stable_id
                    || item.observation.is_some()
                    || item.sources.as_slice() != [InventorySource::ArpExplicitLoadedUser]
            })
        {
            return None;
        }
        let usable = scan.has_usable_results();
        Some(Self {
            rows: Arc::new(if usable {
                scan.applications.into_iter().map(project_row).collect()
            } else {
                Vec::new()
            }),
            status: scan.discovery.status,
            coverage: scan.discovery.sources,
            omissions: scan.omissions,
            ambiguous: scan.ambiguous_matches,
            conflicts: scan.conflicts,
            usable,
        })
    }
}

fn bounded_text(text: &str) -> String {
    let mut output: String = text
        .chars()
        .take(1024)
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{206f}')
            {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    if text.chars().nth(1024).is_some() {
        output.push('…');
    }
    output
}

/// Pure display projection transferred from the worker. GPUI element IDs and
/// SharedString instances are created only when the visible row is rendered.
pub(crate) struct DisplayRow {
    id: ApplicationId,
    name: String,
    publisher: String,
    version: String,
    kind: &'static str,
    estimated_size: String,
    protection: &'static str,
}

impl DisplayRow {
    pub fn ui_row(&self) -> LoadedRegistrationRow {
        LoadedRegistrationRow {
            key: ElementId::Uuid(self.id.as_uuid()),
            name: self.name.clone().into(),
            publisher: self.publisher.clone().into(),
            version: self.version.clone().into(),
            kind: self.kind.into(),
            estimated_size: self.estimated_size.clone().into(),
            protection: self.protection.into(),
        }
    }
}

fn project_row(item: InventoryItem) -> DisplayRow {
    let a = item.application;
    let protection = if item.details.system_component() == RegistrationFlag::Set {
        "Системный компонент"
    } else if item.details.no_remove() == RegistrationFlag::Set {
        "NoRemove · ограничение"
    } else if a.protection == Protection::Protected {
        "Защищённая запись"
    } else {
        "Не проверена"
    };
    DisplayRow {
        id: a.id,
        name: bounded_text(&a.name),
        publisher: a
            .publisher
            .as_deref()
            .map_or_else(|| "—".to_owned(), bounded_text),
        version: a
            .version
            .as_deref()
            .map_or_else(|| "—".to_owned(), bounded_text),
        kind: match item.details.windows_installer() {
            RegistrationFlag::Set => "MSI (признак ARP)",
            RegistrationFlag::Clear => "Win32 (ARP)",
            RegistrationFlag::Unknown | RegistrationFlag::Conflicting => "ARP · тип не проверен",
        },
        estimated_size: a.estimated_size.map_or_else(
            || "—".to_owned(),
            |size| format!("≈ {} КиБ", size.bytes / 1024),
        ),
        protection,
    }
}

pub(crate) struct ScopeScanJob {
    pub generation: u64,
    cancelled: Arc<AtomicBool>,
    request: ExplicitLoadedProfileRequest,
    session: LoadedScopeSession,
    sid: UserSid,
}

pub(crate) struct ScanCompletion {
    session: LoadedScopeSession,
    display: Option<DisplayScan>,
}

impl ScopeScanJob {
    pub fn run(mut self) -> ScanCompletion {
        let result = self.session.scan(self.request, &self.cancelled, |_| {
            if self.cancelled.load(Ordering::Acquire) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        let display = (!self.cancelled.load(Ordering::Acquire))
            .then(|| DisplayScan::project(result, &self.sid))
            .flatten();
        ScanCompletion {
            session: self.session,
            display,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScopeConfirmation {
    generation: u64,
    choice_revision: u64,
}

pub(crate) struct LoadedScope {
    pub active: bool,
    pub phase: ScopePhase,
    pub listing: Option<LoadedProfileListing>,
    pub choice_focus: Vec<FocusHandle>,
    pub selected: Option<usize>,
    pub result: Option<DisplayScan>,
    pub scroll: UniformListScrollHandle,
    choice: Option<LoadedProfileChoice>,
    session: Option<LoadedScopeSession>,
    generation: u64,
    choice_revision: u64,
    pending: Option<Pending>,
}

impl Default for LoadedScope {
    fn default() -> Self {
        Self {
            active: false,
            phase: ScopePhase::Consent,
            listing: None,
            choice_focus: Vec::new(),
            selected: None,
            result: None,
            scroll: UniformListScrollHandle::default(),
            choice: None,
            session: None,
            generation: 0,
            choice_revision: 0,
            pending: None,
        }
    }
}

impl LoadedScope {
    fn clear(&mut self) {
        self.listing = None;
        self.choice_focus.clear();
        self.selected = None;
        self.result = None;
        self.choice = None;
        self.session = None;
        self.scroll = UniformListScrollHandle::default();
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn enter(&mut self) {
        if !self.active {
            self.clear();
            self.active = true;
            self.phase = ScopePhase::Consent;
        }
    }
    pub fn cancel(&mut self) {
        if let Some(pending) = &self.pending {
            pending.cancelled.store(true, Ordering::Release);
        }
        self.generation = self.generation.wrapping_add(1);
        self.clear();
        self.phase = ScopePhase::Cancelled;
    }
    pub fn leave(&mut self) {
        self.cancel();
        self.active = false;
        self.phase = ScopePhase::Consent;
    }
    fn begin(&mut self) -> Option<(u64, Arc<AtomicBool>)> {
        if !self.active || self.busy() {
            return None;
        }
        self.generation = self.generation.wrapping_add(1);
        let cancellation = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            generation: self.generation,
            cancelled: cancellation.clone(),
        });
        Some((self.generation, cancellation))
    }
    fn completed_current(&mut self, generation: u64) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|p| p.generation != generation)
        {
            return false;
        }
        let Some(pending) = self.pending.take() else {
            return false;
        };
        self.active && self.generation == generation && !pending.cancelled.load(Ordering::Acquire)
    }
    pub fn begin_listing(&mut self) -> Option<(u64, Arc<AtomicBool>)> {
        let request = self.begin()?;
        self.clear();
        self.phase = ScopePhase::Listing;
        Some(request)
    }
    pub fn finish_listing(
        &mut self,
        generation: u64,
        mut listing: LoadedProfileListing,
        focus: impl FnOnce(usize) -> Vec<FocusHandle>,
    ) {
        if !self.completed_current(generation) {
            return;
        }
        self.phase = match listing.status {
            LoadedProfileStatus::Complete
            | LoadedProfileStatus::Partial
            | LoadedProfileStatus::Truncated => ScopePhase::Choose,
            LoadedProfileStatus::Cancelled => ScopePhase::Cancelled,
            LoadedProfileStatus::Unavailable | LoadedProfileStatus::Unsupported => {
                ScopePhase::Error
            }
        };
        if self.phase == ScopePhase::Cancelled {
            self.clear();
            return;
        }
        if self.phase == ScopePhase::Choose {
            self.choice_focus = focus(listing.choices.len());
        } else {
            listing.choices.clear();
        }
        self.listing = Some(listing);
    }
    pub fn choose(&mut self, generation: u64, index: usize) -> bool {
        if !self.active
            || self.busy()
            || self.generation != generation
            || self.phase != ScopePhase::Choose
            || self
                .listing
                .as_ref()
                .is_none_or(|listing| index >= listing.choices.len())
        {
            return false;
        }
        if self.selected != Some(index) {
            self.selected = Some(index);
            self.choice_revision = self.choice_revision.wrapping_add(1);
        }
        true
    }
    pub fn sid(&self) -> Option<&UserSid> {
        self.choice
            .as_ref()
            .map(LoadedProfileChoice::sid)
            .or_else(|| {
                self.listing
                    .as_ref()?
                    .choices
                    .get(self.selected?)
                    .map(LoadedProfileChoice::sid)
            })
    }
    pub fn confirmation(&self) -> ScopeConfirmation {
        ScopeConfirmation {
            generation: self.generation,
            choice_revision: self.choice_revision,
        }
    }
    fn current_confirmation(&self, stamp: ScopeConfirmation) -> bool {
        stamp == self.confirmation()
    }
    pub fn can_scan(&self) -> bool {
        self.active
            && !self.busy()
            && matches!(self.phase, ScopePhase::Choose | ScopePhase::Ready)
            && self.sid().is_some()
    }
    pub fn begin_scan(&mut self, confirmation: ScopeConfirmation) -> Option<ScopeScanJob> {
        if !self.current_confirmation(confirmation) || !self.can_scan() {
            return None;
        }
        let choice = self
            .choice
            .take()
            .or_else(|| self.listing.as_ref()?.choices.get(self.selected?).cloned())?;
        let sid = choice.sid().clone();
        let request = choice.request();
        let session = self
            .session
            .take()
            .unwrap_or_else(|| LoadedScopeSession::new(sid.clone()));
        let (generation, cancelled) = self.begin()?;
        // Drop the list of other SIDs and previous result before reading the
        // one selected account; the selected token is the only retained choice.
        self.clear();
        self.choice = Some(choice);
        self.phase = ScopePhase::Scanning;
        Some(ScopeScanJob {
            generation,
            cancelled,
            request,
            session,
            sid,
        })
    }
    pub fn finish_scan(&mut self, generation: u64, completed: ScanCompletion) {
        if !self.completed_current(generation) {
            return;
        }
        let Some(display) = completed.display else {
            self.clear();
            self.phase = ScopePhase::Error;
            return;
        };
        if display.status == DiscoveryStatus::Cancelled {
            self.clear();
            self.phase = ScopePhase::Cancelled;
            return;
        }
        self.phase = if display.usable {
            ScopePhase::Ready
        } else {
            ScopePhase::Error
        };
        // An unavailable or expired native choice must be listed again.
        // Retain the SID only for the visible error, never its session identity map.
        self.session = display.usable.then_some(completed.session);
        self.result = Some(display);
    }
}
impl Drop for LoadedScope {
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_scope_cannot_repopulate_after_return_or_reopen() {
        let mut scope = LoadedScope::default();
        assert!(scope.begin_listing().is_none());
        scope.enter();
        let (generation, flag) = scope.begin_listing().unwrap();
        scope.leave();
        assert!(flag.load(Ordering::Acquire));
        scope.enter();
        assert!(scope.begin_listing().is_none()); // old worker still draining
        assert!(!scope.completed_current(generation));
        assert!(!scope.busy());
        assert!(scope.listing.is_none() && scope.sid().is_none() && scope.result.is_none());
        let old_selection = scope.confirmation();
        scope.choice_revision = scope.choice_revision.wrapping_add(1);
        assert!(!scope.current_confirmation(old_selection));
        assert!(scope.current_confirmation(scope.confirmation()));
        let old_list = scope.confirmation();
        assert!(scope.begin_listing().is_some());
        assert!(!scope.current_confirmation(old_list));
    }
}
