//! Bounded read-only observations, explicit coverage, no raw content retention.
use crate::discovery::ProofReadTally;
use rustyclear_domain::{
    EvidenceCoverage, EvidenceCoverageStatus as Status, EvidenceFileOrigin as FileOrigin,
    EvidenceFileOriginCoverage, EvidenceFileScope, EvidenceMsiCoverage, EvidenceMsiNativeSummary,
    EvidenceMsiRegistryCoverage, EvidenceMsiServiceCoverage, EvidenceNativeEvent,
    EvidenceNativeObject, EvidenceNativeSummary, EvidenceObjectKind, EvidenceOrigin as Origin,
    EvidenceOriginCoverage, EvidenceOriginReason as Reason, EvidenceScanMode as Mode,
    EvidenceSourceKind as Source, FileIdentity, MAX_EVIDENCE_OBJECTS, MAX_EVIDENCE_PATH_UNITS,
    ObjectLocation, RegistryValueName, TimestampMs, WindowsText,
};
use std::{
    collections::{HashMap, hash_map::Entry},
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_BATCH: usize = 64;
const BUDGET: Duration = Duration::from_secs(20);
const SOURCES: [Source; 2] = [Source::Registration, Source::InstallTree];
fn fresh(source: Source) -> EvidenceCoverage {
    EvidenceCoverage {
        source,
        status: Status::NotRun,
        observed: 0,
        emitted: 0,
        skipped: 0,
        issues: 0,
    }
}
fn fresh_origin(origin: Origin, mode: Mode) -> EvidenceOriginCoverage {
    let (status, reason) =
        if mode == Mode::ExpandedRegistry && !origin.implemented() && origin != Origin::Environment
        {
            (Status::Unavailable, Reason::NoExactAnchor)
        } else {
            (Status::NotRun, Reason::NotRequested)
        };
    EvidenceOriginCoverage {
        origin,
        status,
        reason,
        observed: 0,
        emitted: 0,
        skipped: 0,
        issues: 0,
        raw_value_reads: 0,
        raw_bytes_read: 0,
    }
}
fn origins_for(
    mode: Mode,
    mut initial: impl FnMut(&mut EvidenceOriginCoverage),
) -> Vec<EvidenceOriginCoverage> {
    mode.origins()
        .iter()
        .map(|origin| {
            let mut coverage = fresh_origin(*origin, mode);
            initial(&mut coverage);
            coverage
        })
        .collect()
}
fn fresh_file(origin: FileOrigin) -> EvidenceFileOriginCoverage {
    EvidenceFileOriginCoverage {
        origin,
        status: Status::NotRun,
        reason: Reason::NotRequested,
        observed: 0,
        emitted: 0,
        skipped: 0,
        issues: 0,
        link_reads: 0,
        link_bytes_read: 0,
    }
}
fn files_for(
    scope: EvidenceFileScope,
    mut init: impl FnMut(&mut EvidenceFileOriginCoverage),
) -> Vec<EvidenceFileOriginCoverage> {
    scope
        .origins()
        .iter()
        .map(|&origin| {
            let mut row = fresh_file(origin);
            init(&mut row);
            row
        })
        .collect()
}
pub(super) fn unavailable(
    mode: Mode,
    file_scope: EvidenceFileScope,
    msi: Option<EvidenceMsiNativeSummary>,
) -> EvidenceNativeSummary {
    EvidenceNativeSummary {
        msi,
        binding_invalidated: false,
        coverage: SOURCES
            .map(|source| EvidenceCoverage {
                status: Status::Unavailable,
                issues: 1,
                ..fresh(source)
            })
            .to_vec(),
        file_origin_coverage: files_for(file_scope, |row| {
            if matches!(
                row.origin,
                FileOrigin::StandardInstallRoot | FileOrigin::DirectShortcut
            ) {
                row.status = Status::Unavailable;
                row.reason = Reason::ScopeUnavailable;
                row.issues = (row.origin == FileOrigin::StandardInstallRoot) as u32;
            }
        }),
        origin_coverage: origins_for(mode, |row| {
            if row.origin.implemented() {
                row.status = Status::Unavailable;
                row.reason = Reason::ScopeUnavailable;
                row.issues = (row.origin != Origin::AppPaths) as u32;
            }
        }),
    }
}
pub(super) fn expired_binding(
    mode: Mode,
    file_scope: EvidenceFileScope,
    msi: Option<EvidenceMsiNativeSummary>,
) -> EvidenceNativeSummary {
    EvidenceNativeSummary {
        msi,
        binding_invalidated: true,
        coverage: vec![
            EvidenceCoverage {
                status: Status::Partial,
                issues: 1,
                ..fresh(Source::Registration)
            },
            fresh(Source::InstallTree),
        ],
        file_origin_coverage: files_for(file_scope, |_| {}),
        origin_coverage: origins_for(mode, |row| {
            if row.origin == Origin::ExactRegistration {
                row.status = Status::Partial;
                row.reason = Reason::Invalidated;
                row.issues = 1;
            }
        }),
    }
}
pub(super) fn cancelled(
    mode: Mode,
    file_scope: EvidenceFileScope,
    msi: Option<EvidenceMsiNativeSummary>,
) -> EvidenceNativeSummary {
    EvidenceNativeSummary {
        msi,
        binding_invalidated: false,
        coverage: vec![
            EvidenceCoverage {
                status: Status::Cancelled,
                ..fresh(Source::Registration)
            },
            fresh(Source::InstallTree),
        ],
        file_origin_coverage: files_for(file_scope, |_| {}),
        origin_coverage: origins_for(mode, |row| {
            if row.origin == Origin::ExactRegistration {
                row.status = Status::Cancelled;
                row.reason = Reason::Cancelled;
            }
        }),
    }
}
fn origin_of(source: Source) -> Origin {
    match source {
        Source::Registration => Origin::ExactRegistration,
        Source::InstallTree => Origin::InstallTree,
    }
}
fn default_reason(status: Status) -> Reason {
    match status {
        Status::Complete => Reason::Completed,
        Status::Partial => Reason::ScopeUnavailable,
        Status::Unavailable => Reason::ScopeUnavailable,
        Status::Cancelled => Reason::Cancelled,
        Status::Truncated => Reason::Limit,
        Status::NotRun => Reason::NotRequested,
    }
}
pub(super) fn observed_now() -> Option<TimestampMs> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis();
    TimestampMs::new(i64::try_from(millis).ok()?).ok()
}
fn path_units(object: &EvidenceNativeObject) -> usize {
    match &object.location {
        ObjectLocation::File { path, .. } => path.as_wide().len(),
        ObjectLocation::RegistryKey { key, .. } => key.as_wide().len(),
        ObjectLocation::RegistryValue { key, value, .. } => {
            key.as_wide().len()
                + match value {
                    RegistryValueName::Default => 0,
                    RegistryValueName::Named(name) => name.as_wide().len(),
                }
        }
        _ => MAX_EVIDENCE_PATH_UNITS,
    }
}

/// Only actually emitted ordinary files; private D1 exact key-path index.
/// No additional filesystem read or raw MSI path is retained here.
#[derive(Clone)]
pub(super) struct ObservedFile {
    pub path: WindowsText,
    pub identity: FileIdentity,
    pub logical: u64,
    pub allocated: u64,
}
pub(super) type ObservedFiles = HashMap<Vec<u16>, Option<ObservedFile>>;
pub(super) fn exact_dos_key(path: &WindowsText) -> &[u16] {
    let raw = path.as_wide();
    raw.strip_prefix(&[92, 92, 63, 92]).unwrap_or(raw)
}
pub(super) struct Scan<'a, F> {
    cancel: &'a AtomicBool,
    emit: F,
    started: Instant,
    binding_deadline: Instant,
    msi_deadline: Option<Instant>,
    msi_files: Option<ObservedFiles>,
    coverage: [EvidenceCoverage; 2],
    origins: [EvidenceOriginCoverage; 13],
    file_origins: [EvidenceFileOriginCoverage; 4],
    file_scope: EvidenceFileScope,
    active_file_origin: Option<FileOrigin>,
    raw: [ProofReadTally; 13],
    mode: Mode,
    active: Option<Source>,
    active_origin: Option<Origin>,
    halt: Option<Status>,
    callback_stopped: bool,
    binding_invalidated: bool,
    total_observed: usize,
    total_path_units: usize,
    pending: Vec<EvidenceNativeObject>,
}
impl<'a, F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>> Scan<'a, F> {
    pub(super) fn new(
        cancel: &'a AtomicBool,
        binding_deadline: Instant,
        mode: Mode,
        file_scope: EvidenceFileScope,
        collect_msi_files: bool,
        emit: F,
    ) -> Self {
        Self {
            cancel,
            emit,
            started: Instant::now(),
            binding_deadline,
            msi_deadline: None,
            msi_files: collect_msi_files.then(HashMap::new),
            coverage: SOURCES.map(fresh),
            origins: Origin::ALL.map(|origin| fresh_origin(origin, mode)),
            file_origins: FileOrigin::ALL.map(fresh_file),
            file_scope,
            active_file_origin: None,
            raw: std::array::from_fn(|_| ProofReadTally::default()),
            mode,
            active: None,
            active_origin: None,
            halt: None,
            callback_stopped: false,
            binding_invalidated: false,
            total_observed: 0,
            total_path_units: 0,
            pending: Vec::with_capacity(MAX_BATCH),
        }
    }
    fn slot(&mut self, source: Source) -> &mut EvidenceCoverage {
        &mut self.coverage[if source == Source::Registration { 0 } else { 1 }]
    }
    fn origin_slot(&mut self, origin: Origin) -> &mut EvidenceOriginCoverage {
        &mut self.origins[origin as usize - 1]
    }
    fn file_slot(&mut self, origin: FileOrigin) -> &mut EvidenceFileOriginCoverage {
        &mut self.file_origins[origin as usize - 1]
    }
    fn current_file(&mut self) -> &mut EvidenceFileOriginCoverage {
        self.file_slot(
            self.active_file_origin
                .unwrap_or(FileOrigin::StandardInstallRoot),
        )
    }
    pub(super) fn begin_file_origin(&mut self, origin: FileOrigin) -> bool {
        self.active_file_origin = Some(origin);
        if !self.checkpoint() {
            return false;
        }
        let row = self.file_slot(origin);
        row.status = Status::Partial;
        row.reason = Reason::Changed;
        true
    }
    pub(super) fn end_file_origin(&mut self, status: Status, reason: Reason) {
        let _ = self.checkpoint();
        self.flush();
        let halt = self.halt;
        let invalidated = self.binding_invalidated;
        let row = self.current_file();
        row.status = match halt {
            Some(why) => why,
            None if status == Status::Complete
                && (row.issues != 0 || row.observed != row.emitted || row.skipped != 0) =>
            {
                Status::Partial
            }
            None => status,
        };
        row.reason = if invalidated {
            Reason::Invalidated
        } else if row.status != status {
            default_reason(row.status)
        } else {
            reason
        };
        if row.status == Status::Complete {
            row.reason = Reason::Completed;
        }
        if row.status == Status::NotRun {
            row.reason = Reason::NotRequested;
        }
        let copy = *row;
        self.send(EvidenceNativeEvent::FileOriginProgress(copy));
    }
    pub(super) fn record_shortcut_read(&mut self, bytes: u64) {
        let row = self.file_slot(FileOrigin::DirectShortcut);
        row.link_reads += 1;
        row.link_bytes_read += bytes;
    }
    pub(super) fn proof_tally(&mut self, origin: Origin) -> &mut ProofReadTally {
        &mut self.raw[origin as usize - 1]
    }
    fn current_origin(&self, source: Source) -> Origin {
        self.active_origin
            .filter(|origin| origin.source() == source)
            .unwrap_or_else(|| origin_of(source))
    }
    fn origin_copy(&mut self, origin: Origin) -> EvidenceOriginCoverage {
        let tally = &self.raw[origin as usize - 1];
        let (reads, bytes) = (tally.reads, tally.bytes);
        let coverage = self.origin_slot(origin);
        coverage.raw_value_reads = reads;
        coverage.raw_bytes_read = bytes;
        *coverage
    }
    pub(super) fn begin_origin(&mut self, origin: Origin) -> bool {
        self.active_origin = Some(origin);
        if !self.checkpoint() {
            return false;
        }
        let row = self.origin_slot(origin);
        row.status = Status::Partial;
        row.reason = Reason::Changed;
        true
    }
    pub(super) fn end_origin(&mut self, origin: Origin, status: Status, reason: Reason) {
        let _ = self.checkpoint();
        self.flush();
        let halt = self.halt;
        let invalidated = self.binding_invalidated;
        let row = self.origin_slot(origin);
        row.status = match halt {
            Some(why) => why,
            None if status == Status::Complete
                && (row.issues != 0 || row.observed != row.emitted || row.skipped != 0) =>
            {
                Status::Partial
            }
            None => status,
        };
        row.reason = if invalidated {
            Reason::Invalidated
        } else if row.status != status {
            default_reason(row.status)
        } else {
            reason
        };
        if row.status == Status::Complete {
            row.reason = Reason::Completed;
        }
        if row.status == Status::NotRun {
            row.reason = Reason::NotRequested;
        }
        let copy = self.origin_copy(origin);
        self.active_origin = None;
        self.send(EvidenceNativeEvent::OriginProgress(copy));
    }
    pub(super) fn cancel(&self) -> &'a AtomicBool {
        self.cancel
    }
    pub(super) fn native_deadline(&self) -> Instant {
        self.msi_deadline
            .or_else(|| self.started.checked_add(BUDGET))
            .map_or(self.binding_deadline, |budget| {
                budget.min(self.binding_deadline)
            })
    }
    /// A one-shot, independently consented D1 phase after ordinary sources
    /// have ended. Base F05 retains its original 20s budget and halt state.
    /// No new base traversal follows this switch. All checks still obey the
    /// effective monotonic Store binding deadline and unimpersonated owner.
    pub(super) fn begin_msi_phase(&mut self) -> bool {
        if self.active.is_some()
            || self.msi_deadline.is_some()
            || self.msi_files.is_none()
            || self.cancel.load(Ordering::Acquire)
            || !self.binding_deadline_ok()
            || self.callback_stopped
            || self.binding_invalidated
            || !matches!(self.halt, None | Some(Status::Truncated))
            || !crate::discovery::evidence_scope_still_unimpersonated()
        {
            return false;
        }
        self.msi_deadline = Some(
            Instant::now()
                .checked_add(Duration::from_secs(30))
                .map_or(self.binding_deadline, |deadline| {
                    deadline.min(self.binding_deadline)
                }),
        );
        true
    }
    pub(super) fn take_msi_files(&mut self) -> ObservedFiles {
        self.msi_files.take().unwrap_or_default()
    }
    pub(super) fn msi_progress(&mut self, coverage: EvidenceMsiCoverage) {
        if coverage.validate().is_ok() {
            self.send(EvidenceNativeEvent::MsiProgress(coverage));
        }
    }
    pub(super) fn msi_registry_progress(&mut self, coverage: EvidenceMsiRegistryCoverage) {
        if coverage.validate().is_ok() {
            self.send(EvidenceNativeEvent::MsiRegistryProgress(coverage));
        }
    }
    pub(super) fn msi_service_progress(&mut self, coverage: EvidenceMsiServiceCoverage) {
        if coverage.validate().is_ok() {
            self.send(EvidenceNativeEvent::MsiServiceProgress(coverage));
        }
    }
    pub(super) fn msi_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire) || self.halt == Some(Status::Cancelled)
    }
    pub(super) fn invalidate_msi_binding(&mut self) {
        if self.msi_cancelled() {
            self.halt = Some(Status::Cancelled);
        } else {
            self.binding_invalidated = true;
            self.halt = Some(Status::Partial);
        }
        self.pending.clear();
    }
    fn binding_deadline_ok(&mut self) -> bool {
        if Instant::now() >= self.binding_deadline {
            if !self.binding_invalidated
                && let Some(source) = self.active
            {
                self.issue(source);
            }
            self.binding_invalidated = true;
            self.halt = Some(Status::Partial);
            self.pending.clear();
            false
        } else {
            true
        }
    }
    fn send(&mut self, event: EvidenceNativeEvent) {
        if self.callback_stopped {
            return;
        }
        if (self.emit)(event).is_break() {
            self.callback_stopped = true;
            self.halt = Some(Status::Cancelled);
        } else if !crate::discovery::evidence_scope_still_unimpersonated() {
            // No subsequent native observation if user callback changed thread token.
            self.callback_stopped = true;
            self.binding_invalidated = true;
            self.halt = Some(Status::Partial);
        }
    }
    pub(super) fn checkpoint(&mut self) -> bool {
        if self.halt.is_some() {
            return false;
        }
        if self.cancel.load(Ordering::Acquire) {
            self.halt = Some(Status::Cancelled);
            self.pending.clear();
        } else if !self.binding_deadline_ok() {
            return false;
        } else if self.started.elapsed() >= BUDGET {
            self.flush();
            if self.halt.is_none() {
                self.halt = Some(Status::Truncated);
            }
        }
        self.halt.is_none()
    }
    /// Revalidate exact held source binding even when object-count truncation
    /// stopped enumeration, but never start new candidate reads and never go
    /// beyond the cooperative total budget, user cancellation or token change.
    pub(super) fn binding_checkpoint(&mut self) -> bool {
        if self.cancel.load(Ordering::Acquire) {
            self.halt = Some(Status::Cancelled);
            self.pending.clear();
            return false;
        }
        self.binding_deadline_ok()
            && !self.callback_stopped
            && !self.binding_invalidated
            && matches!(self.halt, None | Some(Status::Truncated))
            && self.msi_deadline.map_or_else(
                || self.started.elapsed() < BUDGET,
                |deadline| Instant::now() < deadline,
            )
            && crate::discovery::evidence_scope_still_unimpersonated()
    }
    /// Previously emitted observations must be discarded by the engine: final
    /// exact scope proof changed or could not be established. Child omissions
    /// are ordinary Partial; explicit user cancellation remains Cancelled.
    pub(super) fn invalidate_binding(&mut self, source: Source) {
        if self.cancel.load(Ordering::Acquire) || self.halt == Some(Status::Cancelled) {
            self.halt = Some(Status::Cancelled);
        } else {
            if !self.binding_invalidated {
                self.issue(source);
            }
            self.binding_invalidated = true;
            self.halt = Some(Status::Partial);
        }
        self.pending.clear();
    }
    pub(super) fn begin(&mut self, source: Source) -> bool {
        self.active = Some(source);
        self.active_origin = Some(origin_of(source));
        self.active_file_origin =
            (source == Source::InstallTree).then_some(FileOrigin::StandardInstallRoot);
        if !self.checkpoint() {
            let status = self.halt.unwrap_or(Status::Unavailable);
            self.slot(source).status = status;
            let origin = origin_of(source);
            let row = self.origin_slot(origin);
            row.status = status;
            row.reason = default_reason(status);
            if source == Source::InstallTree {
                let file = self.current_file();
                file.status = status;
                file.reason = default_reason(status);
            }
            self.active = None;
            self.active_origin = None;
            self.active_file_origin = None;
            return false;
        }
        let coverage = self.slot(source);
        coverage.status = Status::Partial;
        let copy = *coverage;
        self.send(EvidenceNativeEvent::Progress(copy));
        self.begin_origin(origin_of(source))
    }
    pub(super) fn observe(&mut self, source: Source) -> bool {
        if !self.checkpoint() {
            return false;
        }
        if self.total_observed >= MAX_EVIDENCE_OBJECTS {
            self.truncate(source);
            return false;
        }
        self.total_observed += 1;
        self.slot(source).observed += 1;
        let origin = self.current_origin(source);
        self.origin_slot(origin).observed += 1;
        if source == Source::InstallTree {
            self.current_file().observed += 1;
        }
        true
    }
    pub(super) fn issue(&mut self, source: Source) {
        let coverage = self.slot(source);
        coverage.issues = coverage.issues.saturating_add(1);
        let origin = self.current_origin(source);
        let row = self.origin_slot(origin);
        row.issues = row.issues.saturating_add(1);
        if source == Source::InstallTree {
            let file = self.current_file();
            file.issues = file.issues.saturating_add(1);
        }
    }
    pub(super) fn skip(&mut self, source: Source) {
        self.slot(source).skipped += 1;
        let origin = self.current_origin(source);
        self.origin_slot(origin).skipped += 1;
        if source == Source::InstallTree {
            self.current_file().skipped += 1;
        }
        self.issue(source);
    }
    pub(super) fn truncate(&mut self, source: Source) {
        self.flush();
        if self.halt.is_none() {
            self.issue(source);
            self.halt = Some(Status::Truncated);
        }
    }
    pub(super) fn push(&mut self, object: EvidenceNativeObject) -> bool {
        let source = object.source;
        if !self.checkpoint() {
            return false;
        }
        if object.validate().is_err() {
            self.skip(source);
            return true;
        }
        let units = path_units(&object);
        if self.total_path_units.saturating_add(units) > MAX_EVIDENCE_PATH_UNITS {
            self.skip(source);
            self.truncate(source);
            return false;
        }
        self.total_path_units += units;
        self.pending.push(object);
        if self.pending.len() >= MAX_BATCH {
            self.flush();
        }
        self.checkpoint()
    }
    /// Deliver the exact AppPaths key/default pair together, while both native
    /// proof handles are retained. The combined budget is reserved first, so
    /// a quantity/path/cancel boundary cannot expose a dangling key row.
    /// Returns true only if both observations reached the callback (which the
    /// caller must then independently revalidate after return).
    pub(super) fn push_reference_pair(
        &mut self,
        key: EvidenceNativeObject,
        value: EvidenceNativeObject,
    ) -> bool {
        let source = Source::Registration;
        let origin = Origin::AppPaths;
        if !self.checkpoint() {
            return false;
        }
        if key.validate().is_err()
            || value.validate().is_err()
            || key.origins != [origin]
            || value.origins != [origin]
        {
            self.skip(source);
            self.skip(source);
            return false;
        }
        let units = path_units(&key).saturating_add(path_units(&value));
        if self.total_path_units.saturating_add(units) > MAX_EVIDENCE_PATH_UNITS {
            self.skip(source);
            self.skip(source);
            self.truncate(source);
            return false;
        }
        // ExactRegistration was already flushed at its origin boundary; still
        // preserve the batch cap if future callers have other pending records.
        if self.pending.len() + 2 > MAX_BATCH {
            self.flush();
            if !self.checkpoint() {
                return false;
            }
        }
        let emitted = self.origin_slot(origin).emitted;
        self.total_path_units += units;
        self.pending.extend([key, value]);
        self.flush();
        self.origin_slot(origin).emitted == emitted + 2
    }
    /// Establish the selected root row before yielding any descendant or linked
    /// shortcut. Retain the physical chain through this exact emitted row.
    pub(super) fn push_root(&mut self, object: EvidenceNativeObject, origin: FileOrigin) -> bool {
        let source = Source::InstallTree;
        if origin == FileOrigin::DirectShortcut
            || object.file_origin != Some(origin)
            || object.kind != rustyclear_domain::EvidenceObjectKind::Directory
            || object.validate().is_err()
        {
            self.skip(source);
            return false;
        }
        let emitted = self.file_slot(origin).emitted;
        if !self.push(object) {
            return false;
        }
        self.flush();
        self.file_slot(origin).emitted == emitted + 1
    }
    /// Deliver one exact shortcut now while its content/metadata handles are
    /// retained, then the caller revalidates the entire proof before summary.
    pub(super) fn push_shortcut(&mut self, object: EvidenceNativeObject) -> bool {
        let source = Source::InstallTree;
        if object.file_origin != Some(FileOrigin::DirectShortcut) || object.validate().is_err() {
            self.skip(source);
            return false;
        }
        let emitted = self.file_slot(FileOrigin::DirectShortcut).emitted;
        if !self.push(object) {
            return false;
        }
        self.flush();
        self.file_slot(FileOrigin::DirectShortcut).emitted == emitted + 1
    }
    /// Deliver the last tree batch while its source chain is still retained,
    /// then the native caller re-establishes the exact binding.
    pub(super) fn flush_before_binding(&mut self) {
        self.flush();
    }
    fn flush(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        if self.halt.is_some() || self.cancel.load(Ordering::Acquire) {
            self.pending.clear();
            self.halt.get_or_insert(Status::Cancelled);
            return;
        }
        let batch = std::mem::replace(&mut self.pending, Vec::with_capacity(MAX_BATCH));
        for object in &batch {
            self.slot(object.source).emitted += 1;
            for origin in &object.origins {
                self.origin_slot(*origin).emitted += 1;
            }
            if let Some(origin) = object.file_origin {
                self.file_slot(origin).emitted += 1;
                if origin != FileOrigin::DirectShortcut
                    && object.kind == EvidenceObjectKind::File
                    && object.link_count == Some(1)
                    && let Some(index) = self.msi_files.as_mut()
                    && let ObjectLocation::File {
                        path,
                        identity: Some(identity),
                        ..
                    } = &object.location
                    && let (Some(logical), Some(allocated)) = (
                        object.snapshot.logical_bytes,
                        object.snapshot.allocated_bytes,
                    )
                {
                    // Ambiguous repeated path is never substituted for a file proof.
                    match index.entry(exact_dos_key(path).to_vec()) {
                        Entry::Vacant(slot) => {
                            slot.insert(Some(ObservedFile {
                                path: path.clone(),
                                identity: *identity,
                                logical,
                                allocated,
                            }));
                        }
                        Entry::Occupied(mut slot) => {
                            slot.insert(None);
                        }
                    }
                }
            }
        }
        self.send(EvidenceNativeEvent::Batch(batch));
    }
    pub(super) fn end(&mut self, source: Source, status: Status) {
        if let Some(origin) = self.active_origin {
            self.end_origin(origin, status, default_reason(status));
        }
        let _ = self.checkpoint();
        self.flush();
        let halt = self.halt;
        let coverage = self.slot(source);
        coverage.status = match halt {
            Some(why) => why,
            None if status == Status::Complete
                && (coverage.issues > 0
                    || coverage.skipped > 0
                    || coverage.emitted != coverage.observed) =>
            {
                Status::Partial
            }
            None => status,
        };
        let copy = *coverage;
        self.active = None;
        self.active_file_origin = None;
        self.send(EvidenceNativeEvent::Progress(copy));
        if let Some(halt) = self.halt {
            self.slot(source).status = halt;
        }
    }
    pub(super) fn summary(
        mut self,
        msi: Option<EvidenceMsiNativeSummary>,
    ) -> EvidenceNativeSummary {
        if let Some(active) = self.active {
            self.end(active, Status::Partial);
        }
        let origin_coverage = self
            .mode
            .origins()
            .iter()
            .map(|origin| self.origin_copy(*origin))
            .collect();
        EvidenceNativeSummary {
            msi,
            coverage: self.coverage.to_vec(),
            origin_coverage,
            file_origin_coverage: self
                .file_scope
                .origins()
                .iter()
                .map(|origin| self.file_origins[*origin as usize - 1])
                .collect(),
            binding_invalidated: self.binding_invalidated,
        }
    }
}
