//! Bounded read-only observations, explicit coverage, no raw content retention.
use rustyclear_domain::{
    EvidenceCoverage, EvidenceCoverageStatus as Status, EvidenceNativeEvent, EvidenceNativeObject,
    EvidenceNativeSummary, EvidenceSourceKind as Source, MAX_EVIDENCE_OBJECTS,
    MAX_EVIDENCE_PATH_UNITS, ObjectLocation, RegistryValueName, TimestampMs,
};
use std::{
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
pub(super) fn unavailable() -> EvidenceNativeSummary {
    EvidenceNativeSummary {
        binding_invalidated: false,
        coverage: SOURCES
            .map(|source| EvidenceCoverage {
                status: Status::Unavailable,
                issues: 1,
                ..fresh(source)
            })
            .to_vec(),
    }
}
pub(super) fn expired_binding() -> EvidenceNativeSummary {
    EvidenceNativeSummary {
        binding_invalidated: true,
        coverage: [
            EvidenceCoverage {
                status: Status::Partial,
                issues: 1,
                ..fresh(Source::Registration)
            },
            fresh(Source::InstallTree),
        ]
        .to_vec(),
    }
}
pub(super) fn cancelled() -> EvidenceNativeSummary {
    EvidenceNativeSummary {
        binding_invalidated: false,
        coverage: [
            EvidenceCoverage {
                status: Status::Cancelled,
                ..fresh(Source::Registration)
            },
            fresh(Source::InstallTree),
        ]
        .to_vec(),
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

pub(super) struct Scan<'a, F> {
    cancel: &'a AtomicBool,
    emit: F,
    started: Instant,
    binding_deadline: Instant,
    coverage: [EvidenceCoverage; 2],
    active: Option<Source>,
    halt: Option<Status>,
    callback_stopped: bool,
    binding_invalidated: bool,
    total_observed: usize,
    total_path_units: usize,
    pending: Vec<EvidenceNativeObject>,
}
impl<'a, F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>> Scan<'a, F> {
    pub(super) fn new(cancel: &'a AtomicBool, binding_deadline: Instant, emit: F) -> Self {
        Self {
            cancel,
            emit,
            started: Instant::now(),
            binding_deadline,
            coverage: SOURCES.map(fresh),
            active: None,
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
    pub(super) fn cancel(&self) -> &'a AtomicBool {
        self.cancel
    }
    pub(super) fn native_deadline(&self) -> Instant {
        self.started
            .checked_add(BUDGET)
            .map_or(self.binding_deadline, |budget| {
                budget.min(self.binding_deadline)
            })
    }
    fn binding_deadline_ok(&mut self) -> bool {
        if Instant::now() >= self.binding_deadline {
            if !self.binding_invalidated {
                if let Some(source) = self.active {
                    self.issue(source);
                }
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
            && self.started.elapsed() < BUDGET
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
        if !self.checkpoint() {
            self.slot(source).status = self.halt.unwrap_or(Status::Unavailable);
            self.active = None;
            return false;
        }
        let coverage = self.slot(source);
        coverage.status = Status::Partial;
        let copy = *coverage;
        self.send(EvidenceNativeEvent::Progress(copy));
        self.checkpoint()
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
        true
    }
    pub(super) fn issue(&mut self, source: Source) {
        let coverage = self.slot(source);
        coverage.issues = coverage.issues.saturating_add(1);
    }
    pub(super) fn skip(&mut self, source: Source) {
        self.slot(source).skipped += 1;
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
        }
        self.send(EvidenceNativeEvent::Batch(batch));
    }
    pub(super) fn end(&mut self, source: Source, status: Status) {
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
        self.send(EvidenceNativeEvent::Progress(copy));
        if let Some(halt) = self.halt {
            self.slot(source).status = halt;
        }
    }
    pub(super) fn summary(mut self) -> EvidenceNativeSummary {
        if let Some(active) = self.active {
            self.end(active, Status::Partial);
        }
        EvidenceNativeSummary {
            coverage: self.coverage.to_vec(),
            binding_invalidated: self.binding_invalidated,
        }
    }
}
