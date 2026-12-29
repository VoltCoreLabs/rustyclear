use super::record::*;
use rustyclear_domain::NativeErrorCode;
use std::{
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

pub(super) const MAX_ROWS: u32 = 20_000;
pub(super) const MAX_ENUMERATED_PER_SOURCE: u32 = 20_000;
pub(super) const MAX_ROW_BYTES: usize = 128 * 1024;
const MAX_RAW_BYTES: usize = 32 * 1024 * 1024;
const MAX_ISSUE_GROUPS: usize = 256;
const BATCH_SIZE: usize = 64;
const SCAN_TIME: Duration = Duration::from_secs(30);

pub(super) struct Scan<'a, F> {
    cancel: &'a AtomicBool,
    emit: F,
    started: Instant,
    selected_deadline: Option<Instant>,
    callback_stopped: bool,
    halt: Option<DiscoveryStatus>,
    coverages: [SourceCoverage; 8],
    explicit_loaded_only: bool,
    issues: Vec<DiscoveryIssue>,
    pending: Vec<DiscoveryRecord>,
    raw_bytes: usize,
    accepted: u32,
    emitted: u32,
}

impl<'a, F: FnMut(DiscoveryEvent) -> ControlFlow<()>> Scan<'a, F> {
    pub(super) fn new(cancel: &'a AtomicBool, emit: F) -> Self {
        Self::for_scope(cancel, emit, false)
    }

    /// Reuse bounded exact read helpers for selected-app evidence without
    /// resetting the worker's absolute monotonic deadline on each registry call.
    pub(super) fn selected_evidence(cancel: &'a AtomicBool, deadline: Instant, emit: F) -> Self {
        let mut scan = Self::for_scope(cancel, emit, false);
        scan.selected_deadline = Some(deadline);
        scan
    }
    pub(super) fn explicit_loaded(cancel: &'a AtomicBool, emit: F) -> Self {
        Self::for_scope(cancel, emit, true)
    }

    fn for_scope(cancel: &'a AtomicBool, emit: F, explicit_loaded_only: bool) -> Self {
        Self {
            cancel,
            emit,
            started: Instant::now(),
            selected_deadline: None,
            callback_stopped: false,
            halt: None,
            coverages: DiscoverySource::COVERAGE_SLOTS.map(SourceCoverage::new),
            explicit_loaded_only,
            issues: Vec::new(),
            pending: Vec::with_capacity(BATCH_SIZE),
            raw_bytes: 0,
            accepted: 0,
            emitted: 0,
        }
    }

    fn coverage(&mut self, source: DiscoverySource) -> &mut SourceCoverage {
        &mut self.coverages[source as usize]
    }

    pub(super) fn issue(
        &mut self,
        source: DiscoverySource,
        stage: IssueStage,
        kind: IssueKind,
        native_code: Option<NativeErrorCode>,
    ) {
        let coverage = self.coverage(source);
        coverage.issue_count = coverage.issue_count.saturating_add(1);
        if let Some(issue) = self.issues.iter_mut().find(|issue| {
            issue.source == source
                && issue.stage == stage
                && issue.kind == kind
                && issue.native_code == native_code
        }) {
            issue.count = issue.count.saturating_add(1);
        } else if self.issues.len() < MAX_ISSUE_GROUPS {
            self.issues.push(DiscoveryIssue {
                source,
                stage,
                kind,
                native_code,
                count: 1,
            });
        }
        // Per-source issue_count includes all occurrences, even beyond group cap.
    }

    pub(super) fn observe(&mut self, source: DiscoverySource) {
        let coverage = self.coverage(source);
        coverage.observed = coverage.observed.saturating_add(1);
    }

    pub(super) fn skip(&mut self, source: DiscoverySource) {
        let coverage = self.coverage(source);
        coverage.skipped = coverage.skipped.saturating_add(1);
    }

    fn send(&mut self, event: DiscoveryEvent) {
        if self.callback_stopped {
            return;
        }
        let source = match &event {
            DiscoveryEvent::SourceStarted(source) => Some(*source),
            DiscoveryEvent::Batch(rows) => rows.first().map(DiscoveryRecord::source),
            DiscoveryEvent::SourceFinished(coverage) => Some(coverage.source),
        };
        if (self.emit)(event).is_break() {
            self.callback_stopped = true;
            self.halt = Some(DiscoveryStatus::Cancelled);
        } else if self.halt.is_none()
            && let Err(failure) = super::sid::ensure_unimpersonated()
        {
            // Callbacks are the only extension point. Never continue native scans
            // if one changes the worker thread to an impersonating token.
            if let Some(source) = source {
                self.issue(source, IssueStage::Scope, failure.kind, failure.code);
                self.coverage(source).status = SourceStatus::Partial;
            }
            self.callback_stopped = true;
            self.halt = Some(DiscoveryStatus::Partial);
        }
    }

    pub(super) fn checkpoint(&mut self, source: DiscoverySource) -> bool {
        if self.halt.is_some() {
            return false;
        }
        if self.cancel.load(Ordering::Acquire) {
            self.halt = Some(DiscoveryStatus::Cancelled);
            return false;
        }
        if self.started.elapsed() >= SCAN_TIME
            || self
                .selected_deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.truncate(source);
            return false;
        }
        true
    }

    pub(super) fn truncate(&mut self, source: DiscoverySource) {
        if self.halt.is_none() {
            self.flush();
        }
        if self.halt.is_none() {
            self.issue(source, IssueStage::Limit, IssueKind::LimitExceeded, None);
            self.halt = Some(DiscoveryStatus::Truncated);
        }
    }

    pub(super) fn start(&mut self, source: DiscoverySource) -> bool {
        if !self.checkpoint(source) {
            return false;
        }
        self.coverage(source).status = SourceStatus::Partial; // active, not yet complete
        self.send(DiscoveryEvent::SourceStarted(source));
        self.checkpoint(source)
    }

    pub(super) fn push(&mut self, record: DiscoveryRecord) -> bool {
        let source = record.source();
        if !self.checkpoint(source) {
            return false;
        }
        let size = record.raw_bytes();
        if size > MAX_ROW_BYTES {
            self.issue(source, IssueStage::Limit, IssueKind::LimitExceeded, None);
            self.skip(source);
            return true;
        }
        if self.accepted >= MAX_ROWS || self.raw_bytes.saturating_add(size) > MAX_RAW_BYTES {
            // The previous accepted batch is safe to deliver before reporting truncation.
            self.flush();
            self.truncate(source);
            return false;
        }
        self.raw_bytes += size;
        self.accepted += 1;
        self.pending.push(record);
        if self.pending.len() >= BATCH_SIZE {
            self.flush();
        }
        self.checkpoint(source)
    }

    fn flush(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        if self.halt.is_some() || self.cancel.load(Ordering::Acquire) {
            self.pending.clear();
            self.halt.get_or_insert(DiscoveryStatus::Cancelled);
            return;
        }
        let batch = std::mem::replace(&mut self.pending, Vec::with_capacity(BATCH_SIZE));
        for record in &batch {
            let coverage = self.coverage(record.source());
            coverage.emitted = coverage.emitted.saturating_add(1);
            self.emitted = self.emitted.saturating_add(1);
        }
        self.send(DiscoveryEvent::Batch(batch));
    }

    pub(super) fn finish(&mut self, source: DiscoverySource, status: SourceStatus) {
        if self.coverage(source).status == SourceStatus::NotRun {
            return;
        }
        let _ = self.checkpoint(source);
        self.flush();
        let halt = self.halt;
        let coverage = self.coverage(source);
        coverage.status = match halt {
            Some(DiscoveryStatus::Cancelled) => SourceStatus::Cancelled,
            Some(DiscoveryStatus::Truncated) => SourceStatus::Truncated,
            Some(DiscoveryStatus::Partial) => SourceStatus::Partial,
            _ if status == SourceStatus::Complete && coverage.issue_count > 0 => {
                SourceStatus::Partial
            }
            _ if status == SourceStatus::NotRun => SourceStatus::Partial,
            _ => status,
        };
        let coverage = *coverage;
        self.send(DiscoveryEvent::SourceFinished(coverage));
    }

    pub(super) fn summary(self) -> DiscoverySummary {
        let sources = if self.explicit_loaded_only {
            &self.coverages[DiscoverySource::ArpExplicitLoadedUser as usize..]
        } else {
            &self.coverages[..DiscoverySource::ALL.len()]
        };
        let status = self.halt.unwrap_or_else(|| {
            if sources.iter().all(|coverage| {
                matches!(
                    coverage.status,
                    SourceStatus::Complete | SourceStatus::AliasSatisfied
                )
            }) {
                DiscoveryStatus::Complete
            } else {
                DiscoveryStatus::Partial
            }
        });
        DiscoverySummary {
            status,
            sources: sources.to_vec(),
            issues: self.issues,
            records_emitted: self.emitted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_explicit_scope_has_one_source_and_never_default_sources() {
        let cancel = AtomicBool::new(true);
        let source = DiscoverySource::ArpExplicitLoadedUser;
        let mut scan = Scan::explicit_loaded(&cancel, |_| ControlFlow::Continue(()));
        assert!(!scan.checkpoint(source));
        let summary = scan.summary();
        assert_eq!(summary.status, DiscoveryStatus::Cancelled);
        assert_eq!(summary.sources.len(), 1);
        assert_eq!(summary.sources[0].source, source);
        assert_eq!(summary.records_emitted, 0);
    }
    #[test]
    fn callback_cancel_and_source_status_are_not_success() {
        let cancel = AtomicBool::new(false);
        let mut scan = Scan::new(&cancel, |_| ControlFlow::Break(()));
        assert!(!scan.start(DiscoverySource::ArpMachine64));
        scan.finish(DiscoverySource::ArpMachine64, SourceStatus::Complete);
        let result = scan.summary();
        assert_eq!(result.status, DiscoveryStatus::Cancelled);
        assert_eq!(result.records_emitted, 0);
        assert_eq!(
            result.sources[DiscoverySource::ArpMachine64 as usize].status,
            SourceStatus::Cancelled
        );
    }
}
