//! Bounded orchestration for native Win32/MSI discovery. Only reconciled
//! typed catalog rows escape this module; raw commands never reach GPUI/SQLite.
mod reconcile;

use reconcile::{Catalog, Observation};
use rustyclear_domain::TimestampMs;
use rustyclear_storage::{
    InventoryCoverage, InventoryCoverageStatus, InventoryRecord, InventorySource,
};
use rustyclear_windows::discovery::{DiscoveryEvent, discover_installed};
use std::{
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub use rustyclear_windows::discovery::{
    DiscoverySource, DiscoveryStatus, DiscoverySummary, SourceCoverage, SourceStatus,
};

#[derive(Debug, Clone, Copy)]
pub enum InventoryProgress {
    SourceStarted(DiscoverySource),
    SourceFinished(SourceCoverage),
    Observed(u32),
}

pub struct InventoryScan {
    pub records: Vec<InventoryRecord>,
    pub discovery: DiscoverySummary,
    pub coverage: Vec<InventoryCoverage>,
    pub ambiguous_matches: u32,
    pub omitted_records: u32,
    time_valid: bool,
}

impl InventoryScan {
    pub fn can_commit(&self) -> bool {
        self.time_valid
            && matches!(
                self.discovery.status,
                DiscoveryStatus::Complete | DiscoveryStatus::Partial | DiscoveryStatus::Truncated
            )
            && self.coverage.iter().any(|source| source.status.usable())
            && !self
                .coverage
                .iter()
                .any(|source| source.status == InventoryCoverageStatus::Cancelled)
    }
}

/// Dedicated background scan, no database, no system mutations. Progress
/// contains only source names and bounded counts; the callback may cancel.
pub fn scan_installed(
    cancel: &AtomicBool,
    mut emit: impl FnMut(InventoryProgress) -> ControlFlow<()>,
) -> InventoryScan {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .and_then(|value| TimestampMs::new(value).ok());
    let mut catalog = Catalog::default();
    let mut observed = 0u32;
    let mut callback_stopped = false;
    let mut discovery = discover_installed(cancel, |event| {
        let progress = match event {
            DiscoveryEvent::SourceStarted(source) => InventoryProgress::SourceStarted(source),
            DiscoveryEvent::SourceFinished(coverage) => InventoryProgress::SourceFinished(coverage),
            DiscoveryEvent::Batch(batch) => {
                observed = observed.saturating_add(batch.len() as u32);
                if let Some(at) = time {
                    for source in batch {
                        if cancel.load(Ordering::Acquire) {
                            callback_stopped = true;
                            return ControlFlow::Break(());
                        }
                        if let Some(observation) = Observation::from_native(source, at) {
                            catalog.add(observation);
                        } else {
                            catalog.omit(1);
                        }
                    }
                }
                InventoryProgress::Observed(observed)
            }
        };
        let result = emit(progress);
        callback_stopped |= result.is_break();
        result
    });
    if callback_stopped || cancel.load(Ordering::Acquire) {
        discovery.status = DiscoveryStatus::Cancelled;
    }
    let coverage = discovery.sources.iter().copied().map(coverage).collect();
    let user_contexts_complete = [
        DiscoverySource::MsiUserManaged,
        DiscoverySource::MsiUserUnmanaged,
    ]
    .into_iter()
    .all(|source| {
        discovery
            .sources
            .iter()
            .any(|row| row.source == source && row.status == SourceStatus::Complete)
    });
    let (records, ambiguous_matches, omitted_records) =
        catalog.finish(cancel, user_contexts_complete);
    if cancel.load(Ordering::Acquire) {
        discovery.status = DiscoveryStatus::Cancelled;
    }
    InventoryScan {
        records,
        discovery,
        coverage,
        ambiguous_matches,
        omitted_records,
        time_valid: time.is_some(),
    }
}

pub(crate) const fn source(value: DiscoverySource) -> InventorySource {
    use DiscoverySource as S;
    match value {
        S::ArpMachine32 => InventorySource::ArpMachine32,
        S::ArpMachine64 => InventorySource::ArpMachine64,
        S::ArpCurrentUser => InventorySource::ArpCurrentUser,
        S::ArpLoadedCurrentUser => InventorySource::ArpLoadedCurrentUser,
        S::MsiMachine => InventorySource::MsiMachine,
        S::MsiUserManaged => InventorySource::MsiUserManaged,
        S::MsiUserUnmanaged => InventorySource::MsiUserUnmanaged,
    }
}

fn coverage(row: SourceCoverage) -> InventoryCoverage {
    use InventoryCoverageStatus as C;
    use SourceStatus as S;
    InventoryCoverage {
        source: source(row.source),
        status: match row.status {
            S::Complete => C::Complete,
            S::Partial => C::Partial,
            S::Unavailable => C::Unavailable,
            S::Cancelled => C::Cancelled,
            S::Truncated => C::Truncated,
            S::AliasSatisfied => C::AliasSatisfied,
            S::NotRun => C::NotRun,
        },
        observed: row.observed,
        emitted: row.emitted,
        skipped: row.skipped,
        issue_count: row.issue_count,
    }
}
