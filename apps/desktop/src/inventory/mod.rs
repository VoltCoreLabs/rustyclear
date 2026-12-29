pub(crate) mod icons;
pub(crate) mod layout;
pub(crate) mod path_actions;
pub(crate) mod query;
mod selection;
mod worker;

use gpui::{ScrollHandle, UniformListScrollHandle};
use query::{Filter, IndexedApplication, Query};
use rustyclear_domain::ApplicationId;
use rustyclear_engine::inventory::{
    DiscoverySource, DiscoveryStatus, DiscoverySummary, InventoryProgress, SourceCoverage,
};
use rustyclear_storage::{InventoryCoverage, InventoryRecord};
use rustyclear_ui::components::programs::{ProgramColumn, ProgramColumns, ProgramRowEvent};
use rustyclear_windows::metadata::SupplementalCoverage;
use selection::Selection;
use std::{
    sync::{Arc, mpsc::TryRecvError},
    time::Instant,
};
use worker::{ScanMessage, ScanTask};

pub(crate) type Catalog = Arc<Vec<IndexedApplication>>;

pub(crate) struct CommitRequest {
    pub generation: u64,
    pub records: Vec<InventoryRecord>,
    pub coverage: Vec<InventoryCoverage>,
}

pub(crate) struct CommitResult {
    pub generation: u64,
    pub result: Result<(Catalog, u32), String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanPhase {
    Idle,
    Running,
    Cancelling,
    Saving,
    Ready,
    Cancelled,
    Error,
}

pub(crate) struct Inventory {
    pub phase: ScanPhase,
    pub show_coverage: bool,
    pub current_source: Option<DiscoverySource>,
    pub coverage: Vec<SourceCoverage>,
    pub observed: u32,
    pub summary: Option<DiscoverySummary>,
    pub ambiguous_matches: u32,
    pub omitted_records: u32,
    pub omissions: [u32; 3],
    pub supplemental_coverage: Vec<SupplementalCoverage>,
    pub supplemental_unchecked: u32,
    pub metadata_checking: bool,
    pub metadata_progress: Option<(u32, u32)>,
    pub conflicts: u32,
    pub finished_at: Option<Instant>,
    started_at: Option<Instant>,
    pub error: Option<String>,
    pub persisted: bool,
    pub catalog: Catalog,
    pub visible: Vec<usize>,
    visible_ids: Vec<ApplicationId>,
    pub selection: Selection,
    pub query: Query,
    pub columns: ProgramColumns,
    pub layout: layout::ViewLayout,
    pub scroll: UniformListScrollHandle,
    pub horizontal: ScrollHandle,
    pub query_running: bool,
    query_revision: u64,
    generation: u64,
    task: Option<ScanTask>,
    fallback: Option<Catalog>,
}

impl Inventory {
    pub fn new() -> Self {
        Self {
            phase: ScanPhase::Idle,
            show_coverage: false,
            current_source: None,
            coverage: Vec::new(),
            observed: 0,
            summary: None,
            ambiguous_matches: 0,
            omitted_records: 0,
            omissions: [0; 3],
            supplemental_coverage: Vec::new(),
            supplemental_unchecked: 0,
            metadata_checking: false,
            metadata_progress: None,
            conflicts: 0,
            finished_at: None,
            started_at: None,
            error: None,
            persisted: false,
            catalog: Arc::new(Vec::new()),
            visible: Vec::new(),
            visible_ids: Vec::new(),
            selection: Selection::default(),
            query: Query::default(),
            columns: ProgramColumns::default(),
            layout: layout::ViewLayout::default(),
            scroll: UniformListScrollHandle::default(),
            horizontal: ScrollHandle::new(),
            query_running: false,
            query_revision: 0,
            generation: 0,
            task: None,
            fallback: None,
        }
    }

    #[cfg(test)]
    pub fn seed_fixture(&mut self, catalog: Catalog) {
        self.catalog = catalog;
        self.phase = ScanPhase::Ready;
        self.finished_at = Some(Instant::now());
        self.started_at = self.finished_at;
        self.persisted = false;
        self.invalidate_query();
    }
    pub fn busy(&self) -> bool {
        matches!(
            self.phase,
            ScanPhase::Running | ScanPhase::Cancelling | ScanPhase::Saving
        )
    }
    pub fn scanning(&self) -> bool {
        self.task.is_some()
    }

    pub fn start(&mut self) {
        if self.busy() {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        self.started_at = Some(Instant::now());
        self.current_source = None;
        self.coverage.clear();
        self.observed = 0;
        self.error = None;
        self.summary = None;
        self.ambiguous_matches = 0;
        self.omitted_records = 0;
        self.omissions = [0; 3];
        self.supplemental_coverage.clear();
        self.supplemental_unchecked = 0;
        self.metadata_checking = false;
        self.metadata_progress = None;
        self.conflicts = 0;
        match ScanTask::start(self.generation) {
            Ok(task) => {
                self.task = Some(task);
                self.phase = ScanPhase::Running;
            }
            Err(error) => {
                self.error = Some(error.into());
                self.phase = ScanPhase::Error;
            }
        }
    }

    pub fn cancel(&mut self) {
        if let Some(task) = &self.task {
            task.cancel();
            self.phase = ScanPhase::Cancelling;
        }
    }

    /// Drain at most four bounded messages per tick, never block the UI.
    pub fn poll_scan(&mut self) -> (bool, Option<CommitRequest>) {
        let mut changed = false;
        for _ in 0..4 {
            let Some(task) = &self.task else {
                break;
            };
            let cancelled = task.cancelled();
            match task.next() {
                Ok(ScanMessage::Progress(progress)) => {
                    changed = true;
                    match progress {
                        InventoryProgress::SourceStarted(source) => {
                            self.current_source = Some(source)
                        }
                        InventoryProgress::SourceFinished(coverage) => {
                            self.current_source = None;
                            self.coverage.push(coverage);
                        }
                        InventoryProgress::Observed(count) => self.observed = count,
                        InventoryProgress::SupplementalStarted => {
                            self.metadata_checking = true;
                            self.current_source = None;
                        }
                        InventoryProgress::MetadataProgress { processed, total } => {
                            self.metadata_progress = Some((processed, total))
                        }
                    }
                }
                Ok(ScanMessage::Finished(done)) => {
                    self.task = None;
                    self.current_source = None;
                    if done.generation != self.generation {
                        return (true, None);
                    }
                    let can_commit = done.result.can_commit();
                    let cancelled = cancelled
                        || done.cancelled
                        || matches!(done.result.discovery.status, DiscoveryStatus::Cancelled);
                    self.summary = Some(done.result.discovery);
                    self.ambiguous_matches = done.result.ambiguous_matches;
                    self.omitted_records = done.result.omitted_records;
                    self.omissions = [
                        done.result.omissions.unnamed,
                        done.result.omissions.invalid,
                        done.result.omissions.limited,
                    ];
                    self.supplemental_coverage = done.result.supplemental_coverage;
                    self.supplemental_unchecked = done.result.supplemental_unchecked;
                    self.metadata_checking = false;
                    if cancelled {
                        self.phase = ScanPhase::Cancelled;
                    } else if can_commit {
                        self.phase = ScanPhase::Saving;
                        self.fallback = Some(done.fallback);
                        return (
                            true,
                            Some(CommitRequest {
                                generation: done.generation,
                                records: done.result.records,
                                coverage: done.result.coverage,
                            }),
                        );
                    } else {
                        self.phase = ScanPhase::Error;
                        self.error =
                            Some("Не получено пригодных данных из доступных источников.".into());
                    }
                    return (true, None);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.task = None;
                    self.current_source = None;
                    self.phase = if cancelled {
                        ScanPhase::Cancelled
                    } else {
                        ScanPhase::Error
                    };
                    if !cancelled {
                        self.error = Some("Поток обнаружения завершился без результата.".into());
                    }
                    return (true, None);
                }
            }
        }
        (changed, None)
    }

    /// Only a matching completed storage transaction replaces the previous catalog.
    /// A failed transaction can expose the same actual scan in RAM with an explicit warning.
    pub fn accept_commit(&mut self, completion: CommitResult) -> bool {
        if completion.generation != self.generation || self.phase != ScanPhase::Saving {
            return false;
        }
        let fallback = self.fallback.take();
        match completion.result {
            Ok((catalog, conflicts)) => {
                self.catalog = catalog;
                self.conflicts = conflicts;
                self.persisted = true;
            }
            Err(error) => {
                self.error = Some(error);
                self.persisted = false;
                if let Some(catalog) = fallback {
                    self.catalog = catalog;
                }
            }
        }
        self.phase = ScanPhase::Ready;
        self.finished_at = Some(Instant::now());
        self.visible.clear();
        self.visible_ids.clear();
        self.invalidate_query();
        true
    }

    pub fn invalidate_query(&mut self) {
        self.query_revision = self.query_revision.wrapping_add(1);
    }
    pub fn set_text(&mut self, text: String) {
        self.query.text = text;
        self.invalidate_query();
    }
    pub fn filter(&mut self, filter: Filter) {
        self.query.cycle(filter);
        self.invalidate_query();
    }
    pub fn sort(&mut self, column: ProgramColumn) {
        self.query.sort(column);
        self.invalidate_query();
    }
    pub fn query_job(&self) -> (u64, Catalog, Query) {
        (
            self.query_revision,
            self.catalog.clone(),
            self.query.clone(),
        )
    }

    pub fn apply_query(&mut self, revision: u64, visible: Vec<usize>) -> bool {
        if revision != self.query_revision {
            return false;
        }
        self.visible_ids = visible
            .iter()
            .filter_map(|&ix| self.catalog.get(ix).map(|row| row.application.id))
            .collect();
        self.visible = visible;
        self.selection.retain(&self.visible_ids);
        true
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn current_row(&self, id: ApplicationId) -> Option<&IndexedApplication> {
        if !self.visible_ids.contains(&id) {
            return None;
        }
        self.catalog.iter().find(|r| r.application.id == id)
    }
    pub fn focused_position(&self) -> Option<usize> {
        let id = self.selection.focused?;
        self.visible_ids.iter().position(|row| *row == id)
    }
    pub fn path_target(&self, id: ApplicationId) -> Option<&IndexedApplication> {
        let row = self.current_row(id)?;
        (row.application.install_location.is_some()
            && self.review_target_for(id).is_some_and(|t| t.fresh()))
        .then_some(row)
    }
    pub fn row(&self, index: usize) -> Option<&IndexedApplication> {
        self.visible.get(index).and_then(|ix| self.catalog.get(*ix))
    }
    pub fn review_target(&self) -> Option<crate::review::ReviewTarget> {
        if self.phase != ScanPhase::Ready || !self.persisted {
            return None;
        }
        self.review_target_for(self.selection.inspector?)
    }
    pub fn review_target_for(&self, id: ApplicationId) -> Option<crate::review::ReviewTarget> {
        if self.phase != ScanPhase::Ready || !self.persisted {
            return None;
        }
        let row = self.current_row(id)?;
        if !row.stable_id {
            return None;
        }
        Some(crate::review::ReviewTarget {
            catalog_generation: self.generation,
            catalog_started_at: self.started_at?,
            application_id: row.application.id,
            name: row.application.name.clone(),
            observation: row.observation?,
            identity: row.application.identity.clone(),
            scope: row.application.scope.clone(),
            observed_at: row.application.observed_at,
        })
    }
    pub fn inspected(&self) -> Option<&IndexedApplication> {
        let id = self.selection.inspector?;
        self.catalog.iter().find(|row| row.application.id == id)
    }

    pub fn row_event(&mut self, id: ApplicationId, event: ProgramRowEvent) {
        if !self.visible_ids.contains(&id) {
            return;
        }
        match event {
            ProgramRowEvent::Click {
                ctrl,
                shift,
                double_click,
            } => {
                self.selection.click(id, &self.visible_ids, ctrl, shift);
                if double_click {
                    self.selection.inspector = Some(id);
                }
            }
            ProgramRowEvent::Toggle => self.selection.toggle(id),
            ProgramRowEvent::ContextMenu { .. } => self.selection.focused = Some(id),
            ProgramRowEvent::Details => {
                self.selection.focused = Some(id);
                self.selection.inspector = Some(id);
            }
        }
    }
    pub fn step(&mut self, down: bool, extend: bool) -> Option<usize> {
        self.selection.focus_step(&self.visible_ids, down, extend)
    }
    pub fn select_visible(&mut self) {
        self.selection
            .selected
            .extend(self.visible_ids.iter().copied());
    }
    pub fn toggle_focused(&mut self) {
        if let Some(id) = self.selection.focused {
            self.selection.toggle(id);
        }
    }
    pub fn open_focused(&mut self) {
        if let Some(id) = self.selection.focused {
            self.selection.inspector = Some(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_cancelled_or_stale_completions() {
        let mut inventory = Inventory::new();
        inventory.generation = 2;
        inventory.phase = ScanPhase::Saving;
        let failed = |generation| CommitResult {
            generation,
            result: Err("synthetic failure".into()),
        };
        assert!(!inventory.accept_commit(failed(1)));
        assert!(inventory.phase == ScanPhase::Saving);
        assert!(inventory.error.is_none());
        inventory.phase = ScanPhase::Cancelled;
        assert!(!inventory.accept_commit(failed(2)));
        assert!(inventory.phase == ScanPhase::Cancelled);
        inventory.invalidate_query();
        assert!(!inventory.apply_query(0, vec![999]));
        assert!(inventory.visible.is_empty());
    }
}
