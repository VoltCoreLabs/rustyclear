//! The UI sends only bounded, typed storage requests. The connection is created,
//! used and dropped by the dedicated worker thread; SQLite never runs on GPUI.
use std::{
    sync::{
        Arc,
        atomic::Ordering,
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    thread,
    time::{Duration, Instant},
};

use crate::{
    backup_copy::{BackupCompletion, BackupJob, BackupStamp},
    disk_analysis::{DiskCompletion, DiskJob, DiskStamp},
    evidence_scan::{
        EvidenceCommitCompletion, EvidenceCommitDelivery, EvidenceCommitJob, EvidenceFailure,
        EvidencePhase, EvidencePrepareCompletion, EvidencePrepareJob,
    },
    history_state::{HistoryCompletion, HistoryRequest},
    inventory::{CommitRequest, CommitResult, query::IndexedApplication},
    local_rules::{RuleCompletion, RuleEvaluationState, RuleFailure, RuleJob},
    packages::{PackageStorageCompletion, PackageStorageJob},
    portable::{PortableStorageCompletion, PortableStorageJob},
    quarantine::{QuarantineStorageCompletion, QuarantineStorageJob},
    review::{
        ReviewCompletion, ReviewRequest,
        provider::{ProviderCompletion, ProviderFailure, ProviderJob, ProviderStamp},
        standard::{StandardCompletion, StandardJob, StandardStamp},
    },
    snapshot_export::{ExportCompletion, ExportJob, ExportStamp},
    snapshots::{SnapshotCompletion, SnapshotJob, SnapshotStamp},
};
use rustyclear_domain::ThemePreference;
use rustyclear_storage::{ProgramTablePreferences, ShellPreferences, StorageSnapshot, Store};
use rustyclear_ui::theme::ThemeMode;

const WORKER_ERROR: &str = "Поток локального хранилища недоступен.";

pub(crate) enum EvidenceStorageJob {
    Prepare(Box<EvidencePrepareJob>),
    Commit(Box<EvidenceCommitJob>),
    Rule(Box<RuleJob>),
    Provider(Box<ProviderJob>),
    Standard(Box<StandardJob>),
    BackupCopy(Box<BackupJob>),
    Snapshots(Box<SnapshotJob>),
    Export(Box<ExportJob>),
    Disk(Box<DiskJob>),
}
#[derive(Clone, Copy)]
enum EvidenceStorageKind {
    Prepare(u64),
    Commit(u64),
    Rule(u64),
    Provider(ProviderStamp),
    Standard(StandardStamp),
    BackupCopy(BackupStamp),
    Snapshots(SnapshotStamp),
    Export(ExportStamp),
    Disk(DiskStamp),
}
pub(crate) enum EvidenceStorageCompletion {
    Prepare(Box<EvidencePrepareCompletion>),
    Commit(Box<EvidenceCommitCompletion>),
    Rule(Box<RuleCompletion>),
    Provider(Box<ProviderCompletion>),
    Standard(Box<StandardCompletion>),
    BackupCopy(Box<BackupCompletion>),
    Snapshots(Box<SnapshotCompletion>),
    Export(Box<ExportCompletion>),
    Disk(Box<DiskCompletion>),
}
impl EvidenceStorageJob {
    fn kind(&self) -> EvidenceStorageKind {
        match self {
            Self::Prepare(job) => EvidenceStorageKind::Prepare(job.generation),
            Self::Commit(job) => EvidenceStorageKind::Commit(job.generation),
            Self::Rule(job) => EvidenceStorageKind::Rule(job.generation),
            Self::Provider(job) => EvidenceStorageKind::Provider(job.stamp),
            Self::Standard(job) => EvidenceStorageKind::Standard(job.stamp),
            Self::BackupCopy(job) => EvidenceStorageKind::BackupCopy(job.stamp),
            Self::Snapshots(job) => EvidenceStorageKind::Snapshots(job.stamp),
            Self::Export(job) => EvidenceStorageKind::Export(job.stamp),
            Self::Disk(job) => EvidenceStorageKind::Disk(job.stamp),
        }
    }
    fn run(self, opened: Result<&mut Store, String>) -> EvidenceStorageCompletion {
        match self {
            Self::Prepare(job) => {
                EvidenceStorageCompletion::Prepare(Box::new(EvidencePrepareCompletion {
                    generation: job.generation,
                    result: opened
                        .map_err(|detail| EvidenceFailure::new(EvidencePhase::Error, detail))
                        .and_then(|db| {
                            if job.cancelled.load(Ordering::Acquire) {
                                return Err(EvidenceFailure::new(
                                    EvidencePhase::Cancelled,
                                    "Подготовка сканирования отменена.",
                                ));
                            }
                            if let Some(purpose)=job.manual_purpose {
                                db.prepare_manual_snapshot_capture(&job.request,purpose,&job.cancelled)
                                    .map_err(|error|match error {
                                        rustyclear_storage::StorageError::SnapshotCancelled => EvidenceFailure::new(EvidencePhase::Cancelled,"Подготовка снимка отменена."),
                                        rustyclear_storage::StorageError::SnapshotOwnerUnavailable | rustyclear_storage::StorageError::SnapshotScopeUnavailable | rustyclear_storage::StorageError::SnapshotChanged => EvidenceFailure::new(EvidencePhase::Invalidated,"Точный владелец, регистрация или выбранная сессия больше не подтверждены."),
                                        _=>EvidenceFailure::new(EvidencePhase::Denied,"Локальная подготовка выбранного снимка не допущена; перечитайте сессии."),
                                    })
                            } else {
                                db.prepare_evidence_scan(&job.request)
                                    .map_err(|error| EvidenceFailure::storage(error, true))
                            }
                        }),
                }))
            }
            Self::Commit(job) => {
                let generation = job.generation;
                let mut delivery = EvidenceCommitDelivery::RejectedBeforeCommit;
                let result = opened
                    .map_err(|detail| EvidenceFailure::new(EvidencePhase::Error, detail))
                    .and_then(|db| {
                        if job.cancelled.load(Ordering::Acquire) {
                            return Err(EvidenceFailure::new(EvidencePhase::Cancelled,"Запрос снят до передачи на сохранение."));
                        }
                        delivery=EvidenceCommitDelivery::StoreReturned;
                        let id=db.commit_evidence_scan(&job.anchor,&job.result,&job.cancelled)
                            .map_err(|error| {
                                use rustyclear_storage::StorageError as E;
                                if matches!(&error,E::EvidenceCancelled|E::SnapshotCancelled) {
                                    delivery=EvidenceCommitDelivery::RejectedBeforeCommit;
                                }
                                if job.anchor.manual_snapshot_purpose().is_some() {
                                    match error {
                                        E::EvidenceCancelled|E::SnapshotCancelled=>EvidenceFailure::new(EvidencePhase::Cancelled,"Сохранение отменено до записи."),
                                        E::EvidenceStale|E::SnapshotChanged|E::SnapshotScopeUnavailable|E::SnapshotOwnerUnavailable=>EvidenceFailure::new(EvidencePhase::Invalidated,"Точная область или связь сессии больше не подтверждены. Перечитайте фактические данные."),
                                        _=>EvidenceFailure::new(EvidencePhase::Error,"Сохранение ручного снимка не подтверждено; итог мог сохраниться. Перечитайте историю и сессии."),
                                    }
                                } else { EvidenceFailure::storage(error,false) }
                            })?;
                        let evaluation=RuleEvaluationState::from_query(id,crate::local_rules::RuleEvaluationProvenance::Captured,db.rule_evaluation(id).map_err(|error|error.to_string()));
                        Ok((id,job.result,evaluation))
                    });
                EvidenceStorageCompletion::Commit(Box::new(EvidenceCommitCompletion {generation,delivery,result}))
            }
            Self::Rule(job) => EvidenceStorageCompletion::Rule(Box::new(job.run(opened))),
            Self::Provider(job) => EvidenceStorageCompletion::Provider(Box::new(job.run(opened))),
            Self::Standard(job) => EvidenceStorageCompletion::Standard(Box::new(job.run(opened))),
            Self::BackupCopy(job) => {
                EvidenceStorageCompletion::BackupCopy(Box::new(job.run(opened)))
            }
            Self::Snapshots(job) => EvidenceStorageCompletion::Snapshots(Box::new(job.run(opened))),
            Self::Export(job) => EvidenceStorageCompletion::Export(Box::new(job.run(opened))),
            Self::Disk(job) => EvidenceStorageCompletion::Disk(Box::new(job.run(opened))),
        }
    }
}
impl EvidenceStorageKind {
    fn failed(self, submitted: bool) -> EvidenceStorageCompletion {
        match self {
            Self::Prepare(generation) => {
                EvidenceStorageCompletion::Prepare(Box::new(EvidencePrepareCompletion {
                    generation,
                    result: Err(EvidenceFailure::new(EvidencePhase::Error, WORKER_ERROR)),
                }))
            }
            Self::Commit(generation) => {
                EvidenceStorageCompletion::Commit(Box::new(EvidenceCommitCompletion {
                    generation,
                    delivery: if submitted {
                        EvidenceCommitDelivery::OutcomeUnknown
                    } else {
                        EvidenceCommitDelivery::RejectedBeforeCommit
                    },
                    result: Err(EvidenceFailure::new(EvidencePhase::Error, WORKER_ERROR)),
                }))
            }
            Self::Export(stamp) => EvidenceStorageCompletion::Export(Box::new(
                ExportCompletion::failed(stamp, submitted),
            )),
            Self::Disk(stamp) => {
                EvidenceStorageCompletion::Disk(Box::new(DiskCompletion::failed(stamp)))
            }
            Self::Snapshots(stamp) => EvidenceStorageCompletion::Snapshots(Box::new(
                SnapshotCompletion::failed(stamp, submitted),
            )),
            Self::Provider(stamp) => {
                EvidenceStorageCompletion::Provider(Box::new(ProviderCompletion {
                    stamp,
                    result: Err(ProviderFailure::Unavailable),
                }))
            }
            Self::BackupCopy(stamp) => {
                EvidenceStorageCompletion::BackupCopy(Box::new(BackupCompletion::failed(stamp)))
            }
            Self::Standard(stamp) => {
                EvidenceStorageCompletion::Standard(Box::new(StandardCompletion::failed(stamp)))
            }
            Self::Rule(generation) => EvidenceStorageCompletion::Rule(Box::new(RuleCompletion {
                generation,
                result: Err(RuleFailure::unavailable(WORKER_ERROR)),
            })),
        }
    }
}

enum Request {
    Snapshot,
    SaveTheme {
        generation: u64,
        mode: ThemePreference,
    },
    SaveLayout {
        generation: u64,
        preferences: ProgramTablePreferences,
    },
    SaveShell {
        generation: u64,
        preferences: ShellPreferences,
    },
    Inventory(CommitRequest),
    Review(ReviewRequest),
    History(HistoryRequest),
    Evidence(Box<EvidenceStorageJob>),
    Packages(Box<PackageStorageJob>),
    Portable(Box<PortableStorageJob>),
    Quarantine(Box<QuarantineStorageJob>),
}

#[derive(Clone, Copy)]
enum InFlight {
    Snapshot,
    SaveTheme,
    SaveLayout,
    SaveShell,
    Inventory(u64),
    Review(u64),
    History(HistoryRequest),
    Evidence(EvidenceStorageKind),
    Packages(u64),
    Portable(u64),
    Quarantine(u64),
}

impl Request {
    fn kind(&self) -> InFlight {
        match self {
            Self::Snapshot => InFlight::Snapshot,
            Self::SaveTheme { .. } => InFlight::SaveTheme,
            Self::SaveLayout { .. } => InFlight::SaveLayout,
            Self::SaveShell { .. } => InFlight::SaveShell,
            Self::Inventory(request) => InFlight::Inventory(request.generation),
            Self::Review(request) => InFlight::Review(request.sequence),
            Self::History(request) => InFlight::History(*request),
            Self::Evidence(request) => InFlight::Evidence(request.kind()),
            Self::Packages(request) => InFlight::Packages(request.generation),
            Self::Portable(request) => InFlight::Portable(request.generation),
            Self::Quarantine(request) => InFlight::Quarantine(request.generation),
        }
    }
}

enum Outcome {
    Snapshot(Result<StorageSnapshot, String>),
    Saved {
        generation: u64,
        result: Result<(), String>,
    },
    LayoutSaved {
        generation: u64,
        result: Result<(), String>,
    },
    ShellSaved {
        generation: u64,
        result: Result<(), String>,
    },
    Inventory(CommitResult),
    Review(Box<ReviewCompletion>),
    History(Box<HistoryCompletion>),
    Evidence(Box<EvidenceStorageCompletion>),
    Packages(Box<PackageStorageCompletion>),
    Portable(Box<PortableStorageCompletion>),
    Quarantine(Box<QuarantineStorageCompletion>),
}

struct Worker {
    request: SyncSender<Request>,
    result: Receiver<Outcome>,
}

impl Worker {
    fn start() -> Result<Self, String> {
        let (request, incoming) = mpsc::sync_channel(1);
        let (outgoing, result) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("rustyclear-storage".into())
            .spawn(move || {
                let mut store = None;
                while let Ok(request) = incoming.recv() {
                    let opened = ensure_store(&mut store);
                    let response = match request {
                        Request::Snapshot => Outcome::Snapshot(
                            opened.and_then(|db| db.snapshot().map_err(|error| error.to_string())),
                        ),
                        Request::SaveTheme { generation, mode } => Outcome::Saved {
                            generation,
                            result: opened.and_then(|db| {
                                db.save_theme(mode).map_err(|error| error.to_string())
                            }),
                        },
                        Request::SaveLayout {
                            generation,
                            preferences,
                        } => Outcome::LayoutSaved {
                            generation,
                            result: opened.and_then(|db| {
                                db.save_program_table_preferences(&preferences)
                                    .map_err(|e| e.to_string())
                            }),
                        },
                        Request::SaveShell {
                            generation,
                            preferences,
                        } => Outcome::ShellSaved {
                            generation,
                            result: opened.and_then(|db| {
                                db.save_shell_preferences(&preferences)
                                    .map_err(|error| error.to_string())
                            }),
                        },
                        Request::Inventory(request) => Outcome::Inventory(CommitResult {
                            generation: request.generation,
                            result: opened.and_then(|db| {
                                db.reconcile_inventory(request.records, request.coverage)
                                    .map(|commit| {
                                        (
                                            Arc::new(
                                                commit
                                                    .applications
                                                    .into_iter()
                                                    .map(IndexedApplication::new)
                                                    .collect(),
                                            ),
                                            commit.conflicts,
                                        )
                                    })
                                    .map_err(|error| error.to_string())
                            }),
                        }),
                        Request::Quarantine(request) => {
                            Outcome::Quarantine(Box::new(request.run(opened)))
                        }
                        Request::Packages(request) => {
                            Outcome::Packages(Box::new(request.run(opened)))
                        }
                        Request::Portable(request) => {
                            Outcome::Portable(Box::new(request.run(opened)))
                        }
                        Request::Evidence(request) => {
                            Outcome::Evidence(Box::new(request.run(opened)))
                        }
                        Request::History(request) => {
                            Outcome::History(Box::new(HistoryCompletion {
                                request,
                                result: opened.and_then(|db| request.read(db)),
                            }))
                        }
                        Request::Review(request) => Outcome::Review(Box::new(ReviewCompletion {
                            sequence: request.sequence,
                            result: opened.and_then(|db| {
                                if request.cancelled.load(Ordering::Acquire) {
                                    return Err("Предварительная проверка отменена.".into());
                                }
                                rustyclear_engine::review::preview(db, &request.input)
                                    .map_err(|error| error.to_string())
                            }),
                        })),
                    };
                    if outgoing.send(response).is_err() {
                        break;
                    }
                }
            })
            .map_err(|_| WORKER_ERROR.to_owned())?;
        Ok(Self { request, result })
    }
}

fn ensure_store(store: &mut Option<Store>) -> Result<&mut Store, String> {
    if store.is_none() {
        *store = Some(Store::open_current_user().map_err(|error| error.to_string())?);
    }
    store.as_mut().ok_or_else(|| WORKER_ERROR.to_owned())
}

#[derive(Debug)]
pub(super) enum ReadState {
    Loading,
    Ready,
    Error(String),
}

#[derive(Debug)]
pub(super) enum ThemeState {
    Loading,
    Pending,
    Saved,
    Error(String),
}

#[derive(Debug)]
pub(super) enum LayoutState {
    Loading,
    Pending,
    Saved,
    Error(String),
}
#[derive(Debug)]
pub(super) enum ShellState {
    Loading,
    Pending,
    Saved,
    Error(String),
}

pub(super) struct StorageState {
    pub snapshot: Option<StorageSnapshot>,
    pub read: ReadState,
    pub theme: ThemeState,
    pub layout: LayoutState,
    pub loaded_layout: Option<ProgramTablePreferences>,
    pub shell: ShellState,
    pub loaded_shell: Option<ShellPreferences>,
    pub polling: bool,
    worker: Option<Worker>,
    in_flight: Option<InFlight>,
    inventory_queued: Option<CommitRequest>,
    pub inventory_result: Option<CommitResult>,
    review_queued: Option<ReviewRequest>,
    pub review_result: Option<ReviewCompletion>,
    history_queued: Option<HistoryRequest>,
    pub history_result: Option<HistoryCompletion>,
    evidence_queued: Option<Box<EvidenceStorageJob>>,
    pub evidence_result: Option<EvidenceStorageCompletion>,
    packages_queued: Option<Box<PackageStorageJob>>,
    pub packages_result: Option<PackageStorageCompletion>,
    portable_queued: Option<Box<PortableStorageJob>>,
    pub portable_result: Option<PortableStorageCompletion>,
    quarantine_queued: Option<Box<QuarantineStorageJob>>,
    pub quarantine_result: Option<QuarantineStorageCompletion>,
    refresh_queued: bool,
    desired_theme: Option<Request>,
    theme_generation: u64,
    desired_layout: Option<Request>,
    layout_generation: u64,
    desired_shell: Option<Request>,
    shell_generation: u64,
}

impl StorageState {
    pub fn new() -> Self {
        Self {
            snapshot: None,
            read: ReadState::Loading,
            theme: ThemeState::Loading,
            layout: LayoutState::Loading,
            loaded_layout: None,
            shell: ShellState::Loading,
            loaded_shell: None,
            polling: false,
            worker: None,
            in_flight: None,
            inventory_queued: None,
            inventory_result: None,
            review_queued: None,
            review_result: None,
            history_queued: None,
            history_result: None,
            evidence_queued: None,
            evidence_result: None,
            packages_queued: None,
            packages_result: None,
            portable_queued: None,
            portable_result: None,
            quarantine_queued: None,
            quarantine_result: None,
            refresh_queued: false,
            desired_theme: None,
            theme_generation: 0,
            desired_layout: None,
            layout_generation: 0,
            desired_shell: None,
            shell_generation: 0,
        }
    }

    /// Called before creating any native window, not in the GPUI event loop.
    /// Keep the same actor/connection even after the bounded wait times out.
    pub fn startup() -> (Self, ThemeMode) {
        let mut state = Self::new();
        let mut theme = ThemeMode::System;
        let deadline = Instant::now() + Duration::from_secs(2);
        state.refresh();
        while state.busy() && Instant::now() < deadline {
            if !state.poll(&mut theme) {
                thread::sleep(
                    Duration::from_millis(20)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
        (state, theme)
    }

    pub fn refresh(&mut self) {
        // A refresh requested during a snapshot is already represented by it.
        if matches!(self.in_flight, Some(InFlight::Snapshot)) {
            return;
        }
        self.refresh_queued = true;
        self.read = ReadState::Loading;
        self.pump();
    }

    pub fn select_theme(&mut self, mode: ThemeMode) {
        self.theme_generation = self.theme_generation.wrapping_add(1);
        self.theme = ThemeState::Pending;
        // Rapid changes replace the one queued preference. An older in-flight
        // write may finish, but its acknowledgement never marks the latest saved.
        self.desired_theme = Some(Request::SaveTheme {
            generation: self.theme_generation,
            mode: domain_theme(mode),
        });
        self.pump();
    }

    pub fn save_layout(&mut self, p: ProgramTablePreferences) {
        self.layout_generation = self.layout_generation.wrapping_add(1);
        self.loaded_layout = None;
        if let Err(e) = p.validate() {
            self.desired_layout = None;
            self.layout = LayoutState::Error(e.to_string());
            return;
        }
        self.layout = LayoutState::Pending;
        self.desired_layout = Some(Request::SaveLayout {
            generation: self.layout_generation,
            preferences: p,
        });
        self.pump()
    }
    pub fn save_shell(&mut self, preferences: ShellPreferences) {
        self.shell_generation = self.shell_generation.wrapping_add(1);
        self.loaded_shell = None;
        if let Err(error) = preferences.validate() {
            self.desired_shell = None;
            self.shell = ShellState::Error(error.to_string());
            return;
        }
        self.shell = ShellState::Pending;
        self.desired_shell = Some(Request::SaveShell {
            generation: self.shell_generation,
            preferences,
        });
        self.pump();
    }

    pub fn shell_saving(&self) -> bool {
        matches!(self.shell, ShellState::Pending)
    }

    pub fn layout_saving(&self) -> bool {
        matches!(self.layout, LayoutState::Pending)
    }
    pub fn queue_inventory(&mut self, request: CommitRequest) {
        if self.inventory_queued.is_some() || matches!(self.in_flight, Some(InFlight::Inventory(_)))
        {
            self.inventory_result = Some(CommitResult {
                generation: request.generation,
                result: Err("Сохранение списка уже выполняется.".into()),
            });
            return;
        }
        self.inventory_queued = Some(request);
        self.pump();
    }

    pub fn queue_review(&mut self, request: ReviewRequest) {
        // Only one pending UI review is kept; an older queued preview is
        // cancelled when its panel closes. No second SQLite connection.
        if let Some(previous) = self.review_queued.replace(request) {
            previous.cancelled.store(true, Ordering::Release);
        }
        self.pump();
    }

    pub fn queue_history(&mut self, request: HistoryRequest) {
        // One latest navigation request, independent from journal mutation or
        // the general settings snapshot. The foreground validates generation.
        self.history_queued = Some(request);
        self.pump();
    }

    pub fn cancel_history(&mut self) {
        self.history_queued = None;
        self.history_result = None;
    }

    pub fn queue_evidence(&mut self, job: EvidenceStorageJob) {
        // A selected scan admits exactly one prepare or commit stage. Do not
        // silently replace a waiting local persistence command.
        if self.evidence_queued.is_some() || matches!(self.in_flight, Some(InFlight::Evidence(_))) {
            self.evidence_result = Some(job.kind().failed(false));
            return;
        }
        self.evidence_queued = Some(Box::new(job));
        self.pump();
    }

    pub fn queue_packages(&mut self, job: PackageStorageJob) {
        if self.packages_queued.is_some() || matches!(self.in_flight, Some(InFlight::Packages(_))) {
            self.packages_result = Some(PackageStorageCompletion::failed(job.generation));
            return;
        }
        self.packages_queued = Some(Box::new(job));
        self.pump();
    }

    pub fn queue_portable(&mut self, job: PortableStorageJob) {
        if self.portable_queued.is_some() || matches!(self.in_flight, Some(InFlight::Portable(_))) {
            self.portable_result = Some(PortableStorageCompletion::failed(
                job.generation,
                WORKER_ERROR,
            ));
            return;
        }
        self.portable_queued = Some(Box::new(job));
        self.pump();
    }

    pub fn queue_quarantine(&mut self, job: QuarantineStorageJob) {
        if self.quarantine_queued.is_some()
            || matches!(self.in_flight, Some(InFlight::Quarantine(_)))
        {
            self.quarantine_result = Some(QuarantineStorageCompletion::failed(
                job.generation,
                WORKER_ERROR,
            ));
            return;
        }
        self.quarantine_queued = Some(Box::new(job));
        self.pump();
    }

    pub fn busy(&self) -> bool {
        self.in_flight.is_some()
    }

    pub fn saving(&self) -> bool {
        matches!(self.theme, ThemeState::Pending)
    }

    /// Called only from the foreground GPUI task, with try_recv (never blocking).
    pub fn poll(&mut self, selected: &mut ThemeMode) -> bool {
        if !self.busy() {
            return false;
        }
        let result = match self.worker.as_ref() {
            Some(worker) => worker.result.try_recv(),
            None => Err(TryRecvError::Disconnected),
        };
        match result {
            Ok(outcome) => {
                self.in_flight = None;
                self.apply(outcome, selected);
                self.pump();
                true
            }
            Err(TryRecvError::Empty) => false,
            Err(TryRecvError::Disconnected) => {
                self.fail_worker(true);
                true
            }
        }
    }

    fn apply(&mut self, result: Outcome, selected: &mut ThemeMode) {
        match result {
            Outcome::Snapshot(Ok(snapshot)) => {
                // Opening/refreshing never overwrites a choice made in this session.
                if self.theme_generation == 0 {
                    *selected = ui_theme(snapshot.theme);
                    self.theme = ThemeState::Saved;
                }
                if self.layout_generation == 0 {
                    self.loaded_layout = Some(snapshot.program_table_preferences);
                    self.layout = LayoutState::Saved;
                }
                if self.shell_generation == 0 {
                    self.loaded_shell = Some(snapshot.shell_preferences);
                    self.shell = ShellState::Saved;
                }
                self.snapshot = Some(snapshot);
                self.read = ReadState::Ready;
            }
            Outcome::Snapshot(Err(error)) => {
                if self.theme_generation == 0 {
                    self.theme = ThemeState::Error(error.clone());
                }
                if self.layout_generation == 0 {
                    self.layout = LayoutState::Error(error.clone());
                }
                if self.shell_generation == 0 {
                    self.shell = ShellState::Error(error.clone());
                }
                self.read = ReadState::Error(error);
            }
            Outcome::LayoutSaved { generation, result } => {
                if generation == self.layout_generation {
                    self.layout = match result {
                        Ok(()) => LayoutState::Saved,
                        Err(e) => LayoutState::Error(e),
                    }
                }
            }
            Outcome::ShellSaved { generation, result } => {
                if generation == self.shell_generation {
                    self.shell = match result {
                        Ok(()) => ShellState::Saved,
                        Err(error) => ShellState::Error(error),
                    };
                }
            }
            Outcome::Inventory(result) => self.inventory_result = Some(result),
            Outcome::Review(result) => self.review_result = Some(*result),
            Outcome::History(result) => self.history_result = Some(*result),
            Outcome::Evidence(result) => self.evidence_result = Some(*result),
            Outcome::Packages(result) => self.packages_result = Some(*result),
            Outcome::Portable(result) => self.portable_result = Some(*result),
            Outcome::Quarantine(result) => self.quarantine_result = Some(*result),
            Outcome::Saved { generation, result } => {
                if generation != self.theme_generation {
                    return;
                }
                self.theme = match result {
                    Ok(()) => {
                        if self.snapshot.is_none() {
                            self.refresh_queued = true;
                            self.read = ReadState::Loading;
                        }
                        ThemeState::Saved
                    }
                    Err(error) => ThemeState::Error(error),
                };
            }
        }
    }

    fn pump(&mut self) {
        if self.busy() {
            return;
        }
        let next = if let Some(request) = self.desired_theme.take() {
            request
        } else if let Some(request) = self.desired_layout.take() {
            request
        } else if let Some(request) = self.desired_shell.take() {
            request
        } else if let Some(request) = self.inventory_queued.take() {
            Request::Inventory(request)
        } else if let Some(request) = self.review_queued.take() {
            Request::Review(request)
        } else if let Some(request) = self.evidence_queued.take() {
            Request::Evidence(request)
        } else if let Some(request) = self.quarantine_queued.take() {
            Request::Quarantine(request)
        } else if let Some(request) = self.packages_queued.take() {
            Request::Packages(request)
        } else if let Some(request) = self.portable_queued.take() {
            Request::Portable(request)
        } else if let Some(request) = self.history_queued.take() {
            Request::History(request)
        } else if std::mem::take(&mut self.refresh_queued) {
            Request::Snapshot
        } else {
            return;
        };
        self.in_flight = Some(next.kind());
        if self.worker.is_none() {
            match Worker::start() {
                Ok(worker) => self.worker = Some(worker),
                Err(_) => {
                    self.fail_worker(false);
                    return;
                }
            }
        }
        if self
            .worker
            .as_ref()
            .is_none_or(|worker| worker.request.try_send(next).is_err())
        {
            self.fail_worker(false);
        }
    }

    fn fail_worker(&mut self, submitted: bool) {
        self.worker = None;
        let in_flight = self.in_flight.take();
        let pending_inventory = match in_flight {
            Some(InFlight::Inventory(generation)) => Some(generation),
            _ => self
                .inventory_queued
                .as_ref()
                .map(|request| request.generation),
        };
        self.inventory_queued = None;
        if let Some(generation) = pending_inventory {
            self.inventory_result = Some(CommitResult {
                generation,
                result: Err(WORKER_ERROR.to_owned()),
            });
        }
        let pending_review = self
            .review_queued
            .take()
            .map(|request| request.sequence)
            .or(match in_flight {
                Some(InFlight::Review(sequence)) => Some(sequence),
                _ => None,
            });
        if let Some(sequence) = pending_review {
            self.review_result = Some(ReviewCompletion {
                sequence,
                result: Err(WORKER_ERROR.to_owned()),
            });
        }
        let pending_history = self.history_queued.take().or(match in_flight {
            Some(InFlight::History(request)) => Some(request),
            _ => None,
        });
        if let Some(request) = pending_history {
            self.history_result = Some(HistoryCompletion {
                request,
                result: Err(WORKER_ERROR.to_owned()),
            });
        }
        let pending_evidence = self
            .evidence_queued
            .take()
            .map(|request| (request.kind(), false))
            .or(match in_flight {
                Some(InFlight::Evidence(kind)) => Some((kind, submitted)),
                _ => None,
            });
        if let Some((kind, submitted)) = pending_evidence {
            self.evidence_result = Some(kind.failed(submitted));
        }
        let pending_packages =
            self.packages_queued
                .take()
                .map(|job| job.generation)
                .or(match in_flight {
                    Some(InFlight::Packages(generation)) => Some(generation),
                    _ => None,
                });
        if let Some(generation) = pending_packages {
            self.packages_result = Some(PackageStorageCompletion::failed(generation));
        }
        let pending_portable =
            self.portable_queued
                .take()
                .map(|job| job.generation)
                .or(match in_flight {
                    Some(InFlight::Portable(generation)) => Some(generation),
                    _ => None,
                });
        if let Some(generation) = pending_portable {
            self.portable_result =
                Some(PortableStorageCompletion::failed(generation, WORKER_ERROR));
        }
        let pending_quarantine =
            self.quarantine_queued
                .take()
                .map(|job| job.generation)
                .or(match in_flight {
                    Some(InFlight::Quarantine(generation)) => Some(generation),
                    _ => None,
                });
        if let Some(generation) = pending_quarantine {
            self.quarantine_result = Some(QuarantineStorageCompletion::failed(
                generation,
                WORKER_ERROR,
            ));
        }
        self.refresh_queued = false;
        self.desired_theme = None;
        self.desired_layout = None;
        self.desired_shell = None;
        if self.shell_saving() || self.shell_generation == 0 {
            self.shell = ShellState::Error(WORKER_ERROR.to_owned());
        }
        if self.layout_saving() || self.layout_generation == 0 {
            self.layout = LayoutState::Error(WORKER_ERROR.to_owned());
        }
        self.read = ReadState::Error(WORKER_ERROR.to_owned());
        if self.saving() || self.theme_generation == 0 {
            self.theme = ThemeState::Error(WORKER_ERROR.to_owned());
        }
    }
}

fn domain_theme(mode: ThemeMode) -> ThemePreference {
    match mode {
        ThemeMode::System => ThemePreference::System,
        ThemeMode::Light => ThemePreference::Light,
        ThemeMode::Dark => ThemePreference::Dark,
    }
}

fn ui_theme(mode: ThemePreference) -> ThemeMode {
    match mode {
        ThemePreference::System => ThemeMode::System,
        ThemePreference::Light => ThemeMode::Light,
        ThemePreference::Dark => ThemeMode::Dark,
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;
    #[test]
    fn older_layout_ack_cannot_mark_newer_selection_saved() {
        let mut state = StorageState::new();
        let mut theme = ThemeMode::System;
        state.layout_generation = 2;
        state.layout = LayoutState::Pending;
        state.apply(
            Outcome::LayoutSaved {
                generation: 1,
                result: Ok(()),
            },
            &mut theme,
        );
        assert!(matches!(state.layout, LayoutState::Pending));
        state.apply(
            Outcome::LayoutSaved {
                generation: 2,
                result: Ok(()),
            },
            &mut theme,
        );
        assert!(matches!(state.layout, LayoutState::Saved));
        state.shell_generation = 2;
        state.shell = ShellState::Pending;
        state.apply(
            Outcome::ShellSaved {
                generation: 1,
                result: Ok(()),
            },
            &mut theme,
        );
        assert!(matches!(state.shell, ShellState::Pending));
        state.apply(
            Outcome::ShellSaved {
                generation: 2,
                result: Ok(()),
            },
            &mut theme,
        );
        assert!(matches!(state.shell, ShellState::Saved));
    }
}
