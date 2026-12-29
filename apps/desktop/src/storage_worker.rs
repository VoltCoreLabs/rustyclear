//! The UI sends only bounded, typed storage requests. The connection is created,
//! used and dropped by the dedicated worker thread; SQLite never runs on GPUI.
use std::{
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError},
    thread,
};

use rustyclear_domain::ThemePreference;
use rustyclear_storage::{StorageSnapshot, Store};
use rustyclear_ui::theme::ThemeMode;

const WORKER_ERROR: &str = "Поток локального хранилища недоступен.";

#[derive(Clone, Copy)]
enum Request {
    Snapshot,
    SaveTheme {
        generation: u64,
        mode: ThemePreference,
    },
}

enum Outcome {
    Snapshot(Result<StorageSnapshot, String>),
    Saved {
        generation: u64,
        result: Result<(), String>,
    },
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

pub(super) struct StorageState {
    pub snapshot: Option<StorageSnapshot>,
    pub read: ReadState,
    pub theme: ThemeState,
    pub polling: bool,
    worker: Option<Worker>,
    in_flight: Option<Request>,
    refresh_queued: bool,
    desired_theme: Option<Request>,
    theme_generation: u64,
}

impl StorageState {
    pub fn new() -> Self {
        Self {
            snapshot: None,
            read: ReadState::Loading,
            theme: ThemeState::Loading,
            polling: false,
            worker: None,
            in_flight: None,
            refresh_queued: false,
            desired_theme: None,
            theme_generation: 0,
        }
    }

    pub fn refresh(&mut self) {
        // A refresh requested during a snapshot is already represented by it.
        if matches!(self.in_flight, Some(Request::Snapshot)) {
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
                self.fail_worker();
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
                self.snapshot = Some(snapshot);
                self.read = ReadState::Ready;
            }
            Outcome::Snapshot(Err(error)) => {
                if self.theme_generation == 0 {
                    self.theme = ThemeState::Error(error.clone());
                }
                self.read = ReadState::Error(error);
            }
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
        } else if std::mem::take(&mut self.refresh_queued) {
            Request::Snapshot
        } else {
            return;
        };
        self.in_flight = Some(next);
        if self.worker.is_none() {
            match Worker::start() {
                Ok(worker) => self.worker = Some(worker),
                Err(_) => {
                    self.fail_worker();
                    return;
                }
            }
        }
        if self
            .worker
            .as_ref()
            .is_none_or(|worker| worker.request.try_send(next).is_err())
        {
            self.fail_worker();
        }
    }

    fn fail_worker(&mut self) {
        self.worker = None;
        self.in_flight = None;
        self.refresh_queued = false;
        self.desired_theme = None;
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
