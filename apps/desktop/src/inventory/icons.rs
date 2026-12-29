use super::query::IndexedApplication;
use rustyclear_domain::{Application, ApplicationId, WindowsText};
use rustyclear_ui::components::programs::{ProgramIcon, program_icon_from_bgra};
use rustyclear_windows::metadata::{IconCache, RegisteredIconEvidence, load_registered_icon};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    thread,
};
const LIMIT: usize = 128;
const BYTE_LIMIT: usize = 8 * 1024 * 1024;
const QUEUE: usize = 8;
struct Request {
    generation: u64,
    application: Application,
    raw: WindowsText,
}
struct Response {
    generation: u64,
    id: ApplicationId,
    icon: Option<Arc<RegisteredIconEvidence>>,
}
struct Worker {
    send: SyncSender<Request>,
    receive: Receiver<Response>,
    generation: Arc<AtomicU64>,
}
impl Worker {
    fn start(generation: u64) -> Option<Self> {
        let (send, incoming) = mpsc::sync_channel::<Request>(QUEUE);
        let (outgoing, receive) = mpsc::sync_channel(QUEUE);
        let generation = Arc::new(AtomicU64::new(generation));
        let worker_generation = generation.clone();
        thread::Builder::new()
            .name("rustyclear-icons".into())
            .spawn(move || {
                let mut cache = IconCache::default();
                while let Ok(r) = incoming.recv() {
                    let icon = if worker_generation.load(Ordering::Acquire) == r.generation {
                        load_registered_icon(&r.application, &r.raw, &mut cache)
                            .ok()
                            .flatten()
                    } else {
                        None
                    };
                    if outgoing
                        .send(Response {
                            generation: r.generation,
                            id: r.application.id,
                            icon,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .ok()?;
        Some(Self {
            send,
            receive,
            generation,
        })
    }
}
#[derive(Default)]
pub(crate) struct Icons {
    worker: Option<Worker>,
    failed: bool,
    generation: u64,
    pending: HashSet<ApplicationId>,
    in_flight: usize,
    cache: HashMap<ApplicationId, (ProgramIcon, usize)>,
    cache_bytes: usize,
    order: VecDeque<ApplicationId>,
    pub polling: bool,
}
impl Icons {
    pub fn reset(&mut self, g: u64) {
        if self.generation != g {
            self.generation = g;
            if let Some(worker) = &self.worker {
                worker.generation.store(g, Ordering::Release);
            }
            self.pending.clear();
            self.cache.clear();
            self.cache_bytes = 0;
            self.order.clear();
            self.failed = false;
        }
    }
    pub fn peek(&self, id: ApplicationId) -> ProgramIcon {
        self.cache
            .get(&id)
            .map(|(icon, _)| icon.clone())
            .unwrap_or(if self.pending.contains(&id) {
                ProgramIcon::Loading
            } else {
                ProgramIcon::Unavailable
            })
    }
    pub fn request(&mut self, row: &IndexedApplication, g: u64) -> ProgramIcon {
        self.reset(g);
        let id = row.application.id;
        if let Some(icon) = self.cache.get(&id).map(|(icon, _)| icon.clone()) {
            self.touch(id);
            return icon;
        }
        if self.pending.contains(&id) {
            return ProgramIcon::Loading;
        }
        let Some(raw) = &row.details.display_icon_raw else {
            return ProgramIcon::Unavailable;
        };
        if self.failed || self.in_flight >= QUEUE {
            return ProgramIcon::Unavailable;
        }
        if self.worker.is_none() {
            self.worker = Worker::start(g);
            if self.worker.is_none() {
                self.failed = true;
                return ProgramIcon::Unavailable;
            }
        }
        let req = Request {
            generation: g,
            application: row.application.clone(),
            raw: raw.clone(),
        };
        if self
            .worker
            .as_ref()
            .is_some_and(|w| w.send.try_send(req).is_ok())
        {
            self.pending.insert(id);
            self.in_flight += 1;
            ProgramIcon::Loading
        } else {
            ProgramIcon::Unavailable
        }
    }
    pub fn busy(&self) -> bool {
        self.in_flight != 0
    }
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        for _ in 0..4 {
            let Some(w) = &self.worker else { break };
            match w.receive.try_recv() {
                Ok(r) => {
                    changed = true;
                    self.in_flight = self.in_flight.saturating_sub(1);
                    if r.generation != self.generation {
                        continue;
                    }
                    self.pending.remove(&r.id);
                    let (icon, bytes) = r
                        .icon
                        .and_then(|i| {
                            program_icon_from_bgra(i.width, i.height, &i.bgra)
                                .map(|image| (ProgramIcon::Ready(image), i.bgra.len()))
                        })
                        .unwrap_or((ProgramIcon::Unavailable, 0));
                    if let Some((_, previous_bytes)) = self.cache.insert(r.id, (icon, bytes)) {
                        self.cache_bytes -= previous_bytes;
                    }
                    self.cache_bytes += bytes;
                    self.touch(r.id);
                    while self.order.len() > LIMIT || self.cache_bytes > BYTE_LIMIT {
                        let Some(id) = self.order.pop_front() else {
                            break;
                        };
                        if let Some((_, bytes)) = self.cache.remove(&id) {
                            self.cache_bytes -= bytes;
                        }
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.worker = None;
                    self.failed = true;
                    self.pending.clear();
                    self.in_flight = 0;
                    changed = true;
                    break;
                }
            }
        }
        changed
    }
    fn touch(&mut self, id: ApplicationId) {
        self.order.retain(|i| *i != id);
        self.order.push_back(id);
    }
}
