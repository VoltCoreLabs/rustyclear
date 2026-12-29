//! Owner-bound package inventory. No native enumeration on startup or route entry.
use gpui::{ScrollHandle, UniformListScrollHandle};
use rustyclear_domain::{
    PackageCatalogEntry, PackageCatalogSnapshot, PackageScanResult, PackageScanStatus,
    PackageScanSummary, PackageSignatureKind, Protection, RegisteredPackageId, WindowsText,
};
use rustyclear_storage::{StorageError, Store};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackageFilter {
    All,
    Protected,
    Unknown,
    Framework,
    Resource,
    System,
}
impl PackageFilter {
    pub const ALL: [Self; 6] = [
        Self::All,
        Self::Protected,
        Self::Unknown,
        Self::Framework,
        Self::Resource,
        Self::System,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::Protected => "Защищённые",
            Self::Unknown => "Защита неизвестна",
            Self::Framework => "Framework",
            Self::Resource => "Resource",
            Self::System => "System",
        }
    }
    fn matches(self, entry: &PackageCatalogEntry) -> bool {
        match self {
            Self::All => true,
            Self::Protected => entry.metadata.protection() == Protection::Protected,
            Self::Unknown => entry.metadata.protection() != Protection::Protected,
            Self::Framework => entry.metadata.framework == Some(true),
            Self::Resource => entry.metadata.resource == Some(true),
            Self::System => entry.metadata.signature == PackageSignatureKind::System,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackagePage {
    List,
    Consent,
    Detail(RegisteredPackageId),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Load,
    Scan,
    Save,
}
struct Pending {
    generation: u64,
    stage: Stage,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct PackageState {
    pub active: bool,
    generation: u64,
    pub page: PackagePage,
    pub snapshot: Option<PackageCatalogSnapshot>,
    pub loaded: bool,
    pub current_session: bool,
    pub last_attempt: Option<PackageScanSummary>,
    pub selected: Option<RegisteredPackageId>,
    pub filter: PackageFilter,
    pub query: String,
    pub visible: Vec<usize>,
    pub error: Option<&'static str>,
    pub notice: Option<&'static str>,
    pub scroll: UniformListScrollHandle,
    pub horizontal: ScrollHandle,
    paths: HashMap<RegisteredPackageId, WindowsText>,
    pending: Option<Pending>,
}
impl Default for PackageState {
    fn default() -> Self {
        Self {
            active: false,
            generation: 0,
            page: PackagePage::List,
            snapshot: None,
            loaded: false,
            current_session: false,
            last_attempt: None,
            selected: None,
            filter: PackageFilter::All,
            query: String::new(),
            visible: Vec::new(),
            error: None,
            notice: None,
            scroll: UniformListScrollHandle::default(),
            horizontal: ScrollHandle::new(),
            paths: HashMap::new(),
            pending: None,
        }
    }
}
enum StorageKind {
    Load,
    Save(Box<PackageScanResult>, Option<u32>, Instant),
}
enum StorageData {
    Loaded(Option<PackageCatalogSnapshot>),
    Saved {
        snapshot: PackageCatalogSnapshot,
        paths: HashMap<RegisteredPackageId, WindowsText>,
    },
}
#[derive(Clone, Copy)]
enum StoreFailure {
    Owner,
    Stale,
    Cancelled,
    Unavailable,
}
pub(crate) struct PackageStorageJob {
    pub generation: u64,
    kind: StorageKind,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct PackageStorageCompletion {
    pub generation: u64,
    result: Result<StorageData, StoreFailure>,
}
impl PackageStorageCompletion {
    pub fn failed(generation: u64) -> Self {
        Self {
            generation,
            result: Err(StoreFailure::Unavailable),
        }
    }
}
fn failure(value: StorageError) -> StoreFailure {
    match value {
        StorageError::PackageOwnerUnavailable => StoreFailure::Owner,
        StorageError::PackageStale => StoreFailure::Stale,
        StorageError::PackageCancelled => StoreFailure::Cancelled,
        _ => StoreFailure::Unavailable,
    }
}
impl PackageStorageJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> PackageStorageCompletion {
        let result = opened
            .map_err(|_| StoreFailure::Unavailable)
            .and_then(|db| {
                if self.cancel.load(Ordering::Acquire) {
                    return Err(StoreFailure::Cancelled);
                }
                match self.kind {
                    StorageKind::Load => db
                        .load_package_catalogue()
                        .map(StorageData::Loaded)
                        .map_err(failure),
                    StorageKind::Save(result, revision, deadline) => {
                        let snapshot = db
                            .commit_package_scan(&result, revision, deadline, &self.cancel)
                            .map_err(failure)?;
                        if snapshot.summary != result.summary {
                            return Err(StoreFailure::Stale);
                        }
                        let mut paths = HashMap::new();
                        let observed: HashMap<_, _> = result
                            .observations
                            .into_iter()
                            .map(|o| (o.metadata.identity.logical_full_name(), o))
                            .collect();
                        if snapshot.rows.len() != observed.len() {
                            return Err(StoreFailure::Stale);
                        }
                        for entry in &snapshot.rows {
                            let observation = observed
                                .get(&entry.metadata.identity.logical_full_name())
                                .ok_or(StoreFailure::Stale)?;
                            if observation.metadata != entry.metadata {
                                return Err(StoreFailure::Stale);
                            }
                            if let Some(path) = &observation.install_location {
                                paths.insert(entry.id, path.clone());
                            }
                        }
                        Ok(StorageData::Saved { snapshot, paths })
                    }
                }
            });
        PackageStorageCompletion {
            generation: self.generation,
            result,
        }
    }
}
pub(crate) struct PackageNativeJob {
    pub generation: u64,
    cancel: Arc<AtomicBool>,
    revision: Option<u32>,
}
pub(crate) struct PackageNativeCompletion {
    pub generation: u64,
    result: Result<PackageScanResult, ()>,
    deadline: Instant,
    revision: Option<u32>,
}
impl PackageNativeJob {
    pub fn run(self) -> PackageNativeCompletion {
        let native = rustyclear_windows::appx::discover_current_packages(&self.cancel);
        let deadline = Instant::now() + Duration::from_secs(300);
        let result = rustyclear_engine::packages::normalize_package_scan(native).map_err(|_| ());
        PackageNativeCompletion {
            generation: self.generation,
            result,
            deadline,
            revision: self.revision,
        }
    }
}
impl PackageState {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn writing(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.stage == Stage::Save)
    }
    pub fn cancel_requested(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.cancel.load(Ordering::Acquire))
    }
    pub fn pending_label(&self) -> Option<&'static str> {
        if self.cancel_requested() {
            return Some("Отмена запрошена; ожидаем завершения текущего вызова.");
        }
        Some(match self.pending.as_ref()?.stage {
            Stage::Load => "Читаем сохранённые метаданные; Windows не перечисляет пакеты.",
            Stage::Scan => {
                "Читаем регистрации пакетов текущего пользователя. Остановка кооперативная."
            }
            Stage::Save => {
                "Сохраняем ограниченный снимок локально. Переданное сохранение может завершиться после отмены."
            }
        })
    }
    fn current(&self, generation: u64) -> bool {
        self.active && self.generation == generation && !self.busy()
    }
    fn issue(&mut self, stage: Stage) -> (u64, Arc<AtomicBool>) {
        self.generation = self.generation.wrapping_add(1);
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            generation: self.generation,
            stage,
            cancel: cancel.clone(),
        });
        (self.generation, cancel)
    }
    fn finish(&mut self, generation: u64, stage: Stage) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|p| p.generation != generation || p.stage != stage)
        {
            return false;
        }
        let pending = self.pending.take().expect("checked request");
        self.active && self.generation == generation && !pending.cancel.load(Ordering::Acquire)
    }
    fn invalidate_view(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.page = PackagePage::List;
        self.selected = None;
        self.current_session = false;
        self.paths.clear();
    }
    pub fn leave(&mut self) {
        if let Some(p) = &self.pending {
            p.cancel.store(true, Ordering::Release)
        }
        self.active = false;
        self.invalidate_view();
        self.loaded = false;
        self.snapshot = None;
        self.last_attempt = None;
        self.visible.clear();
        self.query.clear();
        self.filter = PackageFilter::All;
        self.error = None;
        self.notice = None;
    }
    pub fn enter(&mut self) -> Option<PackageStorageJob> {
        self.active = true;
        self.load(self.generation)
    }
    pub fn load(&mut self, generation: u64) -> Option<PackageStorageJob> {
        if !self.current(generation) {
            return None;
        }
        self.invalidate_view();
        self.loaded = false;
        self.error = None;
        self.notice = None;
        let (generation, cancel) = self.issue(Stage::Load);
        Some(PackageStorageJob {
            generation,
            kind: StorageKind::Load,
            cancel,
        })
    }
    pub fn consent(&mut self, generation: u64) -> bool {
        if !self.current(generation) || !self.loaded || self.page != PackagePage::List {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        self.page = PackagePage::Consent;
        self.error = None;
        self.notice = None;
        true
    }
    pub fn start(&mut self, generation: u64) -> Option<PackageNativeJob> {
        if !self.current(generation) || !self.loaded || self.page != PackagePage::Consent {
            return None;
        }
        self.invalidate_view();
        self.last_attempt = None;
        let revision = self.snapshot.as_ref().map(|s| s.revision);
        let (generation, cancel) = self.issue(Stage::Scan);
        Some(PackageNativeJob {
            generation,
            cancel,
            revision,
        })
    }
    pub fn cancel(&mut self, generation: u64) {
        if !self.active || self.generation != generation || !self.busy() || self.cancel_requested()
        {
            return;
        }
        let writing = self.writing();
        if let Some(p) = &self.pending {
            p.cancel.store(true, Ordering::Release)
        }
        self.invalidate_view();
        self.error = None;
        self.notice = Some(if writing {
            "Сохранение могло завершиться. Перечитайте локальный снимок перед новым сканированием."
        } else {
            "Запрос отменён; предыдущий снимок, если есть, остаётся историческим."
        });
        if writing {
            self.loaded = false
        }
    }
    pub fn accept_native(
        &mut self,
        completion: PackageNativeCompletion,
    ) -> Option<PackageStorageJob> {
        if !self.finish(completion.generation, Stage::Scan) {
            return None;
        }
        let Ok(result) = completion.result else {
            self.error = Some("Получены несогласованные сведения; снимок не сохранён.");
            return None;
        };
        let same_owner = self
            .snapshot
            .as_ref()
            .is_none_or(|s| s.summary.owner == result.summary.owner);
        if !same_owner || result.summary.status == PackageScanStatus::OwnerChanged {
            self.snapshot = None;
            self.loaded = false;
            self.visible.clear();
            self.error = Some("Текущая учётная запись не подтверждена; прежний снимок скрыт.");
            return None;
        }
        let status = result.summary.status;
        self.last_attempt = Some(result.summary.clone());
        if !status.usable() {
            return None;
        }
        if self.snapshot.as_ref().map(|s| s.revision) != completion.revision {
            self.loaded = false;
            self.error = Some("Базовый снимок изменился; перечитайте локальный каталог.");
            return None;
        }
        let (generation, cancel) = self.issue(Stage::Save);
        Some(PackageStorageJob {
            generation,
            kind: StorageKind::Save(Box::new(result), completion.revision, completion.deadline),
            cancel,
        })
    }
    pub fn accept_storage(&mut self, completion: PackageStorageCompletion) {
        let Some(stage) = self.pending.as_ref().map(|p| p.stage) else {
            return;
        };
        if stage == Stage::Scan || !self.finish(completion.generation, stage) {
            return;
        }
        match completion.result {
            Ok(StorageData::Loaded(snapshot)) => {
                self.snapshot = snapshot;
                self.loaded = true;
                self.last_attempt = None;
                self.notice = None;
                self.current_session = false;
                self.paths.clear();
                self.rebuild();
            }
            Ok(StorageData::Saved { snapshot, paths }) => {
                self.snapshot = Some(snapshot);
                self.paths = paths;
                self.loaded = true;
                self.current_session = true;
                self.notice = Some(
                    "Снимок подтверждён локальной базой; это регистрация пакетов на момент наблюдения.",
                );
                self.rebuild();
            }
            Err(error) => {
                self.current_session = false;
                self.paths.clear();
                self.loaded = false;
                self.error = Some(match error {
                    StoreFailure::Owner => {
                        self.snapshot = None;
                        self.visible.clear();
                        "Учётная запись не подтверждена; сохранённые сведения скрыты."
                    }
                    StoreFailure::Stale => {
                        "Снимок устарел или изменился. Перечитайте локальный каталог."
                    }
                    StoreFailure::Cancelled => {
                        "Сохранение отменено; перечитайте локальный каталог."
                    }
                    StoreFailure::Unavailable => {
                        "Локальный снимок не подтверждён. Перечитайте каталог."
                    }
                });
            }
        }
    }
    fn rebuild(&mut self) {
        let query = self.query.to_lowercase();
        self.visible = self.snapshot.as_ref().map_or_else(Vec::new, |snapshot| {
            snapshot
                .rows
                .iter()
                .enumerate()
                .filter_map(|(index, entry)| {
                    let m = &entry.metadata;
                    (self.filter.matches(entry)
                        && (query.is_empty()
                            || [
                                m.identity.name.as_str(),
                                m.identity.full_name.as_str(),
                                m.identity.family_name.as_str(),
                                m.publisher.as_deref().unwrap_or(""),
                            ]
                            .iter()
                            .any(|v| v.to_lowercase().contains(&query))))
                    .then_some(index)
                })
                .collect()
        });
        if !self
            .visible
            .iter()
            .filter_map(|&i| self.snapshot.as_ref()?.rows.get(i))
            .any(|e| Some(e.id) == self.selected)
        {
            self.selected = None;
        }
        self.scroll = UniformListScrollHandle::default();
    }
    pub fn set_query(&mut self, query: String) {
        if self.active && self.page == PackagePage::List && !self.busy() {
            self.query = query;
            self.generation = self.generation.wrapping_add(1);
            self.rebuild()
        }
    }
    pub fn set_filter(&mut self, generation: u64, filter: PackageFilter) {
        if self.current(generation) && self.page == PackagePage::List {
            self.filter = filter;
            self.generation = self.generation.wrapping_add(1);
            self.rebuild()
        }
    }
    pub fn row(&self, index: usize) -> Option<&PackageCatalogEntry> {
        self.snapshot.as_ref()?.rows.get(*self.visible.get(index)?)
    }
    pub fn inspect(&mut self, generation: u64, id: RegisteredPackageId) -> bool {
        if !self.current(generation)
            || self.page != PackagePage::List
            || !self
                .visible
                .iter()
                .filter_map(|&i| self.snapshot.as_ref()?.rows.get(i))
                .any(|e| e.id == id)
        {
            return false;
        }
        self.selected = Some(id);
        self.page = PackagePage::Detail(id);
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn detail(&self, id: RegisteredPackageId) -> Option<&PackageCatalogEntry> {
        self.snapshot.as_ref()?.rows.iter().find(|r| r.id == id)
    }
    pub fn path(&self, id: RegisteredPackageId) -> Option<&WindowsText> {
        if self.current_session {
            self.paths.get(&id)
        } else {
            None
        }
    }
    pub fn step(&mut self, down: bool) -> Option<usize> {
        if !self.current(self.generation)
            || self.page != PackagePage::List
            || self.visible.is_empty()
        {
            return None;
        }
        let index = self.selected.and_then(|id| {
            (0..self.visible.len()).position(|i| self.row(i).is_some_and(|r| r.id == id))
        });
        let index = match index {
            Some(i) if down => (i + 1).min(self.visible.len() - 1),
            Some(i) => i.saturating_sub(1),
            None if down => 0,
            None => self.visible.len() - 1,
        };
        self.selected = Some(self.row(index)?.id);
        Some(index)
    }
    pub fn back(&mut self, generation: u64) -> bool {
        if !self.current(generation) || self.page == PackagePage::List {
            return false;
        }
        self.page = PackagePage::List;
        self.generation = self.generation.wrapping_add(1);
        true
    }
}
impl Drop for PackageState {
    fn drop(&mut self) {
        self.leave()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_departed_package_request_never_applies_or_starts_scan() {
        let mut state = PackageState::default();
        let load = state.enter().unwrap();
        assert!(state.start(load.generation).is_none());
        state.leave();
        assert!(load.cancel.load(Ordering::Acquire));
        state.accept_storage(PackageStorageCompletion::failed(load.generation));
        assert!(state.snapshot.is_none() && !state.loaded && !state.busy());
        assert!(state.start(state.generation()).is_none());
        let load = state.enter().unwrap();
        state.accept_storage(PackageStorageCompletion {
            generation: load.generation,
            result: Ok(StorageData::Loaded(None)),
        });
        assert!(state.start(state.generation()).is_none());
        let before_consent = state.generation();
        assert!(state.consent(before_consent));
        assert!(state.start(before_consent).is_none());
        let native = state.start(state.generation()).unwrap();
        state.cancel(native.generation);
        assert!(native.cancel.load(Ordering::Acquire));
        assert!(
            state
                .accept_native(PackageNativeCompletion {
                    generation: native.generation,
                    result: Err(()),
                    deadline: Instant::now(),
                    revision: None
                })
                .is_none()
        );
        assert!(!state.busy() && state.snapshot.is_none() && state.error.is_none());
    }
}
