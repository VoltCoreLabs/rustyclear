//! Owner-bound package inventory. No native enumeration on startup or route entry.
mod dependencies;
mod family_data;
mod removal;
use dependencies::{DependencyFailure, DependencyRequest, DependencyResponse, DependencyView};
use family_data::{FamilyDataFailure, FamilyDataRequest, FamilyDataResponse, FamilyDataView};
use gpui::{ScrollHandle, UniformListScrollHandle};
use removal::{RemovalFailure, RemovalRequest, RemovalResponse, RemovalView};
use rustyclear_domain::{
    PackageCatalogEntry, PackageCatalogSnapshot, PackageDependencyStatus, PackageDependencyTarget,
    PackageScanResult, PackageScanStatus, PackageScanSummary, PackageSignatureKind, Protection,
    RegisteredPackageId, WindowsText,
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
    DependencyLoad,
    DependencyInspect,
    FamilyDataLoad,
    FamilyDataInspect,
    RemovalInspect,
}
struct Pending {
    generation: u64,
    stage: Stage,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct PackageState {
    pub active: bool,
    pub dependencies: DependencyView,
    pub family_data: FamilyDataView,
    pub removal: RemovalView,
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
            dependencies: DependencyView::default(),
            family_data: FamilyDataView::default(),
            removal: RemovalView::default(),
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
    Dependency(DependencyRequest),
    FamilyData(FamilyDataRequest),
    Removal(Box<RemovalRequest>),
}
enum StorageData {
    Loaded(Option<PackageCatalogSnapshot>),
    Dependency(Box<DependencyResponse>),
    FamilyData(Box<FamilyDataResponse>),
    Removal(Box<RemovalResponse>),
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
                    StorageKind::Dependency(request) => Ok(StorageData::Dependency(Box::new(
                        request.run(db, &self.cancel),
                    ))),
                    StorageKind::FamilyData(request) => Ok(StorageData::FamilyData(Box::new(
                        request.run(db, &self.cancel),
                    ))),
                    StorageKind::Removal(request) => Ok(StorageData::Removal(Box::new(
                        request.run(db, &self.cancel),
                    ))),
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
        self.pending.as_ref().is_some_and(|p| {
            matches!(
                p.stage,
                Stage::Save | Stage::DependencyInspect | Stage::FamilyDataInspect
            )
        })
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
            Stage::RemovalInspect => {
                "Проверяем точную регистрацию и ограниченные выборки семейства и графа Windows. Остановка кооперативная; другие локальные запросы могут ждать."
            }
            Stage::FamilyDataLoad => {
                "Читаем сохранённый отчёт семейства; каталоги и файлы не открываются."
            }
            Stage::FamilyDataInspect => {
                "Наблюдаем только выбранные категории семейства. Вызов кооперативный; другие локальные запросы могут ждать."
            }
            Stage::DependencyLoad => {
                "Читаем сохранённый отчёт по выбранной регистрации, без обращения к графу Windows."
            }
            Stage::DependencyInspect => {
                "Проверяем две выборки прямых зависимостей. Вызов Windows кооперативный; другие запросы локального хранилища могут ждать."
            }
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
        self.dependencies.clear();
        self.family_data.clear();
        self.removal.clear();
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
        let removal = self
            .pending
            .as_ref()
            .is_some_and(|p| p.stage == Stage::RemovalInspect);
        let dependency = self
            .pending
            .as_ref()
            .is_some_and(|p| matches!(p.stage, Stage::DependencyLoad | Stage::DependencyInspect));
        let family = self
            .pending
            .as_ref()
            .is_some_and(|p| matches!(p.stage, Stage::FamilyDataLoad | Stage::FamilyDataInspect));
        if let Some(p) = &self.pending {
            p.cancel.store(true, Ordering::Release)
        }
        if removal {
            self.generation = self.generation.wrapping_add(1);
            self.removal.cancel();
            return;
        }
        if family {
            self.generation = self.generation.wrapping_add(1);
            self.family_data.cancel(writing);
            return;
        }
        if dependency {
            self.generation = self.generation.wrapping_add(1);
            self.dependencies.consent = false;
            self.dependencies.loaded = false;
            self.dependencies.current_session = false;
            self.dependencies.notice = Some(if writing {
                "Отмена запрошена; переданное сохранение могло завершиться. Перечитайте локальный отчёт перед новой проверкой."
            } else {
                "Чтение отчёта отменено; новый результат не принят."
            });
            return;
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
        if stage == Stage::RemovalInspect {
            match completion.result {
                Ok(StorageData::Removal(response)) => self.accept_removal(*response),
                Err(error) => self.removal_failure(match error {
                    StoreFailure::Owner => RemovalFailure::Owner,
                    StoreFailure::Stale => RemovalFailure::Stale,
                    StoreFailure::Cancelled => RemovalFailure::Cancelled,
                    StoreFailure::Unavailable => RemovalFailure::Unavailable,
                }),
                _ => self.removal_failure(RemovalFailure::Stale),
            }
            return;
        }
        if matches!(stage, Stage::FamilyDataLoad | Stage::FamilyDataInspect) {
            match completion.result {
                Ok(StorageData::FamilyData(response))
                    if matches!(
                        (stage, response.as_ref()),
                        (Stage::FamilyDataLoad, FamilyDataResponse::Loaded { .. })
                            | (
                                Stage::FamilyDataInspect,
                                FamilyDataResponse::Inspected { .. }
                            )
                    ) =>
                {
                    self.accept_family_data(*response)
                }
                Err(error) => self.family_data_failure(match error {
                    StoreFailure::Owner => FamilyDataFailure::Owner,
                    StoreFailure::Stale => FamilyDataFailure::Stale,
                    StoreFailure::Cancelled => FamilyDataFailure::Cancelled,
                    StoreFailure::Unavailable => FamilyDataFailure::Unavailable,
                }),
                _ => self.family_data_failure(FamilyDataFailure::Stale),
            }
            return;
        }
        if matches!(stage, Stage::DependencyLoad | Stage::DependencyInspect) {
            match completion.result {
                Ok(StorageData::Dependency(response))
                    if matches!(
                        (stage, response.as_ref()),
                        (Stage::DependencyLoad, DependencyResponse::Loaded { .. })
                            | (
                                Stage::DependencyInspect,
                                DependencyResponse::Inspected { .. }
                            )
                    ) =>
                {
                    self.accept_dependency(*response)
                }
                Err(error) => self.dependency_failure(match error {
                    StoreFailure::Owner => DependencyFailure::Owner,
                    StoreFailure::Stale => DependencyFailure::Stale,
                    StoreFailure::Cancelled => DependencyFailure::Cancelled,
                    StoreFailure::Unavailable => DependencyFailure::Unavailable,
                }),
                _ => self.dependency_failure(DependencyFailure::Unavailable),
            }
            return;
        }
        match completion.result {
            Ok(
                StorageData::Dependency(_) | StorageData::FamilyData(_) | StorageData::Removal(_),
            ) => {
                self.error = Some("Получен несогласованный ответ хранилища.");
            }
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
        self.dependencies.clear();
        self.family_data.clear();
        self.removal.clear();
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
        if self.removal.open() {
            self.removal.clear();
        } else if self.family_data.open {
            if self.family_data.consent {
                self.family_data.consent = false;
                self.family_data.scope = rustyclear_domain::PackageDataScope::default();
            } else {
                self.family_data.clear();
            }
        } else if self.dependencies.consent {
            self.dependencies.consent = false;
        } else {
            self.dependencies.clear();
            self.page = PackagePage::List;
        }
        self.generation = self.generation.wrapping_add(1);
        true
    }

    pub fn dependency_target(&self) -> Option<PackageDependencyTarget> {
        let PackagePage::Detail(selected_id) = self.page else {
            return None;
        };
        let snapshot = self.snapshot.as_ref()?;
        let target = PackageDependencyTarget {
            scan_id: snapshot.summary.id,
            catalogue_revision: snapshot.revision,
            selected_id,
        };
        target.entry(snapshot).ok()?;
        Some(target)
    }
    pub fn dependency_load(
        &mut self,
        generation: u64,
        target: PackageDependencyTarget,
    ) -> Option<PackageStorageJob> {
        if !self.current(generation)
            || self.family_data.open
            || self.removal.open()
            || self.dependency_target() != Some(target)
        {
            return None;
        }
        self.dependencies.loaded = false;
        self.dependencies.consent = false;
        self.dependencies.current_session = false;
        self.dependencies.error = None;
        self.dependencies.notice = None;
        let (generation, cancel) = self.issue(Stage::DependencyLoad);
        Some(PackageStorageJob {
            generation,
            kind: StorageKind::Dependency(DependencyRequest::Load(target)),
            cancel,
        })
    }
    pub fn dependency_review(&mut self, generation: u64, target: PackageDependencyTarget) -> bool {
        if !self.current(generation)
            || self.family_data.open
            || self.removal.open()
            || self.dependency_target() != Some(target)
            || !self.dependencies.loaded
            || self.dependencies.consent
            || self.dependencies.invalidated
        {
            return false;
        }
        self.dependencies.consent = true;
        self.dependencies.error = None;
        self.dependencies.notice = None;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn dependency_start(
        &mut self,
        generation: u64,
        target: PackageDependencyTarget,
    ) -> Option<PackageStorageJob> {
        if !self.current(generation)
            || self.family_data.open
            || self.removal.open()
            || self.dependency_target() != Some(target)
            || !self.dependencies.loaded
            || !self.dependencies.consent
            || self.dependencies.invalidated
        {
            return None;
        }
        let expected_revision = self
            .dependencies
            .report
            .as_ref()
            .map(|report| report.revision);
        self.dependencies.consent = false;
        self.dependencies.current_session = false;
        self.dependencies.attempt = None;
        let (generation, cancel) = self.issue(Stage::DependencyInspect);
        Some(PackageStorageJob {
            generation,
            kind: StorageKind::Dependency(DependencyRequest::Inspect {
                target,
                expected_revision,
            }),
            cancel,
        })
    }
    fn dependency_failure(&mut self, failure: DependencyFailure) {
        if failure == DependencyFailure::Owner {
            self.invalidate_view();
            self.snapshot = None;
            self.loaded = false;
            self.visible.clear();
            self.last_attempt = None;
            self.error = Some("Текущая учётная запись не подтверждена; прежний снимок скрыт.");
        } else {
            self.dependencies.failed(failure)
        }
    }
    fn accept_dependency(&mut self, response: DependencyResponse) {
        let target = response.target();
        if self.dependency_target() != Some(target) {
            self.dependency_failure(DependencyFailure::Stale);
            return;
        }
        match response {
            DependencyResponse::Loaded { result, .. } => match result {
                Ok(report) => {
                    if report.as_ref().is_some_and(|report| {
                        report.target != target || {
                            self.snapshot.as_ref().is_none_or(|snapshot| {
                                report.validate_for_snapshot(snapshot).is_err()
                            })
                        }
                    }) {
                        self.dependency_failure(DependencyFailure::Stale);
                        return;
                    }
                    self.dependencies.report = report;
                    self.dependencies.loaded = true;
                    self.dependencies.current_session = false;
                }
                Err(failure) => self.dependency_failure(failure),
            },
            DependencyResponse::Inspected {
                attempt, result, ..
            } => {
                self.dependencies.attempt = attempt;
                match result {
                    Ok(Some(report)) => {
                        if attempt.is_none_or(|attempt| {
                            attempt.status != PackageDependencyStatus::Complete
                                || attempt.started_at != Some(report.started_at)
                                || attempt.finished_at != Some(report.finished_at)
                                || attempt.first_examined != report.first_examined
                                || attempt.second_examined != report.second_examined
                                || attempt.first_duplicates != report.first_duplicates
                                || attempt.second_duplicates != report.second_duplicates
                        }) {
                            self.dependencies.attempt = None;
                            self.dependency_failure(DependencyFailure::Stale);
                            return;
                        }
                        let previous = self.dependencies.report.as_ref().map_or(0, |r| r.revision);
                        if report.target != target
                            || previous.checked_add(1) != Some(report.revision)
                            || self.snapshot.as_ref().is_none_or(|snapshot| {
                                report.validate_for_snapshot(snapshot).is_err()
                            })
                        {
                            self.dependency_failure(DependencyFailure::Stale);
                            return;
                        }
                        self.dependencies.report = Some(report);
                        self.dependencies.loaded = true;
                        self.dependencies.current_session = true;
                        self.dependencies.notice = Some(
                            "Согласованные выборки сохранены. Известные связи относятся к прежнему снимку регистраций.",
                        );
                    }
                    Ok(None) => {
                        if attempt.is_none_or(|attempt| {
                            attempt.status == PackageDependencyStatus::Complete
                        }) {
                            self.dependencies.attempt = None;
                            self.dependency_failure(DependencyFailure::Stale);
                            return;
                        }
                        self.dependencies.notice = Some(
                            "Новый отчёт не сохранён; предыдущий, если есть, остаётся историческим.",
                        );
                        if attempt.is_some_and(|attempt| {
                            matches!(
                                attempt.status,
                                PackageDependencyStatus::Changed
                                    | PackageDependencyStatus::NotRegistered
                            )
                        }) {
                            self.dependencies.invalidated = true;
                            self.current_session = false;
                            self.paths.clear();
                            self.dependencies.notice = Some(
                                "Выбранная регистрация или её граф изменились; обновите регистрации Windows. Старый отчёт не доказывает текущее состояние.",
                            );
                        }
                    }
                    Err(failure) => self.dependency_failure(failure),
                }
            }
        }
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

    #[test]
    fn dependency_consent_binds_selected_snapshot_and_late_cancel_is_not_a_report() {
        use rustyclear_domain::{
            PackageArchitecture, PackageDependencyReport, PackageIdentity, PackageLocationStatus,
            PackageMetadata, PackageScanId, PackageVersion, TimestampMs, UserSid,
        };
        let id = RegisteredPackageId::new();
        let scan_id = PackageScanId::new();
        let time = TimestampMs::new(1).unwrap();
        let metadata = PackageMetadata {
            identity: PackageIdentity {
                name: "Fixture.Package".into(),
                full_name: "Fixture.Package_1.0.0.0_x64__0123456789abc".into(),
                family_name: "Fixture.Package_0123456789abc".into(),
            },
            version: Some(PackageVersion {
                major: 1,
                minor: 0,
                build: 0,
                revision: 0,
            }),
            architecture: PackageArchitecture::X64,
            publisher: None,
            framework: Some(false),
            resource: Some(false),
            bundle: Some(false),
            optional: Some(false),
            development: Some(false),
            signature: PackageSignatureKind::Developer,
            status_ok: Some(true),
            location: PackageLocationStatus::NotRequested,
        };
        let snapshot = PackageCatalogSnapshot {
            revision: 1,
            summary: PackageScanSummary {
                id: scan_id,
                owner: Some(UserSid::new("S-1-5-21-1-2-3-1001".into()).unwrap()),
                started_at: Some(time),
                finished_at: Some(time),
                status: PackageScanStatus::Partial,
                examined: 1,
                emitted: 1,
                duplicates: 0,
                conflicting_observations: 0,
                skipped: 0,
                issues: 0,
                unknown_fields: metadata.unknown_fields(),
            },
            rows: vec![PackageCatalogEntry { id, metadata }],
        };
        let mut state = PackageState::default();
        let load = state.enter().unwrap();
        state.accept_storage(PackageStorageCompletion {
            generation: load.generation,
            result: Ok(StorageData::Loaded(Some(snapshot))),
        });
        assert!(state.inspect(state.generation(), id));
        let target = state.dependency_target().unwrap();
        assert_eq!(target.scan_id, scan_id);
        let prior = state.dependency_load(state.generation(), target).unwrap();
        state.accept_storage(PackageStorageCompletion {
            generation: prior.generation,
            result: Ok(StorageData::Dependency(Box::new(
                DependencyResponse::Loaded {
                    target,
                    result: Ok(None),
                },
            ))),
        });
        let before = state.generation();
        assert!(state.dependency_start(before, target).is_none());
        let wrong = PackageDependencyTarget {
            catalogue_revision: 2,
            ..target
        };
        assert!(!state.dependency_review(before, wrong));
        assert!(state.dependency_review(before, target));
        assert!(state.dependency_start(before, target).is_none());
        let inspection = state.dependency_start(state.generation(), target).unwrap();
        state.cancel(inspection.generation);
        assert!(inspection.cancel.load(Ordering::Acquire));
        let report = PackageDependencyReport {
            target,
            revision: 1,
            started_at: time,
            finished_at: time,
            first_examined: 1,
            second_examined: 1,
            first_duplicates: 0,
            second_duplicates: 0,
            known: Vec::new(),
            unmatched: 0,
        };
        state.accept_storage(PackageStorageCompletion {
            generation: inspection.generation,
            result: Ok(StorageData::Dependency(Box::new(
                DependencyResponse::Inspected {
                    target,
                    attempt: None,
                    result: Ok(Some(report.clone())),
                },
            ))),
        });
        assert!(!state.busy() && state.dependencies.report.is_none() && !state.dependencies.loaded);
        let complete = dependencies::DependencyAttempt {
            status: PackageDependencyStatus::Complete,
            started_at: Some(time),
            finished_at: Some(time),
            first_examined: 1,
            second_examined: 1,
            first_duplicates: 0,
            second_duplicates: 0,
        };
        let mismatch = dependencies::DependencyAttempt {
            second_duplicates: 1,
            ..complete
        };
        for (attempt, report) in [
            (None, Some(report.clone())),
            (Some(mismatch), Some(report.clone())),
            (Some(complete), None),
            (None, None),
        ] {
            let load = state.dependency_load(state.generation(), target).unwrap();
            state.accept_storage(PackageStorageCompletion {
                generation: load.generation,
                result: Ok(StorageData::Dependency(Box::new(
                    DependencyResponse::Loaded {
                        target,
                        result: Ok(None),
                    },
                ))),
            });
            assert!(state.dependency_review(state.generation(), target));
            let job = state.dependency_start(state.generation(), target).unwrap();
            state.accept_storage(PackageStorageCompletion {
                generation: job.generation,
                result: Ok(StorageData::Dependency(Box::new(
                    DependencyResponse::Inspected {
                        target,
                        attempt,
                        result: Ok(report),
                    },
                ))),
            });
            assert!(
                !state.busy()
                    && !state.dependencies.loaded
                    && !state.dependencies.current_session
                    && state.dependencies.report.is_none()
                    && state.dependencies.attempt.is_none()
            );
        }
        assert!(state.back(state.generation()));
        assert!(state.dependency_target().is_none());
        assert!(state.inspect(state.generation(), id));
        let target = state.family_data_target().unwrap();
        let load = state.family_data_open(state.generation(), target).unwrap();
        state.accept_storage(PackageStorageCompletion {
            generation: load.generation,
            result: Ok(StorageData::FamilyData(Box::new(
                FamilyDataResponse::Loaded {
                    target,
                    result: Ok(None),
                },
            ))),
        });
        assert!(state.family_data_review(state.generation(), target));
        let empty = rustyclear_domain::PackageDataScope::default();
        let before = state.generation();
        assert!(state.family_data_start(before, target, empty).is_none());
        assert!(state.family_data_toggle(
            before,
            target,
            rustyclear_domain::PackageDataCategory::LocalState
        ));
        let selected = state.family_data.scope;
        assert!(
            selected.local_state
                && !selected.local_cache
                && !selected.roaming_state
                && !selected.temp_state
        );
        assert!(state.family_data_start(before, target, selected).is_none());
        assert!(
            state
                .family_data_start(state.generation(), target, empty)
                .is_none()
        );
        let job = state
            .family_data_start(state.generation(), target, selected)
            .unwrap();
        state.cancel(job.generation);
        assert!(job.cancel.load(Ordering::Acquire));
        state.accept_storage(PackageStorageCompletion {
            generation: job.generation,
            result: Ok(StorageData::FamilyData(Box::new(
                FamilyDataResponse::Inspected {
                    target,
                    scope: selected,
                    attempt: None,
                    result: Ok(None),
                },
            ))),
        });
        assert!(!state.busy() && !state.family_data.loaded && state.family_data.report.is_none());
        let load = state.family_data_load(state.generation(), target).unwrap();
        state.accept_storage(PackageStorageCompletion {
            generation: load.generation,
            result: Ok(StorageData::FamilyData(Box::new(
                FamilyDataResponse::Loaded {
                    target,
                    result: Ok(None),
                },
            ))),
        });
        assert!(state.family_data_review(state.generation(), target));
        assert!(state.family_data.scope.is_empty());
        assert!(state.family_data_toggle(
            state.generation(),
            target,
            rustyclear_domain::PackageDataCategory::LocalState
        ));
        let job = state
            .family_data_start(state.generation(), target, selected)
            .unwrap();
        state.accept_storage(PackageStorageCompletion {
            generation: job.generation,
            result: Ok(StorageData::FamilyData(Box::new(
                FamilyDataResponse::Inspected {
                    target,
                    scope: selected,
                    attempt: None,
                    result: Ok(None),
                },
            ))),
        });
        assert!(
            !state.family_data.current_session
                && !state.family_data.loaded
                && state.family_data.report.is_none()
                && state.family_data.error.is_some()
        );

        // The separate removal preflight cannot start from a Developer
        // observation or without its exact, fresh, explicitly reviewed witness.
        assert!(state.back(state.generation()));
        assert!(state.removal_target().is_none());
        state.snapshot.as_mut().unwrap().rows[0].metadata.signature = PackageSignatureKind::Store;
        let target = state.removal_target().unwrap();
        let before = state.generation();
        assert!(state.removal_start(before, target).is_none());
        assert!(state.removal_open(before, target));
        assert!(state.removal_start(before, target).is_none());
        let identity = state.snapshot.as_ref().unwrap().rows[0]
            .metadata
            .identity
            .clone();
        state.snapshot.as_mut().unwrap().rows[0]
            .metadata
            .identity
            .name
            .make_ascii_lowercase();
        assert!(state.removal_start(state.generation(), target).is_none());
        state.snapshot.as_mut().unwrap().rows[0].metadata.identity = identity;
        let job = state.removal_start(state.generation(), target).unwrap();
        state.cancel(job.generation);
        assert!(job.cancel.load(Ordering::Acquire));
        state.accept_storage(PackageStorageCompletion::failed(job.generation));
        assert!(!state.busy() && state.removal.report.is_none() && !state.removal.consent);
        assert!(state.removal_start(state.generation(), target).is_none());
    }
}
