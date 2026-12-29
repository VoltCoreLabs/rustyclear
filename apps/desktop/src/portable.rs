//! User-added Portable catalog: an explicit picker result is only a declaration.
//! Native observations and local DB mutations have separate, generation-bound
//! phases. Nothing starts from a stored path until a new explicit consent.
use gpui::{ScrollHandle, UniformListScrollHandle};
use rustyclear_domain::{
    FileIdentity, PortableEntryId, PortableObservation, PortableObserveError, PortableSelection,
    PortableTargetKind, TimestampMs, WindowsText,
};
use rustyclear_storage::{PortableEntry, PortableRefreshResult, Store};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryStamp {
    pub id: PortableEntryId,
    pub revision: u32,
}

pub(crate) enum PortablePage {
    Catalog,
    Consent {
        selection: PortableSelection,
        refresh: Option<EntryStamp>,
    },
    Preview {
        observation: PortableObservation,
        deadline: Instant,
    },
    Detail(EntryStamp),
    Forget(EntryStamp),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Picker(PortableTargetKind),
    Native,
    Catalog,
    Write,
}
struct Pending {
    generation: u64,
    kind: PendingKind,
    cancel: Arc<AtomicBool>,
}

pub(crate) struct PortableState {
    pub active: bool,
    generation: u64,
    pub page: PortablePage,
    pub entries: Vec<PortableEntry>,
    pub loaded: bool,
    pub selected: Option<PortableEntryId>,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub scroll: UniformListScrollHandle,
    pub horizontal: ScrollHandle,
    pending: Option<Pending>,
}
impl Default for PortableState {
    fn default() -> Self {
        Self {
            active: false,
            generation: 0,
            page: PortablePage::Catalog,
            entries: Vec::new(),
            loaded: false,
            selected: None,
            error: None,
            notice: None,
            scroll: UniformListScrollHandle::default(),
            horizontal: ScrollHandle::new(),
            pending: None,
        }
    }
}

pub(crate) fn exact_path(path: &WindowsText) -> Option<String> {
    let path = String::from_utf16(path.as_wide()).ok()?;
    (!path.is_empty() && crate::evidence_scan::safe_display(&path) == path).then_some(path)
}

pub(crate) struct PortableNativeJob {
    pub generation: u64,
    selection: PortableSelection,
    refresh: Option<EntryStamp>,
    expected: Option<FileIdentity>,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct PortableNativeCompletion {
    pub generation: u64,
    selection: PortableSelection,
    refresh: Option<EntryStamp>,
    outcome: Result<PortableObservation, PortableObserveError>,
    checked_at: Option<TimestampMs>,
    deadline: Option<Instant>,
}
impl PortableNativeJob {
    pub fn run(self) -> PortableNativeCompletion {
        let outcome = rustyclear_windows::portable::observe_portable(
            &self.selection,
            self.expected,
            &self.cancel,
        );
        let deadline = Instant::now().checked_add(Duration::from_secs(300));
        let checked_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_millis()).ok())
            .and_then(|ms| TimestampMs::new(ms).ok());
        PortableNativeCompletion {
            generation: self.generation,
            selection: self.selection,
            refresh: self.refresh,
            outcome,
            checked_at,
            deadline,
        }
    }
}
enum StorageKind {
    Catalog,
    Save(PortableObservation, Instant),
    Refresh(EntryStamp, PortableRefreshResult, Instant),
    Forget(EntryStamp),
}
pub(crate) struct PortableStorageJob {
    pub generation: u64,
    kind: StorageKind,
    cancel: Arc<AtomicBool>,
}
enum StorageData {
    Catalog(Vec<PortableEntry>),
    Saved(PortableEntry),
    Refreshed(PortableEntry),
    Forgotten(EntryStamp),
}
pub(crate) struct PortableStorageCompletion {
    pub generation: u64,
    result: Result<StorageData, String>,
}
impl PortableStorageCompletion {
    pub fn failed(generation: u64, error: impl Into<String>) -> Self {
        Self {
            generation,
            result: Err(error.into()),
        }
    }
}
impl PortableStorageJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> PortableStorageCompletion {
        let result = opened.and_then(|db| {
            if self.cancel.load(Ordering::Acquire) {
                return Err("Запрос Portable отменён.".into());
            }
            let result = match self.kind {
                StorageKind::Catalog => db.portable_catalog().map(StorageData::Catalog),
                StorageKind::Save(observation, deadline) => db
                    .add_portable_observation(&observation, deadline, &self.cancel)
                    .map(StorageData::Saved),
                StorageKind::Refresh(stamp, refresh, deadline) => db
                    .refresh_portable_entry(
                        stamp.id,
                        stamp.revision,
                        refresh,
                        deadline,
                        &self.cancel,
                    )
                    .map(StorageData::Refreshed),
                StorageKind::Forget(stamp) => db
                    .forget_portable(stamp.id, stamp.revision, &self.cancel)
                    .map(|()| StorageData::Forgotten(stamp)),
            };
            result.map_err(|error| error.to_string())
        });
        PortableStorageCompletion {
            generation: self.generation,
            result,
        }
    }
}
impl PortableState {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn writing(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.kind == PendingKind::Write)
    }
    pub fn cancel_requested(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| pending.cancel.load(Ordering::Acquire))
    }
    pub fn picker_open(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| matches!(p.kind, PendingKind::Picker(_)))
    }
    fn current(&self, generation: u64) -> bool {
        self.active && self.generation == generation && !self.busy()
    }
    fn change(&mut self, page: PortablePage) {
        self.generation = self.generation.wrapping_add(1);
        self.page = page;
        self.error = None;
        self.notice = None;
    }
    fn issue(&mut self, kind: PendingKind) -> (u64, Arc<AtomicBool>) {
        self.generation = self.generation.wrapping_add(1);
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            generation: self.generation,
            kind,
            cancel: cancel.clone(),
        });
        (self.generation, cancel)
    }
    fn completed(&mut self, generation: u64, kind: PendingKind) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|p| p.generation != generation || p.kind != kind)
        {
            return false;
        }
        let pending = self.pending.take().expect("checked pending");
        self.active && self.generation == generation && !pending.cancel.load(Ordering::Acquire)
    }
    pub fn enter(&mut self) -> Option<PortableStorageJob> {
        self.active = true;
        self.change(PortablePage::Catalog);
        self.catalog(self.generation)
    }
    pub fn leave(&mut self) {
        if let Some(pending) = &self.pending {
            pending.cancel.store(true, Ordering::Release);
        }
        self.active = false;
        self.entries.clear();
        self.loaded = false;
        self.selected = None;
        self.change(PortablePage::Catalog);
    }
    pub fn cancel(&mut self, generation: u64) {
        if !self.active || self.generation != generation {
            return;
        }
        if let Some(pending) = &self.pending {
            pending.cancel.store(true, Ordering::Release);
            let writing = self.writing();
            self.change(PortablePage::Catalog);
            if writing {
                self.loaded = false;
                self.entries.clear();
                self.selected = None;
                self.notice=Some("Подтверждённое изменение могло завершиться; обновите список после ответа базы.".into());
            } else {
                self.notice =
                    Some("Запрос отменён; его поздний результат не будет показан.".into());
            }
        } else {
            self.change(PortablePage::Catalog);
        }
    }
    pub fn catalog(&mut self, generation: u64) -> Option<PortableStorageJob> {
        if !self.current(generation) {
            return None;
        }
        self.change(PortablePage::Catalog);
        Some(self.storage_job(StorageKind::Catalog))
    }
    fn storage_job(&mut self, kind: StorageKind) -> PortableStorageJob {
        let pending_kind = if matches!(&kind, StorageKind::Catalog) {
            PendingKind::Catalog
        } else {
            PendingKind::Write
        };
        let (generation, cancel) = self.issue(pending_kind);
        PortableStorageJob {
            generation,
            kind,
            cancel,
        }
    }
    pub fn begin_picker(
        &mut self,
        generation: u64,
        kind: PortableTargetKind,
    ) -> Option<(u64, Arc<AtomicBool>)> {
        if !self.current(generation) || !self.loaded || !matches!(self.page, PortablePage::Catalog)
        {
            return None;
        }
        self.error = None;
        self.notice = None;
        Some(self.issue(PendingKind::Picker(kind)))
    }
    pub fn accept_picker(
        &mut self,
        generation: u64,
        kind: PortableTargetKind,
        result: Result<Option<WindowsText>, String>,
    ) {
        if !self.completed(generation, PendingKind::Picker(kind)) {
            return;
        }
        match result {
            Ok(Some(path)) => {
                let selection = PortableSelection {
                    kind,
                    path,
                    inspect_pe: false,
                };
                if exact_path(&selection.path).is_some() && selection.validate().is_ok() {
                    self.change(PortablePage::Consent {
                        selection,
                        refresh: None,
                    });
                } else {
                    self.error=Some("Полный допустимый выбранный путь нельзя безопасно показать; проверка не запущена.".into());
                }
            }
            Ok(None) => {
                self.notice = Some("Выбор отменён. Никакой проверки не было.".into());
            }
            Err(error) => self.error = Some(error),
        }
    }
    pub fn entry(&self, stamp: EntryStamp) -> Option<&PortableEntry> {
        self.entries
            .iter()
            .find(|entry| entry.id == stamp.id && entry.revision == stamp.revision)
    }
    pub fn inspect(&mut self, generation: u64, stamp: EntryStamp) -> bool {
        if !self.current(generation)
            || !self.loaded
            || !matches!(self.page, PortablePage::Catalog)
            || self.entry(stamp).is_none()
        {
            return false;
        }
        self.selected = Some(stamp.id);
        self.change(PortablePage::Detail(stamp));
        true
    }
    pub fn step(&mut self, down: bool) -> Option<usize> {
        if self.busy()
            || !self.active
            || !self.loaded
            || !matches!(self.page, PortablePage::Catalog)
            || self.entries.is_empty()
        {
            return None;
        }
        let next = match self
            .selected
            .and_then(|id| self.entries.iter().position(|row| row.id == id))
        {
            Some(index) if down => (index + 1).min(self.entries.len() - 1),
            Some(index) => index.saturating_sub(1),
            None if down => 0,
            None => self.entries.len() - 1,
        };
        self.selected = Some(self.entries[next].id);
        Some(next)
    }
    pub fn inspect_focused(&mut self) -> bool {
        let Some(entry) = self
            .entries
            .iter()
            .find(|entry| Some(entry.id) == self.selected)
        else {
            return false;
        };
        let stamp = EntryStamp {
            id: entry.id,
            revision: entry.revision,
        };
        self.inspect(self.generation, stamp)
    }
    pub fn refresh_consent(&mut self, generation: u64, stamp: EntryStamp) -> bool {
        if !self.current(generation)
            || !matches!(self.page,PortablePage::Detail(actual) if actual==stamp)
        {
            return false;
        }
        let Some(entry) = self.entry(stamp) else {
            return false;
        };
        let mut selection = entry.observation.selection.clone();
        if exact_path(&selection.path).is_none() {
            return false;
        }
        selection.inspect_pe = false;
        self.change(PortablePage::Consent {
            selection,
            refresh: Some(stamp),
        });
        true
    }
    pub fn toggle_pe(&mut self, generation: u64) -> bool {
        if !self.current(generation) {
            return false;
        }
        let PortablePage::Consent { selection, .. } = &mut self.page else {
            return false;
        };
        if selection.kind != PortableTargetKind::Executable {
            return false;
        }
        selection.inspect_pe = !selection.inspect_pe;
        self.generation = self.generation.wrapping_add(1);
        true
    }
    pub fn start(&mut self, generation: u64) -> Option<PortableNativeJob> {
        if !self.current(generation) {
            return None;
        }
        let PortablePage::Consent { selection, refresh } = &self.page else {
            return None;
        };
        exact_path(&selection.path)?;
        selection.validate().ok()?;
        let selection = selection.clone();
        let refresh = *refresh;
        let expected = match refresh {
            Some(stamp) => Some(self.entry(stamp)?.observation.identity),
            None => None,
        };
        let (generation, cancel) = self.issue(PendingKind::Native);
        Some(PortableNativeJob {
            generation,
            selection,
            refresh,
            expected,
            cancel,
        })
    }
    pub fn accept_native(
        &mut self,
        completion: PortableNativeCompletion,
    ) -> Option<PortableStorageJob> {
        if !self.completed(completion.generation, PendingKind::Native) {
            return None;
        }
        let PortableNativeCompletion {
            selection,
            refresh,
            outcome,
            checked_at,
            deadline,
            ..
        } = completion;
        let Some(deadline) = deadline.filter(|deadline| Instant::now() < *deadline) else {
            self.error = Some("Срок наблюдения не подтверждён; повторите проверку.".into());
            return None;
        };
        let outcome = match outcome {
            Ok(observation)
                if observation.selection == selection && observation.validate().is_ok() =>
            {
                Ok(observation)
            }
            Ok(_) => {
                self.error = Some("Получено наблюдение не для выбранной области.".into());
                return None;
            }
            Err(error) => Err(error),
        };
        if let Some(stamp) = refresh {
            let expected = self.entry(stamp)?.observation.identity;
            let refresh = match outcome {
                Ok(observation) if observation.identity == expected => {
                    PortableRefreshResult::Observed(observation)
                }
                Ok(_) => match checked_at {
                    Some(checked_at) => PortableRefreshResult::Failed {
                        reason: PortableObserveError::Changed,
                        checked_at,
                    },
                    None => {
                        self.error = Some(
                            "Время проверки недоступно; обновление записи не подтверждено.".into(),
                        );
                        return None;
                    }
                },
                Err(PortableObserveError::Cancelled) => {
                    self.notice = Some("Проверка отменена; запись не изменена.".into());
                    return None;
                }
                Err(reason) => match checked_at {
                    Some(checked_at) => PortableRefreshResult::Failed { reason, checked_at },
                    None => {
                        self.error = Some(
                            "Время проверки недоступно; обновление записи не подтверждено.".into(),
                        );
                        return None;
                    }
                },
            };
            return Some(self.storage_job(StorageKind::Refresh(stamp, refresh, deadline)));
        }
        match outcome {
            Ok(observation) => self.change(PortablePage::Preview {
                observation,
                deadline,
            }),
            Err(error) => self.error = Some(observe_error(error).into()),
        }
        None
    }
    pub fn save(&mut self, generation: u64) -> Option<PortableStorageJob> {
        if !self.current(generation) {
            return None;
        }
        let PortablePage::Preview {
            observation,
            deadline,
        } = &self.page
        else {
            return None;
        };
        let deadline = *deadline;
        if Instant::now() >= deadline {
            self.error = Some(
                "Срок предпросмотра истёк. Вернитесь к списку и создайте новое наблюдение.".into(),
            );
            return None;
        }
        let observation = observation.clone();
        exact_path(&observation.selection.path)?;
        Some(self.storage_job(StorageKind::Save(observation, deadline)))
    }
    pub fn review_forget(&mut self, generation: u64, stamp: EntryStamp) -> bool {
        if !self.current(generation)
            || !matches!(self.page,PortablePage::Detail(actual) if actual==stamp)
            || self.entry(stamp).is_none()
        {
            return false;
        }
        self.change(PortablePage::Forget(stamp));
        true
    }
    pub fn forget(&mut self, generation: u64, stamp: EntryStamp) -> Option<PortableStorageJob> {
        if !self.current(generation)
            || !matches!(self.page,PortablePage::Forget(actual) if actual==stamp)
            || self.entry(stamp).is_none()
        {
            return None;
        }
        Some(self.storage_job(StorageKind::Forget(stamp)))
    }
    pub fn back(&mut self, generation: u64) -> bool {
        if !self.current(generation) {
            return false;
        }
        let page = match &self.page {
            PortablePage::Catalog => return false,
            PortablePage::Consent {
                refresh: Some(stamp),
                ..
            }
            | PortablePage::Forget(stamp) => PortablePage::Detail(*stamp),
            _ => PortablePage::Catalog,
        };
        self.change(page);
        true
    }
    pub fn accept_storage(&mut self, completion: PortableStorageCompletion) {
        let Some(kind) = self.pending.as_ref().map(|pending| pending.kind) else {
            return;
        };
        if !matches!(kind, PendingKind::Catalog | PendingKind::Write)
            || !self.completed(completion.generation, kind)
        {
            return;
        }
        match completion.result {
            Ok(StorageData::Catalog(entries)) => {
                self.entries = entries;
                self.loaded = true;
                if self
                    .selected
                    .is_some_and(|id| !self.entries.iter().any(|entry| entry.id == id))
                {
                    self.selected = None;
                }
            }
            Ok(StorageData::Saved(entry) | StorageData::Refreshed(entry)) => {
                let stamp = EntryStamp {
                    id: entry.id,
                    revision: entry.revision,
                };
                let failed_refresh = entry.latest_failure.is_some();
                if let Some(previous) = self
                    .entries
                    .iter_mut()
                    .find(|previous| previous.id == entry.id)
                {
                    *previous = entry;
                } else {
                    self.entries.push(entry);
                }
                self.selected = Some(stamp.id);
                self.loaded = true;
                self.change(PortablePage::Detail(stamp));
                self.notice=Some(if failed_refresh {
                    "Неудачный результат повторной проверки сохранён. Прежнее наблюдение не заменено; файлы не изменены."
                }else{"Локальная запись подтверждена базой. Файлы не изменены."}.into());
            }
            Ok(StorageData::Forgotten(stamp)) => {
                self.entries.retain(|entry| entry.id != stamp.id);
                if self.selected == Some(stamp.id) {
                    self.selected = None;
                }
                self.change(PortablePage::Catalog);
                self.notice =
                    Some("Локальная запись удалена из каталога. Файлы не удалены.".into());
            }
            Err(error) => {
                // After a store/CAS failure, never treat retained rows as current.
                self.change(PortablePage::Catalog);
                self.loaded = false;
                self.entries.clear();
                self.selected = None;
                self.error = Some(format!(
                    "{error} Обновите список локальных записей; результат не подтверждён."
                ));
            }
        }
    }
}
impl Drop for PortableState {
    fn drop(&mut self) {
        self.leave();
    }
}

pub(crate) fn observe_error(error: PortableObserveError) -> &'static str {
    match error {
        PortableObserveError::InvalidPath => "Недопустимый выбранный путь.",
        PortableObserveError::ProtectedOrForeign => "Защищённая, общая или чужая область.",
        PortableObserveError::UnsafePath => "Безопасность точного локального пути не подтверждена.",
        PortableObserveError::AccessDeniedOrUnavailable => "Нет доступа или область недоступна.",
        PortableObserveError::Missing => "Объект не найден.",
        PortableObserveError::Changed => {
            "Физическая идентичность изменилась; новый объект не принимается."
        }
        PortableObserveError::Cancelled => "Проверка отменена.",
        PortableObserveError::Limit => "Достигнут предел проверки.",
        PortableObserveError::Unsupported => "Неподдерживаемый тип или платформа.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn picker_is_not_an_observation_and_late_result_is_discarded() {
        let mut state = PortableState::default();
        let initial = state.enter().unwrap();
        state.accept_storage(PortableStorageCompletion {
            generation: initial.generation,
            result: Ok(StorageData::Catalog(Vec::new())),
        });
        let (generation, cancel) = state
            .begin_picker(state.generation(), PortableTargetKind::Folder)
            .unwrap();
        state.leave();
        assert!(cancel.load(Ordering::Acquire));
        let path = WindowsText::new(r"C:\Apps\Test".encode_utf16().collect()).unwrap();
        state.accept_picker(generation, PortableTargetKind::Folder, Ok(Some(path)));
        assert!(matches!(state.page, PortablePage::Catalog));
        assert!(!state.busy());
        assert!(state.entries.is_empty());
    }
}
