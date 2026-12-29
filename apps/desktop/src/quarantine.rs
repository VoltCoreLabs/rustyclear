//! Read-only manifest catalogue and explicit verification of an already
//! recorded backup receipt. Native verification obtains no source pathname and
//! cannot write a manifest, restore, purge, elevate or create vault entries.
mod recovery;
use gpui::{ScrollHandle, UniformListScrollHandle};
use recovery::{RecoveryRequest, RecoveryResponse, RecoveryView};
use rustyclear_domain::{
    MAX_QUARANTINE_PAYLOAD_BYTES, OperationId, QuarantineArtifactObservation, QuarantineId,
    QuarantineQuota, QuarantineRetention, QuarantineSettings, QuarantineStatus, StepKey,
    TimestampMs,
};
use rustyclear_storage::{
    QuarantineCatalogPage, QuarantineCursor, QuarantineDetail, QuarantineInspectionMaterial, Store,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(crate) const RETENTIONS: [QuarantineRetention; 5] = [
    QuarantineRetention::Days7,
    QuarantineRetention::Days14,
    QuarantineRetention::Days30,
    QuarantineRetention::Days90,
    QuarantineRetention::Forever,
];
pub(crate) const QUOTAS: [QuarantineQuota; 5] = [
    QuarantineQuota::MiB512,
    QuarantineQuota::GiB1,
    QuarantineQuota::GiB2,
    QuarantineQuota::GiB5,
    QuarantineQuota::GiB10,
];
const PAGE_LIMIT: u32 = 100;
const MAX_PAGE_TRAIL: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordStamp {
    pub id: QuarantineId,
    pub revision: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct PolicyDraft {
    pub expected_revision: u32,
    pub retention: QuarantineRetention,
    pub quota: QuarantineQuota,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopyCheckMode {
    InspectMetadata,
    VerifyBytes,
}
fn artifact_matches_mode(mode: CopyCheckMode, artifact: QuarantineArtifactObservation) -> bool {
    match mode {
        CopyCheckMode::InspectMetadata => !matches!(
            artifact,
            QuarantineArtifactObservation::BytesMatched
                | QuarantineArtifactObservation::DigestMismatch
        ),
        CopyCheckMode::VerifyBytes => artifact != QuarantineArtifactObservation::PresentUnverified,
    }
}

pub(crate) enum QuarantinePage {
    Catalog,
    RecoveryList,
    RecoveryDetail(StepKey),
    Detail(RecordStamp),
    Consent(RecordStamp, CopyCheckMode),
    Policy(PolicyDraft),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingKind {
    Catalog,
    Recovery,
    Detail,
    Prepare,
    Native,
    Recheck,
    SavePolicy,
}
struct Pending {
    generation: u64,
    kind: PendingKind,
    cancel: Arc<AtomicBool>,
}

pub(crate) struct QuarantineState {
    pub active: bool,
    generation: u64,
    pub page: QuarantinePage,
    pub catalog: Option<QuarantineCatalogPage>,
    pub recovery: RecoveryView,
    linked_return: Option<StepKey>,
    trail: Vec<Option<QuarantineCursor>>,
    pub detail: Option<QuarantineDetail>,
    pub selected: Option<QuarantineId>,
    pub observation: Option<QuarantineArtifactObservation>,
    pub observation_mode: Option<CopyCheckMode>,
    pub checked_at: Option<TimestampMs>,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub scroll: UniformListScrollHandle,
    pub horizontal: ScrollHandle,
    pending: Option<Pending>,
}
impl Default for QuarantineState {
    fn default() -> Self {
        Self {
            active: false,
            generation: 0,
            page: QuarantinePage::Catalog,
            catalog: None,
            recovery: RecoveryView::default(),
            linked_return: None,
            trail: vec![None],
            detail: None,
            selected: None,
            observation: None,
            observation_mode: None,
            checked_at: None,
            error: None,
            notice: None,
            scroll: UniformListScrollHandle::default(),
            horizontal: ScrollHandle::new(),
            pending: None,
        }
    }
}
enum StorageKind {
    Catalog(Vec<Option<QuarantineCursor>>),
    Recovery(RecoveryRequest),
    Detail(RecordStamp),
    Prepare(RecordStamp, CopyCheckMode),
    Recheck {
        stamp: RecordStamp,
        mode: CopyCheckMode,
        material: Box<QuarantineInspectionMaterial>,
        artifact: QuarantineArtifactObservation,
        checked_at: Option<TimestampMs>,
    },
    SavePolicy(PolicyDraft),
}
pub(crate) struct QuarantineStorageJob {
    pub generation: u64,
    kind: StorageKind,
    cancel: Arc<AtomicBool>,
}
enum StorageData {
    Catalog {
        page: QuarantineCatalogPage,
        trail: Vec<Option<QuarantineCursor>>,
    },
    Recovery(Box<RecoveryResponse>),
    Detail(RecordStamp, Box<QuarantineDetail>),
    Prepared(
        RecordStamp,
        CopyCheckMode,
        Option<QuarantineInspectionMaterial>,
    ),
    Rechecked {
        stamp: RecordStamp,
        mode: CopyCheckMode,
        detail: Box<QuarantineDetail>,
        artifact: QuarantineArtifactObservation,
        checked_at: Option<TimestampMs>,
    },
    PolicySaved(QuarantineSettings),
}
pub(crate) struct QuarantineStorageCompletion {
    pub generation: u64,
    result: Result<StorageData, String>,
}
impl QuarantineStorageCompletion {
    pub fn failed(generation: u64, error: impl Into<String>) -> Self {
        Self {
            generation,
            result: Err(error.into()),
        }
    }
}
impl QuarantineStorageJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> QuarantineStorageCompletion {
        let result=opened.and_then(|db|{
            if self.cancel.load(Ordering::Acquire){return Err("Запрос карантина отменён.".into());}
            match self.kind{
                StorageKind::Catalog(trail)=>db.quarantine_catalogue(trail.last().copied().flatten(),PAGE_LIMIT).map(|page|StorageData::Catalog{page,trail}).map_err(|error|error.to_string()),
                StorageKind::Recovery(request)=>request.read(db,&self.cancel).map(|response|StorageData::Recovery(Box::new(response))),
                StorageKind::Detail(stamp)=>db.quarantine_detail(stamp.id).map(|detail|StorageData::Detail(stamp,Box::new(detail))).map_err(|error|error.to_string()),
                StorageKind::Prepare(stamp,mode)=>db.quarantine_inspection_receipt(stamp.id,stamp.revision).map(|receipt|StorageData::Prepared(stamp,mode,receipt)).map_err(|error|error.to_string()),
                StorageKind::Recheck{stamp,mode,material,artifact,checked_at}=>{
                    let current=db.quarantine_inspection_receipt(stamp.id,stamp.revision).map_err(|error|error.to_string())?;
                    if current.as_ref()!=Some(material.as_ref()){return Err("Сохранённая привязка квитанции изменилась: результат проверки не относится к текущей записи.".into());}
                    let detail=db.quarantine_detail(stamp.id).map_err(|error|error.to_string())?;
                    if detail.entry.record.manifest.id!=stamp.id||detail.entry.record.revision!=stamp.revision||!material.matches_record(&detail.entry.record){
                        return Err("Манифест или квитанция изменились; результат проверки отброшен.".into());
                    }
                    Ok(StorageData::Rechecked{stamp,mode,detail:Box::new(detail),artifact,checked_at})
                },
                StorageKind::SavePolicy(draft)=>db.save_quarantine_settings(draft.expected_revision,draft.retention,draft.quota,&self.cancel).map(StorageData::PolicySaved).map_err(|error|error.to_string()),
            }
        });
        QuarantineStorageCompletion {
            generation: self.generation,
            result,
        }
    }
}
pub(crate) struct QuarantineNativeJob {
    pub generation: u64,
    stamp: RecordStamp,
    mode: CopyCheckMode,
    material: QuarantineInspectionMaterial,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct QuarantineNativeCompletion {
    pub generation: u64,
    stamp: RecordStamp,
    mode: CopyCheckMode,
    material: QuarantineInspectionMaterial,
    artifact: QuarantineArtifactObservation,
    checked_at: Option<TimestampMs>,
}
impl QuarantineNativeJob {
    pub fn run(self) -> QuarantineNativeCompletion {
        let artifact = match self.mode {
            CopyCheckMode::InspectMetadata => rustyclear_windows::quarantine::inspect_payload(
                self.material.receipt(),
                self.material.owner(),
                &self.cancel,
            ),
            CopyCheckMode::VerifyBytes => rustyclear_windows::quarantine::verify_payload(
                self.material.receipt(),
                self.material.owner(),
                &self.cancel,
            ),
        };
        let checked_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_millis()).ok())
            .and_then(|ms| TimestampMs::new(ms).ok());
        QuarantineNativeCompletion {
            generation: self.generation,
            stamp: self.stamp,
            mode: self.mode,
            material: self.material,
            artifact,
            checked_at,
        }
    }
}
impl QuarantineState {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn pending_label(&self) -> Option<&'static str> {
        Some(match self.pending.as_ref()?.kind {
            PendingKind::Catalog => {
                "Читаем локальный манифест и учёт резервов; копии на диске не открываются."
            }
            PendingKind::Recovery => {
                "Читаем ограниченную страницу журнала; оригиналы и копии не открываются."
            }
            PendingKind::Detail => "Читаем точную запись и её историю в локальной базе.",
            PendingKind::Prepare => {
                "Повторно сверяем выбранную сохранённую квитанцию; копия ещё не открыта."
            }
            PendingKind::Native => match self.page {
                QuarantinePage::Consent(_, CopyCheckMode::InspectMetadata) => {
                    "Проверяем только наличие и физические метаданные выбранной копии, без чтения байтов."
                }
                _ => "Проверяем полные байты точной сохранённой копии, без исходного объекта.",
            },
            PendingKind::Recheck => {
                "Сверяем неизменность выбранной квитанции после проверки копии."
            }
            PendingKind::SavePolicy => "Сохраняем только будущие сроки и квоту.",
        })
    }
    pub fn writing(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.kind == PendingKind::SavePolicy)
    }
    pub fn cancel_requested(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.cancel.load(Ordering::Acquire))
    }
    fn current(&self, generation: u64) -> bool {
        self.active && self.generation == generation && !self.busy()
    }
    fn change(&mut self, page: QuarantinePage) {
        self.generation = self.generation.wrapping_add(1);
        self.page = page;
        self.error = None;
        self.notice = None;
    }
    fn clear_detail(&mut self) {
        self.detail = None;
        self.observation = None;
        self.observation_mode = None;
        self.checked_at = None;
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
    fn storage_job(&mut self, kind: StorageKind) -> QuarantineStorageJob {
        let stage = match &kind {
            StorageKind::Catalog(_) => PendingKind::Catalog,
            StorageKind::Recovery(_) => PendingKind::Recovery,
            StorageKind::Detail(_) => PendingKind::Detail,
            StorageKind::Prepare(_, _) => PendingKind::Prepare,
            StorageKind::Recheck { .. } => PendingKind::Recheck,
            StorageKind::SavePolicy(_) => PendingKind::SavePolicy,
        };
        let (generation, cancel) = self.issue(stage);
        QuarantineStorageJob {
            generation,
            kind,
            cancel,
        }
    }
    pub fn enter(&mut self) -> Option<QuarantineStorageJob> {
        self.active = true;
        self.change(QuarantinePage::Catalog);
        self.refresh(self.generation)
    }
    pub fn leave(&mut self) {
        if let Some(pending) = &self.pending {
            pending.cancel.store(true, Ordering::Release);
        }
        self.active = false;
        self.catalog = None;
        self.recovery.clear();
        self.linked_return = None;
        self.trail = vec![None];
        self.selected = None;
        self.clear_detail();
        self.change(QuarantinePage::Catalog);
    }
    pub fn cancel(&mut self, generation: u64) {
        if !self.active || self.generation != generation {
            return;
        }
        let writing = self.writing();
        if let Some(pending) = &self.pending {
            pending.cancel.store(true, Ordering::Release);
        }
        let page = if matches!(
            self.page,
            QuarantinePage::RecoveryList | QuarantinePage::RecoveryDetail(_)
        ) {
            self.recovery.clear();
            QuarantinePage::RecoveryList
        } else if let Some(key) = self.linked_return.take() {
            QuarantinePage::RecoveryDetail(key)
        } else {
            QuarantinePage::Catalog
        };
        self.change(page);
        self.clear_detail();
        if writing {
            self.catalog = None;
            self.notice=Some("Подтверждённое сохранение настроек могло завершиться; обновите каталог после ответа базы.".into());
        } else {
            self.notice=Some("Запрос отменён; поздний результат проверки не будет показан. Исходные объекты не затронуты.".into());
        }
    }
    pub fn refresh(&mut self, generation: u64) -> Option<QuarantineStorageJob> {
        if !self.current(generation) {
            return None;
        }
        if matches!(
            self.page,
            QuarantinePage::RecoveryList | QuarantinePage::RecoveryDetail(_)
        ) {
            self.change(QuarantinePage::RecoveryList);
            return Some(self.storage_job(StorageKind::Recovery(RecoveryRequest::first())));
        }
        self.linked_return = None;
        self.change(QuarantinePage::Catalog);
        self.clear_detail();
        Some(self.storage_job(StorageKind::Catalog(vec![None])))
    }
    pub fn can_prev(&self) -> bool {
        self.trail.len() > 1
    }
    pub fn can_next(&self) -> bool {
        self.trail.len() < MAX_PAGE_TRAIL
            && self
                .catalog
                .as_ref()
                .is_some_and(|page| page.next.is_some())
    }
    pub fn page_move(&mut self, generation: u64, next: bool) -> Option<QuarantineStorageJob> {
        if !self.current(generation) || !matches!(self.page, QuarantinePage::Catalog) {
            return None;
        }
        let mut trail = self.trail.clone();
        if next {
            if !self.can_next() {
                return None;
            }
            trail.push(Some(self.catalog.as_ref()?.next?));
        } else {
            if !self.can_prev() {
                return None;
            }
            trail.pop();
        }
        self.clear_detail();
        Some(self.storage_job(StorageKind::Catalog(trail)))
    }
    pub fn stamp_at(&self, index: usize) -> Option<RecordStamp> {
        let record = &self.catalog.as_ref()?.rows.get(index)?.record;
        Some(RecordStamp {
            id: record.manifest.id,
            revision: record.revision,
        })
    }
    pub fn inspect(&mut self, generation: u64, stamp: RecordStamp) -> Option<QuarantineStorageJob> {
        if !self.current(generation)
            || !matches!(self.page, QuarantinePage::Catalog)
            || !self.catalog.as_ref()?.rows.iter().any(|entry| {
                entry.record.manifest.id == stamp.id && entry.record.revision == stamp.revision
            })
        {
            return None;
        }
        self.selected = Some(stamp.id);
        self.linked_return = None;
        self.clear_detail();
        self.change(QuarantinePage::Detail(stamp));
        Some(self.storage_job(StorageKind::Detail(stamp)))
    }
    pub fn step(&mut self, down: bool) -> Option<usize> {
        if !self.active || self.busy() || !matches!(self.page, QuarantinePage::Catalog) {
            return None;
        }
        let rows = &self.catalog.as_ref()?.rows;
        if rows.is_empty() {
            return None;
        }
        let index = match self
            .selected
            .and_then(|id| rows.iter().position(|row| row.record.manifest.id == id))
        {
            Some(index) if down => (index + 1).min(rows.len() - 1),
            Some(index) => index.saturating_sub(1),
            None if down => 0,
            None => rows.len() - 1,
        };
        self.selected = Some(rows[index].record.manifest.id);
        Some(index)
    }
    pub fn inspect_focused(&mut self) -> Option<QuarantineStorageJob> {
        let row = self
            .catalog
            .as_ref()?
            .rows
            .iter()
            .find(|row| Some(row.record.manifest.id) == self.selected)?;
        let stamp = RecordStamp {
            id: row.record.manifest.id,
            revision: row.record.revision,
        };
        self.inspect(self.generation, stamp)
    }
    fn detail_matches(&self, stamp: RecordStamp, detail: &QuarantineDetail) -> bool {
        detail.entry.record.manifest.id == stamp.id
            && detail.entry.record.revision == stamp.revision
            && self
                .linked_return
                .is_none_or(|key| detail.entry.record.manifest.step == key)
    }
    fn current_detail(&self, stamp: RecordStamp) -> Option<&QuarantineDetail> {
        self.detail
            .as_ref()
            .filter(|detail| self.detail_matches(stamp, detail))
    }
    fn reject_changed_detail(&mut self) {
        self.clear_detail();
        if self.linked_return.take().is_some() {
            self.recovery.clear();
            self.change(QuarantinePage::RecoveryList);
            self.error = Some(
                "Манифест или его связь с шагом журнала изменились. Обновите список сверки.".into(),
            );
        } else {
            self.catalog = None;
            self.change(QuarantinePage::Catalog);
            self.error = Some("Запись изменилась; обновите каталог.".into());
        }
    }
    pub fn can_verify(&self, stamp: RecordStamp) -> bool {
        self.current_detail(stamp)
            .filter(|detail| {
                matches!(
                    detail.entry.record.status,
                    QuarantineStatus::Verified | QuarantineStatus::NeedsReconciliation
                )
            })
            .and_then(|detail| detail.entry.record.receipt.as_ref())
            .is_some_and(|receipt| receipt.bytes <= MAX_QUARANTINE_PAYLOAD_BYTES)
    }
    pub fn review_verify(
        &mut self,
        generation: u64,
        stamp: RecordStamp,
        mode: CopyCheckMode,
    ) -> bool {
        if !self.current(generation)
            || !matches!(self.page,QuarantinePage::Detail(actual) if actual==stamp)
            || !self.can_verify(stamp)
        {
            return false;
        }
        self.observation = None;
        self.observation_mode = None;
        self.checked_at = None;
        self.change(QuarantinePage::Consent(stamp, mode));
        true
    }
    pub fn start_verify(
        &mut self,
        generation: u64,
        stamp: RecordStamp,
        mode: CopyCheckMode,
    ) -> Option<QuarantineStorageJob> {
        if !self.current(generation)
            || !matches!(self.page,QuarantinePage::Consent(actual,selected) if actual==stamp&&selected==mode)
            || !self.can_verify(stamp)
        {
            return None;
        }
        Some(self.storage_job(StorageKind::Prepare(stamp, mode)))
    }
    pub fn accept_native(
        &mut self,
        completion: QuarantineNativeCompletion,
    ) -> Option<QuarantineStorageJob> {
        if !self.completed(completion.generation, PendingKind::Native) {
            return None;
        }
        let QuarantineNativeCompletion {
            stamp,
            mode,
            material,
            artifact,
            checked_at,
            ..
        } = completion;
        if !matches!(self.page,QuarantinePage::Consent(actual,selected) if actual==stamp&&selected==mode)
        {
            self.error = Some("Режим проверки изменился; результат не показан.".into());
            return None;
        }
        if !artifact_matches_mode(mode, artifact) {
            self.change(QuarantinePage::Detail(stamp));
            self.error = Some(
                "Получен результат, несовместимый с выбранным режимом; проверка не подтверждена."
                    .into(),
            );
            return None;
        }
        if self
            .current_detail(stamp)
            .is_none_or(|detail| !material.matches_record(&detail.entry.record))
        {
            self.error = Some("Квитанция изменилась; результат не показан.".into());
            return None;
        }
        if artifact == QuarantineArtifactObservation::Cancelled {
            self.change(QuarantinePage::Detail(stamp));
            self.notice = Some("Проверка отменена; новый результат не получен.".into());
            return None;
        }
        Some(self.storage_job(StorageKind::Recheck {
            stamp,
            mode,
            material: Box::new(material),
            artifact,
            checked_at,
        }))
    }
    pub fn abandon_unstarted_native(&mut self, generation: u64) {
        if self.completed(generation, PendingKind::Native) {
            if let QuarantinePage::Consent(stamp, _) = self.page {
                self.change(QuarantinePage::Detail(stamp));
            } else {
                self.change(QuarantinePage::Catalog);
                self.clear_detail();
            }
            self.notice = Some(
                "Проверка копии не началась: окно или выбранная область больше не активны.".into(),
            );
        }
    }
    pub fn show_recovery(&mut self, generation: u64) -> Option<QuarantineStorageJob> {
        if !self.current(generation) || !matches!(self.page, QuarantinePage::Catalog) {
            return None;
        }
        self.recovery.clear();
        self.linked_return = None;
        self.clear_detail();
        self.change(QuarantinePage::RecoveryList);
        Some(self.storage_job(StorageKind::Recovery(RecoveryRequest::first())))
    }
    pub fn move_recovery(&mut self, generation: u64, next: bool) -> Option<QuarantineStorageJob> {
        if !self.current(generation) || !matches!(self.page, QuarantinePage::RecoveryList) {
            return None;
        }
        let request = self.recovery.page_move(next)?;
        Some(self.storage_job(StorageKind::Recovery(request)))
    }
    pub fn recovery_inspect(&mut self, generation: u64, key: StepKey) -> bool {
        if !self.current(generation)
            || !matches!(self.page, QuarantinePage::RecoveryList)
            || self.recovery.row(key).is_none()
        {
            return false;
        }
        self.recovery.focused = Some(key);
        self.change(QuarantinePage::RecoveryDetail(key));
        true
    }
    pub fn recovery_step(&mut self, down: bool) -> Option<usize> {
        if self.busy() || !self.active || !matches!(self.page, QuarantinePage::RecoveryList) {
            return None;
        }
        self.recovery.step(down)
    }
    pub fn recovery_open_focused(&mut self) -> bool {
        self.recovery
            .focused
            .is_some_and(|key| self.recovery_inspect(self.generation, key))
    }
    pub fn recovery_history(&self, generation: u64, key: StepKey) -> Option<OperationId> {
        if !self.current(generation)
            || !matches!(self.page,QuarantinePage::RecoveryDetail(actual) if actual==key)
        {
            return None;
        }
        Some(self.recovery.row(key)?.intent.key.operation_id)
    }
    pub fn recovery_manifest(
        &mut self,
        generation: u64,
        key: StepKey,
    ) -> Option<QuarantineStorageJob> {
        if !self.current(generation)
            || !matches!(self.page,QuarantinePage::RecoveryDetail(actual) if actual==key)
        {
            return None;
        }
        let manifest = self.recovery.row(key)?.manifest?;
        let stamp = RecordStamp {
            id: manifest.id,
            revision: manifest.revision,
        };
        self.linked_return = Some(key);
        self.clear_detail();
        self.change(QuarantinePage::Detail(stamp));
        Some(self.storage_job(StorageKind::Detail(stamp)))
    }
    pub fn edit_policy(&mut self, generation: u64) -> bool {
        if !self.current(generation) || !matches!(self.page, QuarantinePage::Catalog) {
            return false;
        }
        let Some(catalog) = &self.catalog else {
            return false;
        };
        let draft = PolicyDraft {
            expected_revision: catalog.settings.revision,
            retention: catalog.settings.retention,
            quota: catalog.settings.quota,
        };
        self.change(QuarantinePage::Policy(draft));
        true
    }
    pub fn select_retention(&mut self, generation: u64, retention: QuarantineRetention) {
        if !self.current(generation) || !RETENTIONS.contains(&retention) {
            return;
        }
        if let QuarantinePage::Policy(draft) = &mut self.page {
            draft.retention = retention;
            self.generation = self.generation.wrapping_add(1);
        }
    }
    pub fn select_quota(&mut self, generation: u64, quota: QuarantineQuota) {
        if !self.current(generation) || !QUOTAS.contains(&quota) {
            return;
        }
        if let QuarantinePage::Policy(draft) = &mut self.page {
            draft.quota = quota;
            self.generation = self.generation.wrapping_add(1);
        }
    }
    pub fn policy_changed(&self) -> bool {
        let QuarantinePage::Policy(draft) = self.page else {
            return false;
        };
        self.catalog.as_ref().is_some_and(|catalog| {
            catalog.settings.revision == draft.expected_revision
                && (catalog.settings.retention != draft.retention
                    || catalog.settings.quota != draft.quota)
        })
    }
    pub fn save_policy(&mut self, generation: u64) -> Option<QuarantineStorageJob> {
        if !self.current(generation) || !self.policy_changed() {
            return None;
        }
        let QuarantinePage::Policy(draft) = self.page else {
            return None;
        };
        Some(self.storage_job(StorageKind::SavePolicy(draft)))
    }
    pub fn back(&mut self, generation: u64) -> bool {
        if !self.current(generation) {
            return false;
        }
        match self.page {
            QuarantinePage::Catalog => false,
            QuarantinePage::Consent(stamp, _) => {
                self.change(QuarantinePage::Detail(stamp));
                true
            }
            QuarantinePage::RecoveryDetail(_) => {
                self.change(QuarantinePage::RecoveryList);
                true
            }
            QuarantinePage::Detail(_) if self.linked_return.is_some() => {
                let key = self.linked_return.take().expect("checked linked return");
                self.clear_detail();
                self.change(QuarantinePage::RecoveryDetail(key));
                true
            }
            _ => {
                self.linked_return = None;
                self.clear_detail();
                self.change(QuarantinePage::Catalog);
                true
            }
        }
    }
    pub fn accept_storage(
        &mut self,
        completion: QuarantineStorageCompletion,
    ) -> Option<QuarantineNativeJob> {
        let kind = self.pending.as_ref()?.kind;
        if kind == PendingKind::Native || !self.completed(completion.generation, kind) {
            return None;
        }
        match completion.result {
            Ok(StorageData::Catalog { page, trail }) => {
                self.catalog = Some(page);
                self.trail = trail;
                self.selected = None;
            }
            Ok(StorageData::Recovery(response)) => {
                if !matches!(self.page, QuarantinePage::RecoveryList) {
                    return None;
                }
                let restarted = response.restarted;
                self.recovery.accept(*response);
                if restarted {
                    self.notice=Some("Журнал изменился; прежняя страница отброшена, получена новая первая страница.".into());
                }
            }
            Ok(StorageData::Detail(stamp, detail)) => {
                if !self.detail_matches(stamp, &detail) {
                    self.reject_changed_detail();
                } else {
                    self.detail = Some(*detail);
                }
            }
            Ok(StorageData::Prepared(stamp, mode, material)) => {
                let Some(material) = material.filter(|actual| {
                    self.current_detail(stamp)
                        .is_some_and(|detail| actual.matches_record(&detail.entry.record))
                }) else {
                    self.clear_detail();
                    if self.linked_return.take().is_some() {
                        self.recovery.clear();
                        self.change(QuarantinePage::RecoveryList);
                        self.error=Some("Квитанция отсутствует или изменилась; проверка не начата. Обновите список сверки.".into());
                    } else {
                        self.catalog = None;
                        self.change(QuarantinePage::Catalog);
                        self.error=Some("Квитанция отсутствует или изменилась; проверка не начата. Обновите каталог.".into());
                    }
                    return None;
                };
                if !matches!(self.page,QuarantinePage::Consent(actual,selected) if actual==stamp&&selected==mode)
                {
                    return None;
                }
                let (generation, cancel) = self.issue(PendingKind::Native);
                return Some(QuarantineNativeJob {
                    generation,
                    stamp,
                    mode,
                    material,
                    cancel,
                });
            }
            Ok(StorageData::Rechecked {
                stamp,
                mode,
                detail,
                artifact,
                checked_at,
            }) => {
                if !matches!(self.page,QuarantinePage::Consent(actual,selected) if actual==stamp&&selected==mode)
                {
                    return None;
                }
                if !self.detail_matches(stamp, &detail) {
                    self.reject_changed_detail();
                    return None;
                }
                self.change(QuarantinePage::Detail(stamp));
                self.detail = Some(*detail);
                self.observation = Some(artifact);
                self.observation_mode = Some(mode);
                self.checked_at = checked_at;
                self.notice=Some("Получен результат проверки сохранённой копии. Манифест не изменён; исходный объект не проверялся.".into());
            }
            Ok(StorageData::PolicySaved(settings)) => {
                if let Some(catalog) = self.catalog.as_mut() {
                    catalog.settings = settings;
                }
                self.change(QuarantinePage::Catalog);
                self.notice=Some("Настройки подтверждены для будущих резервных копий. Существующие сроки не меняются; удаление не запускалось.".into());
            }
            Err(error) => {
                self.clear_detail();
                if kind == PendingKind::Recovery || self.linked_return.take().is_some() {
                    self.recovery.clear();
                    self.change(QuarantinePage::RecoveryList);
                    self.error = Some(format!(
                        "{error} Обновите список сверки; текущая страница не подтверждена."
                    ));
                } else {
                    self.catalog = None;
                    self.change(QuarantinePage::Catalog);
                    self.error = Some(format!(
                        "{error} Обновите локальный каталог; текущий результат не подтверждён."
                    ));
                }
            }
        }
        None
    }
}
impl Drop for QuarantineState {
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_links_require_current_real_row_and_metadata_never_confirms_bytes() {
        let mut state = QuarantineState::default();
        let initial = state.enter().expect("manifest query");
        assert!(
            state
                .accept_storage(QuarantineStorageCompletion::failed(
                    initial.generation,
                    "fixture"
                ))
                .is_none()
        );
        let job = state
            .show_recovery(state.generation())
            .expect("explicit local recovery query");
        let key = StepKey {
            operation_id: OperationId::new(),
            step_index: 0,
            attempt: std::num::NonZeroU32::MIN,
        };
        assert!(state.recovery_history(job.generation, key).is_none());
        assert!(state.recovery_manifest(job.generation, key).is_none());
        state.leave();
        assert!(job.cancel.load(Ordering::Acquire));
        assert!(
            state
                .accept_storage(QuarantineStorageCompletion::failed(
                    job.generation,
                    "fixture"
                ))
                .is_none()
        );
        assert!(state.recovery.page.is_none());
        assert!(!state.busy());
        assert!(!artifact_matches_mode(
            CopyCheckMode::InspectMetadata,
            QuarantineArtifactObservation::BytesMatched
        ));
        assert!(!artifact_matches_mode(
            CopyCheckMode::InspectMetadata,
            QuarantineArtifactObservation::DigestMismatch
        ));
        assert!(!artifact_matches_mode(
            CopyCheckMode::VerifyBytes,
            QuarantineArtifactObservation::PresentUnverified
        ));
        assert!(artifact_matches_mode(
            CopyCheckMode::InspectMetadata,
            QuarantineArtifactObservation::PresentUnverified
        ));
        assert!(artifact_matches_mode(
            CopyCheckMode::VerifyBytes,
            QuarantineArtifactObservation::BytesMatched
        ));
    }
    #[test]
    fn departed_catalogue_never_accepts_a_late_job_or_enables_verification() {
        let mut state = QuarantineState::default();
        let job = state.enter().expect("local manifest request");
        let stamp = RecordStamp {
            id: QuarantineId::new(),
            revision: 1,
        };
        assert!(!state.can_verify(stamp));
        state.leave();
        assert!(job.cancel.load(Ordering::Acquire));
        assert!(
            state
                .accept_storage(QuarantineStorageCompletion::failed(
                    job.generation,
                    "fixture"
                ))
                .is_none()
        );
        assert!(!state.busy());
        assert!(state.catalog.is_none());
        assert!(!state.can_verify(stamp));
    }
}
