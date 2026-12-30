//! Explicit redacted export of one actual accepted historical comparison.
//! No generic file writer, raw UI bytes or selected source path. An admitted
//! write completion survives route/selection changes; only RAM display data.
use crate::snapshots::SnapshotAppKey;
use rustyclear_domain::{
    MAX_SNAPSHOT_EXPORT_BYTES, SnapshotExportWriteResult, SnapshotExportWriteStatus, WindowsText,
    snapshot_label_safe, snapshot_literal_file_path_valid,
};
use rustyclear_storage::{
    PreparedSnapshotExport, SnapshotChoice, SnapshotCompareReport, SnapshotCompareRequest,
    SnapshotExportRequest, StorageError, Store, project_snapshot_export,
};
use rustyclear_windows::snapshot_export::{SnapshotExportPickerError, SnapshotExportTarget};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExportBinding {
    pub app: SnapshotAppKey,
    pub comparison_generation: u64,
    pub a: SnapshotChoice,
    pub b: SnapshotChoice,
}
impl ExportBinding {
    fn request(self) -> SnapshotExportRequest {
        SnapshotExportRequest {
            comparison: SnapshotCompareRequest {
                application_id: self.app.id,
                a: self.a,
                b: self.b,
            },
            generation: self.comparison_generation,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExportFailure {
    Owner,
    Scope,
    Changed,
    Incompatible,
    Cancelled,
    Limit,
    Expired,
    Unavailable,
    NotSubmitted,
    InvalidDestination,
}
impl ExportFailure {
    fn from_storage(error: StorageError) -> Self {
        match error {
            StorageError::SnapshotOwnerUnavailable => Self::Owner,
            StorageError::SnapshotScopeUnavailable => Self::Scope,
            StorageError::SnapshotChanged => Self::Changed,
            StorageError::SnapshotIncompatible(_) => Self::Incompatible,
            StorageError::SnapshotCancelled => Self::Cancelled,
            StorageError::SnapshotLimit => Self::Limit,
            _ => Self::Unavailable,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Owner => "Текущий пользователь не подтверждён.",
            Self::Scope => "Точная область выбранного приложения не подтверждена.",
            Self::Changed => {
                "Выбранное сравнение или подготовленный документ больше не подтверждены."
            }
            Self::Incompatible => "Недостаточно точных сохранённых метаданных для экспорта.",
            Self::Cancelled => "Локальный запрос отменён до создания файла.",
            Self::Limit => "Достигнут предел локальной проверки или размера.",
            Self::Expired => "Срок подготовки экспорта истёк; вернитесь к сравнению.",
            Self::Unavailable => "Локальная подготовка или перепроверка недоступна.",
            Self::NotSubmitted => {
                "Локальный исполнитель занят или недоступен; запрос ему не передан, файл этим запросом не создан."
            }
            Self::InvalidDestination => "Полный выбранный путь не подтверждён.",
        }
    }
    fn invalidates_source(self) -> bool {
        matches!(self, Self::Owner | Self::Scope | Self::Changed)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Prepare,
    Picker,
    Write,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExportStamp {
    generation: u64,
    stage: Stage,
}
struct SaveRequest {
    packet: PreparedSnapshotExport,
    target: SnapshotExportTarget,
    expected_destination: String,
}
enum Request {
    Prepare(Arc<SnapshotCompareReport>),
    Save(Box<SaveRequest>),
}
enum Response {
    Prepared(Result<Box<PreparedSnapshotExport>, ExportFailure>),
    Written(Result<SnapshotExportWriteResult, ExportFailure>),
}
pub(crate) struct ExportJob {
    pub stamp: ExportStamp,
    binding: ExportBinding,
    request: Request,
    cancel: Arc<AtomicBool>,
}
pub(crate) struct ExportCompletion {
    stamp: ExportStamp,
    response: Response,
}
fn unknown_outcome() -> SnapshotExportWriteResult {
    SnapshotExportWriteResult {
        status: SnapshotExportWriteStatus::OutcomeUnknown,
        bytes_written: 0,
    }
}
fn safe_destination(path: &str) -> bool {
    let bytes = path.as_bytes();
    let units: Vec<u16> = path.encode_utf16().collect();
    if !(4..=259).contains(&units.len())
        || !snapshot_label_safe(path)
        || !bytes.first().is_some_and(u8::is_ascii_alphabetic)
        || bytes.get(1..3) != Some(b":\\".as_slice())
        || !WindowsText::new(units).is_ok_and(|text| snapshot_literal_file_path_valid(&text))
    {
        return false;
    }
    let Some(leaf) = path.rsplit('\\').next() else {
        return false;
    };
    leaf.len() > 5
        && leaf
            .as_bytes()
            .get(leaf.len() - 5..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(b".json"))
}

impl ExportCompletion {
    pub fn failed(stamp: ExportStamp, submitted: bool) -> Self {
        Self {
            stamp,
            response: if stamp.stage == Stage::Write {
                Response::Written(if submitted {
                    // The result channel disconnected after submission.
                    Ok(unknown_outcome())
                } else {
                    Err(ExportFailure::NotSubmitted)
                })
            } else {
                Response::Prepared(Err(ExportFailure::Unavailable))
            },
        }
    }
}
impl ExportJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> ExportCompletion {
        let response = match self.request {
            Request::Prepare(report) => {
                Response::Prepared(opened.map_err(|_| ExportFailure::Unavailable).and_then(
                    |store| {
                        if self.cancel.load(Ordering::Acquire) {
                            return Err(ExportFailure::Cancelled);
                        }
                        if report.a != self.binding.a
                            || report.b != self.binding.b
                            || self.binding.a.application_id != self.binding.app.id
                            || self.binding.b.application_id != self.binding.app.id
                            || self.binding.a.id == self.binding.b.id
                        {
                            return Err(ExportFailure::Changed);
                        }
                        let expected = project_snapshot_export(&report)
                            .map_err(ExportFailure::from_storage)?;
                        let packet = store
                            .prepare_snapshot_export(
                                &self.binding.request(),
                                &expected,
                                &self.cancel,
                            )
                            .map_err(ExportFailure::from_storage)?;
                        if packet.document() != &expected
                            || packet.byte_count() == 0
                            || packet.byte_count() as usize > MAX_SNAPSHOT_EXPORT_BYTES
                        {
                            return Err(ExportFailure::Changed);
                        }
                        if !packet.is_current() {
                            return Err(ExportFailure::Expired);
                        }
                        Ok(Box::new(packet))
                    },
                ))
            }
            Request::Save(request) => {
                Response::Written(opened.map_err(|_| ExportFailure::Unavailable).and_then(
                    |store| {
                        let SaveRequest {
                            packet,
                            target,
                            expected_destination,
                        } = *request;
                        if self.cancel.load(Ordering::Acquire) {
                            return Err(ExportFailure::Cancelled);
                        }
                        if !packet.is_current() {
                            return Err(ExportFailure::Expired);
                        }
                        if !safe_destination(&expected_destination)
                            || target.display_path() != expected_destination
                        {
                            return Err(ExportFailure::InvalidDestination);
                        }
                        let expected_bytes = packet.byte_count();
                        let result = store
                            .save_snapshot_export(
                                packet,
                                &self.binding.request(),
                                target,
                                &expected_destination,
                                &self.cancel,
                            )
                            .map_err(ExportFailure::from_storage)?;
                        // Any contradictory completion after the writer may have made
                        // a file. Never turn it into a fictitious pre-create failure.
                        Ok(if result.validate(expected_bytes).is_ok() {
                            result
                        } else {
                            unknown_outcome()
                        })
                    },
                ))
            }
        };
        ExportCompletion {
            stamp: self.stamp,
            response,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ExportPhase {
    #[default]
    Idle,
    Preparing,
    Preview,
    Choosing,
    Destination,
    Writing,
    Error(ExportFailure),
}
struct Pending {
    stamp: ExportStamp,
    binding: ExportBinding,
    cancel: Arc<AtomicBool>,
    expected_bytes: u32,
    path: Option<String>,
}
pub(crate) struct ExportReceipt {
    pub generation: u64,
    pub outcome: Result<SnapshotExportWriteResult, ExportFailure>,
    pub expected_bytes: u32,
    pub path: Option<String>,
    binding: ExportBinding,
}
#[derive(Default)]
pub(crate) struct ExportView {
    generation: u64,
    pub binding: Option<ExportBinding>,
    pub phase: ExportPhase,
    packet: Option<Box<PreparedSnapshotExport>>,
    prepared_epoch: Option<u64>,
    target: Option<SnapshotExportTarget>,
    display_path: Option<String>,
    pending: Option<Pending>,
    pub receipt: Option<ExportReceipt>,
    pub notice: Option<&'static str>,
}
impl ExportView {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn visible(&self) -> bool {
        self.phase != ExportPhase::Idle
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn writing(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.stamp.stage == Stage::Write)
    }
    pub fn cancel_generation(&self) -> Option<u64> {
        self.pending
            .as_ref()
            .filter(|p| !p.cancel.load(Ordering::Acquire))
            .map(|p| p.stamp.generation)
    }
    pub fn packet(&self) -> Option<&PreparedSnapshotExport> {
        self.packet.as_deref()
    }
    pub fn destination(&self) -> Option<&str> {
        self.display_path.as_deref()
    }
    pub fn pending_label(&self) -> Option<&'static str> {
        let pending = self.pending.as_ref()?;
        Some(
            match (pending.stamp.stage, pending.cancel.load(Ordering::Acquire)) {
                (Stage::Write, true) => {
                    "Отмена запрошена. Если файл уже создан, итог может быть частичным; ждём фактический результат."
                }
                (Stage::Write, false) => {
                    "Сохраняем новый локальный файл; существующие файлы не перезаписываются."
                }
                (Stage::Prepare, true) | (Stage::Picker, true) => {
                    "Отмена запрошена; поздний результат подготовки не будет применён."
                }
                (Stage::Prepare, false) => {
                    "Повторно проверяем обе сохранённые записи и готовим редактированный JSON."
                }
                (Stage::Picker, false) => "Выбор локального файла; запись не начата.",
            },
        )
    }
    fn bump(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }
    pub fn expiry_anchor(&self) -> Option<u64> {
        self.prepared_epoch
    }
    fn clear_prepared(&mut self) {
        self.packet = None;
        self.prepared_epoch = None;
        self.target = None;
        self.display_path = None;
    }
    fn issue(
        &mut self,
        binding: ExportBinding,
        stage: Stage,
        expected_bytes: u32,
        path: Option<String>,
    ) -> (ExportStamp, Arc<AtomicBool>) {
        self.bump();
        let stamp = ExportStamp {
            generation: self.generation,
            stage,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            stamp,
            binding,
            cancel: cancel.clone(),
            expected_bytes,
            path,
        });
        (stamp, cancel)
    }
    pub fn open(
        &mut self,
        binding: ExportBinding,
        report: Arc<SnapshotCompareReport>,
    ) -> Option<ExportJob> {
        if self.visible()
            || self.busy()
            || self.receipt.is_some()
            || report.a != binding.a
            || report.b != binding.b
        {
            return None;
        }
        self.binding = Some(binding);
        self.phase = ExportPhase::Preparing;
        self.notice = None;
        let (stamp, cancel) = self.issue(binding, Stage::Prepare, 0, None);
        Some(ExportJob {
            stamp,
            binding,
            request: Request::Prepare(report),
            cancel,
        })
    }
    pub fn begin_picker(&mut self, generation: u64) -> Option<(ExportStamp, Arc<AtomicBool>)> {
        if self.generation != generation
            || self.busy()
            || !matches!(self.phase, ExportPhase::Preview | ExportPhase::Destination)
            || self.packet.as_ref().is_none_or(|p| !p.is_current())
        {
            return None;
        }
        let binding = self.binding?;
        self.target = None;
        self.display_path = None;
        self.notice = None;
        self.phase = ExportPhase::Choosing;
        Some(self.issue(binding, Stage::Picker, 0, None))
    }
    pub fn accept_picker(
        &mut self,
        stamp: ExportStamp,
        result: Result<Option<SnapshotExportTarget>, SnapshotExportPickerError>,
        current: Option<ExportBinding>,
    ) {
        if self
            .pending
            .as_ref()
            .is_none_or(|p| p.stamp != stamp || p.stamp.stage != Stage::Picker)
        {
            return;
        }
        let pending = self.pending.take().expect("checked picker");
        if pending.cancel.load(Ordering::Acquire)
            || stamp.generation != self.generation
            || self.binding != Some(pending.binding)
            || current != self.binding
            || self.phase != ExportPhase::Choosing
        {
            return;
        }
        if self.expire() {
            return;
        }
        match result {
            Ok(Some(target)) if safe_destination(target.display_path()) => {
                self.display_path = Some(target.display_path().to_owned());
                self.target = Some(target);
                self.phase = ExportPhase::Destination;
            }
            Ok(None) => {
                self.phase = ExportPhase::Preview;
                self.notice = Some("Выбор файла отменён. Запись не выполнялась.");
            }
            _ => {
                self.phase = ExportPhase::Preview;
                self.notice = Some("Безопасный полный путь не получен. Запись не выполнялась.");
            }
        }
    }
    pub fn begin_write(&mut self, generation: u64) -> Option<ExportJob> {
        if self.generation != generation
            || self.busy()
            || self.phase != ExportPhase::Destination
            || self.packet.as_ref().is_none_or(|p| !p.is_current())
        {
            return None;
        }
        let binding = self.binding?;
        let path = self.display_path.as_ref()?.clone();
        if self
            .target
            .as_ref()
            .is_none_or(|target| target.display_path() != path)
            || !safe_destination(&path)
        {
            return None;
        }
        let packet = *self.packet.take()?;
        self.prepared_epoch = None;
        let expected_bytes = packet.byte_count();
        let target = self.target.take()?;
        self.display_path = None;
        self.notice = None;
        self.phase = ExportPhase::Writing;
        let (stamp, cancel) = self.issue(binding, Stage::Write, expected_bytes, Some(path.clone()));
        Some(ExportJob {
            stamp,
            binding,
            request: Request::Save(Box::new(SaveRequest {
                packet,
                target,
                expected_destination: path,
            })),
            cancel,
        })
    }
    pub fn cancel(&mut self, generation: u64) -> bool {
        let Some(pending) = &self.pending else {
            return false;
        };
        if pending.stamp.generation != generation || pending.cancel.load(Ordering::Acquire) {
            return false;
        }
        if pending.stamp.stage == Stage::Write {
            pending.cancel.store(true, Ordering::Release);
        } else {
            self.leave();
        }
        true
    }
    pub fn leave(&mut self) {
        if let Some(pending) = &mut self.pending {
            pending.cancel.store(true, Ordering::Release);
            pending.path = None;
        }
        if let Some(receipt) = &mut self.receipt {
            receipt.path = None;
        }
        self.bump();
        self.binding = None;
        self.phase = ExportPhase::Idle;
        self.clear_prepared();
        self.notice = None;
    }
    pub fn retain_current(&mut self, current: Option<ExportBinding>) {
        if self.binding.is_some() && self.binding != current {
            self.leave();
        }
        if let Some(receipt) = &mut self.receipt
            && Some(receipt.binding) != current
        {
            receipt.path = None;
        }
    }
    pub fn expire(&mut self) -> bool {
        if self
            .packet
            .as_ref()
            .is_none_or(|packet| packet.is_current())
        {
            return false;
        }
        if let Some(pending) = &self.pending {
            pending.cancel.store(true, Ordering::Release);
        }
        self.bump();
        self.clear_prepared();
        self.phase = ExportPhase::Error(ExportFailure::Expired);
        true
    }
    pub fn accept(&mut self, completion: ExportCompletion, current: Option<ExportBinding>) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|pending| pending.stamp != completion.stamp)
        {
            return false;
        }
        let pending = self.pending.take().expect("checked export job");
        match (pending.stamp.stage, completion.response) {
            (Stage::Write, Response::Written(outcome)) => {
                let outcome = match outcome {
                    Ok(result) if result.validate(pending.expected_bytes).is_err() => {
                        Ok(unknown_outcome())
                    }
                    other => other,
                };
                let same_source = current == Some(pending.binding);
                let same_scope = self.binding == Some(pending.binding)
                    && same_source
                    && !pending.cancel.load(Ordering::Acquire)
                    && self.generation == pending.stamp.generation;
                let path = if same_scope
                    && matches!(outcome,Ok(result) if matches!(result.status,SnapshotExportWriteStatus::Saved|SnapshotExportWriteStatus::AlreadyExists))
                {
                    pending.path
                } else {
                    None
                };
                let invalidated = matches!(outcome,Err(error) if error.invalidates_source())
                    || matches!(outcome,Ok(result) if result.status==SnapshotExportWriteStatus::OwnerChangedBeforeCreate);
                self.receipt = Some(ExportReceipt {
                    generation: pending.stamp.generation,
                    outcome,
                    expected_bytes: pending.expected_bytes,
                    path,
                    binding: pending.binding,
                });
                self.binding = None;
                self.phase = ExportPhase::Idle;
                self.clear_prepared();
                self.notice = None;
                self.bump();
                invalidated && same_source
            }
            (Stage::Prepare, Response::Prepared(result))
                if !pending.cancel.load(Ordering::Acquire)
                    && self.generation == pending.stamp.generation
                    && self.binding == Some(pending.binding)
                    && current == self.binding
                    && self.phase == ExportPhase::Preparing =>
            {
                match result {
                    Ok(packet) if packet.is_current() => {
                        self.packet = Some(packet);
                        self.prepared_epoch = Some(pending.stamp.generation);
                        self.phase = ExportPhase::Preview;
                        false
                    }
                    Ok(_) => {
                        self.phase = ExportPhase::Error(ExportFailure::Expired);
                        false
                    }
                    Err(error) => {
                        self.phase = ExportPhase::Error(error);
                        error.invalidates_source()
                    }
                }
            }
            (Stage::Write, _) => {
                self.receipt = Some(ExportReceipt {
                    generation: pending.stamp.generation,
                    outcome: Ok(unknown_outcome()),
                    expected_bytes: pending.expected_bytes,
                    path: None,
                    binding: pending.binding,
                });
                self.binding = None;
                self.phase = ExportPhase::Idle;
                self.clear_prepared();
                self.bump();
                false
            }
            _ => false,
        }
    }
    pub fn acknowledge(&mut self, generation: u64) -> bool {
        if self
            .receipt
            .as_ref()
            .is_none_or(|receipt| receipt.generation != generation)
        {
            return false;
        }
        self.receipt = None;
        true
    }
}
impl Drop for ExportView {
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        ApplicationId, EvidenceFileScope, EvidenceScanId, EvidenceScanMode, PlanId, PlanRevision,
        SnapshotObservedPrimary, TimestampMs,
    };
    use rustyclear_storage::PlanVersion;
    fn binding() -> ExportBinding {
        let app = SnapshotAppKey {
            id: ApplicationId::new(),
            catalog_generation: 2,
        };
        let t = TimestampMs::new(1).unwrap();
        let a = SnapshotChoice {
            id: EvidenceScanId::new(),
            application_id: app.id,
            version: PlanVersion {
                id: PlanId::new(),
                revision: PlanRevision::new(1).unwrap(),
            },
            observed_at: t,
            started_at: t,
            finished_at: t,
            row_count: 0,
            primary: SnapshotObservedPrimary::Arp,
            mode: Some(EvidenceScanMode::Quick),
            file_scope: Some(EvidenceFileScope::InstallTreeOnly),
        };
        ExportBinding {
            app,
            comparison_generation: 4,
            a,
            b: SnapshotChoice {
                id: EvidenceScanId::new(),
                ..a
            },
        }
    }
    #[test]
    fn late_creation_result_survives_route_loss_without_destination() {
        let source = binding();
        let mut view = ExportView::default();
        view.binding = Some(source);
        view.phase = ExportPhase::Writing;
        let path = r"C:\Users\Fixture\Documents\sample.json";
        assert!(safe_destination(path));
        assert!(!safe_destination(r"C:\Users\Fixture\Documents\NUL.json"));
        assert!(!safe_destination(r"C:\.json"));
        let (stamp, _) = view.issue(source, Stage::Write, 20, Some(path.into()));
        view.leave();
        assert!(!view.accept(
            ExportCompletion {
                stamp,
                response: Response::Written(Ok(SnapshotExportWriteResult {
                    status: SnapshotExportWriteStatus::CreatedUnverified,
                    bytes_written: 3
                }))
            },
            None
        ));
        let receipt = view.receipt.as_ref().unwrap();
        let Ok(written) = receipt.outcome else {
            panic!("expected a recorded creation result");
        };
        assert_eq!(written.status, SnapshotExportWriteStatus::CreatedUnverified);
        assert_eq!(written.bytes_written, 3);
        assert!(receipt.path.is_none());
        assert!(!view.acknowledge(stamp.generation.wrapping_add(1)));
        assert!(view.acknowledge(stamp.generation));
        view.binding = Some(source);
        view.phase = ExportPhase::Writing;
        let (stamp, _) = view.issue(source, Stage::Write, 20, Some(path.into()));
        view.accept(ExportCompletion::failed(stamp, true), Some(source));
        let Ok(written) = view.receipt.as_ref().unwrap().outcome else {
            panic!("expected an unknown write outcome");
        };
        assert_eq!(written.status, SnapshotExportWriteStatus::OutcomeUnknown);
        assert!(view.receipt.as_ref().unwrap().path.is_none());
        assert!(view.acknowledge(stamp.generation));
        view.binding = Some(source);
        view.phase = ExportPhase::Writing;
        let (stamp, _) = view.issue(source, Stage::Write, 20, Some(path.into()));
        view.accept(ExportCompletion::failed(stamp, false), Some(source));
        let receipt = view.receipt.as_ref().unwrap();
        assert!(matches!(receipt.outcome, Err(ExportFailure::NotSubmitted)));
        assert!(receipt.path.is_none());
    }
}
