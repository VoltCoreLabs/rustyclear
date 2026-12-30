//! Explicit redacted export of one actual accepted historical comparison.
//! No generic file writer, raw UI bytes or selected source path. An admitted
//! write completion survives route/selection changes; only RAM display data.
use crate::snapshots::SnapshotAppKey;
use rustyclear_domain::{
    MAX_SNAPSHOT_EXPORT_BYTES, SnapshotExportFormat, SnapshotExportWriteResult,
    SnapshotExportWriteStatus, WindowsText, snapshot_export_destination_label,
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
    fn request(self, format: SnapshotExportFormat) -> SnapshotExportRequest {
        SnapshotExportRequest {
            comparison: SnapshotCompareRequest {
                application_id: self.app.id,
                a: self.a,
                b: self.b,
            },
            generation: self.comparison_generation,
            format,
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
    pub format: SnapshotExportFormat,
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
fn safe_destination(path: &str, format: SnapshotExportFormat) -> bool {
    WindowsText::new(path.encode_utf16().collect())
        .is_ok_and(|text| snapshot_export_destination_label(&text, format).as_deref() == Some(path))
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
                                &self.binding.request(self.stamp.format),
                                &expected,
                                &self.cancel,
                            )
                            .map_err(ExportFailure::from_storage)?;
                        if packet.document() != &expected
                            || packet.format() != self.stamp.format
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
                        if packet.format() != self.stamp.format
                            || target.format() != self.stamp.format
                            || !safe_destination(&expected_destination, self.stamp.format)
                            || target.display_path() != expected_destination
                        {
                            return Err(ExportFailure::InvalidDestination);
                        }
                        let expected_bytes = packet.byte_count();
                        let result = store
                            .save_snapshot_export(
                                packet,
                                &self.binding.request(self.stamp.format),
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
    Format,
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
    pub format: SnapshotExportFormat,
    pub outcome: Result<SnapshotExportWriteResult, ExportFailure>,
    pub expected_bytes: u32,
    pub path: Option<String>,
    binding: ExportBinding,
}
#[derive(Default)]
pub(crate) struct ExportView {
    generation: u64,
    pub binding: Option<ExportBinding>,
    pub format: Option<SnapshotExportFormat>,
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
    pub fn pending_format(&self) -> Option<SnapshotExportFormat> {
        self.pending.as_ref().map(|pending| pending.stamp.format)
    }
    pub fn pending_label(&self) -> Option<&'static str> {
        let pending = self.pending.as_ref()?;
        Some(
            match (pending.stamp.stage, pending.cancel.load(Ordering::Acquire)) {
                (Stage::Write, true) => {
                    "Отмена запрошена. Если файл уже создан, итог может быть частичным; ждём фактический результат."
                }
                (Stage::Write, false) => match pending.stamp.format {
                    SnapshotExportFormat::Json => {
                        "Сохраняем новый локальный JSON; существующие файлы не перезаписываются."
                    }
                    SnapshotExportFormat::Csv => {
                        "Сохраняем новый локальный CSV; существующие файлы не перезаписываются."
                    }
                    SnapshotExportFormat::Html => {
                        "Сохраняем новый локальный HTML; существующие файлы не перезаписываются."
                    }
                },
                (Stage::Prepare, true) | (Stage::Picker, true) => {
                    "Отмена запрошена; поздний результат подготовки не будет применён."
                }
                (Stage::Prepare, false) => match pending.stamp.format {
                    SnapshotExportFormat::Json => {
                        "Перепроверяем обе записи и готовим обезличенный JSON."
                    }
                    SnapshotExportFormat::Csv => {
                        "Перепроверяем обе записи и готовим обезличенный CSV."
                    }
                    SnapshotExportFormat::Html => {
                        "Перепроверяем обе записи и готовим обезличенный HTML."
                    }
                },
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
        format: SnapshotExportFormat,
        expected_bytes: u32,
        path: Option<String>,
    ) -> (ExportStamp, Arc<AtomicBool>) {
        self.bump();
        let stamp = ExportStamp {
            generation: self.generation,
            stage,
            format,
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
    pub fn open(&mut self, binding: ExportBinding) -> bool {
        if self.visible() || self.busy() || self.receipt.is_some() {
            return false;
        }
        self.bump();
        self.binding = Some(binding);
        self.format = None;
        self.phase = ExportPhase::Format;
        self.notice = None;
        true
    }
    pub fn select_format(&mut self, generation: u64, format: SnapshotExportFormat) -> bool {
        if generation != self.generation
            || self.phase != ExportPhase::Format
            || self.binding.is_none()
            || self.busy()
        {
            return false;
        }
        if self.format != Some(format) {
            self.clear_prepared();
            self.format = Some(format);
            self.notice = None;
            self.bump();
        }
        true
    }
    pub fn prepare(
        &mut self,
        generation: u64,
        format: SnapshotExportFormat,
        report: Arc<SnapshotCompareReport>,
    ) -> Option<ExportJob> {
        let binding = self.binding?;
        if self.generation != generation
            || self.phase != ExportPhase::Format
            || self.format != Some(format)
            || self.busy()
            || self.receipt.is_some()
            || report.a != binding.a
            || report.b != binding.b
        {
            return None;
        }
        self.phase = ExportPhase::Preparing;
        self.notice = None;
        let (stamp, cancel) = self.issue(binding, Stage::Prepare, format, 0, None);
        Some(ExportJob {
            stamp,
            binding,
            request: Request::Prepare(report),
            cancel,
        })
    }
    pub fn begin_picker(
        &mut self,
        generation: u64,
        format: SnapshotExportFormat,
    ) -> Option<(ExportStamp, Arc<AtomicBool>)> {
        if self.generation != generation
            || self.busy()
            || !matches!(self.phase, ExportPhase::Preview | ExportPhase::Destination)
            || self.format != Some(format)
            || self
                .packet
                .as_ref()
                .is_none_or(|p| !p.is_current() || p.format() != format)
        {
            return None;
        }
        let binding = self.binding?;
        self.target = None;
        self.display_path = None;
        self.notice = None;
        self.phase = ExportPhase::Choosing;
        Some(self.issue(binding, Stage::Picker, format, 0, None))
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
            || self.format != Some(stamp.format)
            || self
                .packet
                .as_ref()
                .is_none_or(|p| p.format() != stamp.format)
            || self.phase != ExportPhase::Choosing
        {
            return;
        }
        if self.expire() {
            return;
        }
        match result {
            Ok(Some(target))
                if target.format() == stamp.format
                    && safe_destination(target.display_path(), stamp.format) =>
            {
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
    pub fn begin_write(
        &mut self,
        generation: u64,
        format: SnapshotExportFormat,
    ) -> Option<ExportJob> {
        if self.generation != generation
            || self.busy()
            || self.phase != ExportPhase::Destination
            || self.format != Some(format)
            || self
                .packet
                .as_ref()
                .is_none_or(|p| !p.is_current() || p.format() != format)
        {
            return None;
        }
        let binding = self.binding?;
        let path = self.display_path.as_ref()?.clone();
        if self
            .target
            .as_ref()
            .is_none_or(|target| target.format() != format || target.display_path() != path)
            || !safe_destination(&path, format)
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
        let (stamp, cancel) = self.issue(
            binding,
            Stage::Write,
            format,
            expected_bytes,
            Some(path.clone()),
        );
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
        self.format = None;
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
                    && self.format == Some(pending.stamp.format)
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
                    format: pending.stamp.format,
                    outcome,
                    expected_bytes: pending.expected_bytes,
                    path,
                    binding: pending.binding,
                });
                self.binding = None;
                self.format = None;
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
                    && self.format == Some(pending.stamp.format)
                    && self.phase == ExportPhase::Preparing =>
            {
                match result {
                    Ok(packet)
                        if packet.is_current() && packet.format() == pending.stamp.format =>
                    {
                        self.packet = Some(packet);
                        self.prepared_epoch = Some(pending.stamp.generation);
                        self.phase = ExportPhase::Preview;
                        false
                    }
                    Ok(packet) => {
                        let error = if packet.format() != pending.stamp.format {
                            ExportFailure::Changed
                        } else {
                            ExportFailure::Expired
                        };
                        self.phase = ExportPhase::Error(error);
                        error.invalidates_source()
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
                    format: pending.stamp.format,
                    outcome: Ok(unknown_outcome()),
                    expected_bytes: pending.expected_bytes,
                    path: None,
                    binding: pending.binding,
                });
                self.binding = None;
                self.format = None;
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
        use SnapshotExportFormat::{Csv, Html, Json};
        let source = binding();
        let mut view = ExportView::default();
        assert!(view.open(source));
        assert!(view.format.is_none());
        let initial_generation = view.generation();
        assert!(view.select_format(initial_generation, Csv));
        assert!(!view.select_format(initial_generation, Html));
        assert!(view.select_format(view.generation(), Html));
        assert_eq!(view.format, Some(Html));
        assert!(view.begin_picker(view.generation(), Json).is_none());
        assert!(view.begin_write(view.generation(), Csv).is_none());
        view.leave();
        assert!(view.format.is_none());

        assert!(view.open(source));
        assert!(view.select_format(view.generation(), Csv));
        view.phase = ExportPhase::Writing;
        let path = r"C:\Users\Fixture\Documents\sample.csv";
        assert!(safe_destination(path, Csv));
        assert!(!safe_destination(path, Json));
        assert!(safe_destination(
            r"C:\Users\Fixture\Documents\sample.HTML",
            Html
        ));
        assert!(!safe_destination(
            r"C:\Users\Fixture\Documents\NUL.json",
            Json
        ));
        assert!(!safe_destination(r"C:\.json", Json));
        let (stamp, _) = view.issue(source, Stage::Write, Csv, 20, Some(path.into()));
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
        assert_eq!(receipt.format, Csv);
        assert!(receipt.path.is_none());
        assert!(!view.acknowledge(stamp.generation.wrapping_add(1)));
        assert!(view.acknowledge(stamp.generation));
        assert!(view.open(source));
        assert!(view.select_format(view.generation(), Html));
        view.phase = ExportPhase::Writing;
        let (stamp, _) = view.issue(
            source,
            Stage::Write,
            Html,
            20,
            Some(r"C:\Users\Fixture\Documents\sample.html".into()),
        );
        view.accept(ExportCompletion::failed(stamp, true), Some(source));
        let receipt = view.receipt.as_ref().unwrap();
        let Ok(written) = receipt.outcome else {
            panic!("expected an unknown write outcome");
        };
        assert_eq!(written.status, SnapshotExportWriteStatus::OutcomeUnknown);
        assert_eq!(receipt.format, Html);
        assert!(receipt.path.is_none());
        assert!(view.acknowledge(stamp.generation));
        assert!(view.open(source));
        assert!(view.select_format(view.generation(), Json));
        view.phase = ExportPhase::Writing;
        let (stamp, _) = view.issue(
            source,
            Stage::Write,
            Json,
            20,
            Some(r"C:\Users\Fixture\Documents\sample.json".into()),
        );
        view.accept(ExportCompletion::failed(stamp, false), Some(source));
        let receipt = view.receipt.as_ref().unwrap();
        assert!(matches!(receipt.outcome, Err(ExportFailure::NotSubmitted)));
        assert_eq!(receipt.format, Json);
        assert!(receipt.path.is_none());
    }
}
