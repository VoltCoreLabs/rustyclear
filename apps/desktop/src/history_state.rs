//! Bounded, read-only history navigation. A request generation and exact
//! typed operation/cursor bind every completion, row activation and copied
//! numeric code. This module has no executor or storage mutation command.
use rustyclear_domain::{
    AuditSequence, NativeErrorCode, OperationAuditEvent, OperationId, StepDisposition,
};
use rustyclear_storage::{
    HistoryAuditPage, HistoryCursor, HistoryDetail, HistoryPage, HistoryStepPage, Store,
};
use rustyclear_ui::components::HistoryErrorLocation;

const PAGE_LIMIT: u32 = 50;
const BACK_LIMIT: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HistoryQuery {
    List(Option<HistoryCursor>),
    Detail(OperationId),
    Steps(OperationId, Option<u32>),
    Audit(OperationId, Option<AuditSequence>),
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct HistoryRequest {
    pub generation: u64,
    pub query: HistoryQuery,
}
impl HistoryRequest {
    pub fn read(self, db: &Store) -> Result<HistoryData, String> {
        let result = match self.query {
            HistoryQuery::List(after) => db
                .history_page_after(after, PAGE_LIMIT)
                .map(HistoryData::List),
            HistoryQuery::Detail(id) => {
                return db
                    .history_detail(id)
                    .map_err(|e| e.to_string())?
                    .map(|detail| HistoryData::Detail(Box::new(detail)))
                    .ok_or_else(|| "Запись операции не найдена. Вернитесь к списку.".to_owned());
            }
            HistoryQuery::Steps(id, after) => db
                .history_step_page(id, after, PAGE_LIMIT)
                .map(HistoryData::Steps),
            HistoryQuery::Audit(id, after) => db
                .history_audit_page(id, after, PAGE_LIMIT)
                .map(HistoryData::Audit),
        };
        result.map_err(|e| e.to_string())
    }
}

pub(crate) enum HistoryData {
    List(HistoryPage),
    Detail(Box<HistoryDetail>),
    Steps(HistoryStepPage),
    Audit(HistoryAuditPage),
}
pub(crate) struct HistoryCompletion {
    pub request: HistoryRequest,
    pub result: Result<HistoryData, String>,
}

pub(crate) enum HistoryRead {
    Idle,
    Loading,
    Ready,
    Error(String),
}

/// The cursor is always supplied by SQLite, never an offset guessed by the UI.
/// Keep a bounded recent trail; Refresh can return to the newest page at any time.
struct Trail<T> {
    current: Option<T>,
    back: std::collections::VecDeque<Option<T>>,
    number: u64,
}
impl<T> Default for Trail<T> {
    fn default() -> Self {
        Self {
            current: None,
            back: std::collections::VecDeque::new(),
            number: 1,
        }
    }
}
impl<T: Copy> Trail<T> {
    fn next(&mut self, cursor: T) -> Option<T> {
        if self.back.len() >= BACK_LIMIT {
            self.back.pop_front();
        }
        self.back.push_back(self.current);
        self.number = self.number.saturating_add(1);
        self.current = Some(cursor);
        self.current
    }
    fn previous(&mut self) -> Option<Option<T>> {
        let cursor = self.back.pop_back()?;
        self.number = self.number.saturating_sub(1);
        self.current = cursor;
        Some(cursor)
    }
}

pub(crate) struct HistoryView {
    pub active: bool,
    pub read: HistoryRead,
    pub page: Option<HistoryPage>,
    pub detail_id: Option<OperationId>,
    pub detail: Option<Box<HistoryDetail>>,
    pub return_focus: Option<OperationId>,
    pub copy_feedback: Option<&'static str>,
    generation: u64,
    pending: Option<HistoryRequest>,
    retry: Option<HistoryQuery>,
    list_trail: Trail<HistoryCursor>,
    step_trail: Trail<u32>,
    audit_trail: Trail<AuditSequence>,
}
impl Default for HistoryView {
    fn default() -> Self {
        Self {
            active: false,
            read: HistoryRead::Idle,
            page: None,
            detail_id: None,
            detail: None,
            return_focus: None,
            copy_feedback: None,
            generation: 0,
            pending: None,
            retry: None,
            list_trail: Trail::default(),
            step_trail: Trail::default(),
            audit_trail: Trail::default(),
        }
    }
}
impl HistoryView {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn ready(&self) -> bool {
        self.active && matches!(self.read, HistoryRead::Ready)
    }
    pub fn loading(&self) -> bool {
        self.active && matches!(self.read, HistoryRead::Loading)
    }
    pub fn page_number(&self) -> u64 {
        self.list_trail.number
    }
    pub fn step_number(&self) -> u64 {
        self.step_trail.number
    }
    pub fn audit_number(&self) -> u64 {
        self.audit_trail.number
    }
    pub fn list_has_previous(&self) -> bool {
        self.ready() && self.detail_id.is_none() && !self.list_trail.back.is_empty()
    }
    pub fn list_has_next(&self) -> bool {
        self.ready()
            && self.detail_id.is_none()
            && self.page.as_ref().is_some_and(|p| p.next.is_some())
    }
    pub fn step_has_previous(&self) -> bool {
        self.ready() && self.detail_id.is_some() && !self.step_trail.back.is_empty()
    }
    pub fn step_has_next(&self) -> bool {
        self.ready() && self.detail.as_ref().is_some_and(|d| d.steps.next.is_some())
    }
    pub fn audit_has_previous(&self) -> bool {
        self.ready() && self.detail_id.is_some() && !self.audit_trail.back.is_empty()
    }
    pub fn audit_has_next(&self) -> bool {
        self.ready() && self.detail.as_ref().is_some_and(|d| d.audit.next.is_some())
    }

    fn request(&mut self, query: HistoryQuery) -> HistoryRequest {
        self.generation = self.generation.wrapping_add(1);
        let request = HistoryRequest {
            generation: self.generation,
            query,
        };
        self.pending = Some(request);
        self.retry = Some(query);
        self.read = HistoryRead::Loading;
        self.copy_feedback = None;
        request
    }

    pub fn leave(&mut self) {
        self.active = false;
        self.generation = self.generation.wrapping_add(1);
        self.pending = None;
        self.retry = None;
        self.page = None;
        self.detail = None;
        self.detail_id = None;
        self.return_focus = None;
        self.copy_feedback = None;
        self.list_trail = Trail::default();
        self.step_trail = Trail::default();
        self.audit_trail = Trail::default();
        self.read = HistoryRead::Idle;
    }
    pub fn enter(&mut self) -> HistoryRequest {
        self.leave();
        self.active = true;
        self.request(HistoryQuery::List(None))
    }
    /// Exact persisted operation selected from the recovery worklist. Do not
    /// fabricate a history list row or infer a step outcome.
    pub fn enter_detail(&mut self, operation: OperationId) -> HistoryRequest {
        self.leave();
        self.active = true;
        self.detail_id = Some(operation);
        self.request(HistoryQuery::Detail(operation))
    }
    pub fn refresh(&mut self) -> Option<HistoryRequest> {
        if !self.active || self.loading() {
            return None;
        }
        if matches!(self.read, HistoryRead::Error(_)) {
            return self.retry.map(|query| self.request(query));
        }
        if let Some(id) = self.detail_id {
            self.detail = None;
            self.step_trail = Trail::default();
            self.audit_trail = Trail::default();
            Some(self.request(HistoryQuery::Detail(id)))
        } else {
            // Refreshing the newest page keeps its last successful rows as
            // passive loading/error evidence. Returning from an older cursor
            // must not label that page as the newest selection.
            if self.list_trail.current.is_some() {
                self.page = None;
            }
            self.list_trail = Trail::default();
            Some(self.request(HistoryQuery::List(None)))
        }
    }
    pub fn list_move(&mut self, next: bool) -> Option<HistoryRequest> {
        if self.detail_id.is_some() || !self.ready() {
            return None;
        }
        let cursor = if next {
            self.list_trail.next(self.page.as_ref()?.next?)
        } else {
            self.list_trail.previous()?
        };
        self.page = None;
        Some(self.request(HistoryQuery::List(cursor)))
    }
    pub fn open(
        &mut self,
        generation: u64,
        index: usize,
        operation: OperationId,
    ) -> Option<HistoryRequest> {
        if !self.ready()
            || generation != self.generation
            || self.detail_id.is_some()
            || self.page.as_ref()?.rows.get(index)?.operation_id != operation
        {
            return None;
        }
        self.return_focus = Some(operation);
        self.detail_id = Some(operation);
        self.detail = None;
        self.step_trail = Trail::default();
        self.audit_trail = Trail::default();
        Some(self.request(HistoryQuery::Detail(operation)))
    }
    pub fn back(&mut self) -> Option<HistoryRequest> {
        if !self.active || self.detail_id.take().is_none() {
            return None;
        }
        self.detail = None;
        self.step_trail = Trail::default();
        self.audit_trail = Trail::default();
        Some(self.request(HistoryQuery::List(self.list_trail.current)))
    }
    pub fn step_move(&mut self, next: bool) -> Option<HistoryRequest> {
        if !self.ready() {
            return None;
        }
        let id = self.detail_id?;
        let cursor = if next {
            self.step_trail.next(self.detail.as_ref()?.steps.next?)
        } else {
            self.step_trail.previous()?
        };
        Some(self.request(HistoryQuery::Steps(id, cursor)))
    }
    pub fn audit_move(&mut self, next: bool) -> Option<HistoryRequest> {
        if !self.ready() {
            return None;
        }
        let id = self.detail_id?;
        let cursor = if next {
            self.audit_trail.next(self.detail.as_ref()?.audit.next?)
        } else {
            self.audit_trail.previous()?
        };
        Some(self.request(HistoryQuery::Audit(id, cursor)))
    }

    pub fn accept(&mut self, completion: HistoryCompletion) -> bool {
        if !self.active
            || self.pending != Some(completion.request)
            || self.generation != completion.request.generation
        {
            return false;
        }
        self.pending = None;
        let query = completion.request.query;
        let data = match completion.result {
            Ok(data) => data,
            Err(error) => {
                self.read = HistoryRead::Error(error);
                return true;
            }
        };
        match (query, data) {
            (HistoryQuery::List(_), HistoryData::List(page))
                if self.detail_id.is_none() && page.rows.len() <= PAGE_LIMIT as usize =>
            {
                self.page = Some(page)
            }
            (HistoryQuery::Detail(id), HistoryData::Detail(detail))
                if self.detail_id == Some(id)
                    && detail.entry.operation_id == id
                    && detail.steps.stamp == detail.stamp
                    && detail.audit.stamp == detail.stamp
                    && valid_steps(id, &detail.steps)
                    && valid_audit(id, &detail.audit) =>
            {
                self.detail = Some(detail);
            }
            (HistoryQuery::Steps(id, _), HistoryData::Steps(page))
                if self.detail_id == Some(id) =>
            {
                if let Some(detail) = &mut self.detail
                    && detail.stamp == page.stamp
                    && valid_steps(id, &page)
                {
                    detail.steps = page;
                } else {
                    self.invalidate_detail(id);
                    return true;
                }
            }
            (HistoryQuery::Audit(id, _), HistoryData::Audit(page))
                if self.detail_id == Some(id) =>
            {
                if let Some(detail) = &mut self.detail
                    && detail.stamp == page.stamp
                    && valid_audit(id, &page)
                {
                    detail.audit = page;
                } else {
                    self.invalidate_detail(id);
                    return true;
                }
            }
            _ => {
                self.read = HistoryRead::Error("Получены несогласованные сведения журнала.".into());
                return true;
            }
        }
        self.read = HistoryRead::Ready;
        true
    }
    fn invalidate_detail(&mut self, id: OperationId) {
        self.detail = None;
        self.step_trail = Trail::default();
        self.audit_trail = Trail::default();
        self.retry = Some(HistoryQuery::Detail(id));
        self.read = HistoryRead::Error(
            "Журнал изменился после загрузки. Обновите сведения всей операции.".into(),
        );
    }

    pub fn error_code(
        &self,
        generation: u64,
        id: OperationId,
        key: HistoryErrorLocation,
    ) -> Option<NativeErrorCode> {
        if !self.ready() || self.generation != generation || self.detail_id != Some(id) {
            return None;
        }
        let detail = self.detail.as_deref()?;
        if detail.entry.operation_id != id {
            return None;
        }
        match key {
            HistoryErrorLocation::Operation => detail.entry.failure?.code,
            HistoryErrorLocation::Step(index) => {
                let outcome = detail
                    .steps
                    .rows
                    .iter()
                    .find(|step| step.intent.key.step_index == index)?
                    .outcome
                    .as_ref()?;
                disposition_code(outcome.disposition)
            }
            HistoryErrorLocation::Audit(sequence) => {
                let event = detail
                    .audit
                    .rows
                    .iter()
                    .find(|row| row.sequence.get() == sequence)?;
                match &event.event {
                    OperationAuditEvent::StepOutcomeRecorded(outcome) => {
                        disposition_code(outcome.disposition)
                    }
                    OperationAuditEvent::PhaseTransition(transition) => transition.failure?.code,
                    _ => None,
                }
            }
        }
    }
}

fn valid_steps(id: OperationId, page: &HistoryStepPage) -> bool {
    page.rows.len() <= PAGE_LIMIT as usize
        && page.rows.iter().all(|row| {
            row.intent.key.operation_id == id
                && row
                    .outcome
                    .as_ref()
                    .is_none_or(|outcome| outcome.key == row.intent.key)
        })
}
fn valid_audit(id: OperationId, page: &HistoryAuditPage) -> bool {
    page.rows.len() <= PAGE_LIMIT as usize && page.rows.iter().all(|row| row.operation_id == id)
}

fn disposition_code(disposition: StepDisposition) -> Option<NativeErrorCode> {
    match disposition {
        StepDisposition::Failed { failure, .. } | StepDisposition::Uncertain { failure } => {
            failure.code
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_generations_reject_old_completions_and_only_keep_bounded_trail() {
        let mut history = HistoryView::default();
        let old = history.enter();
        history.leave();
        let current = history.enter();
        assert!(!history.accept(HistoryCompletion {
            request: old,
            result: Err("old".into())
        }));
        assert!(history.loading());
        assert!(history.accept(HistoryCompletion {
            request: current,
            result: Err("current".into())
        }));
        assert!(matches!(history.read, HistoryRead::Error(_)));
        let retry = history.refresh().unwrap();
        let operation = OperationId::new();
        let time = rustyclear_domain::TimestampMs::new(1).unwrap();
        let row = rustyclear_storage::HistoryEntry {
            operation_id: operation,
            application_id: rustyclear_domain::ApplicationId::new(),
            application_name: rustyclear_storage::HistoryApplicationName::Unavailable,
            plan_id: rustyclear_domain::PlanId::new(),
            revision: rustyclear_domain::PlanRevision::new(1).unwrap(),
            plan_mode: rustyclear_domain::PlanMode::Standard,
            scope: rustyclear_storage::HistoryScope::Machine,
            status: rustyclear_domain::OperationStatus::Pending,
            failure: None,
            created_at: time,
            updated_at: time,
            unresolved_steps: 0,
        };
        assert!(history.accept(HistoryCompletion {
            request: retry,
            result: Ok(HistoryData::List(HistoryPage {
                rows: vec![row],
                next: None
            }))
        }));
        let refresh = history.refresh().unwrap();
        assert!(history.loading());
        assert_eq!(
            history.page.as_ref().unwrap().rows[0].operation_id,
            operation
        );
        assert!(history.open(refresh.generation, 0, operation).is_none());
        assert!(history.accept(HistoryCompletion {
            request: refresh,
            result: Err("refresh failed".into())
        }));
        assert_eq!(
            history.page.as_ref().unwrap().rows[0].operation_id,
            operation
        );
        assert!(history.open(refresh.generation, 0, operation).is_none());
        let mut trail = Trail::default();
        for value in 0..(BACK_LIMIT as u32 + 3) {
            trail.next(value);
        }
        assert_eq!(trail.back.len(), BACK_LIMIT);
        assert!(trail.previous().is_some());
    }
}
