//! Bounded derived review pages, never a recovery executor. Use only Store
//! continuation cursors and opaque stamps; no offset or inferred health.
use gpui::{ScrollHandle, UniformListScrollHandle};
use rustyclear_domain::StepKey;
use rustyclear_storage::{
    RecoveryWorklistCursor, RecoveryWorklistPage, RecoveryWorklistRow, RecoveryWorklistStamp,
    StorageError, Store,
};
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, Ordering},
};

const LIMIT: u32 = 100;
const TRAIL_LIMIT: usize = 128;
#[derive(Clone)]
struct Trail {
    current: Option<RecoveryWorklistCursor>,
    back: VecDeque<Option<RecoveryWorklistCursor>>,
    number: u64,
}
impl Default for Trail {
    fn default() -> Self {
        Self {
            current: None,
            back: VecDeque::new(),
            number: 1,
        }
    }
}
pub(super) struct RecoveryRequest {
    trail: Trail,
    expected: Option<RecoveryWorklistStamp>,
}
pub(super) struct RecoveryResponse {
    page: RecoveryWorklistPage,
    trail: Trail,
    pub restarted: bool,
}
impl RecoveryRequest {
    pub fn first() -> Self {
        Self {
            trail: Trail::default(),
            expected: None,
        }
    }
    pub fn read(self, store: &Store, cancel: &AtomicBool) -> Result<RecoveryResponse, String> {
        let result = store.quarantine_recovery_worklist(self.trail.current, LIMIT);
        let (page, trail, restarted) = match result {
            Ok(page) if self.expected.is_none_or(|stamp| stamp == page.stamp) => {
                (page, self.trail, false)
            }
            Ok(_) | Err(StorageError::Conflict("recovery worklist changed"))
                if self.expected.is_some() =>
            {
                // A stale continuation is never appended or relabelled. The
                // explicitly requested local journal read restarts at page 1.
                if cancel.load(Ordering::Acquire) {
                    return Err("Запрос сверки отменён.".into());
                }
                let page = store
                    .quarantine_recovery_worklist(None, LIMIT)
                    .map_err(|error| error.to_string())?;
                (page, Trail::default(), true)
            }
            Ok(_) => return Err("Получено несогласованное состояние журнала.".into()),
            Err(error) => return Err(error.to_string()),
        };
        if page.examined > LIMIT
            || page.rows.len() > page.examined as usize
            || page
                .next
                .is_some_and(|next| next.stamp != page.stamp || page.examined == 0)
            || (trail
                .current
                .is_some_and(|current| current.stamp != page.stamp))
        {
            return Err("Получена несогласованная страница сверки.".into());
        }
        Ok(RecoveryResponse {
            page,
            trail,
            restarted,
        })
    }
}
pub(crate) struct RecoveryView {
    pub page: Option<RecoveryWorklistPage>,
    trail: Trail,
    pub focused: Option<StepKey>,
    pub scroll: UniformListScrollHandle,
    pub horizontal: ScrollHandle,
}
impl Default for RecoveryView {
    fn default() -> Self {
        Self {
            page: None,
            trail: Trail::default(),
            focused: None,
            scroll: UniformListScrollHandle::default(),
            horizontal: ScrollHandle::new(),
        }
    }
}
impl RecoveryView {
    pub fn clear(&mut self) {
        *self = Self::default();
    }
    pub fn number(&self) -> u64 {
        self.trail.number
    }
    pub fn can_prev(&self) -> bool {
        !self.trail.back.is_empty()
    }
    pub fn can_next(&self) -> bool {
        self.page.as_ref().is_some_and(|page| page.next.is_some())
    }
    pub(super) fn page_move(&self, next: bool) -> Option<RecoveryRequest> {
        let page = self.page.as_ref()?;
        let mut trail = self.trail.clone();
        if next {
            let cursor = page.next?;
            if cursor.stamp != page.stamp {
                return None;
            }
            if trail.back.len() >= TRAIL_LIMIT {
                trail.back.pop_front();
            }
            trail.back.push_back(trail.current);
            trail.current = Some(cursor);
            trail.number = trail.number.saturating_add(1);
        } else {
            trail.current = trail.back.pop_back()?;
            trail.number = trail.number.saturating_sub(1);
        }
        Some(RecoveryRequest {
            trail,
            expected: Some(page.stamp),
        })
    }
    pub(super) fn accept(&mut self, response: RecoveryResponse) {
        self.page = Some(response.page);
        self.trail = response.trail;
        self.focused = None;
        self.scroll = UniformListScrollHandle::default();
        self.horizontal = ScrollHandle::new();
    }
    pub fn row(&self, key: StepKey) -> Option<&RecoveryWorklistRow> {
        self.page
            .as_ref()?
            .rows
            .iter()
            .find(|row| row.intent.key == key)
    }
    pub(super) fn step(&mut self, down: bool) -> Option<usize> {
        let rows = &self.page.as_ref()?.rows;
        if rows.is_empty() {
            return None;
        }
        let index = match self
            .focused
            .and_then(|key| rows.iter().position(|row| row.intent.key == key))
        {
            Some(index) if down => (index + 1).min(rows.len() - 1),
            Some(index) => index.saturating_sub(1),
            None if down => 0,
            None => rows.len() - 1,
        };
        self.focused = Some(rows[index].intent.key);
        Some(index)
    }
}
