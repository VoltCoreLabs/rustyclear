//! Read-only preview lifecycle. A review is bound to the exact current catalog
//! observation; neither a UI selection nor a rendered panel grants authority.
pub(crate) mod provider;
pub(crate) mod standard;
use rustyclear_domain::{
    ApplicationId, ApplicationScope, IdentityKey, PlanAction, PlanMode, PlanTarget, TimestampMs,
};
use rustyclear_engine::review::{DRY_RUN_REVIEW_WINDOW_MS, DryRunReview};
use rustyclear_storage::{DryRunRequest, InventoryObservationToken, PlanVersion};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ReviewTarget {
    pub catalog_generation: u64,
    pub catalog_started_at: Instant,
    pub application_id: ApplicationId,
    pub name: String,
    pub observation: InventoryObservationToken,
    pub identity: IdentityKey,
    pub scope: ApplicationScope,
    pub observed_at: TimestampMs,
}

impl ReviewTarget {
    pub fn fresh(&self) -> bool {
        self.catalog_started_at.elapsed() < Duration::from_millis(DRY_RUN_REVIEW_WINDOW_MS as u64)
            && wall_time_ms().is_some_and(|now| {
                now >= self.observed_at.get()
                    && now - self.observed_at.get() < DRY_RUN_REVIEW_WINDOW_MS
            })
    }
}

pub(crate) struct ReviewRequest {
    pub sequence: u64,
    pub input: DryRunRequest,
    pub cancelled: Arc<AtomicBool>,
}

pub(crate) struct ReviewCompletion {
    pub sequence: u64,
    pub result: Result<DryRunReview, String>,
}

pub(crate) enum ReviewContent {
    Loading,
    Ready(Box<DryRunReview>),
    Error(String),
    Invalidated(&'static str),
}

struct Expiry {
    deadline: Instant,
    last_wall: i64,
    expires_at: i64,
}

impl Expiry {
    fn new_at(
        expires_at: i64,
        earliest_wall: i64,
        wall: Option<i64>,
        monotonic: Instant,
        cap: Instant,
    ) -> Option<Self> {
        let now = wall?;
        if now < earliest_wall || now >= expires_at {
            return None;
        }
        let remaining = u64::try_from(expires_at - now).ok()?;
        let deadline = monotonic
            .checked_add(Duration::from_millis(remaining))?
            .min(cap);
        if monotonic >= deadline {
            return None;
        }
        Some(Self {
            deadline,
            last_wall: now,
            expires_at,
        })
    }

    fn expired(&mut self) -> bool {
        self.expired_at(wall_time_ms(), Instant::now())
    }

    fn invalid_at(&self, wall: Option<i64>, monotonic: Instant) -> bool {
        monotonic >= self.deadline
            || wall.is_none_or(|now| now < self.last_wall || now >= self.expires_at)
    }

    fn expired_at(&mut self, wall: Option<i64>, monotonic: Instant) -> bool {
        if self.invalid_at(wall, monotonic) {
            return true;
        }
        if let Some(now) = wall {
            self.last_wall = now;
        }
        false
    }

    // Every revision is bounded by the first observed monotonic deadline and
    // the highest sampled wall-clock time, even across Back/reopen/recheck.
    fn tighten_at(
        &mut self,
        expires_at: i64,
        earliest_wall: i64,
        wall: Option<i64>,
        monotonic: Instant,
    ) -> bool {
        if self.expired_at(wall, monotonic) {
            return false;
        }
        let Some(next) = Self::new_at(expires_at, earliest_wall, wall, monotonic, self.deadline)
        else {
            return false;
        };
        self.deadline = self.deadline.min(next.deadline);
        self.expires_at = self.expires_at.min(next.expires_at);
        self.last_wall = self.last_wall.max(next.last_wall);
        true
    }
}

fn wall_time_ms() -> Option<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis(),
    )
    .ok()
}

pub(crate) struct ReviewSession {
    pub target: ReviewTarget,
    pub sequence: u64,
    pub content: ReviewContent,
    pub provider: provider::ProviderView,
    previous: Option<PlanVersion>,
    cancelled: Arc<AtomicBool>,
}

#[derive(Default)]
pub(crate) struct ReviewState {
    pub active: Option<ReviewSession>,
    sequence: u64,
    stale_catalog_generation: Option<u64>,
    catalog_clock: Option<(u64, Expiry)>,
}

impl ReviewState {
    pub fn begin(&mut self, target: ReviewTarget, recheck: bool) -> Option<ReviewRequest> {
        if !self.prepare_clock(&target) {
            self.stale_catalog_generation = Some(target.catalog_generation);
            self.invalidate("Наблюдение устарело либо часы изменились. Обновите список программ.");
            return None;
        }
        let previous = if recheck {
            self.active
                .as_ref()
                .filter(|session| session.target == target)
                .and_then(|session| session.previous)
        } else {
            None
        };
        self.close();
        self.sequence = self.sequence.wrapping_add(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let request = ReviewRequest {
            sequence: self.sequence,
            input: DryRunRequest {
                observation: target.observation,
                application_id: target.application_id,
                expected_identity: target.identity.clone(),
                expected_scope: target.scope.clone(),
                expected_observed_at: target.observed_at,
                previous,
            },
            cancelled: cancelled.clone(),
        };
        self.active = Some(ReviewSession {
            target,
            sequence: self.sequence,
            content: ReviewContent::Loading,
            provider: provider::ProviderView::default(),
            previous,
            cancelled,
        });
        Some(request)
    }

    pub fn loading(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|session| matches!(session.content, ReviewContent::Loading))
    }

    pub fn eligible(&self, target: &ReviewTarget) -> bool {
        target.fresh()
            && self.stale_catalog_generation != Some(target.catalog_generation)
            && self
                .catalog_clock
                .as_ref()
                .is_none_or(|(generation, expiry)| {
                    *generation != target.catalog_generation
                        || !expiry.invalid_at(wall_time_ms(), Instant::now())
                })
    }

    fn prepare_clock(&mut self, target: &ReviewTarget) -> bool {
        if !self.eligible(target) {
            return false;
        }
        let wall = wall_time_ms();
        let monotonic = Instant::now();
        let Some(expires_at) = target
            .observed_at
            .get()
            .checked_add(DRY_RUN_REVIEW_WINDOW_MS)
        else {
            return false;
        };
        if let Some((generation, expiry)) = &mut self.catalog_clock
            && *generation == target.catalog_generation
        {
            return expiry.tighten_at(expires_at, target.observed_at.get(), wall, monotonic);
        }
        let Some(cap) = target
            .catalog_started_at
            .checked_add(Duration::from_millis(DRY_RUN_REVIEW_WINDOW_MS as u64))
        else {
            return false;
        };
        let Some(expiry) =
            Expiry::new_at(expires_at, target.observed_at.get(), wall, monotonic, cap)
        else {
            return false;
        };
        self.catalog_clock = Some((target.catalog_generation, expiry));
        true
    }

    pub fn invalidated(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|session| matches!(session.content, ReviewContent::Invalidated(_)))
    }

    pub fn current(&self, current: Option<&ReviewTarget>) -> bool {
        self.active
            .as_ref()
            .is_some_and(|session| current == Some(&session.target))
    }

    pub fn close(&mut self) {
        if let Some(session) = self.active.take() {
            session.cancelled.store(true, Ordering::Release);
        }
    }

    pub fn invalidate(&mut self, detail: &'static str) -> bool {
        let Some(session) = &mut self.active else {
            return false;
        };
        if matches!(session.content, ReviewContent::Invalidated(_)) {
            return false;
        }
        session.cancelled.store(true, Ordering::Release);
        session.provider.invalidate();
        session.content = ReviewContent::Invalidated(detail);
        true
    }

    pub fn accept(&mut self, completion: ReviewCompletion) -> bool {
        let Some(session) = &mut self.active else {
            return false;
        };
        if !accepts_completion(
            session.sequence,
            completion.sequence,
            session.cancelled.load(Ordering::Acquire),
            matches!(session.content, ReviewContent::Loading),
        ) {
            return false;
        }
        session.content = match completion.result {
            Err(error) => ReviewContent::Error(error),
            Ok(report) => {
                let valid = report.plan.validate().is_ok()
                    && report.plan.mode() == PlanMode::DryRun
                    && report.plan.application_id() == session.target.application_id
                    && report.application.id == session.target.application_id
                    && report.observed_identity == session.target.identity
                    && report.observed_at == session.target.observed_at
                    && report.plan.scope() == &session.target.scope
                    && report.application.scope == session.target.scope
                    && report.plan.expires_at().get() <= session.target.observed_at.get().saturating_add(DRY_RUN_REVIEW_WINDOW_MS)
                    && report.plan.steps().iter().all(|step| matches!(step.action, PlanAction::Review | PlanAction::Verify) && matches!(&step.target, PlanTarget::Application(id) if *id == session.target.application_id));
                if !valid {
                    ReviewContent::Error(
                        "Полученный результат не соответствует выбранной записи.".into(),
                    )
                } else {
                    session.previous = Some(PlanVersion {
                        id: report.plan.id(),
                        revision: report.plan.revision(),
                    });
                    let valid_clock =
                        self.catalog_clock
                            .as_mut()
                            .is_some_and(|(generation, expiry)| {
                                *generation == session.target.catalog_generation
                                    && expiry.tighten_at(
                                        report.plan.expires_at().get(),
                                        report.evaluated_at.get(),
                                        wall_time_ms(),
                                        Instant::now(),
                                    )
                            });
                    if !valid_clock {
                        self.stale_catalog_generation = Some(session.target.catalog_generation);
                        ReviewContent::Invalidated(
                            "Срок плана истёк либо часы изменились. Обновите список программ.",
                        )
                    } else {
                        ReviewContent::Ready(Box::new(report))
                    }
                }
            }
        };
        true
    }

    /// Returns true while a matching actual plan is still fresh.
    pub fn check_expiry(&mut self, sequence: u64) -> bool {
        let Some(session) = &mut self.active else {
            return false;
        };
        if session.sequence != sequence || !matches!(session.content, ReviewContent::Ready(_)) {
            return false;
        }
        if self
            .catalog_clock
            .as_mut()
            .is_none_or(|(generation, expiry)| {
                *generation != session.target.catalog_generation || expiry.expired()
            })
        {
            self.stale_catalog_generation = Some(session.target.catalog_generation);
            self.invalidate("Срок плана истёк либо часы изменились. Обновите список программ.");
            return false;
        }
        true
    }
}

impl Drop for ReviewState {
    fn drop(&mut self) {
        self.close();
    }
}

fn accepts_completion(expected: u64, actual: u64, cancelled: bool, loading: bool) -> bool {
    expected == actual && !cancelled && loading
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_or_cancelled_reviews_never_reactivate_and_expiry_fails_closed() {
        assert!(accepts_completion(4, 4, false, true));
        assert!(!accepts_completion(4, 3, false, true));
        assert!(!accepts_completion(4, 4, true, true));
        assert!(!accepts_completion(4, 4, false, false));
        let now = Instant::now();
        let mut expiry = Expiry {
            deadline: now + Duration::from_secs(2),
            last_wall: 100,
            expires_at: 2_100,
        };
        assert!(!expiry.expired_at(Some(1_000), now));
        // A recheck under a frozen wall clock must not renew this deadline.
        let original_deadline = expiry.deadline;
        assert!(expiry.tighten_at(2_100, 100, Some(1_000), now + Duration::from_secs(1)));
        assert_eq!(expiry.deadline, original_deadline);
        assert!(!expiry.tighten_at(2_100, 100, Some(999), now + Duration::from_secs(1)));
        assert!(expiry.expired_at(Some(999), now));
        assert!(expiry.expired_at(Some(99), now));
        assert!(expiry.expired_at(Some(2_100), now));
        assert!(expiry.expired_at(Some(1_000), now + Duration::from_secs(2)));
        assert!(expiry.expired_at(None, now));
    }
}
