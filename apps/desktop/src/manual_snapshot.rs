//! Desktop-level handoff for an explicit bounded manual capture. The actual
//! existing F05 actor writes and atomically links the selected graph in Store.
//! This state retains only a factual local completion, not a new scan authority.
use crate::{
    evidence_scan::{EvidenceCommitCompletion, EvidenceCommitDelivery, EvidenceCommitJob},
    review::ReviewTarget,
    snapshots::SnapshotAppKey,
};
use rustyclear_domain::{
    EvidenceFileScope, EvidenceMsiRegistryScope, EvidenceMsiScope, EvidenceMsiServiceScope,
    EvidenceScanId, EvidenceScanMode,
};
use rustyclear_storage::ManualSnapshotPurpose;

pub(crate) struct ManualIntent {
    pub target: ReviewTarget,
    pub purpose: ManualSnapshotPurpose,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CaptureOutcome {
    Saved,
    NotSaved,
    Unknown,
}
impl CaptureOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Saved => {
                "Новый снимок сохранён локально. Перечитайте фактическую историю и сессии; автоматического сравнения нет."
            }
            Self::NotSaved => {
                "Запрос не дошёл до подтверждения записи снимка; новый граф и привязка этим запросом не записаны."
            }
            Self::Unknown => {
                "Итог сохранения снимка неизвестен. Запись могла завершиться; перечитайте фактическую историю и сессии перед новым запросом. Автоматического повтора нет."
            }
        }
    }
}
#[derive(Clone, Copy)]
struct Pending {
    generation: u64,
    app: SnapshotAppKey,
    purpose: ManualSnapshotPurpose,
    graph: EvidenceScanId,
}
#[derive(Clone, Copy)]
pub(crate) struct Readback {
    pub app: SnapshotAppKey,
    pub purpose: ManualSnapshotPurpose,
    pub graph: EvidenceScanId,
}
#[derive(Default)]
pub(crate) struct ManualCapture {
    pub intent: Option<ManualIntent>,
    pending: Option<Pending>,
    pub receipt: Option<(u64, CaptureOutcome)>,
    readback: Option<Readback>,
}
impl ManualCapture {
    pub fn active(&self) -> bool {
        self.intent.is_some()
    }
    pub fn writing(&self) -> bool {
        self.pending.is_some()
    }
    pub fn can_start(&self) -> bool {
        !self.active() && !self.writing() && self.receipt.is_none()
    }
    pub fn leave(&mut self) {
        self.intent = None;
        self.readback = None;
    }
    pub fn begin(&mut self, target: ReviewTarget, purpose: ManualSnapshotPurpose) -> bool {
        if !self.can_start() {
            return false;
        }
        self.intent = Some(ManualIntent { target, purpose });
        self.readback = None;
        true
    }
    pub fn accepts_target(&self, target: &ReviewTarget) -> bool {
        self.intent
            .as_ref()
            .is_some_and(|intent| &intent.target == target)
    }
    pub fn admit_commit(&mut self, job: &EvidenceCommitJob) -> bool {
        let Some(purpose) = job.anchor.manual_snapshot_purpose() else {
            return self.intent.is_none();
        };
        let Some(intent) = &self.intent else {
            return false;
        };
        if self.pending.is_some()
            || self.receipt.is_some()
            || intent.purpose != purpose
            || intent.target.application_id != job.result.application_id
            || job.anchor.scope().application.id != intent.target.application_id
            || job.anchor.scope().application.scope != intent.target.scope
            || job.anchor.scope().application.identity != intent.target.identity
            || job.anchor.id() != job.result.id
            || job.result.mode != EvidenceScanMode::Quick
            || job.result.file_scope != EvidenceFileScope::InstallTreeOnly
            || job.result.msi_scope != EvidenceMsiScope::NotRequested
            || job.result.msi_registry_scope != EvidenceMsiRegistryScope::NotRequested
            || job.result.msi_service_scope != EvidenceMsiServiceScope::NotRequested
        {
            return false;
        }
        self.pending = Some(Pending {
            generation: job.generation,
            app: SnapshotAppKey {
                id: intent.target.application_id,
                catalog_generation: intent.target.catalog_generation,
            },
            purpose,
            graph: job.result.id,
        });
        true
    }
    pub fn accept_commit(&mut self, completion: &EvidenceCommitCompletion) {
        let Some(pending) = self
            .pending
            .filter(|pending| pending.generation == completion.generation)
        else {
            return;
        };
        self.pending = None;
        let exact = completion.delivery == EvidenceCommitDelivery::StoreReturned
            && matches!(&completion.result,Ok((id,result,_))
            if *id==pending.graph && result.id==pending.graph && result.application_id==pending.app.id
            && result.mode==EvidenceScanMode::Quick && result.file_scope==EvidenceFileScope::InstallTreeOnly
            && result.msi_scope==EvidenceMsiScope::NotRequested && result.msi_registry_scope==EvidenceMsiRegistryScope::NotRequested
            && result.msi_service_scope==EvidenceMsiServiceScope::NotRequested);
        let outcome = if exact {
            if self.intent.as_ref().is_some_and(|intent| {
                intent.target.application_id == pending.app.id
                    && intent.target.catalog_generation == pending.app.catalog_generation
                    && intent.purpose == pending.purpose
            }) {
                self.readback = Some(Readback {
                    app: pending.app,
                    purpose: pending.purpose,
                    graph: pending.graph,
                });
            }
            CaptureOutcome::Saved
        } else if completion.result.is_err()
            && completion.delivery == EvidenceCommitDelivery::RejectedBeforeCommit
        {
            CaptureOutcome::NotSaved
        } else {
            CaptureOutcome::Unknown
        };
        self.receipt = Some((pending.generation, outcome));
    }
    pub fn acknowledge(&mut self, generation: u64) -> bool {
        if self.receipt.is_none_or(|(actual, _)| actual != generation) {
            return false;
        }
        self.receipt = None;
        true
    }
    pub fn take_readback(&mut self) -> Option<Readback> {
        self.readback.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence_scan::{EvidenceFailure, EvidencePhase};
    use rustyclear_domain::ApplicationId;
    #[test]
    fn exact_pending_manual_commit_retains_generic_unknown_after_route_leave() {
        let mut state = ManualCapture::default();
        let pending = Pending {
            generation: 3,
            app: SnapshotAppKey {
                id: ApplicationId::new(),
                catalog_generation: 2,
            },
            purpose: ManualSnapshotPurpose::Standalone,
            graph: EvidenceScanId::new(),
        };
        state.pending = Some(pending);
        state.leave();
        let completion = |generation, delivery| EvidenceCommitCompletion {
            generation,
            delivery,
            result: Err(EvidenceFailure::new(EvidencePhase::Error, "synthetic")),
        };
        state.accept_commit(&completion(2, EvidenceCommitDelivery::OutcomeUnknown));
        assert!(state.writing() && state.receipt.is_none());
        state.accept_commit(&completion(3, EvidenceCommitDelivery::OutcomeUnknown));
        assert!(!state.writing() && state.receipt == Some((3, CaptureOutcome::Unknown)));
        assert!(state.take_readback().is_none());
        assert!(!state.acknowledge(2) && state.acknowledge(3));
        state.pending = Some(pending);
        state.accept_commit(&completion(3, EvidenceCommitDelivery::RejectedBeforeCommit));
        assert!(state.receipt == Some((3, CaptureOutcome::NotSaved)));
    }
}
