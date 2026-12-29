//! Typed local rule jobs run only on the existing SQLite connection actor.
use super::{Deactivation, RuleEvaluationProvenance, RuleEvaluationState};
use rustyclear_domain::{EvidenceScanId, RuleId};
use rustyclear_storage::{
    DryRunRequest, PlanVersion, RuleActivationRequest, RuleAuthorRequest, RuleCatalog, RuleDetail,
    RuleDraft, RuleSaveMode, StorageError, Store,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(crate) enum RuleJobKind {
    Catalog,
    Detail(RuleId),
    PrepareDraft(Box<RuleAuthorRequest>),
    SaveDraft(Box<RuleDraft>, RuleSaveMode),
    PrepareActivation(Box<RuleActivationRequest>),
    Activate(Box<RuleActivationRequest>),
    Deactivate(Deactivation),
}
pub(crate) struct RuleEvaluationContext {
    pub current: DryRunRequest,
    pub version: PlanVersion,
    pub scan_id: EvidenceScanId,
}
pub(crate) struct RuleJob {
    pub generation: u64,
    pub evaluation_context: Option<RuleEvaluationContext>,
    pub kind: RuleJobKind,
    pub cancelled: Arc<AtomicBool>,
}
pub(crate) struct RuleFailure {
    pub detail: String,
    pub evidence_stale: bool,
}
impl RuleFailure {
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            evidence_stale: false,
        }
    }
    fn storage(error: StorageError) -> Self {
        Self {
            evidence_stale: matches!(&error, StorageError::EvidenceStale),
            detail: error.to_string(),
        }
    }
}

pub(crate) struct RuleLoad {
    pub catalog: RuleCatalog,
    pub evaluation: RuleEvaluationState,
}
pub(crate) struct RuleMutation {
    pub detail: RuleDetail,
    pub catalog: Result<RuleCatalog, String>,
    pub evaluation: RuleEvaluationState,
}
pub(crate) enum RuleData {
    Catalog(RuleLoad),
    Detail(RuleDetail),
    Draft(Box<RuleDraft>),
    Activation(Box<RuleActivationRequest>),
    Mutation(Box<RuleMutation>),
}
pub(crate) struct RuleCompletion {
    pub generation: u64,
    pub result: Result<Box<RuleData>, RuleFailure>,
}
impl RuleJob {
    pub fn run(self, opened: Result<&mut Store, String>) -> RuleCompletion {
        let Self {
            generation,
            evaluation_context,
            kind,
            cancelled,
        } = self;
        let result = opened.map_err(RuleFailure::unavailable).and_then(|store| {
            if cancelled.load(Ordering::Acquire) {
                return Err(RuleFailure::unavailable(
                    "Запрос локального правила отменён до передачи хранилищу.",
                ));
            }
            // Once the user-confirmed local write reaches Store, leaving the
            // screen cannot promise to retract its atomic transaction.
            let data = match kind {
                RuleJobKind::Catalog => {
                    let catalog = store.rule_catalog().map_err(RuleFailure::storage)?;
                    let evaluation = evaluate(
                        store,
                        evaluation_context.as_ref(),
                        Some(catalog.generation),
                        &cancelled,
                    );
                    RuleData::Catalog(RuleLoad {
                        catalog,
                        evaluation,
                    })
                }
                RuleJobKind::Detail(id) => {
                    RuleData::Detail(store.rule_detail(id).map_err(RuleFailure::storage)?)
                }
                RuleJobKind::PrepareDraft(request) => RuleData::Draft(Box::new(
                    store
                        .prepare_rule_draft(&request, &cancelled)
                        .map_err(RuleFailure::storage)?,
                )),
                RuleJobKind::PrepareActivation(request) => {
                    store
                        .verify_rule_activation(&request, &cancelled)
                        .map_err(RuleFailure::storage)?;
                    RuleData::Activation(request)
                }
                RuleJobKind::SaveDraft(draft, mode) => {
                    let detail = store
                        .save_rule_draft(&draft, mode, &cancelled)
                        .map_err(RuleFailure::storage)?;
                    RuleData::Mutation(Box::new(after_mutation(
                        store,
                        detail,
                        evaluation_context.as_ref(),
                        &cancelled,
                    )))
                }
                RuleJobKind::Activate(request) => {
                    let detail = store
                        .activate_rule(&request, &cancelled)
                        .map_err(RuleFailure::storage)?;
                    RuleData::Mutation(Box::new(after_mutation(
                        store,
                        detail,
                        evaluation_context.as_ref(),
                        &cancelled,
                    )))
                }
                RuleJobKind::Deactivate(request) => {
                    let detail = store
                        .deactivate_rule(request.id, request.active, request.generation, &cancelled)
                        .map_err(RuleFailure::storage)?;
                    RuleData::Mutation(Box::new(after_mutation(
                        store,
                        detail,
                        evaluation_context.as_ref(),
                        &cancelled,
                    )))
                }
            };
            Ok(Box::new(data))
        });
        RuleCompletion { generation, result }
    }
}

fn evaluate(
    store: &mut Store,
    context: Option<&RuleEvaluationContext>,
    generation: Option<u64>,
    cancel: &AtomicBool,
) -> RuleEvaluationState {
    let Some(context) = context else {
        return RuleEvaluationState::NotRequested;
    };
    let actual = store
        .evaluate_current_rules(&context.current, context.version, context.scan_id, cancel)
        .map(Some)
        .map_err(|error| {
            if matches!(error, StorageError::EvidenceStale) {
                "Текущее наблюдение устарело; обновите наблюдение перед созданием или активацией правила.".into()
            } else {
                error.to_string()
            }
        });
    let state = RuleEvaluationState::from_query(
        context.scan_id,
        RuleEvaluationProvenance::CurrentPreview,
        actual,
    );
    if let RuleEvaluationState::Ready(report, _) = &state
        && generation.is_some_and(|generation| generation != report.generation)
    {
        return RuleEvaluationState::Error(
            "Каталог правил изменился во время получения оценки; обновите список.".into(),
        );
    }
    state
}

fn after_mutation(
    store: &mut Store,
    detail: RuleDetail,
    context: Option<&RuleEvaluationContext>,
    cancel: &AtomicBool,
) -> RuleMutation {
    // Successful write receipt is retained even if the subsequent reads fail.
    let catalog = store.rule_catalog().map_err(|error| error.to_string());
    let generation = catalog.as_ref().map_or_else(
        |_| Some(detail.generation),
        |catalog| Some(catalog.generation),
    );
    let evaluation = evaluate(store, context, generation, cancel);
    RuleMutation {
        detail,
        catalog,
        evaluation,
    }
}
