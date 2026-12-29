use gpui::{Div, ParentElement, Styled, div};

use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};

use super::super::{fact, notice, section};
use super::{
    RECOVERY_REASON_LIMIT, RecoveryArtifactEvidence, RecoveryJournalOutcome,
    RecoverySourceEvidence, RecoveryWorklistDetailData,
};

/// Counts describe this bounded examined page. The caller owns actual
/// continuation actions, including when a filtered page is empty.
pub fn recovery_worklist_page_notice(
    examined: u32,
    rows: usize,
    has_more: bool,
    palette: Palette,
) -> Div {
    let continuation = if has_more {
        "Есть продолжение: следующая страница может содержать записи для сверки даже при пустом текущем списке."
    } else {
        "Продолжение для этой выборки не предоставлено. Это не заключение о состоянии всей системы."
    };
    notice(
        "Ограниченная страница журнала",
        format!(
            "Просмотрено записей этой страницы: {examined}. Показано записей для сверки: {rows}. {continuation}"
        ),
        false,
        palette,
    )
}

/// Actual dimensions from one selected durable record. All evidence is
/// historical; no replay, repair, resolution, source read, or purge action.
pub fn recovery_worklist_detail_panel(data: &RecoveryWorklistDetailData, palette: Palette) -> Div {
    let row = &data.row;
    let journal=section("Журнал шага резервирования",palette)
        .child(notice(
            "Список для сверки, не команда восстановления",
            "Записи помогают открыть связанные сведения операции и манифеста. Они не подтверждают текущее наличие резервной копии или исходника и не изменяют журнал, копии или резервирование.",
            true,palette))
        .child(fact("Приложение",row.application.clone(),palette))
        .child(fact("Источник сведений о приложении",data.application_provenance.clone(),palette))
        .child(fact("Операция по журналу",data.operation.clone(),palette))
        .child(fact("План по журналу",data.plan.clone(),palette))
        .child(fact("Ревизия плана",data.plan_revision.to_string(),palette))
        .child(fact("Шаг",row.step.clone(),palette))
        .child(fact("Время записи намерения",row.intent_at.clone(),palette))
        .child(fact("Происхождение журнала",if row.legacy{"Исторический формат (недостающие доказательства не реконструируются)"}else{"Новая запись журнала"},palette))
        .child(fact("Результат шага",row.journal.label(),palette))
        .child(fact("Изменение по записанному результату шага",row.change.label(),palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Изменение шага резервирования по журналу не является доказательством изменения исходного объекта.",
        )));
    let mut journal = journal;
    if let Some(at) = &row.outcome_at {
        journal = journal.child(fact("Время записи результата", at.clone(), palette));
    } else {
        journal = journal.child(fact("Время записи результата", "Не записано", palette));
    }
    if row.journal == RecoveryJournalOutcome::Skipped {
        if let Some(reason) = row.skip_reason {
            journal = journal.child(fact("Записанная причина пропуска", reason.label(), palette));
        }
    }
    if matches!(
        row.journal,
        RecoveryJournalOutcome::Failed | RecoveryJournalOutcome::Uncertain
    ) && let Some(failure) = &data.failure
    {
        journal = journal
            .child(fact("Записанный вид ошибки", failure.kind.clone(), palette))
            .child(fact("Записанный этап", failure.stage.clone(), palette));
        if let Some(code) = &failure.code {
            journal = journal.child(fact("Записанный код ошибки", code.clone(), palette));
        }
    }
    let mut manifest = section("Связанный манифест и квитанция", palette);
    if let Some(record) = row.manifest {
        manifest = manifest
            .child(fact(
                "Ревизия манифеста",
                record.revision.to_string(),
                palette,
            ))
            .child(fact("Статус по журналу", record.status.label(), palette))
            .child(fact(
                "Квитанция",
                if record.receipt_recorded {
                    "Записана"
                } else {
                    "Не записана"
                },
                palette,
            ));
    } else {
        manifest=manifest.child(notice(
            "Связанный манифест не получен",
            if row.legacy {"Исторический формат может не содержать современного манифеста; недостающие сведения не реконструируются."}
            else {"Нет записи манифеста для этой связи; результат резервирования и существование возможной копии не следует додумывать."},
            true,palette));
    }
    manifest=manifest.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
        "Записанная квитанция относится только к журналу; она не является проверкой текущей копии.",
    )));
    let restore = section("Исторический результат отдельного копирования", palette)
        .child(fact("Записанные сведения", row.restore.label(), palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(row.restore.detail())));
    let current=section("Текущее состояние объектов",palette)
        .child(fact("Резервная копия",match row.artifact {RecoveryArtifactEvidence::NotChecked=>"Не проверялась в рамках списка сверки"},palette))
        .child(fact("Исходный объект",match row.source {RecoverySourceEvidence::Unknown=>"Неизвестно; исходный объект не проверялся"},palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Даже ранее записанная квитанция или исторически сверенная отдельная копия не подтверждают наличие исходника сейчас и не дают права на восстановление или очистку.",
        )));
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .child(journal)
        .child(manifest)
        .child(restore)
        .child(current)
        .child(reasons(data, palette))
}

fn reasons(data: &RecoveryWorklistDetailData, palette: Palette) -> Div {
    let row = &data.row;
    let panel = section("Фактические причины сверки", palette);
    if row.reasons.is_empty() {
        return panel.child(notice(
            "Нет перечисленных пробелов в доказательствах",
            "Отсутствие записей не подтверждает завершение или безопасность.",
            true,
            palette,
        ));
    }
    let panel = panel.children(
        row.reasons
            .iter()
            .take(RECOVERY_REASON_LIMIT)
            .map(|reason| {
                div()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(Spacing::S4.px())
                    .rounded(Radius::Small.px())
                    .bg(palette.color(C::SurfaceSubtle))
                    .p(Spacing::S8.px())
                    .child(
                        TextStyle::BodyEmphasis.apply(
                            div()
                                .whitespace_normal()
                                .text_color(palette.color(C::Warning))
                                .child(reason.label()),
                        ),
                    )
                    .child(TextStyle::Body.apply(div().whitespace_normal().child(reason.detail())))
            }),
    );
    if row.reasons.len() > RECOVERY_REASON_LIMIT {
        panel.child(notice(
            "Причины показаны частично",
            format!(
                "Показано {} из {} причин.",
                RECOVERY_REASON_LIMIT,
                row.reasons.len()
            ),
            true,
            palette,
        ))
    } else {
        panel
    }
}
