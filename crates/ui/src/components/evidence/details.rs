use super::{
    fact, notice, section,
    table::{EvidenceOwnership, EvidenceProtection, EvidenceRowData, confidence_text},
};
use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};
use gpui::{Div, ParentElement, SharedString, Styled, div};

pub const EVIDENCE_OWNER_LIMIT: usize = 513;
pub const EVIDENCE_FACT_LIMIT: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceRelationship {
    Declared,
    Inferred,
}
#[derive(Clone)]
pub struct EvidenceOwnerEdge {
    pub owner: SharedString,
    pub relationship: EvidenceRelationship,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidencePolarity {
    Positive,
    Negative,
}
#[derive(Clone)]
pub struct EvidenceFact {
    pub source: SharedString,
    pub kind: SharedString,
    pub polarity: EvidencePolarity,
    pub observed_at: SharedString,
    pub reason: SharedString,
}

#[derive(Clone)]
pub struct EvidenceDetailsData {
    pub row: EvidenceRowData,
    pub application: SharedString,
    pub scope: SharedString,
    pub identity: SharedString,
    pub source: SharedString,
    pub observed_at: SharedString,
    pub link_count: Option<u32>,
    pub restore: SharedString,
    pub owners: Vec<EvidenceOwnerEdge>,
    pub facts: Vec<EvidenceFact>,
}

/// Read-only graph/evidence inspector. No target may be accepted, copied,
/// opened, quarantined or deleted from this presentation component.
pub fn evidence_details(data: &EvidenceDetailsData, palette: Palette) -> Div {
    let confidence_detail = match data.row.confidence {
        95..=100 => "Сильная эвристическая связь. Баллы не доказывают принадлежность.",
        80..=94 => "Требуется ручная проверка.",
        60..=79 => "Слабая связь.",
        0..=59 => "Недостаточно признаков.",
        _ => "Оценка недействительна.",
    };
    let restricted = data.row.protection != EvidenceProtection::NotProtected
        || data.row.ownership != EvidenceOwnership::ExclusiveVerified;
    section("Сведения об объекте", palette)
        .child(TextStyle::PanelTitle.apply(div().whitespace_normal().child(data.row.title.clone())))
        .child(fact("Расположение", data.row.location.clone(), palette))
        .child(fact("Категория", data.row.category.clone(), palette))
        .child(fact("Состояние", data.row.status.clone(), palette))
        .child(if restricted {
            notice(
                "Принадлежность или защита ограничивает действия",
                "Общие, защищённые и объекты с неизвестными владельцами не выбираются автоматически. В этом режиме изменения не выполняются.",
                true,
                palette,
            )
        } else {
            notice(
                "Только сведения",
                "Даже подтверждённая связь не разрешает создание операции. Карантин и удаление в этом режиме отсутствуют.",
                false,
                palette,
            )
        })
        .child(fact("Принадлежность", data.row.ownership.label(), palette))
        .child(fact("Защита", data.row.protection.label(), palette))
        .child(fact("Оценка связи (эвристика, не вероятность)", format!("{} · {confidence_detail}", confidence_text(data.row.confidence)), palette))
        .child(fact("Источник наблюдения", data.source.clone(), palette))
        .child(fact("Область", data.scope.clone(), palette))
        .child(fact("Наблюдение", data.observed_at.clone(), palette))
        .child(fact("Идентичность", data.identity.clone(), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Для ярлыков сведения о проверенной связи не содержат путь цели, аргументы или содержимое файла. Ярлыки и цели не запускаются; точная связь не разрешает очистку.")))
        .child(fact("Логический размер", data.row.logical_size.clone(), palette))
        .child(fact("Размер на диске", data.row.allocated_size.clone(), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Размер на диске отражает выделенное место, а не объём, который можно освободить. Содержимое объектов и возможность резервирования этой проверкой не подтверждаются.")))
        .child(fact("Число жёстких ссылок", data.link_count.map_or_else(|| "Не указано (не применяется к реестру)".to_owned(), |count| count.to_string()), palette))
        .child(fact("Возможность восстановления", data.restore.clone(), palette))
        .child(owner_graph(data, palette))
        .child(evidence_facts(data, palette))
}

fn owner_graph(data: &EvidenceDetailsData, palette: Palette) -> Div {
    let panel = section("Связи приложения и объекта", palette)
        .child(fact("Выбранное приложение", data.application.clone(), palette))
        .child(fact("Исследуемый объект", data.row.title.clone(), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Ниже — только наблюдаемые связи. Заявленная или предполагаемая связь не устанавливает исключительного владельца.",
        )));
    if data.owners.is_empty() {
        return panel.child(notice("Связи не установлены", "Нет подтверждённых сведений о владельцах. Это не означает, что объект не используется другими приложениями.", true, palette));
    }
    let panel = panel.children(data.owners.iter().take(EVIDENCE_OWNER_LIMIT).map(|edge| {
        let relation = match edge.relationship {
            EvidenceRelationship::Declared => "Заявленная связь",
            EvidenceRelationship::Inferred => "Предполагаемая связь",
        };
        div()
            .min_w_0()
            .flex()
            .items_start()
            .gap(Spacing::S8.px())
            .rounded(Radius::Small.px())
            .p(Spacing::S8.px())
            .bg(palette.color(C::SurfaceSubtle))
            .child(icon(
                IconName::Package,
                IconSize::Small,
                palette.color(C::TextSecondary),
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(Spacing::S4.px())
                    .child(
                        TextStyle::BodyEmphasis
                            .apply(div().whitespace_normal().child(edge.owner.clone())),
                    )
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .text_color(palette.color(C::TextSecondary))
                                .whitespace_normal()
                                .child(relation),
                        ),
                    ),
            )
    }));
    truncated(panel, data.owners.len(), EVIDENCE_OWNER_LIMIT, palette)
}

fn evidence_facts(data: &EvidenceDetailsData, palette: Palette) -> Div {
    let panel = section("Доказательства и отрицательные признаки", palette);
    if data.facts.is_empty() {
        return panel.child(notice(
            "Доказательства отсутствуют",
            "Отсутствие записей не подтверждает безопасное удаление.",
            true,
            palette,
        ));
    }
    let panel = panel.children(data.facts.iter().take(EVIDENCE_FACT_LIMIT).map(|entry| {
        let (label, symbol, foreground) = match entry.polarity {
            EvidencePolarity::Positive => ("Положительный признак", IconName::Info, C::Info),
            EvidencePolarity::Negative => ("Отрицательный признак", IconName::Warning, C::Warning),
        };
        div()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(Spacing::S4.px())
            .rounded(Radius::Small.px())
            .p(Spacing::S8.px())
            .bg(palette.color(C::SurfaceSubtle))
            .child(
                div()
                    .flex()
                    .gap(Spacing::S4.px())
                    .items_start()
                    .child(icon(symbol, IconSize::Small, palette.color(foreground)))
                    .child(
                        TextStyle::BodyEmphasis.apply(
                            div()
                                .flex_1()
                                .min_w_0()
                                .whitespace_normal()
                                .text_color(palette.color(foreground))
                                .child(label),
                        ),
                    ),
            )
            .child(TextStyle::Body.apply(div().whitespace_normal().child(entry.kind.clone())))
            .child(
                TextStyle::Caption.apply(
                    div()
                        .whitespace_normal()
                        .text_color(palette.color(C::TextSecondary))
                        .child(format!("{} · {}", entry.source, entry.observed_at)),
                ),
            )
            .child(TextStyle::Body.apply(div().whitespace_normal().child(entry.reason.clone())))
    }));
    truncated(panel, data.facts.len(), EVIDENCE_FACT_LIMIT, palette)
}

fn truncated(panel: Div, count: usize, limit: usize, palette: Palette) -> Div {
    if count > limit {
        panel.child(notice(
            "Сведения показаны частично",
            format!("Показано {limit} из {count} записей."),
            true,
            palette,
        ))
    } else {
        panel
    }
}
