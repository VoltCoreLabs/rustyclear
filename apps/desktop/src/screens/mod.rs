mod disk_analysis;
mod evidence;
mod history;
mod loaded_scope;
mod local_rules;
mod overview;
mod packages;
mod portable;
mod programs;
mod quarantine;
mod quarantine_copy;
mod review;
mod services;
mod settings;
mod snapshots;
mod startup;

use gpui::{Div, div, prelude::*, px};
use rustyclear_ui::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole, Palette, Radius, Spacing, TextStyle, geometry},
};

pub(super) use disk_analysis::disk_analysis;
pub(super) use history::history;
pub(super) use loaded_scope::loaded_scope;
pub(super) use local_rules::rules_screen;
pub(super) use overview::overview;
pub(super) use packages::packages;
pub(super) use portable::portable;
pub(super) use programs::programs;
pub(super) use quarantine::quarantine;
pub(super) use services::services;
pub(super) use settings::settings;
pub(super) use snapshots::{manual_status, snapshot_export_status, snapshots};
pub(super) use startup::startup;

fn page_layout() -> Div {
    div().flex().flex_col().gap(Spacing::S20.px())
}

fn page_title(title: &'static str, detail: &'static str, palette: Palette) -> Div {
    div()
        .min_h(px(geometry::HEADER_MIN_HEIGHT))
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(TextStyle::PageTitle.apply(div().child(title)))
        .child(
            TextStyle::Body.apply(
                div()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child(detail),
            ),
        )
}

fn panel(palette: Palette) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .p(Spacing::S16.px())
        .rounded(Radius::Panel.px())
        .border_1()
        .border_color(palette.color(ColorRole::Border))
        .bg(palette.color(ColorRole::Surface))
}

fn fact(label: &'static str, value: impl Into<gpui::SharedString>, palette: Palette) -> Div {
    TextStyle::Body.apply(
        div()
            .flex()
            .items_start()
            .justify_between()
            .gap(Spacing::S12.px())
            .child(
                div()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child(label),
            )
            .child(TextStyle::BodyEmphasis.apply(div().child(value.into()))),
    )
}

fn banner(
    title: &'static str,
    detail: impl Into<gpui::SharedString>,
    symbol: IconName,
    accent: ColorRole,
    background: ColorRole,
    palette: Palette,
) -> Div {
    div()
        .flex()
        .items_start()
        .gap(Spacing::S12.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(background))
        .child(icon(symbol, IconSize::Toolbar, palette.color(accent)))
        .child(
            div()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().child(title)))
                .child(TextStyle::Body.apply(div().child(detail.into()))),
        )
}

fn storage_panel(storage: &crate::storage_worker::StorageState, palette: Palette) -> Div {
    use crate::storage_worker::ReadState;
    let mut result =
        panel(palette).child(TextStyle::SectionTitle.apply(div().child("Локальное хранилище")));
    result = match &storage.read {
        ReadState::Loading => result.child(
            TextStyle::Body.apply(
                div()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child("Открываем SQLite и читаем сохранённые данные."),
            ),
        ),
        ReadState::Ready => result.child(fact("Состояние", "Готово", palette)),
        ReadState::Error(error) => result.child(banner(
            "Хранилище недоступно",
            error.clone(),
            IconName::Warning,
            ColorRole::Warning,
            ColorRole::WarningSoft,
            palette,
        )),
    };
    if let Some(snapshot) = &storage.snapshot {
        let label = if matches!(storage.read, ReadState::Ready) {
            "Версия схемы SQLite"
        } else {
            "Версия схемы · последняя успешная загрузка"
        };
        result = result.child(fact(label, snapshot.schema_version.to_string(), palette));
    }
    result
}
