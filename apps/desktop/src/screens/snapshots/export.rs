//! Safe preview and factual local write results; no raw document bytes in UI.
use super::{super::page_title, projection};
use crate::{
    app::{CloseDetails, Command, Desktop},
    snapshot_export::{ExportPhase, ExportReceipt},
    views::control,
};
use gpui::{Context, Div, FocusHandle, SharedString, Stateful, Window, div, prelude::*, px};
use rustyclear_domain as d;
use rustyclear_storage::{PreparedSnapshotExport, SnapshotCoverage};
use rustyclear_ui::{
    components::{ButtonState, ButtonVariant, button, snapshot_export as u},
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
fn utc(value: d::TimestampMs) -> SharedString {
    format!("{} UTC", super::super::history::utc_label(value.get())).into()
}
fn side(value: &d::SnapshotExportSide) -> u::SnapshotExportSideData {
    u::SnapshotExportSideData {
        observed_at: utc(value.observed_at),
        started_at: utc(value.started_at),
        finished_at: utc(value.finished_at),
        primary: match value.primary {
            d::SnapshotExportPrimary::Arp => "ARP",
            d::SnapshotExportPrimary::Msi => "MSI",
        }
        .into(),
        mode: match value.mode {
            d::EvidenceScanMode::Quick => "Быстрый",
            d::EvidenceScanMode::ExpandedRegistry => "Расширенный реестр",
        }
        .into(),
        file_scope: match value.file_scope {
            d::EvidenceFileScope::InstallTreeOnly => "Заявленный каталог",
            d::EvidenceFileScope::ExpandedVerifiedFiles => "Дополнительные области",
        }
        .into(),
        row_count: value.row_count,
        coverage: projection::coverage(&SnapshotCoverage {
            sources: value.sources.clone(),
            origins: value.origins.clone(),
            file_origins: value.file_origins.clone(),
        }),
    }
}
fn format(value: d::SnapshotExportFormat) -> u::SnapshotExportFormat {
    use d::SnapshotExportFormat as D;
    use u::SnapshotExportFormat as U;
    match value {
        D::Json => U::Json,
        D::Csv => U::Csv,
        D::Html => U::Html,
    }
}
fn preview(packet: &PreparedSnapshotExport) -> u::SnapshotExportPreviewData {
    let document = packet.document();
    u::SnapshotExportPreviewData {
        format: format(packet.format()),
        schema_version: document.schema_version(),
        row_count: document.row_count() as usize,
        byte_count: packet.byte_count(),
        side_a: side(document.side_a()),
        side_b: side(document.side_b()),
        counts: projection::counts(document.counts()),
        file_comparability: projection::comparability(document.file_comparability()),
    }
}
fn status(value: d::SnapshotExportWriteStatus) -> u::SnapshotExportWriteStatus {
    use d::SnapshotExportWriteStatus as D;
    use u::SnapshotExportWriteStatus as U;
    match value {
        D::Saved => U::Saved,
        D::CreatedUnverified => U::CreatedUnverified,
        D::AlreadyExists => U::AlreadyExists,
        D::CancelledBeforeCreate => U::CancelledBeforeCreate,
        D::ExpiredBeforeCreate => U::ExpiredBeforeCreate,
        D::OwnerChangedBeforeCreate => U::OwnerChangedBeforeCreate,
        D::InvalidDocument => U::InvalidDocument,
        D::UnsafeOrUnavailable => U::UnsafeOrUnavailable,
        D::CreationUnconfirmed => U::CreationUnconfirmed,
        D::OutcomeUnknown => U::OutcomeUnknown,
        D::Unsupported => U::Unsupported,
    }
}
fn action(
    id: &'static str,
    label: &'static str,
    variant: ButtonVariant,
    focus: &FocusHandle,
    command: Command,
    ui: (Palette, &Context<Desktop>),
) -> Stateful<Div> {
    let (palette, cx) = ui;
    control(
        button(id, label, variant, ButtonState::Enabled, palette),
        focus,
        command,
        cx,
    )
}
pub(super) fn screen(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let state = &desktop.snapshot_export;
    let generation = state.generation();
    let ui = (palette, cx);
    let mut actions = div().flex().flex_wrap().gap(Spacing::S8.px()).child(action(
        "export-back",
        "Назад",
        ButtonVariant::Secondary,
        &desktop.export_back_focus,
        Command::ExportBack(generation),
        ui,
    ));
    let current = desktop.snapshot_export_binding() == state.binding && state.binding.is_some();
    let format_current = state.format;
    let valid = current
        && !state.busy()
        && state
            .packet()
            .is_some_and(|p| p.is_current() && Some(p.format()) == format_current)
        && desktop.native_scan_available();
    if current
        && !state.busy()
        && desktop.native_scan_available()
        && state.phase == ExportPhase::Format
    {
        for (index, candidate) in [
            d::SnapshotExportFormat::Json,
            d::SnapshotExportFormat::Csv,
            d::SnapshotExportFormat::Html,
        ]
        .into_iter()
        .enumerate()
        {
            actions = actions.child(action(
                [
                    "export-format-json",
                    "export-format-csv",
                    "export-format-html",
                ][index],
                candidate.label(),
                if format_current == Some(candidate) {
                    ButtonVariant::Primary
                } else {
                    ButtonVariant::Secondary
                },
                &desktop.export_format_focus[index],
                Command::ExportSelectFormat(generation, candidate),
                ui,
            ));
        }
        if let Some(selected) = format_current {
            actions = actions.child(action(
                "export-prepare",
                match selected {
                    d::SnapshotExportFormat::Json => "Подготовить JSON",
                    d::SnapshotExportFormat::Csv => "Подготовить CSV",
                    d::SnapshotExportFormat::Html => "Подготовить HTML",
                },
                ButtonVariant::Primary,
                &desktop.export_prepare_focus,
                Command::ExportPrepare(generation, selected),
                ui,
            ));
        }
    }
    if valid && let Some(selected) = format_current {
        if matches!(state.phase, ExportPhase::Preview | ExportPhase::Destination) {
            actions = actions.child(action(
                "export-choose",
                if state.phase == ExportPhase::Destination {
                    "Выбрать другой файл…"
                } else {
                    "Выбрать файл…"
                },
                ButtonVariant::Secondary,
                &desktop.export_choose_focus,
                Command::ExportChoose(generation, selected),
                ui,
            ));
        }
        if state.phase == ExportPhase::Destination && state.destination().is_some() {
            actions = actions.child(action(
                "export-save",
                match selected {
                    d::SnapshotExportFormat::Json => "Сохранить новый JSON",
                    d::SnapshotExportFormat::Csv => "Сохранить новый CSV",
                    d::SnapshotExportFormat::Html => "Сохранить новый HTML",
                },
                ButtonVariant::Primary,
                &desktop.export_save_focus,
                Command::ExportSave(generation, selected),
                ui,
            ));
        }
    }
    if !state.writing()
        && let Some(cancel_generation) = state.cancel_generation()
    {
        actions = actions.child(action(
            "export-cancel-preparation",
            "Отменить запрос",
            ButtonVariant::Secondary,
            &desktop.export_cancel_focus,
            Command::ExportCancel(cancel_generation),
            ui,
        ));
    }
    let body = match state.phase {
        ExportPhase::Format => u::snapshot_export_format_panel(format_current.map(format), palette),
        ExportPhase::Preview | ExportPhase::Choosing => state.packet().map_or_else(
            || div().child("Документ не подготовлен."),
            |packet| u::snapshot_export_preview_panel(&preview(packet), palette),
        ),
        ExportPhase::Destination => match (state.packet(), state.destination()) {
            (Some(packet), Some(path)) => u::snapshot_export_destination_panel(
                &u::SnapshotExportDestinationData {
                    path: path.to_owned().into(),
                    preview: preview(packet),
                },
                palette,
            ),
            _ => div().child("Полный выбранный путь не подтверждён."),
        },
        ExportPhase::Error(error) => TextStyle::Body.apply(
            div()
                .whitespace_normal()
                .text_color(palette.color(ColorRole::Warning))
                .child(error.label()),
        ),
        ExportPhase::Preparing | ExportPhase::Writing => div(),
        ExportPhase::Idle => div(),
    };
    div()
        .key_context("RustyClearSnapshots")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .gap(Spacing::S8.px())
        .on_action(
            cx.listener(|this, _: &CloseDetails, window: &mut Window, cx| {
                this.dispatch(
                    Command::ExportBack(this.snapshot_export.generation()),
                    window,
                    cx,
                );
                cx.stop_propagation();
            }),
        )
        .child(page_title(
            "Экспорт отчёта · без исходных личных меток",
            "Отдельная подготовка и подтверждение нового локального файла. Ничего не отправляется.",
            palette,
        ))
        .child(actions)
        .when_some(state.pending_label(), |this, label| {
            this.child(TextStyle::Caption.apply(div().whitespace_normal().child(label)))
        })
        .when_some(state.notice, |this, notice| {
            this.child(TextStyle::Caption.apply(div().whitespace_normal().child(notice)))
        })
        .child(
            div()
                .id("snapshot-export-preview-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(body),
        )
}
fn receipt_panel(receipt: &ExportReceipt, palette: Palette) -> Div {
    match receipt.outcome {
        Ok(result) => u::snapshot_export_result_panel(
            &u::SnapshotExportResultData {
                format: format(receipt.format),
                status: status(result.status),
                bytes_written: result.bytes_written,
                byte_count: receipt.expected_bytes,
                path: receipt.path.as_ref().map(|path| path.clone().into()),
            },
            palette,
        ),
        Err(error) => div()
            .flex()
            .flex_col()
            .gap(Spacing::S4.px())
            .child(
                TextStyle::BodyEmphasis
                    .apply(div().child("Запись не начата: запрос не допущен к созданию файла.")),
            )
            .child(
                TextStyle::Caption
                    .apply(div().child(format!("Запрошенный формат: {}", receipt.format.label()))),
            )
            .child(TextStyle::Body.apply(div().whitespace_normal().child(error.label()))),
    }
}
/// Global retained result/pending write, independent of the active route.
pub(crate) fn snapshot_export_status(
    desktop: &Desktop,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let state = &desktop.snapshot_export;
    let ui = (palette, cx);
    let panel = div()
        .flex()
        .flex_col()
        .min_h_0()
        .gap(Spacing::S4.px())
        .p(Spacing::S8.px())
        .border_t_1()
        .border_color(palette.color(ColorRole::Border))
        .bg(palette.color(ColorRole::Surface));
    if let Some(receipt) = &state.receipt {
        return panel
            .child(
                div()
                    .id("snapshot-export-receipt-scroll")
                    .max_h(px(180.))
                    .overflow_y_scroll()
                    .child(receipt_panel(receipt, palette)),
            )
            .child(TextStyle::Caption.apply(div().whitespace_normal().child("Подтвердите получение результата кнопкой «Понятно»; после этого можно закрыть окно.")))
            .child(action(
                "export-ack",
                "Понятно",
                ButtonVariant::Secondary,
                &desktop.export_ack_focus,
                Command::ExportAcknowledge(receipt.generation),
                ui,
            ));
    }
    if state.writing() {
        return panel
            .when_some(state.pending_format(), |this, format| {
                this.child(
                    TextStyle::Caption
                        .apply(div().child(format!("Запрошенный формат: {}", format.label()))),
                )
            })
            .child(
                TextStyle::Caption.apply(
                    div().whitespace_normal().child(
                        state
                            .pending_label()
                            .unwrap_or("Ожидаем фактический результат записи."),
                    ),
                ),
            )
            .when_some(state.cancel_generation(), |this, generation| {
                this.child(action(
                    "export-cancel-save",
                    "Запросить отмену",
                    ButtonVariant::Secondary,
                    &desktop.export_cancel_focus,
                    Command::ExportCancel(generation),
                    ui,
                ))
            });
    }
    div()
}
