//! Actual selected-provider read-only consent and typed result projection.
use super::{page_title, utc_label, visual_text};
use crate::{
    app::{CloseDetails, Command, Desktop},
    review::{ReviewSession, provider::ProviderPhase},
    views::control,
};
use gpui::{Context, Div, SharedString, Window, div, prelude::*};
use rustyclear_domain as d;
use rustyclear_storage::UninstallPreflightReport;
use rustyclear_ui::{
    components::{ButtonState, ButtonVariant, button, uninstall_preflight as u},
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
macro_rules! mapped {($value:expr,$name:ident,$($variant:ident),+ $(,)?)=>{match $value{$(d::$name::$variant=>u::$name::$variant),+}}}
fn provider(value: d::UninstallProviderKind) -> u::UninstallProviderKind {
    mapped!(value, UninstallProviderKind, MsiProductState, ArpStandard)
}
fn context(value: d::EvidenceMsiContext) -> u::UninstallMsiContext {
    match value {
        d::EvidenceMsiContext::Machine => u::UninstallMsiContext::Machine,
        d::EvidenceMsiContext::CurrentUserManaged => u::UninstallMsiContext::CurrentUserManaged,
        d::EvidenceMsiContext::CurrentUserUnmanaged => u::UninstallMsiContext::CurrentUserUnmanaged,
    }
}
fn context_label(value: d::EvidenceMsiContext) -> &'static str {
    match value {
        d::EvidenceMsiContext::Machine => "Machine · компьютер",
        d::EvidenceMsiContext::CurrentUserManaged => "UserManaged · текущий пользователь",
        d::EvidenceMsiContext::CurrentUserUnmanaged => "UserUnmanaged · текущий пользователь",
    }
}
fn flag(value: d::UninstallFlagState) -> u::UninstallFlagState {
    mapped!(
        value,
        UninstallFlagState,
        Missing,
        False,
        True,
        Unavailable,
        Invalid
    )
}
fn metadata(value: d::UninstallValueMetadata) -> u::UninstallValueMetadata {
    match value {
        d::UninstallValueMetadata::Missing => u::UninstallValueMetadata::Missing,
        d::UninstallValueMetadata::Unavailable => u::UninstallValueMetadata::Unavailable,
        d::UninstallValueMetadata::Present {
            registry_type,
            byte_count,
        } => u::UninstallValueMetadata::Present {
            registry_type,
            byte_count,
        },
    }
}
fn utc(value: d::TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(value.get())).into()
}
fn project(
    session: &ReviewSession,
    report: &UninstallPreflightReport,
) -> Option<u::UninstallPreflightData> {
    let observation = match report.observation {
        None => None,
        Some(d::UninstallProviderObservation::Msi(msi)) => {
            let d::IdentityKey::Msi {
                context: selected, ..
            } = &session.target.identity
            else {
                return None;
            };
            let selected = d::EvidenceMsiContext::from(selected);
            Some(u::UninstallProviderObservationData::Msi(
                u::UninstallMsiData {
                    selected: context(selected),
                    states: msi.states.map(|state| {
                        mapped!(
                            state,
                            UninstallMsiState,
                            Installed,
                            Advertised,
                            UnknownProduct,
                            AccessDenied,
                            Unavailable,
                            InvalidMetadata
                        )
                    }),
                    api_attempts: msi.api_attempts,
                    resolution: mapped!(
                        msi.resolution(selected),
                        UninstallMsiResolution,
                        SelectedInstalledOnlyAmongSampled,
                        SelectedNotInstalled,
                        Ambiguous,
                        Incomplete
                    ),
                },
            ))
        }
        Some(d::UninstallProviderObservation::Arp(arp)) => Some(
            u::UninstallProviderObservationData::Arp(u::UninstallArpData {
                system_component: flag(arp.system_component),
                no_remove: flag(arp.no_remove),
                windows_installer: flag(arp.windows_installer),
                standard: metadata(arp.standard),
                quiet: metadata(arp.quiet),
                command: mapped!(
                    arp.command,
                    UninstallCommandStatus,
                    NotReadProtected,
                    NotReadFlagsUnavailable,
                    NotReadMsiClaim,
                    NoEligibleObservedFile,
                    Missing,
                    WrongType,
                    TooLarge,
                    Malformed,
                    Unavailable,
                    UnsupportedPath,
                    NoMatchedObservedFile,
                    PhysicalUnavailableOrMismatch,
                    MatchedMetadata
                ),
                matched_object: arp.matched_object.map(|id| id.to_string().into()),
                arguments_present: arp.arguments_present,
                command_reads: arp.command_reads,
                command_bytes_read: arp.command_bytes_read,
            }),
        ),
    };
    Some(u::UninstallPreflightData {
        provider: provider(report.target.kind),
        started_at: report.started_at.map(utc),
        finished_at: report.finished_at.map(utc),
        status: mapped!(
            report.status,
            UninstallProviderStatus,
            Observed,
            Changed,
            OwnerChanged,
            Unavailable,
            Unsupported,
            Cancelled,
            Limit,
            InvalidMetadata
        ),
        observation,
    })
}
fn selected_label(session: &ReviewSession) -> String {
    match &session.target.identity {
        d::IdentityKey::Msi {
            product_code,
            context: selected,
        } => format!(
            "ProductCode: {} · {}",
            product_code,
            context_label(d::EvidenceMsiContext::from(selected))
        ),
        d::IdentityKey::Arp { hive, view, .. } => match (hive, view) {
            (d::RegistryHive::Machine, d::RegistryView::View32) => {
                "ARP · выбранная регистрация компьютера, HKLM 32-bit".into()
            }
            (d::RegistryHive::Machine, d::RegistryView::View64) => {
                "ARP · выбранная регистрация компьютера, HKLM 64-bit".into()
            }
            (d::RegistryHive::User(_), d::RegistryView::Shared) => {
                "ARP · выбранная регистрация текущего пользователя, HKCU Shared".into()
            }
            _ => "Точный источник не подтверждён".into(),
        },
        _ => "Точный источник не подтверждён".into(),
    }
}
pub(super) fn screen(
    desktop: &Desktop,
    session: &ReviewSession,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let state = &session.provider;
    let generation = state.generation();
    let sequence = session.sequence;
    let Some(target) = state.target else {
        return div();
    };
    let mut actions = div()
        .flex()
        .flex_wrap()
        .gap(Spacing::S8.px())
        .child(control(
            button(
                "provider-back",
                "Назад",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.provider_back_focus,
            Command::BackProvider(sequence, generation),
            cx,
        ));
    if matches!(state.phase, ProviderPhase::Consent) {
        let enabled = desktop.provider_target() == Some(target)
            && !state.busy()
            && desktop.native_scan_available();
        let start = button(
            "provider-start",
            "Начать проверку поставщика",
            ButtonVariant::Primary,
            if enabled {
                ButtonState::Enabled
            } else {
                ButtonState::Disabled
            },
            palette,
        );
        actions = actions.child(if enabled {
            control(
                start,
                &desktop.provider_start_focus,
                Command::StartProvider(sequence, generation, target),
                cx,
            )
        } else {
            start
        });
    }
    if matches!(state.phase, ProviderPhase::Working) {
        actions = actions.child(control(
            button(
                "provider-cancel",
                "Отменить запрос",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.provider_cancel_focus,
            Command::CancelProvider(sequence, generation),
            cx,
        ));
    }
    if let Some((selection, _)) = desktop
        .standard_selection()
        .filter(|_| !desktop.standard.busy())
    {
        actions = actions.child(control(
            button(
                "standard-open",
                "Проверить образ для штатного удаления",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.standard_open_focus,
            Command::OpenStandard(selection),
            cx,
        ));
    }
    let body=div().flex().flex_col().gap(Spacing::S8.px())
        .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!("Локальный Dry-run · версия {} · {}",target.version.revision.get(),target.version.id))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(selected_label(session))))
        .when_some(state.graph.as_ref().filter(|graph|Some(graph.id)==target.graph_id),|this,graph|{
            this.child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Предыдущий подтверждённый граф: {} · файловых наблюдений подходящей формы: {}. Точные привязки и конкурирующие корни будут перепроверены.",graph.id,graph.files.len()))))
        })
        .child(match &state.phase{
            ProviderPhase::Consent=>u::uninstall_preflight_consent_panel(provider(target.kind),visual_text(&session.target.name).into(),
                match &session.target.scope{d::ApplicationScope::Machine=>"Компьютер · только чтение",d::ApplicationScope::User(_)=>"Текущий пользователь · только чтение",_=>"Не подтверждена"}.into(),palette),
            ProviderPhase::Working=>TextStyle::Body.apply(div().whitespace_normal().child("Проверяем выбранного поставщика без выполнения. Вызовы Windows кооперативны; другие запросы локального хранилища могут ждать.")),
            ProviderPhase::Result(report)=>project(session,report).map_or_else(||TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child("Получен несогласованный результат. Провайдер не подтверждён.")),|data|u::uninstall_preflight_report_panel(&data,palette)),
            ProviderPhase::Error(error)=>TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error.label())),
            ProviderPhase::Idle=>div(),
        })
        .when(matches!(state.phase,ProviderPhase::Result(_)) && desktop.standard_selection().is_none(), |this| this.child(TextStyle::Caption.apply(div().whitespace_normal().child("Проверка образа для штатного удаления недоступна: требуется точный ранее наблюдавшийся EXE текущего пользователя (ARP Shared), строгая проверка метаданных без аргументов и полностью отображаемый путь. Запуска удаления нет."))))
        .when(desktop.standard.busy(), |this| this.child(TextStyle::Caption.apply(div().whitespace_normal().child("Отмена проверки образа ещё завершается; новый запрос недоступен."))))
        .when(state.busy()&&!matches!(state.phase,ProviderPhase::Working),|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().child("Отмена запрошена; ожидаем завершения текущего вызова. Поздний результат не будет показан."))));
    div()
        .key_context("RustyClearPrograms")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .gap(Spacing::S12.px())
        .on_action(
            cx.listener(|this, _: &CloseDetails, window: &mut Window, cx| {
                if let Some(session) = this.review.active.as_ref() {
                    this.dispatch(
                        Command::BackProvider(session.sequence, session.provider.generation()),
                        window,
                        cx,
                    );
                }
                cx.stop_propagation();
            }),
        )
        .child(page_title(
            "Штатный поставщик удаления",
            "Отдельная проверка метаданных выбранной регистрации. Никаких действий над Windows.",
            palette,
        ))
        .child(actions)
        .child(
            div()
                .id("uninstall-provider-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(body),
        )
}
