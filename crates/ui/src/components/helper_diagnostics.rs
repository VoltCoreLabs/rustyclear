//! Protected helper readiness is a read-only, redacted diagnostic result.
//! These types deliberately contain no paths, account identifiers, certificate
//! data, hashes or authority to launch a process.

use gpui::{Div, ParentElement, Styled, div};

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperInstallationStatus {
    Missing,
    UnsafePath,
    UnsafeAcl,
    InvalidImage,
    PhysicalChecksPassed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperReleaseStatus {
    SigningIdentityUnavailable,
    NotChecked,
    ArtifactMismatch,
    SignatureUnverified,
    OfflineReleaseVerified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperLaunchStatus {
    LaunchQualificationUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelperDiagnosticsData {
    pub installation: HelperInstallationStatus,
    pub release: HelperReleaseStatus,
    pub launch: HelperLaunchStatus,
}

#[derive(Clone, Copy)]
pub enum HelperDiagnosticsState<'a> {
    Idle,
    Loading,
    Cancelled,
    Ready(&'a HelperDiagnosticsData),
    Unsupported,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Unavailable,
    Unsafe,
    Qualified,
}

impl HelperDiagnosticsData {
    fn outcome(self) -> Outcome {
        use HelperInstallationStatus as Installation;
        use HelperReleaseStatus as Release;
        match (self.installation, self.release) {
            (
                Installation::UnsafePath | Installation::UnsafeAcl | Installation::InvalidImage,
                _,
            )
            | (_, Release::ArtifactMismatch | Release::SignatureUnverified) => Outcome::Unsafe,
            (Installation::PhysicalChecksPassed, Release::OfflineReleaseVerified) => {
                Outcome::Qualified
            }
            _ => Outcome::Unavailable,
        }
    }
}

/// Display only. The owning screen supplies the actual explicit diagnostic
/// request, cancellation and keyboard focus; this panel never starts a helper.
pub fn helper_diagnostics_panel(state: HelperDiagnosticsState<'_>, palette: Palette) -> Div {
    let panel = div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .border_1()
        .border_color(palette.color(C::Border))
        .p(Spacing::S12.px())
        .bg(palette.color(C::Surface))
        .child(TextStyle::SectionTitle.apply(div().whitespace_normal().child("Системный помощник")))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(
            "Диагностика проверяет сведения об установленном помощнике. Она не запускает его, не запрашивает UAC, не устанавливает файлы и не изменяет систему.",
        )));

    match state {
        HelperDiagnosticsState::Idle => panel.child(notice(
            "Проверка не выполнялась",
            "Результатов пока нет. Проверку можно запустить вручную.",
            C::TextSecondary,
            C::SurfaceSubtle,
            palette,
        )),
        HelperDiagnosticsState::Loading => panel.child(notice(
            "Проверяем помощник",
            "Результат ещё не получен. Права на запуск не предоставлены.",
            C::Info,
            C::InfoSoft,
            palette,
        )),
        HelperDiagnosticsState::Cancelled => panel.child(notice(
            "Проверка отменена",
            "Результат не подтверждён. При необходимости запустите новую проверку.",
            C::Warning,
            C::WarningSoft,
            palette,
        )),
        HelperDiagnosticsState::Unsupported => panel.child(notice(
            "Проверка недоступна на этой платформе",
            "Сведения о помощнике не подтверждены.",
            C::Warning,
            C::WarningSoft,
            palette,
        )),
        HelperDiagnosticsState::Error => panel.child(notice(
            "Не удалось выполнить проверку",
            "Достоверный результат не получен. Повторный запуск диагностики не запрашивает повышение прав.",
            C::Danger,
            C::DangerSoft,
            palette,
        )),
        HelperDiagnosticsState::Ready(report) => panel.child(report_body(*report, palette)),
    }
}

fn report_body(report: HelperDiagnosticsData, palette: Palette) -> Div {
    let (title, detail, fg, bg) = match report.outcome() {
        Outcome::Unavailable => (
            "Помощник не квалифицирован",
            "Необходимые подтверждения отсутствуют. Привилегированные операции недоступны.",
            C::Warning,
            C::WarningSoft,
        ),
        Outcome::Unsafe => (
            "Проверка безопасности не пройдена",
            "Обнаружено несоответствие либо не подтверждено обязательное условие. Запуск и операции недоступны.",
            C::Danger,
            C::DangerSoft,
        ),
        Outcome::Qualified => (
            "Проверены физические условия и выпуск",
            "Это подтверждает только результаты данной диагностики. Возможность запуска и выполнения операций не подтверждена.",
            C::Info,
            C::InfoSoft,
        ),
    };
    let (installation, installation_detail, installation_role) = match report.installation {
        HelperInstallationStatus::Missing => (
            "Не найден",
            "Установка в ожидаемом защищённом расположении не обнаружена.",
            C::Warning,
        ),
        HelperInstallationStatus::UnsafePath => (
            "Небезопасное расположение",
            "Не подтверждены обязательные ограничения защищённого расположения файла.",
            C::Danger,
        ),
        HelperInstallationStatus::UnsafeAcl => (
            "Небезопасные права",
            "Не подтверждена защита от изменения обычным пользователем.",
            C::Danger,
        ),
        HelperInstallationStatus::InvalidImage => (
            "Неподходящий файл",
            "Проверка исполняемого образа не пройдена.",
            C::Danger,
        ),
        HelperInstallationStatus::PhysicalChecksPassed => (
            "Физические проверки пройдены",
            "Подтверждены только проверенные условия расположения, доступа и исполняемого образа. Это не проверка выпуска или права на запуск.",
            C::Info,
        ),
    };
    let (release, release_detail, release_role) = match report.release {
        HelperReleaseStatus::SigningIdentityUnavailable => (
            "Нет утверждённого подписанта и выпуска",
            "В этой сборке отсутствуют утверждённые сведения о выпуске для его проверки.",
            C::Warning,
        ),
        HelperReleaseStatus::NotChecked => (
            "Не проверялся",
            "Достоверный результат проверки выпуска отсутствует.",
            C::TextSecondary,
        ),
        HelperReleaseStatus::ArtifactMismatch => (
            "Выпуск не совпадает",
            "Проверяемый файл не соответствует утверждённому выпуску.",
            C::Danger,
        ),
        HelperReleaseStatus::SignatureUnverified => (
            "Подпись не подтверждена",
            "Не удалось подтвердить обязательную подпись выпуска.",
            C::Danger,
        ),
        HelperReleaseStatus::OfflineReleaseVerified => (
            "Выпуск проверен локально",
            "Подтверждены условия локальной проверки утверждённого выпуска, но не разрешение на запуск.",
            C::Info,
        ),
    };
    let (launch, launch_detail) = match report.launch {
        HelperLaunchStatus::LaunchQualificationUnavailable => (
            "Недоступен",
            "Повторная проверка в момент запуска, защищённый IPC и квалификация исполнения не подтверждены. Помощник не запускается.",
        ),
    };
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .child(notice(title, detail, fg, bg, palette))
        .child(check(
            "Расположение и доступ",
            installation,
            installation_detail,
            installation_role,
            palette,
        ))
        .child(check(
            "Подлинность выпуска",
            release,
            release_detail,
            release_role,
            palette,
        ))
        .child(check(
            "Квалификация запуска",
            launch,
            launch_detail,
            C::Warning,
            palette,
        ))
}

fn notice(title: &'static str, detail: &'static str, fg: C, bg: C, palette: Palette) -> Div {
    div()
        .flex()
        .items_start()
        .gap(Spacing::S8.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(bg))
        .p(Spacing::S12.px())
        .child(icon(
            IconName::Protected,
            IconSize::Toolbar,
            palette.color(fg),
        ))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(title)))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail))),
        )
}

fn check(
    label: &'static str,
    status: &'static str,
    detail: &'static str,
    role: C,
    palette: Palette,
) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .rounded(Radius::Small.px())
        .bg(palette.color(C::SurfaceSubtle))
        .p(Spacing::S8.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(C::TextSecondary))
                    .whitespace_normal()
                    .child(label),
            ),
        )
        .child(
            TextStyle::BodyEmphasis.apply(
                div()
                    .text_color(palette.color(role))
                    .whitespace_normal()
                    .child(status),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(detail)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualification_never_follows_physical_checks_or_release_alone() {
        use HelperInstallationStatus as I;
        use HelperReleaseStatus as R;
        for (installation, release, expected) in [
            (
                I::PhysicalChecksPassed,
                R::SigningIdentityUnavailable,
                Outcome::Unavailable,
            ),
            (I::Missing, R::OfflineReleaseVerified, Outcome::Unavailable),
            (I::UnsafeAcl, R::OfflineReleaseVerified, Outcome::Unsafe),
            (
                I::PhysicalChecksPassed,
                R::ArtifactMismatch,
                Outcome::Unsafe,
            ),
            (
                I::PhysicalChecksPassed,
                R::SignatureUnverified,
                Outcome::Unsafe,
            ),
            (
                I::PhysicalChecksPassed,
                R::OfflineReleaseVerified,
                Outcome::Qualified,
            ),
        ] {
            let report = HelperDiagnosticsData {
                installation,
                release,
                launch: HelperLaunchStatus::LaunchQualificationUnavailable,
            };
            assert_eq!(report.outcome(), expected);
        }
    }
}
