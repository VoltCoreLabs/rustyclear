//! Actual optional v23 sidecar of a common History record. This module never
//! creates an operation, retries a deployment request or changes registration.
use super::super::{fact, notice, section};
use super::{PackageRemovalSampleData, identity_panel, sample_panel};
use crate::theme::{ColorRole as C, Palette, TextStyle};
use gpui::{Div, ParentElement, SharedString, Styled, div};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageRemovalNoDispatchReason {
    Cancelled,
    Expired,
    Changed,
    Unavailable,
    GateUnavailable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageRemovalDispatch {
    NotAttempted(PackageRemovalNoDispatchReason),
    CallRejected {
        hresult: i32,
    },
    Completed {
        extended_error: Option<i32>,
    },
    AsyncError {
        hresult: Option<i32>,
        extended_error: Option<i32>,
    },
    AsyncCancelled,
    WaitCancelled,
    TimedOut,
    Unknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageRemovalPostState {
    NotChecked,
    ExactPresent,
    ExactAbsent,
    Changed,
    Unavailable,
}
#[derive(Clone)]
pub struct PackageRemovalExecutionData {
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
    pub dispatch: PackageRemovalDispatch,
    pub api_attempts: u8,
    pub post_state: PackageRemovalPostState,
    pub post_attempts: u8,
}
#[derive(Clone, Copy)]
pub struct PackageRemovalEffectsData {
    pub data_loss: bool,
    pub dependency_removal: bool,
    pub app_shutdown: bool,
    pub noncancelable_request: bool,
}
impl PackageRemovalEffectsData {
    fn complete(self) -> bool {
        self.data_loss && self.dependency_removal && self.app_shutdown && self.noncancelable_request
    }
}
#[derive(Clone)]
pub struct PackageRemovalAttemptData {
    pub name: SharedString,
    pub full_name: SharedString,
    pub family_name: SharedString,
    pub step: u32,
    pub attempt: u32,
    pub proof_started_at: SharedString,
    pub proof_finished_at: SharedString,
    pub confirmed_at: SharedString,
    pub effects: PackageRemovalEffectsData,
    pub samples: [PackageRemovalSampleData; 2],
    pub observation: Option<PackageRemovalExecutionData>,
    pub reconciliation_required: bool,
}

/// The selected common history record owns the actual operation and plan.
/// Missing execution observation after intent is unresolved, never no-action.
pub fn package_removal_attempt_panel(data: &PackageRemovalAttemptData, palette: Palette) -> Div {
    let panel=section("Записанная попытка штатного удаления AppX/MSIX",palette)
        .child(notice("История одной попытки, не команда удаления","Показаны только сохранённые сведения точной регистрации, подтверждения последствий, попытки передачи запроса Windows и наблюдения после неё. История не проверяет текущую систему, не разрешает повторное удаление и не подтверждает полное удаление пакета.",false,palette))
        .child(identity_panel(&data.name,&data.full_name,&data.family_name,palette))
        .child(fact("Индекс шага",data.step.to_string(),palette))
        .child(fact("Попытка",data.attempt.to_string(),palette))
        .child(fact("Начало записанной проверки",data.proof_started_at.clone(),palette))
        .child(fact("Окончание записанной проверки",data.proof_finished_at.clone(),palette))
        .child(fact("Время отдельного подтверждения по записи",data.confirmed_at.clone(),palette))
        .child(effects_panel(data.effects,palette))
        .child(sample_panel("Первая историческая проверка",&data.samples[0],palette))
        .child(sample_panel("Повторная историческая проверка",&data.samples[1],palette));
    let panel = if let Some(observation) = &data.observation {
        panel.child(execution_panel(observation, palette))
    } else {
        panel.child(notice("Намерение записано, результат не записан","Неизвестно, был ли передан запрос Windows и какие могли быть последствия. Это не отмена до намерения и не подтверждение отсутствия изменений. Автоматический повтор не выполняется.",true,palette))
    };
    if data.reconciliation_required {
        panel.child(notice("Нужна сверка","Журнал отмечает необходимость сверки. История не запускает повторное удаление, очистку, восстановление или ремонт.",true,palette))
    } else if !data.effects.complete() || requires_reconciliation(data.observation.as_ref()) {
        panel.child(notice("Нужна сверка","Отметка журнала о сверке отсутствует, однако сведения согласия или наблюдения не подтверждают согласованный итог этой попытки. Неизвестные сведения не достраиваются; автоматический повтор и действия недоступны.",true,palette))
    } else {
        panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("В записи не отмечена необходимость отдельной сверки. Это не означает полного удаления пакета, отсутствия оставшихся данных или возможность нового действия.")))
    }
}

fn confirmed(value: bool) -> &'static str {
    if value {
        "Подтверждено в записи"
    } else {
        "Не подтверждено в записи"
    }
}
fn effects_panel(data: PackageRemovalEffectsData, palette: Palette) -> Div {
    let panel = section("Записанное отдельное согласие с последствиями", palette)
        .child(fact(
            "Возможная потеря пользовательских данных",
            confirmed(data.data_loss),
            palette,
        ))
        .child(fact(
            "Возможное удаление неиспользуемых зависимостей",
            confirmed(data.dependency_removal),
            palette,
        ))
        .child(fact(
            "Возможное завершение связанных приложений",
            confirmed(data.app_shutdown),
            palette,
        ))
        .child(fact(
            "Невозможность отменить уже переданный запрос Windows",
            confirmed(data.noncancelable_request),
            palette,
        ));
    let panel = if data.complete() {
        panel
    } else {
        panel.child(notice(
            "Согласие в записи неполное",
            "Не подтверждены все обязательные последствия; запись требует сверки.",
            true,
            palette,
        ))
    };
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Это фактическое записанное согласие с возможными последствиями, не наблюдение самих последствий. Сохранение данных, отсутствие изменения зависимостей и полный откат не подтверждены.")))
}
fn execution_shape_valid(data: &PackageRemovalExecutionData) -> bool {
    let no_dispatch = matches!(data.dispatch, PackageRemovalDispatch::NotAttempted(_));
    data.api_attempts == u8::from(!no_dispatch)
        && (data.api_attempts == 0 || data.started_at.is_some())
        && (data.finished_at.is_none() || data.started_at.is_some())
        && !matches!(data.dispatch,PackageRemovalDispatch::CallRejected{hresult} if hresult>=0)
        && data.post_attempts <= 2
        && (data.post_state == PackageRemovalPostState::NotChecked) == (data.post_attempts == 0)
        && (!matches!(
            data.post_state,
            PackageRemovalPostState::ExactPresent | PackageRemovalPostState::ExactAbsent
        ) || data.post_attempts == 2)
        && (data.post_attempts == 0
            || matches!(
                data.dispatch,
                PackageRemovalDispatch::Completed { .. }
                    | PackageRemovalDispatch::AsyncError { .. }
                    | PackageRemovalDispatch::AsyncCancelled
            ))
}
fn requires_reconciliation(data: Option<&PackageRemovalExecutionData>) -> bool {
    let Some(data) = data else {
        return true;
    };
    !execution_shape_valid(data)
        || !matches!(
            (data.dispatch, data.post_state),
            (
                PackageRemovalDispatch::NotAttempted(_),
                PackageRemovalPostState::NotChecked
            ) | (
                PackageRemovalDispatch::Completed {
                    extended_error: Some(0)
                },
                PackageRemovalPostState::ExactAbsent
            )
        )
}

fn execution_panel(data: &PackageRemovalExecutionData, palette: Palette) -> Div {
    let panel = section("Фактические наблюдения попытки", palette)
        .child(fact(
            "Начало наблюдения",
            data.started_at
                .clone()
                .unwrap_or_else(|| "Не записано".into()),
            palette,
        ))
        .child(fact(
            "Окончание наблюдения",
            data.finished_at
                .clone()
                .unwrap_or_else(|| "Не записано".into()),
            palette,
        ))
        .child(fact(
            "Фактические попытки передачи запроса",
            data.api_attempts.to_string(),
            palette,
        ))
        .child(fact(
            "Фактические проверки регистрации после запроса",
            data.post_attempts.to_string(),
            palette,
        ));
    if !execution_shape_valid(data) {
        return panel.child(notice("Согласованный результат не предоставлен","Записанные сведения о передаче запроса и последующих проверках противоречивы. Нельзя подтвердить итог либо отсутствие изменений; автоматический повтор не выполняется.",true,palette));
    }
    let (title, detail, warning) = dispatch_summary(data.dispatch);
    let panel = panel.child(notice(title, detail, warning, palette));
    let panel = match data.dispatch {
        PackageRemovalDispatch::NotAttempted(reason) => {
            panel.child(fact("Записанная причина", blocker_label(reason), palette))
        }
        PackageRemovalDispatch::CallRejected { hresult } => panel.child(fact(
            "Записанный HRESULT вызова",
            hresult_label(hresult),
            palette,
        )),
        PackageRemovalDispatch::Completed { extended_error } => panel.child(fact(
            "Записанный ExtendedErrorCode",
            extended_error.map_or_else(|| "Не получен".into(), hresult_label),
            palette,
        )),
        PackageRemovalDispatch::AsyncError {
            hresult,
            extended_error,
        } => panel
            .child(fact(
                "Записанный HRESULT асинхронного результата",
                hresult.map_or_else(|| "Не получен".into(), hresult_label),
                palette,
            ))
            .child(fact(
                "Записанный ExtendedErrorCode",
                extended_error.map_or_else(|| "Не получен".into(), hresult_label),
                palette,
            )),
        _ => panel,
    };
    let (title, detail, warning) = post_summary(data.post_state);
    panel.child(notice(title,detail,warning,palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Возвращённые коды и последующее наблюдение точной регистрации — отдельные факты. Даже завершение API с ExtendedErrorCode 0 и отсутствие точной регистрации не доказывают полного удаления файлов, пользовательских данных, зависимостей или иных регистраций. После передачи запроса прекращение ожидания не означает его отмену.")))
}
fn dispatch_summary(status: PackageRemovalDispatch) -> (&'static str, &'static str, bool) {
    match status {
        PackageRemovalDispatch::NotAttempted(_) => (
            "Запрос удаления не передавался",
            "Намерение записано, но по наблюдаемому результату вызов удаления не предпринимался.",
            true,
        ),
        PackageRemovalDispatch::CallRejected { .. } => (
            "Вызов удаления вернул ошибку",
            "Записана ошибка передачи запроса Windows. Неизвестно, какие последствия мог иметь вызов; отсутствие изменений не подтверждено.",
            true,
        ),
        PackageRemovalDispatch::Completed { .. } => (
            "API сообщил завершение асинхронного запроса",
            "Зафиксирован результат ожидания штатного API. Это не подтверждённое полное удаление пакета или данных.",
            false,
        ),
        PackageRemovalDispatch::AsyncError { .. } => (
            "Асинхронный запрос сообщил ошибку",
            "Результат не подтверждает успешное удаление и не доказывает отсутствие изменений.",
            true,
        ),
        PackageRemovalDispatch::AsyncCancelled => (
            "API сообщил отменённое состояние",
            "Получен асинхронный статус отмены, но возможные эффекты уже переданного запроса не подтверждены.",
            true,
        ),
        PackageRemovalDispatch::WaitCancelled => (
            "Ожидание отменено",
            "Запрос был передан или предпринималась передача; отмена ожидания не отменяет сам запрос Windows. Эффекты остаются неопределёнными.",
            true,
        ),
        PackageRemovalDispatch::TimedOut => (
            "Достигнут предел ожидания",
            "Завершение переданного запроса не подтверждено. Он может продолжаться; автоматически не повторяется и не отменяется.",
            true,
        ),
        PackageRemovalDispatch::Unknown => (
            "Результат передачи или завершения неизвестен",
            "Нельзя подтвердить итог запроса или отсутствие изменений. Автоматическое повторение запрещено.",
            true,
        ),
    }
}
fn blocker_label(reason: PackageRemovalNoDispatchReason) -> &'static str {
    match reason {
        PackageRemovalNoDispatchReason::Cancelled => "Отменено до передачи запроса",
        PackageRemovalNoDispatchReason::Expired => "Предусловия истекли до передачи запроса",
        PackageRemovalNoDispatchReason::Changed => {
            "Выбранная регистрация или предусловия изменились"
        }
        PackageRemovalNoDispatchReason::Unavailable => "Необходимые сведения недоступны",
        PackageRemovalNoDispatchReason::GateUnavailable => {
            "Отдельная квалификация выполнения недоступна"
        }
    }
}
fn post_summary(state: PackageRemovalPostState) -> (&'static str, &'static str, bool) {
    match state {
        PackageRemovalPostState::NotChecked => (
            "Последующая регистрация не проверялась",
            "Не получено последующее наблюдение точной выбранной регистрации.",
            true,
        ),
        PackageRemovalPostState::ExactPresent => (
            "Точная выбранная регистрация наблюдалась после запроса",
            "Эта регистрация присутствовала при последующей проверке. Текущее состояние и состояние других регистраций неизвестны.",
            true,
        ),
        PackageRemovalPostState::ExactAbsent => (
            "Точная выбранная регистрация не наблюдалась после запроса",
            "Две записанные проверки подтвердили отсутствие только точной выбранной регистрации в тот момент. Это не доказывает полного удаления пакета, иных регистраций, файлов или данных.",
            false,
        ),
        PackageRemovalPostState::Changed => (
            "Сведения регистрации изменились",
            "Последующие проверки не подтвердили согласованное состояние выбранной точной регистрации.",
            true,
        ),
        PackageRemovalPostState::Unavailable => (
            "Последующее наблюдение регистрации недоступно",
            "Состояние точной регистрации после запроса не подтверждено.",
            true,
        ),
    }
}
fn hresult_label(code: i32) -> SharedString {
    format!("0x{:08X} ({code})", code as u32).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sampled_absence_and_api_completion_do_not_close_uncertain_attempts() {
        let mut data = PackageRemovalExecutionData {
            started_at: Some("synthetic".into()),
            finished_at: Some("synthetic".into()),
            dispatch: PackageRemovalDispatch::Completed {
                extended_error: Some(0),
            },
            api_attempts: 1,
            post_state: PackageRemovalPostState::ExactAbsent,
            post_attempts: 2,
        };
        assert!(!requires_reconciliation(Some(&data)));
        data.dispatch = PackageRemovalDispatch::Completed {
            extended_error: None,
        };
        assert!(requires_reconciliation(Some(&data)));
        data.dispatch = PackageRemovalDispatch::CallRejected { hresult: -1 };
        data.post_state = PackageRemovalPostState::NotChecked;
        data.post_attempts = 0;
        assert!(requires_reconciliation(Some(&data)));
        assert!(requires_reconciliation(None));
    }
}
