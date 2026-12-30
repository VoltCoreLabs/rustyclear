//! Explicit bounded historical capture and manual before/after sessions.
//! Presentation only: source consent, reads, storage and CAS belong to Product.
use gpui::{Div, ParentElement, SharedString, Styled, div};

use super::{SnapshotHeaderData, fact, notice, section};
use crate::theme::{ColorRole as C, Palette, TextStyle};

const MAX_MANUAL_SESSIONS: usize = 128;
const MAX_CAPTURE_ROWS: usize = 5000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualSnapshotPurpose {
    Standalone,
    Begin,
    Finish,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualSnapshotState {
    Active,
    Finished,
    Abandoned,
}
impl ManualSnapshotState {
    fn label(self) -> &'static str {
        match self {
            Self::Active => "Есть снимок «До», ожидает ручного снимка «После»",
            Self::Finished => "Оба снимка сохранены",
            Self::Abandoned => "Сессия оставлена; снимок «До» сохранён",
        }
    }
}

/// The screen maps only a real bounded Store session for the selected own-user
/// app. Before/after are already acknowledged immutable snapshot headers, not
/// inferred coverage, installation events or a newly sampled provider state.
#[derive(Clone)]
pub struct ManualSnapshotSessionData {
    pub state: ManualSnapshotState,
    pub revision: u8,
    pub started_at: SharedString,
    pub terminal_at: Option<SharedString>,
    pub before: SnapshotHeaderData,
    pub after: Option<SnapshotHeaderData>,
}

fn capture_shape_valid(data: &SnapshotHeaderData) -> bool {
    data.row_count <= MAX_CAPTURE_ROWS && data.mode.is_some() && data.file_scope.is_some()
}

fn session_shape_valid(data: &ManualSnapshotSessionData) -> bool {
    capture_shape_valid(&data.before)
        && match data.state {
            ManualSnapshotState::Active => {
                data.revision == 1 && data.terminal_at.is_none() && data.after.is_none()
            }
            ManualSnapshotState::Finished => {
                data.revision == 2
                    && data.terminal_at.is_some()
                    && data.after.as_ref().is_some_and(|after| {
                        capture_shape_valid(after) && after.key != data.before.key
                    })
            }
            ManualSnapshotState::Abandoned => {
                data.revision == 2 && data.terminal_at.is_some() && data.after.is_none()
            }
        }
}

/// Supplement to the existing exact selected-app F05 consent. It must not be
/// used instead of the full current registration and literal path disclosure.
pub fn manual_snapshot_capture_consent_panel(
    purpose: ManualSnapshotPurpose,
    app_label: SharedString,
    palette: Palette,
) -> Div {
    let (title, effect) = match purpose {
        ManualSnapshotPurpose::Standalone => (
            "Создать самостоятельный снимок",
            "Будет выполнена одна отдельная ограниченная проверка. Только после подтверждённого сохранения её метаданных появится новый исторический снимок. Сессия «До / После» не создаётся и не изменяется.",
        ),
        ManualSnapshotPurpose::Begin => (
            "Снять «До» и начать ручную сессию",
            "Один начальный снимок и новая запись сессии появляются только после успешной совместной локальной фиксации допустимого результата. Без нового сохранённого снимка сессия не начинается. Между снимками наблюдения не производятся; устанавливать или удалять приложение этот запрос не будет.",
        ),
        ManualSnapshotPurpose::Finish => (
            "Снять «После» и завершить ручную сессию",
            "Новая отдельная проверка допускается только для той же точной собственной регистрации текущего пользователя, что и у снимка «До». Сессия завершается только после подтверждённой фиксации допустимого нового снимка. Неудачная проверка или отсутствие пригодной области не дают снимок «После» и не доказывают удаление приложения.",
        ),
    };
    section(title, palette)
        .child(fact("Выбранная запись текущего пользователя", app_label, palette))
        .child(fact("Фиксированный режим", "Быстрый · заявленный каталог установки", palette))
        .child(notice("Что будет сохранено", effect, false, palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("Используется существующая ограниченная проверка метаданных точной текущей регистрации и только допущенного заявленного каталога выбранного приложения. Дополнительные режимы реестра, файловых корней, ярлыков, MSI-компонентов, ключей и служб не включаются. Для подтверждения области при необходимости временно читается точное значение InstallLocation; содержимое обычных файлов не читается. Полная фактическая область и её ограничения показаны в сопутствующем согласии проверки; скрытые или неподтверждённые корни не разрешаются.")))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Действуют существующие пределы: до 5 000 наблюдавшихся объектов, 4 194 304 единиц UTF-16 для путей, не более 40 МиБ учтённых обычных записей графа; основной бюджет чтения 20 секунд, отмена кооперативная. Уже начатый системный вызов или локальное сохранение могут завершиться позднее. Результат с неполным покрытием не становится доказательством полноты; для начала/завершения сессии требуется допустимое наблюдение.")))
        .child(notice("Не мониторинг и не резервная копия", "Два ручных наблюдения не фиксируют действия между ними, изменения в реальном времени, процессы установки, авторство или причинность изменений. Сессия не запускает поставщика, не наблюдает фоновые события, не меняет Windows и не предоставляет разрешения на очистку или восстановление. Сравнение двух сохранённых снимков выполняется отдельно.", false, palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Настройка цели не читает эти источники. Проверьте показанную точную область и подтвердите отдельный запуск. Допустимые метаданные сохраняются только в локальной базе RustyClear.")))
}

/// `count` is the actual accepted list for the selected app, not the global
/// reservation count. This panel itself has no selection or action handlers.
pub fn manual_snapshot_sessions_panel(count: usize, palette: Palette) -> Div {
    let panel = section("Ручные сессии «До / После»", palette).child(fact(
        "Сохранено сессий выбранного приложения",
        count.to_string(),
        palette,
    ));
    if count > MAX_MANUAL_SESSIONS {
        return panel.child(notice("Список не подтверждён", "Число записей превышает установленный предел; сведения о сессиях требуют перепроверки.", true, palette));
    }
    let panel = if count == 0 {
        panel.child(notice("Нет сохранённых сессий выбранного приложения", "Можно явно снять начальный снимок для новой сессии либо отдельно создать самостоятельный снимок. Записей других приложений или владельцев здесь нет; отсутствие сессии не свидетельствует об отсутствии снимков или объектов.", false, palette))
    } else {
        panel
    };
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Не более одной активной сессии на приложение; общий предел хранилища — 128 сессий, включая завершённые и оставленные. Старые записи не вытесняются автоматически, снимки не удаляются. Начальный и конечный снимки — независимые ручные наблюдения, без фонового мониторинга между ними.")))
}

fn capture_panel(label: &'static str, data: &SnapshotHeaderData, palette: Palette) -> Div {
    section(label, palette)
        .child(fact("Сохранённый снимок", data.title.clone(), palette))
        .child(fact("Источник регистрации", data.primary.clone(), palette))
        .child(fact("Наблюдение приложения", data.observed_at.clone(), palette))
        .child(fact("Начало чтения", data.started_at.clone(), palette))
        .child(fact("Окончание чтения", data.finished_at.clone(), palette))
        .child(fact("Ревизия плана", data.plan_revision.clone(), palette))
        .child(fact("Режим", data.mode.clone().unwrap_or_else(|| "Не сохранён".into()), palette))
        .child(fact("Файловая область", data.file_scope.clone().unwrap_or_else(|| "Не сохранена".into()), palette))
        .child(fact("Число записанных объектов", data.row_count.to_string(), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Это фактический заголовок сохранённого наблюдения. Покрытие по источникам здесь не представлено и не определяется по количеству объектов; оно проверяется отдельно в отчёте сравнения.")))
}

/// One exact selected historical session. Product owns any separate Finish,
/// Abandon, A/B role assignment and Compare actions and their generation checks.
pub fn manual_snapshot_session_panel(data: &ManualSnapshotSessionData, palette: Palette) -> Div {
    let panel = section("Сохранённая ручная сессия", palette);
    if !session_shape_valid(data) {
        return panel.child(notice("Состояние не подтверждено", "Сохранённые заголовки и состояние сессии противоречат друг другу либо неполны. Не подтверждается наличие корректной пары снимков.", true, palette));
    }
    let panel = panel
        .child(fact("Состояние записи", data.state.label(), palette))
        .child(fact("Ревизия сессии", data.revision.to_string(), palette))
        .child(fact("Начало сессии", data.started_at.clone(), palette))
        .child(fact(
            "Терминальная отметка",
            data.terminal_at
                .clone()
                .unwrap_or_else(|| "Не записана — ожидается отдельное ручное действие".into()),
            palette,
        ))
        .child(capture_panel(
            "Записанный снимок «До»",
            &data.before,
            palette,
        ));
    let panel = match data.state {
        ManualSnapshotState::Active => panel.child(notice("Снимок «После» не записан", "Сессия ожидает новой отдельной проверки той же собственной текущей регистрации или явного оставления сессии. Нет фонового чтения и событий между снимками; ожидание не означает работающий мониторинг.", false, palette)),
        ManualSnapshotState::Finished => {
            let Some(after) = &data.after else { return panel; };
            panel.child(capture_panel("Записанный снимок «После»", after, palette))
                .child(notice("Два сохранённых наблюдения", "Сессия содержит оба фактических снимка. Можно отдельно выбрать эту пару для сравнения и подтвердить сравнение. Завершение сессии не означает полное покрытие, сопоставимость, успешную установку или удаление. Между снимками события не собирались; даже различия не доказывают создание, удаление, замену объектов, принадлежность или причину изменения.", false, palette))
        }
        ManualSnapshotState::Abandoned => panel.child(notice("Сессия оставлена вручную", "Начальный сохранённый снимок остаётся доступен. Снимок «После» этой сессии не зафиксирован; оставление не удаляет снимки или объекты и не означает отмену или откат установки.", false, palette)),
    };
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Состояние относится к сохранённой записи, не к текущему наличию программы. Оно не является разрешением удаления, очистки или восстановления.")))
}

/// Explicit terminal intent for the exact active local session only. Product
/// supplies the current generation, CAS target and separate confirmation.
pub fn manual_snapshot_abandon_consent_panel(
    data: &ManualSnapshotSessionData,
    palette: Palette,
) -> Div {
    let panel = section("Подтверждение оставления сессии", palette);
    if !session_shape_valid(data) || data.state != ManualSnapshotState::Active {
        return panel.child(notice("Активная сессия не подтверждена", "Для оставления требуется точная действующая локальная запись сессии выбранного владельца. Текущие сведения не подтверждают её.", true, palette));
    }
    panel.child(fact("Начало сессии", data.started_at.clone(), palette))
        .child(fact("Ревизия сессии", data.revision.to_string(), palette))
        .child(fact("Сохранённый снимок «До»", data.before.title.clone(), palette))
        .child(notice("Изменится только состояние этой записи", "Подтверждение оставляет активную ручную сессию без снимка «После». Существующий снимок «До», остальные снимки и журнал остаются в локальной базе. Операция не удаляет файлы или записи реестра, не обращается к источникам наблюдения, не останавливает программу или установщик и не освобождает общий лимит сессий. Сессия не возобновляется автоматически.", true, palette))
}
