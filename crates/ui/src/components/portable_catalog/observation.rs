use gpui::{Div, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

use crate::theme::{ColorRole as C, Palette, TextStyle};

use super::{
    PortableLatestAttempt, PortableObservationData, PortableObservationView, PortableObserveError,
    PortablePeStatus, PortableSelectionData, PortableTargetKind, fact, notice, section,
};

/// Exact display-only selection before a separate explicit preview request.
pub fn portable_selection_panel(data: &PortableSelectionData, palette: Palette) -> Div {
    section(if data.refresh { "Область повторной проверки" } else { "Выбранная область проверки" }, palette)
        .child(path_fact(&data.path, palette))
        .child(fact("Тип цели", data.kind.label(), palette))
        .child(notice("Объём чтения", data.kind.scope(), false, palette))
        .child(fact(
            "Ограниченное чтение PE-заголовка",
            match (data.kind, data.inspect_pe) {
                (PortableTargetKind::Folder, _) => "Не применяется к папке",
                (PortableTargetKind::Executable, true) => "Запрошено для этой проверки",
                (PortableTargetKind::Executable, false) => "Не запрошено",
            },
            palette,
        ))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(
            if data.refresh {
                "Явный запуск повторной проверки может обновить только ту же локальную запись. При подтверждённой проверке сохраняются новые метаданные и время попытки; при зафиксированной неудаче прежнее наблюдение остаётся и отмечается устаревшим. Другой физический объект не принимается вместо сохранённого. Имена дочерних объектов и содержимое не сохраняются."
            } else {
                "Предпросмотр не создаёт запись каталога. Только отдельное сохранение добавляет выбранный путь, физическую привязку, время наблюдения и агрегированные метаданные в локальный каталог RustyClear. Имена дочерних объектов и содержимое не сохраняются."
            },
        )))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Это ручной выбор, не обнаруженная установленная программа. Проверка не запускает файлы, не строит план и не разрешает очистку.",
        )))
}

/// Typed, redacted failure for a selected preview or a check attempt. No raw
/// path, OS error text or child filenames are part of this error component.
pub fn portable_observe_failure(error: PortableObserveError, palette: Palette) -> Div {
    notice(error.label(), error.detail(), true, palette)
}

/// Actual accepted metadata. A saved prior observation remains visible but is
/// explicitly stale if its latest repeat attempt failed.
pub fn portable_observation_panel(
    data: &PortableObservationData,
    view: PortableObservationView,
    palette: Palette,
) -> Div {
    let coverage = data.coverage;
    let panel = section(
        match view {
            PortableObservationView::Preview => "Предпросмотр Portable",
            PortableObservationView::Saved => "Запись локального каталога Portable",
        },
        palette,
    )
    .child(notice(
        match view {
            PortableObservationView::Preview => "Предпросмотр, результат ещё не сохранён",
            PortableObservationView::Saved => "Сохранённая запись ручного выбора",
        },
        "Метаданные выбранного объекта не подтверждают установленную программу, её принадлежность или возможность удаления. Никаких действий над объектом эта запись не разрешает.",
        false,
        palette,
    ));
    let panel = match data.latest {
        PortableLatestAttempt::LastCheckSucceeded => panel.child(notice(
            "Последняя проверка предоставила наблюдение",
            "Сведения относятся к указанному времени и объёму чтения, не к непрерывному наблюдению за объектом.",
            false,
            palette,
        )),
        PortableLatestAttempt::Failed(error) => panel.child(notice(
            "Последняя проверка не подтвердила новый результат",
            format!("{} · {} Ниже показано прежнее наблюдение; его метаданные устарели и не заменены новым объектом.", error.label(), error.detail()),
            true,
            palette,
        )),
    };
    let panel = panel
        .child(path_fact(&data.path, palette))
        .child(fact("Тип цели", data.kind.label(), palette))
        .child(fact("Диск", data.drive.clone(), palette))
        .child(fact(
            "Физическая привязка по наблюдению",
            data.physical_identity.clone(),
            palette,
        ))
        .child(fact(
            "Последнее изменение по наблюдению",
            data.last_write.clone(),
            palette,
        ))
        .child(fact(
            "Время принятого наблюдения",
            data.observed_at.clone(),
            palette,
        ))
        .child(fact(
            "Время последней попытки",
            data.last_checked.clone(),
            palette,
        ));

    panel
        .child(coverage_panel(data, palette))
        .child(pe_panel(data, palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Забыть сохранённую запись означает удалить только её локальные сведения. Выбранные файлы и папки не изменяются; запуск, удаление, карантин и очистка из этого каталога недоступны.",
        )))
}

fn coverage_panel(data: &PortableObservationData, palette: Palette) -> Div {
    let coverage = data.coverage;
    let suffix = if data.latest.stale() {
        "Показаны данные прежнего наблюдения."
    } else {
        "Показан объём принятого наблюдения."
    };
    let note: SharedString = format!("{} {suffix}", data.kind.scope()).into();
    section("Покрытие и известные размеры", palette)
        .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().text_color(palette.color(coverage.status.color())).child(coverage.status.label())))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(note)))
        .child(fact("Просмотрено элементов", coverage.entries_seen.to_string(), palette))
        .child(fact("Файлов, принятых при проверке", coverage.files.to_string(), palette))
        .child(fact("Каталогов, принятых при проверке", coverage.directories.to_string(), palette))
        .child(fact("Пропущено элементов", coverage.skipped.to_string(), palette))
        .child(fact("Уникальных файлов учтено в известных суммах", coverage.unique_files.to_string(), palette))
        .child(fact("Пропущено элементов с жёсткими ссылками", coverage.hardlinked_entries.to_string(), palette))
        .child(fact("Пропущено файлов без принятого размера", coverage.unknown_size_files.to_string(), palette))
        .child(fact("Проблем", coverage.issues.to_string(), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Причины пропуска могут пересекаться. Их отдельные счётчики нельзя складывать как число разных элементов.",
        )))
        .child(fact("Известная логическая сумма", coverage.size_label(coverage.logical_bytes, true), palette))
        .child(fact("Известная выделенная сумма", coverage.size_label(coverage.allocated_bytes, true), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Суммы относятся к принятым уникальным прямым файлам либо одному выбранному EXE, не ко всему дереву папки и не к возможному освобождению места. Недоступные размеры не заменяются фиктивным нулём.",
        )))
}

fn pe_panel(data: &PortableObservationData, palette: Palette) -> Div {
    let result: SharedString = match data.pe {
        PortablePeStatus::NotRequested if data.kind == PortableTargetKind::Folder => {
            "Не применяется к папке".into()
        }
        PortablePeStatus::NotRequested => "Не запрашивался".into(),
        PortablePeStatus::Unavailable => "Ограниченный заголовок недоступен".into(),
        PortablePeStatus::NotPe => "Не распознан как PE".into(),
        PortablePeStatus::UnsupportedMachine => "Тип машины не поддерживается".into(),
        PortablePeStatus::Observed(architecture) => {
            format!("Наблюдавшаяся архитектура: {}", architecture.label()).into()
        }
    };
    section("Сведения PE-заголовка", palette)
        .child(TextStyle::Body.apply(div().whitespace_normal().child(result)))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Только ограниченное чтение заголовка по отдельному выбору для EXE. Это не проверка подписи, версии, работоспособности или принадлежности программы; файл не запускается.",
        )))
}

// Wrap at bounded grapheme chunks, retaining the exact original path text.
// This also permits visual wrap for an unusually long component without spaces.
fn path_chunks(path: &str) -> Vec<String> {
    const CHUNK_GRAPHEMES: usize = 12;
    let mut chunks = Vec::new();
    let mut chunk = String::new();
    let mut count = 0usize;
    for grapheme in path.graphemes(true) {
        if count == CHUNK_GRAPHEMES {
            chunks.push(std::mem::take(&mut chunk));
            count = 0;
        }
        chunk.push_str(grapheme);
        count += 1;
    }
    if !chunk.is_empty() {
        chunks.push(chunk);
    }
    chunks
}

fn path_fact(path: &SharedString, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child("Абсолютный выбранный путь"),
            ),
        )
        .child(div().min_w_0().flex().flex_wrap().children(
            path_chunks(path.as_ref()).into_iter().map(|chunk| {
                TextStyle::Technical.apply(div().flex_none().whitespace_normal().child(chunk))
            }),
        ))
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child("Путь показан полностью; переносы только визуальные."),
            ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_path_wrap_preserves_graphemes_and_spaces() {
        let path = format!(
            "C:\\{}\\{}\\file name.exe",
            "a".repeat(255),
            "е\u{0301}".repeat(20)
        );
        let chunks = path_chunks(&path);
        assert!(chunks.len() > 2);
        assert_eq!(chunks.concat(), path);
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.graphemes(true).count() <= 12)
        );
    }
}
