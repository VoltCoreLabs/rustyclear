use gpui::{Div, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Spacing, TextStyle},
};

use super::{PackageDetailData, fact, notice, section, status_label, status_role};

/// Static scope and data disclosure before the owner's separate current-user
/// registration request. This component never enumerates or deploys packages.
pub fn package_consent_panel(palette: Palette) -> Div {
    section("Область регистрации AppX/MSIX",palette)
        .child(notice(
            "Только текущий пользователь Windows",
            "Запрашиваются типы Main, Framework, Resource, Bundle и Optional. Читаются только доступные свойства регистрации пакетов текущего пользователя. Другие пользователи, все профили и пакеты будущих профилей (provisioned) не проверяются. Файлы пакетов, их содержимое и манифесты не обходятся.",
            false,
            palette,
        ))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(
            "В локальном каталоге сохраняются идентификатор владельца (текущего пользователя), устойчивые локальные ID для точных полных имён пакетов, последняя принятая выборка регистрации и покрытие. Если безопасное расположение пакета получено как свойство API, сам путь остаётся только в памяти текущего наблюдения и не открывается.",
        )))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Пределы: 5000 просмотренных регистраций, 16 МиБ текста метаданных и кооперативный срок 20 с; ожидающий ответ Windows может занять дольше. Принятая неполная выборка заменяет предыдущую фактически принятыми наблюдениями; отсутствие пакета в ней не означает удаление. Это не история приобретений Microsoft Store и не доказательство владения приложением. Установка, удаление, сброс, восстановление, обновление и повторное развёртывание не выполняются.",
        )))
}

/// Read-only metadata projection. A safe optional location is supplied only
/// by the current-session owner; historical snapshots never recover it.
pub fn package_detail_panel(data: &PackageDetailData, palette: Palette) -> Div {
    let row = &data.row;
    let panel = section("Сведения о регистрации пакета", palette)
        .child(TextStyle::PanelTitle.apply(div().whitespace_normal().child(row.name.clone())))
        .child(notice(
            "Не подтверждённое владение и не разрешение действия",
            "Отображается регистрация AppX/MSIX для выбранной области на момент наблюдения. Она не доказывает приобретение из Store, наличие всех файлов, исключительную принадлежность или возможность удаления.",
            true,
            palette,
        ))
        .child(wrapped_fact("Полное имя пакета (Package Full Name)",&data.full_name,palette))
        .child(wrapped_fact("Семейство пакета (Package Family Name)",&data.family_name,palette))
        .child(fact("Версия",row.version.clone(),palette))
        .child(fact("Архитектура регистрации",row.architecture.clone(),palette))
        .child(fact("Область", "Текущий пользователь на момент наблюдения",palette))
        .child(fact("Наблюдение",data.observed_at.clone(),palette));
    let panel = if let Some(publisher) = &row.publisher {
        panel.child(wrapped_fact("Издатель по регистрации", publisher, palette))
    } else {
        panel.child(fact("Издатель по регистрации", "Не получен", palette))
    };
    let panel=panel
        .child(
            div().min_w_0().flex().items_start().gap(Spacing::S8.px())
                .child(icon(
                    if row.protected {IconName::Protected}else{IconName::Warning},
                    IconSize::Toolbar,
                    palette.color(if row.protected {C::Info}else{C::Warning}),
                ))
                .child(TextStyle::BodyEmphasis.apply(div().flex_1().min_w_0().whitespace_normal().child(row.protection_label())))
        )
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Неизвестная защита не означает отсутствие защиты. Пакеты с системными или защищающими признаками не получают действий удаления.",
        )))
        .child(fact("Класс подписи (сведения API)",data.signature.clone(),palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Класс подписи не равен самостоятельной проверке подписи, цепочки доверия или канала приобретения.",
        )))
        .child(fact("Состояние по API",status_label(data.status_ok),palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(status_role(data.status_ok))).child(
            "Это результат одного наблюдения, а не проверка работоспособности или текущее непрерывное состояние.",
        )))
        .child(
            section("Признаки регистрации",palette).children(row.flags().into_iter().map(|(label,value)|{
                fact(label,match value{Some(true)=>"Да",Some(false)=>"Нет",None=>"Не получен"},palette)
            })),
        )
        .child(fact("Расположение по свойству API",data.location_status.clone(),palette));
    let panel = if let Some(location) = &data.location {
        panel.child(wrapped_fact(
            "Путь только текущего наблюдения (в памяти)",
            location,
            palette,
        ))
    } else {
        panel.child(fact(
            "Отображаемый путь",
            "Не предоставлен текущим наблюдением; сохранённое расположение не восстанавливается",
            palette,
        ))
    };
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
        "Расположение не подтверждает физическую идентичность файла или право доступа. Зависимости, содержимое манифеста, размеры и другие профили в этой проверке не исследуются. Никаких действий над пакетом или его файлами не выполняется.",
    )))
}

// Actual visual wrap, not truncation or modification of the supplied text.
fn chunks(value: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut part = String::new();
    let mut count = 0usize;
    for grapheme in value.graphemes(true) {
        if count == 12 {
            result.push(std::mem::take(&mut part));
            count = 0;
        }
        part.push_str(grapheme);
        count += 1;
    }
    if !part.is_empty() {
        result.push(part);
    }
    result
}

fn wrapped_fact(label: &'static str, value: &SharedString, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(label),
            ),
        )
        .child(
            div()
                .min_w_0()
                .flex()
                .flex_wrap()
                .children(chunks(value.as_ref()).into_iter().map(|chunk| {
                    TextStyle::Technical.apply(div().flex_none().whitespace_normal().child(chunk))
                })),
        )
}
