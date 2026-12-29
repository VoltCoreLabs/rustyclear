use gpui::{Div, div, prelude::*, px};
use rustyclear_ui::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole, Palette, Radius, Spacing, TextStyle, geometry},
};

use crate::{
    app::{Command, Desktop, Page},
    views::control,
};

#[derive(Clone, Copy)]
struct Item {
    id: &'static str,
    label: &'static str,
    icon: IconName,
    page: Option<Page>,
}

impl Item {
    const fn new(
        id: &'static str,
        label: &'static str,
        icon: IconName,
        page: Option<Page>,
    ) -> Self {
        Self {
            id,
            label,
            icon,
            page,
        }
    }
}

const OVERVIEW: Item = Item::new(
    "overview",
    "Обзор",
    IconName::Overview,
    Some(Page::Overview),
);
const PROGRAMS: Item = Item::new(
    "programs",
    "Все программы",
    IconName::Package,
    Some(Page::Programs),
);
const HISTORY: Item = Item::new("history", "История", IconName::History, Some(Page::History));
const SETTINGS: Item = Item::new(
    "settings",
    "Настройки",
    IconName::Settings,
    Some(Page::Settings),
);
const GROUPS: &[(&str, &[Item])] = &[
    (
        "Приложения",
        &[
            OVERVIEW,
            PROGRAMS,
            Item::new("store", "Microsoft Store", IconName::Store, None),
            Item::new("portable", "Portable", IconName::Portable, None),
            Item::new("leftovers", "Остатки", IconName::Leftovers, None),
        ],
    ),
    (
        "Система",
        &[
            Item::new("startup", "Автозагрузка", IconName::Startup, None),
            Item::new("services", "Службы", IconName::Services, None),
            Item::new("tasks", "Задачи", IconName::Tasks, None),
            Item::new("drivers", "Драйверы", IconName::Drivers, None),
            Item::new(
                "context-menu",
                "Контекстное меню",
                IconName::ContextMenu,
                None,
            ),
            Item::new("disk", "Диск", IconName::Disk, None),
            Item::new(
                "package-managers",
                "Пакетные менеджеры",
                IconName::PackageManagers,
                None,
            ),
        ],
    ),
    (
        "Инструменты",
        &[
            Item::new("monitoring", "Мониторинг", IconName::Monitoring, None),
            Item::new("snapshots", "Снимки", IconName::Snapshots, None),
            Item::new("quarantine", "Карантин", IconName::Quarantine, None),
            HISTORY,
        ],
    ),
];

pub(super) fn render(
    desktop: &Desktop,
    palette: Palette,
    compact: bool,
    cx: &Context<Desktop>,
) -> Div {
    let width = if compact {
        geometry::SIDEBAR_COMPACT_WIDTH
    } else {
        geometry::SIDEBAR_WIDTH
    };
    let list = div()
        .id("sidebar-scroll")
        .min_h_0()
        .flex_1()
        .overflow_y_scroll();
    let list = if compact {
        list.child(active_row(OVERVIEW, desktop, palette, true, cx))
            .child(active_row(PROGRAMS, desktop, palette, true, cx))
            .child(active_row(HISTORY, desktop, palette, true, cx))
    } else {
        list.children(GROUPS.iter().map(|(label, items)| {
            div()
                .flex()
                .flex_col()
                .pb(Spacing::S12.px())
                .child(
                    TextStyle::Caption.apply(
                        div()
                            .px(Spacing::S8.px())
                            .py(Spacing::S8.px())
                            .text_color(palette.color(ColorRole::TextSecondary))
                            .child(*label),
                    ),
                )
                .children(items.iter().copied().map(|item| {
                    if item.page.is_some() {
                        active_row(item, desktop, palette, false, cx).into_any_element()
                    } else {
                        inactive_row(item, desktop, palette).into_any_element()
                    }
                }))
        }))
    };
    div()
        .w(px(width))
        .flex_shrink_0()
        .min_h_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .p(Spacing::S8.px())
        .border_r_1()
        .border_color(palette.color(ColorRole::Border))
        .bg(palette.color(ColorRole::Sidebar))
        .child(list)
        .when(!compact, |this| {
            this.child(
                TextStyle::Caption.apply(
                    div()
                        .px(Spacing::S8.px())
                        .text_color(palette.color(ColorRole::TextSecondary))
                        .child("Разделы с прочерком ещё недоступны."),
                ),
            )
        })
        .child(active_row(SETTINGS, desktop, palette, compact, cx))
}

fn active_row(
    item: Item,
    desktop: &Desktop,
    palette: Palette,
    compact: bool,
    cx: &Context<Desktop>,
) -> gpui::Stateful<Div> {
    let (page, focus) = match item.page {
        Some(Page::Programs) => (Page::Programs, &desktop.programs_focus),
        Some(Page::History) => (Page::History, &desktop.history_focus),
        Some(Page::Settings) => (Page::Settings, &desktop.settings_focus),
        _ => (Page::Overview, &desktop.overview_focus),
    };
    let selected = desktop.page == page;
    let color = palette.color(if selected {
        ColorRole::AccentText
    } else {
        ColorRole::Text
    });
    let row = TextStyle::Button.apply(
        div()
            .id(item.id)
            .h(px(36.))
            .w_full()
            .rounded(Radius::Control.px())
            // Width and height remain constant when the focus ring appears.
            .border_1()
            .border_color(palette.color(if selected {
                ColorRole::AccentSoft
            } else {
                ColorRole::Sidebar
            }))
            .flex()
            .items_center()
            .gap(px(10.))
            .text_color(color)
            .cursor_pointer()
            .hover(move |style| style.bg(palette.color(ColorRole::SurfaceHover)))
            .active(move |style| style.bg(palette.color(ColorRole::SurfacePressed)))
            .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
            .when(selected, |this| {
                this.bg(palette.color(ColorRole::AccentSoft))
            })
            .when(compact, |this| this.justify_center())
            .when(!compact, |this| this.px(Spacing::S8.px()))
            .child(icon(item.icon, IconSize::Toolbar, color))
            .when(!compact, |this| this.child(item.label)),
    );
    let row = if compact {
        let font = desktop.font.clone();
        row.tooltip(move |_, cx| {
            cx.new(|_| RailTooltip {
                label: item.label,
                palette,
                font: font.clone(),
            })
            .into()
        })
    } else {
        row
    };
    control(row, focus, Command::Open(page), cx)
}

fn inactive_row(item: Item, desktop: &Desktop, palette: Palette) -> gpui::Stateful<Div> {
    let color = palette.color(ColorRole::TextSecondary);
    let font = desktop.font.clone();
    TextStyle::Table.apply(
        div()
            .id(item.id)
            .h(px(geometry::SIDEBAR_ROW_HEIGHT))
            .flex()
            .items_center()
            // Preserve icon alignment and reclaim room from the trailing status marker.
            .pl(Spacing::S8.px())
            .pr(Spacing::S4.px())
            .text_color(color)
            .child(div().flex_shrink_0().mr(Spacing::S8.px()).child(icon(
                item.icon,
                IconSize::Toolbar,
                color,
            )))
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .mr(Spacing::S4.px())
                    .truncate()
                    .child(item.label),
            )
            .child(div().flex_shrink_0().child("—"))
            .tooltip(move |_, cx| {
                cx.new(|_| RailTooltip {
                    label: item.label,
                    palette,
                    font: font.clone(),
                })
                .into()
            }),
    )
}

struct RailTooltip {
    label: &'static str,
    palette: Palette,
    font: gpui::Font,
}

impl gpui::Render for RailTooltip {
    fn render(&mut self, _: &mut gpui::Window, _: &mut Context<Self>) -> impl IntoElement {
        TextStyle::Caption.apply(
            div()
                .max_w(px(320.))
                .font(self.font.clone())
                .px(Spacing::S12.px())
                .py(Spacing::S8.px())
                .rounded(Radius::Control.px())
                .border_1()
                .border_color(self.palette.color(ColorRole::Border))
                .bg(self.palette.color(ColorRole::Surface))
                .text_color(self.palette.color(ColorRole::Text))
                .child(self.label),
        )
    }
}
