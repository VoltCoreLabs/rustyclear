use gpui::{Div, div, prelude::*, px};
use rustyclear_ui::{
    assets::IconName,
    components::navigation::{SidebarRowState, sidebar_group_header, sidebar_row, sidebar_toggle},
    theme::{ColorRole, Palette, Spacing, TextStyle, geometry},
};

pub(crate) use rustyclear_ui::components::navigation::SidebarGroup;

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
const PACKAGES: Item = Item::new(
    "store",
    "Microsoft Store / MSIX",
    IconName::Store,
    Some(Page::Packages),
);
const PORTABLE: Item = Item::new(
    "portable",
    "Portable",
    IconName::Portable,
    Some(Page::Portable),
);
const DISK: Item = Item::new("disk", "Диск", IconName::Disk, Some(Page::Disk));
const SERVICES: Item = Item::new(
    "services",
    "Службы",
    IconName::Services,
    Some(Page::Services),
);
const SNAPSHOTS: Item = Item::new(
    "snapshots",
    "Снимки",
    IconName::Snapshots,
    Some(Page::Snapshots),
);
const QUARANTINE: Item = Item::new(
    "quarantine",
    "Карантин",
    IconName::Quarantine,
    Some(Page::Quarantine),
);
const HISTORY: Item = Item::new("history", "История", IconName::History, Some(Page::History));
const SETTINGS: Item = Item::new(
    "settings",
    "Настройки",
    IconName::Settings,
    Some(Page::Settings),
);

const GROUPS: &[(SidebarGroup, &[Item])] = &[
    (
        SidebarGroup::Applications,
        &[
            OVERVIEW,
            PROGRAMS,
            PACKAGES,
            PORTABLE,
            Item::new("leftovers", "Остатки", IconName::Leftovers, None),
        ],
    ),
    (
        SidebarGroup::System,
        &[
            Item::new(
                "startup",
                "Автозагрузка",
                IconName::Startup,
                Some(Page::Startup),
            ),
            SERVICES,
            Item::new("tasks", "Задачи", IconName::Tasks, None),
            Item::new("drivers", "Драйверы", IconName::Drivers, None),
            Item::new(
                "context-menu",
                "Контекстное меню",
                IconName::ContextMenu,
                None,
            ),
            DISK,
            Item::new(
                "package-managers",
                "Пакетные менеджеры",
                IconName::PackageManagers,
                None,
            ),
        ],
    ),
    (
        SidebarGroup::Tools,
        &[
            Item::new("monitoring", "Мониторинг", IconName::Monitoring, None),
            SNAPSHOTS,
            QUARANTINE,
            HISTORY,
        ],
    ),
];

pub(super) fn render(
    desktop: &Desktop,
    palette: Palette,
    compact: bool,
    narrow: bool,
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
        // The rail offers every implemented route, independently of saved group state.
        list.child(active_row(OVERVIEW, desktop, palette, true, cx))
            .child(active_row(PROGRAMS, desktop, palette, true, cx))
            .child(active_row(PACKAGES, desktop, palette, true, cx))
            .child(active_row(PORTABLE, desktop, palette, true, cx))
            .child(active_row(DISK, desktop, palette, true, cx))
            .child(active_row(SERVICES, desktop, palette, true, cx))
            .child(active_row(SNAPSHOTS, desktop, palette, true, cx))
            .child(active_row(QUARANTINE, desktop, palette, true, cx))
            .child(active_row(HISTORY, desktop, palette, true, cx))
    } else {
        list.children(GROUPS.iter().map(|(group, items)| {
            let expanded = desktop.sidebar_groups[group.index()];
            let contains_active = items.iter().any(|item| item.page == Some(desktop.page));
            div()
                .flex()
                .flex_col()
                .pb(Spacing::S8.px())
                .child(control(
                    sidebar_group_header(
                        *group,
                        expanded,
                        contains_active,
                        palette,
                        desktop.font.clone(),
                    ),
                    &desktop.sidebar_group_focus[group.index()],
                    Command::ToggleSidebarGroup(*group),
                    cx,
                ))
                .children(
                    items
                        .iter()
                        .copied()
                        // Collapsing the current group never hides its active route.
                        .filter(|item| expanded || item.page == Some(desktop.page))
                        .map(|item| {
                            if item.page.is_some() {
                                active_row(item, desktop, palette, false, cx).into_any_element()
                            } else {
                                sidebar_row(
                                    item.id,
                                    item.label,
                                    item.icon,
                                    false,
                                    SidebarRowState::Unavailable,
                                    palette,
                                    desktop.font.clone(),
                                )
                                .into_any_element()
                            }
                        }),
                )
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
        .child(control(
            sidebar_toggle(compact, narrow, palette, desktop.font.clone()),
            &desktop.sidebar_toggle_focus,
            Command::ToggleSidebarCompact,
            cx,
        ))
        .child(list)
        .when(!compact, |this| {
            this.child(
                TextStyle::Caption.apply(
                    div()
                        .px(Spacing::S8.px())
                        .text_color(palette.color(ColorRole::TextSecondary))
                        .whitespace_normal()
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
        Some(Page::Packages) => (Page::Packages, &desktop.packages_focus),
        Some(Page::Portable) => (Page::Portable, &desktop.portable_focus),
        Some(Page::Disk) => (Page::Disk, &desktop.disk_focus),
        Some(Page::Startup) => (Page::Startup, &desktop.startup_focus),
        Some(Page::Services) => (Page::Services, &desktop.services_focus),
        Some(Page::Snapshots) => (Page::Snapshots, &desktop.snapshot_focus),
        Some(Page::Quarantine) => (Page::Quarantine, &desktop.quarantine_focus),
        Some(Page::History) => (Page::History, &desktop.history_focus),
        Some(Page::Settings) => (Page::Settings, &desktop.settings_focus),
        _ => (Page::Overview, &desktop.overview_focus),
    };
    control(
        sidebar_row(
            item.id,
            item.label,
            item.icon,
            compact,
            if desktop.page == page {
                SidebarRowState::Selected
            } else {
                SidebarRowState::Available
            },
            palette,
            desktop.font.clone(),
        ),
        focus,
        Command::Open(page),
        cx,
    )
}
