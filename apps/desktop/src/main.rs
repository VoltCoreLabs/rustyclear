mod app;
mod inventory;
mod navigation;
mod review;
mod screens;
mod storage_worker;
mod views;

use std::{cell::Cell, process::ExitCode, rc::Rc};

use app::{
    Activate, CloseDetails, Desktop, FocusNext, FocusPrevious, FocusSearch, ListExtendNext,
    ListExtendPrevious, ListNext, ListOpen, ListPrevious, ListSelectAll, ListToggle, Refresh,
};
use gpui::{
    App, AppContext, Application, KeyBinding, TitlebarOptions, WindowBounds, WindowOptions, px,
    size,
};
use rustyclear_ui::{
    assets::{BundledAssets, register_fonts},
    components::{programs::bind_program_keys, search::bind_search_keys},
    theme::geometry,
};

fn main() -> ExitCode {
    let startup_failed = Rc::new(Cell::new(false));
    let report = startup_failed.clone();
    Application::new()
        .with_assets(BundledAssets)
        .run(move |cx: &mut App| {
            bind_search_keys(cx);
            bind_program_keys(cx);
            cx.bind_keys([
                KeyBinding::new("tab", FocusNext, None),
                KeyBinding::new("shift-tab", FocusPrevious, None),
                KeyBinding::new("enter", Activate, Some("RustyClearControl")),
                KeyBinding::new("space", Activate, Some("RustyClearControl")),
                KeyBinding::new("ctrl-r", Refresh, None),
                KeyBinding::new("down", ListNext, Some("RustyClearProgramsList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearProgramsList")),
                KeyBinding::new("shift-down", ListExtendNext, Some("RustyClearProgramsList")),
                KeyBinding::new(
                    "shift-up",
                    ListExtendPrevious,
                    Some("RustyClearProgramsList"),
                ),
                KeyBinding::new("space", ListToggle, Some("RustyClearProgramsList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearProgramsList")),
                KeyBinding::new("ctrl-a", ListSelectAll, Some("RustyClearProgramsList")),
                KeyBinding::new("ctrl-f", FocusSearch, Some("RustyClearPrograms")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearPrograms")),
                KeyBinding::new("enter", CloseDetails, Some("RustyClearDetails")),
                KeyBinding::new("space", CloseDetails, Some("RustyClearDetails")),
            ]);
            let has_local_font = match register_fonts(cx) {
                Ok(()) => true,
                Err(error) => {
                    eprintln!("Не удалось загрузить локальный Golos Text: {error}");
                    false
                }
            };
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::centered(
                    size(px(geometry::WINDOW_WIDTH), px(geometry::WINDOW_HEIGHT)),
                    cx,
                )),
                window_min_size: Some(size(
                    px(geometry::MIN_WINDOW_WIDTH),
                    px(geometry::MIN_WINDOW_HEIGHT),
                )),
                titlebar: Some(TitlebarOptions {
                    title: Some("RustyClear".into()),
                    appears_transparent: false,
                    ..Default::default()
                }),
                ..Default::default()
            };
            match cx.open_window(options, |window, cx| {
                cx.new(|cx| Desktop::new(window, cx, has_local_font))
            }) {
                Ok(_) => {
                    cx.on_window_closed(|cx| {
                        if cx.windows().is_empty() {
                            cx.quit();
                        }
                    })
                    .detach();
                    cx.activate(true);
                }
                Err(error) => {
                    eprintln!("Не удалось открыть окно RustyClear: {error}");
                    report.set(true);
                    cx.quit();
                }
            }
        });
    if startup_failed.get() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
