mod app;
mod backup_copy;
#[cfg(all(test, target_os = "windows"))]
mod component_gallery;
mod disk_analysis;
mod evidence_scan;
#[cfg(test)]
mod fixture;
mod helper_diagnostics;
mod history_state;
mod inventory;
mod loaded_scope;
mod local_rules;
mod manual_snapshot;
mod navigation;
mod packages;
mod portable;
mod program_menu;
mod quarantine;
mod review;
mod screens;
mod services;
mod shell;
mod snapshot_export;
mod snapshots;
mod startup;
mod storage_worker;
mod views;

use std::{cell::Cell, process::ExitCode, rc::Rc};

use app::{
    Activate, CloseDetails, CloseProgramMenu, CopyProgramPath, Desktop, FocusNext, FocusPrevious,
    FocusSearch, ListExtendNext, ListExtendPrevious, ListNext, ListOpen, ListPrevious,
    ListSelectAll, ListToggle, MenuNext, MenuPrevious, OpenProgramMenu, Refresh,
};
use gpui::{
    App, AppContext, Application, KeyBinding, TitlebarOptions, WindowBounds, WindowOptions, px,
    size,
};
use rustyclear_ui::{
    assets::{BundledAssets, register_fonts},
    components::{
        bind_history_keys, loaded_scope::bind_loaded_scope_keys, programs::bind_program_keys,
        search::bind_search_keys,
    },
    theme::geometry,
};

#[cfg(not(test))]
fn main() -> ExitCode {
    run_desktop()
}
fn run_desktop(
    #[cfg(test)] fixture: inventory::Catalog,
    #[cfg(test)] fixture_page: app::Page,
) -> ExitCode {
    // The local Store actor loads preferences before any window exists. A
    // bounded timeout falls back without ever applying geometry later.
    let (mut storage, initial_theme) = storage_worker::StorageState::startup();
    let initial_shell = storage.loaded_shell.take();
    let startup_failed = Rc::new(Cell::new(false));
    let report = startup_failed.clone();
    Application::new()
        .with_assets(BundledAssets)
        .run(move |cx: &mut App| {
            bind_search_keys(cx);
            bind_program_keys(cx);
            bind_loaded_scope_keys(cx);
            bind_history_keys(cx);
            cx.bind_keys([
                KeyBinding::new("tab", FocusNext, None),
                KeyBinding::new("shift-tab", FocusPrevious, None),
                KeyBinding::new("enter", Activate, Some("RustyClearControl")),
                KeyBinding::new("space", Activate, Some("RustyClearControl")),
                KeyBinding::new("ctrl-r", Refresh, None),
                KeyBinding::new("down", ListNext, Some("RustyClearProgramsList")),
                KeyBinding::new("down", ListNext, Some("RustyClearEvidenceList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearEvidenceList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearEvidenceList")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearEvidence")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearQuarantine")),
                KeyBinding::new("down", ListNext, Some("RustyClearRecoveryList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearRecoveryList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearRecoveryList")),
                KeyBinding::new("down", ListNext, Some("RustyClearQuarantineList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearQuarantineList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearQuarantineList")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearPackages")),
                KeyBinding::new("down", ListNext, Some("RustyClearPackagesList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearPackagesList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearPackagesList")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearDisk")),
                KeyBinding::new("down", ListNext, Some("RustyClearDiskList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearDiskList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearDiskList")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearStartup")),
                KeyBinding::new("down", ListNext, Some("RustyClearStartupList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearStartupList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearStartupList")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearServices")),
                KeyBinding::new("down", ListNext, Some("RustyClearServicesList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearServicesList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearServicesList")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearSnapshots")),
                KeyBinding::new("down", ListNext, Some("RustyClearSnapshotList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearSnapshotList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearSnapshotList")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearPortable")),
                KeyBinding::new("down", ListNext, Some("RustyClearPortableList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearPortableList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearPortableList")),
                KeyBinding::new("down", ListNext, Some("RustyClearRulesList")),
                KeyBinding::new("up", ListPrevious, Some("RustyClearRulesList")),
                KeyBinding::new("enter", ListOpen, Some("RustyClearRulesList")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearRules")),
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
                KeyBinding::new("shift-f10", OpenProgramMenu, Some("RustyClearProgramsList")),
                KeyBinding::new("ctrl-c", CopyProgramPath, Some("RustyClearProgramsList")),
                KeyBinding::new("escape", CloseProgramMenu, Some("RustyClearProgramMenu")),
                KeyBinding::new("down", MenuNext, Some("RustyClearProgramMenu")),
                KeyBinding::new("up", MenuPrevious, Some("RustyClearProgramMenu")),
                KeyBinding::new("ctrl-f", FocusSearch, Some("RustyClearPrograms")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearPrograms")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearLoadedScope")),
                KeyBinding::new("escape", CloseDetails, Some("RustyClearHistoryDetailPage")),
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
                    title: Some(
                        {
                            #[cfg(test)]
                            {
                                match fixture_page {
                                    app::Page::History => "RustyClear QA — synthetic history",
                                    _ => "RustyClear QA — 10 000 synthetic rows",
                                }
                            }
                            #[cfg(not(test))]
                            {
                                "RustyClear"
                            }
                        }
                        .into(),
                    ),
                    appears_transparent: false,
                    ..Default::default()
                }),
                ..Default::default()
            };
            match cx.open_window(options, move |window, cx| {
                cx.new(move |cx| {
                    let desktop = Desktop::new(
                        window,
                        cx,
                        has_local_font,
                        storage,
                        initial_theme,
                        initial_shell,
                    );
                    #[cfg(test)]
                    {
                        let mut desktop = desktop;
                        desktop.seed_fixture(fixture.clone(), window, cx);
                        if fixture_page == app::Page::History {
                            desktop.dispatch(app::Command::Open(app::Page::History), window, cx);
                            window.focus(&desktop.history_focus);
                        }
                        desktop
                    }
                    #[cfg(not(test))]
                    {
                        desktop
                    }
                })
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
