mod backup_copy_flow;
mod disk_flow;
mod export_flow;
mod manual_snapshot_flow;
mod packages_flow;
mod portable_flow;
mod provider_flow;
mod quarantine_flow;
mod services_flow;
mod snapshot_flow;
mod standard_flow;
mod startup_flow;
use std::time::{Duration, Instant};

use gpui::{
    AppContext, ClipboardItem, Context, Entity, FocusHandle, Focusable, Font, IntoElement, Pixels,
    Point, Render, ScrollHandle, ScrollStrategy, Subscription, Window, actions, point, px,
};
use rustyclear_domain::{
    ApplicationId, CandidateId, EvidenceDeclaredRoot, EvidenceExecutableHint, EvidenceFileOrigin,
    EvidenceFileScope, EvidenceMsiRegistryScope, EvidenceMsiScope, EvidenceMsiServiceScope,
    EvidenceObjectKind, EvidenceScanMode, IdentityKey, MAX_EVIDENCE_COMPETING_ROOTS,
    MAX_EVIDENCE_PATH_UNITS, MsiContext, ObjectLocation, OperationId, RegistryHive,
    RegistryValueName, RegistryView, RuleEffect, RuleId, validate_shortcut_hints,
};
use rustyclear_engine::{
    inventory::{DiscoverySource, SourceStatus},
    review::ReviewComparison,
};
use rustyclear_storage::{DryRunRequest, EvidencePrepareRequest, InventorySource, PlanVersion};
use rustyclear_ui::{
    components::{
        HistoryErrorLocation,
        navigation::SidebarPreference,
        programs::{
            ProgramColumn, ProgramIcon, ProgramInspectorResizeEvent, ProgramMenuAction,
            ProgramResizeEvent, ProgramRowEvent,
        },
        search::{SearchChanged, SearchInput, SearchPasteError},
    },
    theme::{Density, Palette, ThemeMode, font_for_ui},
};
use rustyclear_windows::{HostStatus, probe_host};

use crate::{
    evidence_scan::{
        EvidenceBinding, EvidenceConsentStamp, EvidenceFilter, EvidenceNativeJob, EvidencePhase,
        EvidenceScopeHint, EvidenceState, mode_stamp_matches, retained_msi_registry_scope,
        retained_msi_service_scope,
    },
    helper_diagnostics::HelperDiagnostics,
    history_state::{HistoryRequest, HistoryView},
    inventory::{
        Inventory, ScanPhase,
        icons::Icons,
        path_actions::{PathAction, PathActions, perform},
        query::Filter,
    },
    loaded_scope::{LoadedScope, ScopeConfirmation},
    local_rules::{
        Requirement, RuleJob, RuleOrigin, RulePage, RuleState, RuleTarget, RuleTargetHint,
    },
    navigation::SidebarGroup,
    program_menu::ProgramMenu,
    review::{ReviewContent, ReviewState},
    shell::{self, ShellView},
    storage_worker::{
        EvidenceStorageCompletion, EvidenceStorageJob, LayoutState, ShellState, StorageState,
        ThemeState,
    },
    views,
};

actions!(
    rustyclear,
    [
        FocusNext,
        FocusPrevious,
        Activate,
        Refresh,
        ListNext,
        ListPrevious,
        ListExtendNext,
        ListExtendPrevious,
        ListToggle,
        ListOpen,
        ListSelectAll,
        FocusSearch,
        CloseDetails,
        OpenProgramMenu,
        CloseProgramMenu,
        MenuNext,
        MenuPrevious,
        CopyProgramPath
    ]
);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    Overview,
    Programs,
    Packages,
    Portable,
    Startup,
    Services,
    Quarantine,
    Snapshots,
    Disk,
    History,
    Settings,
}

#[derive(Clone, Copy)]
pub(super) enum Command {
    Open(Page),
    OpenDisk(crate::snapshots::SnapshotAppKey),
    DiskRefresh(u64),
    DiskMove(u64, bool),
    DiskAnalyze(u64, rustyclear_domain::EvidenceScanId),
    DiskMode(u64, crate::disk_analysis::DiskViewMode),
    DiskSort(u64, crate::disk_analysis::DiskSort),
    DiskBack(u64),
    DiskCancel(u64),
    StartupConsent(u64),
    StartupStart(u64),
    StartupFilter(u64, crate::startup::StartupFilter),
    StartupBack(u64),
    StartupCancel(u64),
    ServiceConsent(u64),
    ServiceStart(u64),
    ServiceConfigConsent(u64, u32),
    ServiceConfigStart(u64, u32),
    ServiceFilter(u64, crate::services::ServiceFilter),
    ServiceBack(u64),
    ServiceCancel(u64),
    OpenSnapshots(crate::snapshots::SnapshotAppKey),
    ExportOpen(
        u64,
        rustyclear_domain::EvidenceScanId,
        rustyclear_domain::EvidenceScanId,
    ),
    ExportSelectFormat(u64, rustyclear_domain::SnapshotExportFormat),
    ExportPrepare(u64, rustyclear_domain::SnapshotExportFormat),
    ExportChoose(u64, rustyclear_domain::SnapshotExportFormat),
    ExportSave(u64, rustyclear_domain::SnapshotExportFormat),
    ExportBack(u64),
    ExportCancel(u64),
    ExportAcknowledge(u64),
    SnapshotRefresh(u64),
    SnapshotMove(u64, bool),
    SnapshotChoose(
        u64,
        rustyclear_domain::EvidenceScanId,
        crate::snapshots::SnapshotSide,
    ),
    SnapshotCompare(
        u64,
        rustyclear_domain::EvidenceScanId,
        rustyclear_domain::EvidenceScanId,
    ),
    SnapshotFilter(u64, crate::snapshots::SnapshotFilter),
    SnapshotBack(u64),
    ManualSessionsOpen(u64),
    ManualSessionsBack(u64),
    ManualSessionsStep(u64, bool),
    ManualCaptureOpen(u64, rustyclear_storage::ManualSnapshotPurpose),
    ManualAbandonReview(u64, rustyclear_storage::ManualSnapshotTarget),
    ManualAbandon(u64, rustyclear_storage::ManualSnapshotTarget),
    ManualChoosePair(u64, rustyclear_storage::ManualSnapshotTarget),
    ManualCaptureAck(u64),
    ManualAbandonAck(u64),
    SnapshotCancel(u64),
    QuarantineRefresh(u64),
    QuarantineBack(u64),
    QuarantineCancel(u64),
    QuarantineEditPolicy(u64),
    QuarantineRetention(u64, rustyclear_domain::QuarantineRetention),
    QuarantineQuota(u64, rustyclear_domain::QuarantineQuota),
    QuarantinePageMove(u64, bool),
    QuarantineShowRecovery(u64),
    QuarantineRecoveryMove(u64, bool),
    QuarantineRecoveryHistory(u64, rustyclear_domain::StepKey),
    QuarantineRecoveryManifest(u64, rustyclear_domain::StepKey),
    QuarantineSavePolicy(u64),
    QuarantineReviewVerify(
        u64,
        crate::quarantine::RecordStamp,
        crate::quarantine::CopyCheckMode,
    ),
    QuarantineStartVerify(
        u64,
        crate::quarantine::RecordStamp,
        crate::quarantine::CopyCheckMode,
    ),
    PackagesReload(u64),
    PackagesConsent(u64),
    PackagesStart(u64),
    PackagesBack(u64),
    PackagesCancel(u64),
    PackagesFilter(u64, crate::packages::PackageFilter),
    PackagesRemovalOpen(u64, rustyclear_domain::PackageDependencyTarget),
    PackagesRemovalStart(u64, rustyclear_domain::PackageDependencyTarget),
    PackagesDependencyLoad(u64, rustyclear_domain::PackageDependencyTarget),
    PackagesDependencyReview(u64, rustyclear_domain::PackageDependencyTarget),
    PackagesDependencyStart(u64, rustyclear_domain::PackageDependencyTarget),
    PackagesFamilyOpen(u64, rustyclear_domain::PackageDataTarget),
    PackagesFamilyLoad(u64, rustyclear_domain::PackageDataTarget),
    PackagesFamilyReview(u64, rustyclear_domain::PackageDataTarget),
    PackagesFamilyToggle(
        u64,
        rustyclear_domain::PackageDataTarget,
        rustyclear_domain::PackageDataCategory,
    ),
    PackagesFamilyStart(
        u64,
        rustyclear_domain::PackageDataTarget,
        rustyclear_domain::PackageDataScope,
    ),
    PortableChoose(u64, rustyclear_domain::PortableTargetKind),
    PortableCatalog(u64),
    PortableTogglePe(u64),
    PortableStart(u64),
    PortableSave(u64),
    PortableRefresh(u64, crate::portable::EntryStamp),
    PortableReviewForget(u64, crate::portable::EntryStamp),
    PortableForget(u64, crate::portable::EntryStamp),
    PortableBack(u64),
    PortableCancel(u64),
    SetTheme(ThemeMode),
    Refresh,
    CancelScan,
    CycleFilter(Filter),
    ClearSelection,
    ToggleCoverage,
    CycleSort,
    StartReview,
    RecheckReview,
    OpenProvider(u64, rustyclear_storage::UninstallPreflightTarget),
    OpenBackupCopy(crate::backup_copy::BackupSelection),
    StartBackupCopy(u64, crate::backup_copy::BackupSelection),
    CloseBackupCopy(u64),
    CancelBackupCopy(u64),
    OpenStandard(crate::review::standard::StandardSelection),
    StartStandard(u64, crate::review::standard::StandardSelection),
    CloseStandard(u64),
    CancelStandard(u64),
    StartProvider(u64, u64, rustyclear_storage::UninstallPreflightTarget),
    BackProvider(u64, u64),
    CancelProvider(u64, u64),
    CloseReview,
    ToggleColumn(ProgramColumn),
    ToggleDensity,
    ToggleColumns,
    ResetLayout,
    RetryLayoutSave,
    EnterLoadedScope,
    ListLoadedProfiles(u64),
    ScanLoadedProfile(ScopeConfirmation),
    CancelLoadedScope,
    LeaveLoadedScope,
    SetSidebarPreference(SidebarPreference),
    ToggleSidebarCompact,
    ToggleSidebarGroup(SidebarGroup),
    RetryShellSave,
    HistoryRefresh(u64),
    HistoryListMove(u64, bool),
    HistoryStepMove(u64, bool),
    HistoryAuditMove(u64, bool),
    HistoryBack(u64),
    CheckProtectedHelper(u64),
    CancelProtectedHelper(u64),
    OpenEvidence(u64),
    StartEvidence(EvidenceConsentStamp),
    SelectEvidenceMode(u64, EvidenceScanMode),
    SelectEvidenceFileScope(u64, EvidenceFileScope),
    SelectEvidenceMsiScope(u64, EvidenceMsiScope),
    SelectEvidenceMsiRegistryScope(u64, EvidenceMsiRegistryScope),
    SelectEvidenceMsiServiceScope(u64, EvidenceMsiServiceScope),
    CancelEvidence(u64),
    ResetEvidence(u64),
    BackEvidence(u64),
    CloseEvidenceInspector(u64),
    ToggleEvidenceCoverage(u64),
    ToggleEvidenceMsi(u64),
    ToggleEvidenceMsiCoverage(u64),
    CloseEvidenceMsiInspector(u64),
    FilterEvidence(u64, EvidenceFilter),
    OpenRulesSettings,
    OpenRulesEvidence(u64, CandidateId),
    CloseRules(u64),
    BackRules(u64),
    RefreshRules(u64),
    RulesInspect(u64, usize, RuleId),
    RulesEvaluation(u64),
    RulesSelectRevision(u64, u32),
    RulesConfigure(u64, bool),
    RulesEffect(u64, RuleEffect),
    RulesRequirement(u64, Requirement),
    RulesPrepareDraft(u64),
    RulesSaveDraft(u64, bool),
    RulesPrepareActivation(u64),
    RulesActivate(u64),
    RulesReviewDeactivate(u64),
    RulesDeactivate(u64),
}

pub(super) struct Desktop {
    pub page: Page,
    pub theme: ThemeMode,
    pub font: Font,
    pub has_local_font: bool,
    pub found_host: Option<HostStatus>,
    pub probe_error: Option<String>,
    pub probing: bool,
    pub helper_diagnostics: HelperDiagnostics,
    pub helper_check_focus: FocusHandle,
    pub helper_cancel_focus: FocusHandle,
    pub storage: StorageState,
    pub shell: ShellView,
    pub sidebar_preference: SidebarPreference,
    pub sidebar_groups: [bool; 3],
    pub sidebar_group_focus: [FocusHandle; 3],
    pub sidebar_toggle_focus: FocusHandle,
    pub sidebar_preference_focus: [FocusHandle; 3],
    pub shell_retry_focus: FocusHandle,
    effective_sidebar_compact: bool,
    shell_save_running: bool,
    pub inventory: Inventory,
    pub loaded_scope: LoadedScope,
    pub loaded_scope_open_focus: FocusHandle,
    pub loaded_scope_list_focus: FocusHandle,
    pub loaded_scope_scan_focus: FocusHandle,
    pub loaded_scope_cancel_focus: FocusHandle,
    pub loaded_scope_return_focus: FocusHandle,
    pub icons: Icons,
    pub program_menu: Option<ProgramMenu>,
    pub menu_focus: [FocusHandle; 4],
    pub path_actions: PathActions,
    #[cfg(test)]
    fixture_mode: bool,
    pub review: ReviewState,
    pub evidence: EvidenceState,
    pub rules: RuleState,
    pub settings_rules_focus: FocusHandle,
    pub evidence_rules_focus: FocusHandle,
    pub rules_close_focus: FocusHandle,
    pub rules_back_focus: FocusHandle,
    pub rules_refresh_focus: FocusHandle,
    pub rules_list_focus: FocusHandle,
    pub rules_evaluation_focus: FocusHandle,
    pub rules_create_focus: FocusHandle,
    pub rules_revise_focus: FocusHandle,
    pub rules_revision_focus: [FocusHandle; 32],
    pub rules_effect_focus: [FocusHandle; 2],
    pub rules_requirement_focus: [FocusHandle; 3],
    pub rules_prepare_focus: FocusHandle,
    pub rules_keep_focus: FocusHandle,
    pub rules_activate_focus: FocusHandle,
    pub rules_deactivate_focus: FocusHandle,
    pub rules_confirm_focus: FocusHandle,
    pub evidence_open_focus: FocusHandle,
    pub evidence_back_focus: FocusHandle,
    pub evidence_start_focus: FocusHandle,
    pub evidence_mode_focus: [FocusHandle; 2],
    pub evidence_file_scope_focus: [FocusHandle; 2],
    pub evidence_msi_scope_focus: [FocusHandle; 2],
    pub evidence_msi_registry_scope_focus: [FocusHandle; 2],
    pub evidence_msi_service_scope_focus: [FocusHandle; 2],
    pub evidence_msi_focus: FocusHandle,
    pub evidence_msi_coverage_focus: FocusHandle,
    pub evidence_msi_list_focus: FocusHandle,
    pub evidence_msi_detail_focus: FocusHandle,
    pub evidence_cancel_focus: FocusHandle,
    pub evidence_reset_focus: FocusHandle,
    pub evidence_filter_focus: [FocusHandle; 3],
    pub evidence_list_focus: FocusHandle,
    pub evidence_details_focus: FocusHandle,
    pub evidence_coverage_focus: FocusHandle,
    pub review_open_focus: FocusHandle,
    pub review_back_focus: FocusHandle,
    pub review_recheck_focus: FocusHandle,
    pub backup_copy: crate::backup_copy::BackupView,
    pub backup_copy_open_focus: FocusHandle,
    pub backup_copy_back_focus: FocusHandle,
    pub backup_copy_start_focus: FocusHandle,
    pub backup_copy_cancel_focus: FocusHandle,
    pub standard: crate::review::standard::StandardView,
    pub standard_open_focus: FocusHandle,
    pub standard_back_focus: FocusHandle,
    pub standard_start_focus: FocusHandle,
    pub standard_cancel_focus: FocusHandle,
    pub provider_open_focus: FocusHandle,
    pub provider_back_focus: FocusHandle,
    pub provider_start_focus: FocusHandle,
    pub provider_cancel_focus: FocusHandle,
    pub columns_focus: FocusHandle,
    pub column_focus: [FocusHandle; 6],
    pub density_focus: FocusHandle,
    pub reset_layout_focus: FocusHandle,
    pub retry_layout_focus: FocusHandle,
    pub search: Entity<SearchInput>,
    search_palette: Palette,
    inspector_overlay: bool,
    pub programs_focus: FocusHandle,
    pub snapshot_export: crate::snapshot_export::ExportView,
    pub export_open_focus: FocusHandle,
    pub export_format_focus: [FocusHandle; 3],
    pub export_prepare_focus: FocusHandle,
    pub export_back_focus: FocusHandle,
    pub export_choose_focus: FocusHandle,
    pub export_save_focus: FocusHandle,
    pub export_cancel_focus: FocusHandle,
    pub export_ack_focus: FocusHandle,
    pub disk: crate::disk_analysis::DiskState,
    pub disk_focus: FocusHandle,
    pub disk_open_focus: FocusHandle,
    pub disk_refresh_focus: FocusHandle,
    pub disk_prev_focus: FocusHandle,
    pub disk_next_focus: FocusHandle,
    pub disk_list_focus: FocusHandle,
    pub disk_analyze_focus: FocusHandle,
    pub disk_back_focus: FocusHandle,
    pub disk_mode_focus: [FocusHandle; 2],
    pub disk_sort_focus: [FocusHandle; 2],
    pub snapshots: crate::snapshots::SnapshotState,
    pub manual_capture: crate::manual_snapshot::ManualCapture,
    pub manual_snapshot_return: Option<crate::manual_snapshot::Readback>,
    pub manual_open_focus: FocusHandle,
    pub manual_standalone_focus: FocusHandle,
    pub manual_begin_focus: FocusHandle,
    pub manual_finish_focus: FocusHandle,
    pub manual_abandon_focus: FocusHandle,
    pub manual_pair_focus: FocusHandle,
    pub manual_ack_focus: FocusHandle,
    pub manual_abandon_ack_focus: FocusHandle,
    pub snapshot_focus: FocusHandle,
    pub snapshot_open_focus: FocusHandle,
    pub snapshot_refresh_focus: FocusHandle,
    pub snapshot_prev_focus: FocusHandle,
    pub snapshot_next_focus: FocusHandle,
    pub snapshot_list_focus: FocusHandle,
    pub snapshot_a_focus: FocusHandle,
    pub snapshot_b_focus: FocusHandle,
    pub snapshot_compare_focus: FocusHandle,
    pub snapshot_back_focus: FocusHandle,
    pub snapshot_filter_focus: [FocusHandle; 5],
    pub quarantine: crate::quarantine::QuarantineState,
    pub quarantine_focus: FocusHandle,
    pub quarantine_refresh_focus: FocusHandle,
    pub quarantine_list_focus: FocusHandle,
    pub quarantine_page_prev_focus: FocusHandle,
    pub quarantine_page_next_focus: FocusHandle,
    pub quarantine_back_focus: FocusHandle,
    pub quarantine_verify_focus: FocusHandle,
    pub quarantine_inspect_focus: FocusHandle,
    pub recovery_history_focus: FocusHandle,
    pub recovery_manifest_focus: FocusHandle,
    pub quarantine_policy_focus: FocusHandle,
    pub quarantine_gap_focus: FocusHandle,
    pub quarantine_retention_focus: [FocusHandle; 5],
    pub quarantine_quota_focus: [FocusHandle; 5],
    pub quarantine_save_focus: FocusHandle,
    pub settings_quarantine_focus: FocusHandle,
    pub startup: crate::startup::StartupView,
    pub startup_search: Entity<SearchInput>,
    _startup_search: Subscription,
    pub startup_focus: FocusHandle,
    pub startup_consent_focus: FocusHandle,
    pub startup_start_focus: FocusHandle,
    pub startup_back_focus: FocusHandle,
    pub startup_cancel_focus: FocusHandle,
    pub startup_list_focus: FocusHandle,
    pub startup_filter_focus: [FocusHandle; 3],
    pub services: crate::services::ServiceView,
    pub services_search: Entity<SearchInput>,
    _services_search: Subscription,
    pub services_focus: FocusHandle,
    pub services_consent_focus: FocusHandle,
    pub services_start_focus: FocusHandle,
    pub services_back_focus: FocusHandle,
    pub services_cancel_focus: FocusHandle,
    pub services_list_focus: FocusHandle,
    pub services_config_focus: FocusHandle,
    pub services_filter_focus: [FocusHandle; 7],
    pub packages: crate::packages::PackageState,
    pub packages_search: Entity<SearchInput>,
    _packages_search: Subscription,
    pub packages_focus: FocusHandle,
    pub packages_reload_focus: FocusHandle,
    pub packages_scan_focus: FocusHandle,
    pub packages_back_focus: FocusHandle,
    pub packages_list_focus: FocusHandle,
    pub package_removal_open_focus: FocusHandle,
    pub package_removal_start_focus: FocusHandle,
    pub package_dependency_load_focus: FocusHandle,
    pub package_dependency_review_focus: FocusHandle,
    pub package_dependency_start_focus: FocusHandle,
    pub package_family_open_focus: FocusHandle,
    pub package_family_load_focus: FocusHandle,
    pub package_family_review_focus: FocusHandle,
    pub package_family_start_focus: FocusHandle,
    pub package_family_category_focus: [FocusHandle; 4],
    pub packages_filter_focus: [FocusHandle; 6],
    pub portable: crate::portable::PortableState,
    pub portable_focus: FocusHandle,
    pub portable_choose_focus: [FocusHandle; 2],
    pub portable_refresh_focus: FocusHandle,
    pub portable_list_focus: FocusHandle,
    pub portable_back_focus: FocusHandle,
    pub portable_pe_focus: FocusHandle,
    pub portable_start_focus: FocusHandle,
    pub portable_save_focus: FocusHandle,
    pub portable_forget_focus: FocusHandle,
    pub table_focus: FocusHandle,
    pub details_focus: FocusHandle,
    pub filter_focus: [FocusHandle; 6],
    pub cancel_focus: FocusHandle,
    pub selection_focus: FocusHandle,
    pub coverage_focus: FocusHandle,
    pub sort_focus: FocusHandle,
    pub overview_programs_focus: FocusHandle,
    _search: Subscription,
    pub overview_focus: FocusHandle,
    pub history_focus: FocusHandle,
    pub history: HistoryView,
    pub history_row_focus: Vec<FocusHandle>,
    pub history_row_scroll: ScrollHandle,
    pub history_detail_scroll: ScrollHandle,
    history_row_subscriptions: Vec<Subscription>,
    pub history_copy_focus: Vec<(HistoryErrorLocation, FocusHandle)>,
    pub history_back_focus: FocusHandle,
    pub history_refresh_focus: FocusHandle,
    pub history_list_prev_focus: FocusHandle,
    pub history_list_next_focus: FocusHandle,
    pub history_step_prev_focus: FocusHandle,
    pub history_step_next_focus: FocusHandle,
    pub history_audit_prev_focus: FocusHandle,
    pub history_audit_next_focus: FocusHandle,
    pub settings_focus: FocusHandle,
    pub refresh_focus: FocusHandle,
    pub theme_focus: [FocusHandle; 3],
    pub closing_since: Option<Instant>,
    _appearance: Subscription,
    _activation: Subscription,
    _table_blur: Subscription,
    _bounds: Subscription,
}

impl Desktop {
    pub fn new(
        window: &mut Window,
        cx: &mut Context<Self>,
        has_local_font: bool,
        storage: StorageState,
        initial_theme: ThemeMode,
        initial_shell: Option<rustyclear_storage::ShellPreferences>,
    ) -> Self {
        // Synchronous startup lifecycle only; normal GPUI creation remains
        // visible and no asynchronous preference result may reposition it.
        let restore_feedback = shell::restore_once(
            window,
            initial_shell.and_then(|preferences| preferences.window),
        );
        let shell = ShellView::new(initial_shell, shell::capture(window), restore_feedback);
        let initial_navigation = initial_shell.unwrap_or_default();
        let sidebar_preference = shell::ui_sidebar(initial_navigation.sidebar);
        let effective_sidebar_compact = sidebar_preference.compact(window.viewport_size().width);
        let bounds = cx.observe_window_bounds(window, |this, window, cx| {
            this.capture_shell_bounds(window, cx);
            this.sync_sidebar_focus(window);
            this.schedule_shell_save(window, cx);
        });
        let appearance = cx.observe_window_appearance(window, |_, _, cx| cx.notify());
        let activation = cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() {
                this.inventory.layout.cancel(&mut this.inventory.columns);
                if this.program_menu.take().is_some() {
                    window.focus(&this.table_focus)
                }
                this.path_actions.cancel();
                cx.notify();
            }
        });
        let table_focus = cx.focus_handle().tab_index(13).tab_stop(true);
        let table_blur = cx.on_blur(&table_focus, window, |this, window, cx| {
            if !this.table_focus.is_focused(window) && this.path_actions.busy() {
                this.path_actions.cancel();
                cx.notify();
            }
        });
        let search_palette = Palette::for_appearance(initial_theme, window.appearance());
        let search = cx.new(|cx| {
            let mut input = SearchInput::new(search_palette, cx);
            #[cfg(test)]
            input.set_clipboard_writes_enabled(false, cx);
            input.set_paste_reader(
                || {
                    #[cfg(test)]
                    {
                        Err(SearchPasteError)
                    }
                    #[cfg(not(test))]
                    {
                        rustyclear_windows::read_query_clipboard_text()
                            .map_err(|_| SearchPasteError)
                    }
                },
                cx,
            );
            input
        });
        let search_subscription = cx.subscribe_in(
            &search,
            window,
            |this, _, event: &SearchChanged, window, cx| {
                if this.loaded_scope.active {
                    return;
                }
                this.inventory.set_text(event.query.to_string());
                this.queue_query(window, cx);
                cx.notify();
            },
        );
        let packages_search = cx.new(|cx| {
            let mut input = SearchInput::new(search_palette, cx);
            input.set_clipboard_writes_enabled(false, cx);
            input
        });
        let packages_search_subscription = cx.subscribe_in(
            &packages_search,
            window,
            |this, _, event: &SearchChanged, _, cx| {
                if this.page == Page::Packages {
                    this.packages.set_query(event.query.to_string());
                    cx.notify();
                }
            },
        );
        let startup_search = cx.new(|cx| {
            let mut input = SearchInput::new(search_palette, cx);
            input.set_clipboard_writes_enabled(false, cx);
            input
        });
        let startup_search_subscription = cx.subscribe_in(
            &startup_search,
            window,
            |this, _, event: &SearchChanged, _, cx| {
                if this.page == Page::Startup {
                    this.startup.set_query(event.query.to_string());
                    cx.notify();
                }
            },
        );
        let services_search = cx.new(|cx| {
            let mut input = SearchInput::new(search_palette, cx);
            input.set_clipboard_writes_enabled(false, cx);
            input
        });
        let services_search_subscription = cx.subscribe_in(
            &services_search,
            window,
            |this, _, event: &SearchChanged, _, cx| {
                if this.page == Page::Services {
                    this.services.set_query(event.query.to_string());
                    cx.notify();
                }
            },
        );
        let mut desktop = Self {
            page: Page::Overview,
            theme: initial_theme,
            font: font_for_ui(has_local_font),
            has_local_font,
            found_host: None,
            probe_error: None,
            probing: false,
            helper_diagnostics: HelperDiagnostics::default(),
            helper_check_focus: cx.focus_handle().tab_index(12).tab_stop(true),
            helper_cancel_focus: cx.focus_handle().tab_index(13).tab_stop(true),
            storage,
            shell,
            sidebar_preference,
            sidebar_groups: initial_navigation.groups_expanded,
            sidebar_group_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index([-7, -4, -3][i]).tab_stop(true)
            }),
            sidebar_toggle_focus: cx.focus_handle().tab_index(-8).tab_stop(true),
            sidebar_preference_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(8 + i as isize).tab_stop(true)
            }),
            shell_retry_focus: cx.focus_handle().tab_index(11).tab_stop(true),
            effective_sidebar_compact,
            shell_save_running: false,
            inventory: Inventory::new(),
            loaded_scope: LoadedScope::default(),
            loaded_scope_open_focus: cx.focus_handle().tab_index(32).tab_stop(true),
            loaded_scope_list_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            loaded_scope_scan_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            loaded_scope_cancel_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            loaded_scope_return_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            icons: Icons::default(),
            program_menu: None,
            menu_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(28 + i as isize).tab_stop(true)
            }),
            path_actions: PathActions::default(),
            #[cfg(test)]
            fixture_mode: false,
            review: ReviewState::default(),
            evidence: EvidenceState::default(),
            rules: RuleState::default(),
            settings_rules_focus: cx.focus_handle().tab_index(20).tab_stop(true),
            evidence_rules_focus: cx.focus_handle().tab_index(12).tab_stop(true),
            rules_close_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            rules_back_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            rules_refresh_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            rules_list_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            rules_evaluation_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            rules_create_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            rules_revise_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            rules_revision_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(12 + i as isize).tab_stop(true)
            }),
            rules_effect_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(8 + i as isize).tab_stop(true)
            }),
            rules_requirement_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(10 + i as isize).tab_stop(true)
            }),
            rules_prepare_focus: cx.focus_handle().tab_index(45).tab_stop(true),
            rules_keep_focus: cx.focus_handle().tab_index(46).tab_stop(true),
            rules_activate_focus: cx.focus_handle().tab_index(47).tab_stop(true),
            rules_deactivate_focus: cx.focus_handle().tab_index(48).tab_stop(true),
            rules_confirm_focus: cx.focus_handle().tab_index(49).tab_stop(true),
            evidence_open_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            evidence_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            evidence_start_focus: cx.focus_handle().tab_index(16).tab_stop(true),
            evidence_mode_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(6 + i as isize).tab_stop(true)
            }),
            evidence_file_scope_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(8 + i as isize).tab_stop(true)
            }),
            evidence_msi_scope_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(10 + i as isize).tab_stop(true)
            }),
            evidence_msi_registry_scope_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(12 + i as isize).tab_stop(true)
            }),
            evidence_msi_service_scope_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(14 + i as isize).tab_stop(true)
            }),
            evidence_msi_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            evidence_msi_coverage_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            evidence_msi_list_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            evidence_msi_detail_focus: cx.focus_handle().tab_index(11).tab_stop(true),
            evidence_cancel_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            evidence_reset_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            evidence_filter_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(7 + i as isize).tab_stop(true)
            }),
            evidence_list_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            evidence_details_focus: cx.focus_handle().tab_index(11).tab_stop(true),
            evidence_coverage_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            review_open_focus: cx.focus_handle().tab_index(17).tab_stop(true),
            review_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            review_recheck_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            backup_copy: crate::backup_copy::BackupView::default(),
            backup_copy_open_focus: cx.focus_handle().tab_index(13).tab_stop(true),
            backup_copy_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            backup_copy_start_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            backup_copy_cancel_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            standard: crate::review::standard::StandardView::default(),
            standard_open_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            standard_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            standard_start_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            standard_cancel_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            provider_open_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            provider_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            provider_start_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            provider_cancel_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            columns_focus: cx.focus_handle().tab_index(18).tab_stop(true),
            column_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(19 + i as isize).tab_stop(true)
            }),
            density_focus: cx.focus_handle().tab_index(25).tab_stop(true),
            reset_layout_focus: cx.focus_handle().tab_index(26).tab_stop(true),
            retry_layout_focus: cx.focus_handle().tab_index(27).tab_stop(true),
            search,
            search_palette,
            inspector_overlay: window.viewport_size().width
                < gpui::px(rustyclear_ui::theme::geometry::INSPECTOR_OVERLAY_THRESHOLD),
            programs_focus: cx.focus_handle().tab_index(-5).tab_stop(true),
            snapshot_export: crate::snapshot_export::ExportView::default(),
            export_open_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            export_format_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(6 + i as isize).tab_stop(true)
            }),
            export_prepare_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            export_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            export_choose_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            export_save_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            export_cancel_focus: cx.focus_handle().tab_index(30).tab_stop(true),
            export_ack_focus: cx.focus_handle().tab_index(30).tab_stop(true),
            disk: crate::disk_analysis::DiskState::default(),
            disk_focus: cx.focus_handle().tab_index(-4).tab_stop(true),
            disk_open_focus: cx.focus_handle().tab_index(19).tab_stop(true),
            disk_refresh_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            disk_prev_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            disk_next_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            disk_list_focus: cx.focus_handle().tab_index(14).tab_stop(true),
            disk_analyze_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            disk_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            disk_mode_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(6 + i as isize).tab_stop(true)
            }),
            disk_sort_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(8 + i as isize).tab_stop(true)
            }),
            snapshots: crate::snapshots::SnapshotState::default(),
            manual_capture: crate::manual_snapshot::ManualCapture::default(),
            manual_snapshot_return: None,
            manual_open_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            manual_standalone_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            manual_begin_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            manual_finish_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            manual_abandon_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            manual_pair_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            manual_ack_focus: cx.focus_handle().tab_index(30).tab_stop(true),
            manual_abandon_ack_focus: cx.focus_handle().tab_index(31).tab_stop(true),
            snapshot_focus: cx.focus_handle().tab_index(-3).tab_stop(true),
            snapshot_open_focus: cx.focus_handle().tab_index(18).tab_stop(true),
            snapshot_refresh_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            snapshot_prev_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            snapshot_next_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            snapshot_list_focus: cx.focus_handle().tab_index(14).tab_stop(true),
            snapshot_a_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            snapshot_b_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            snapshot_compare_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            snapshot_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            snapshot_filter_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(6 + i as isize).tab_stop(true)
            }),
            quarantine: crate::quarantine::QuarantineState::default(),
            quarantine_focus: cx.focus_handle().tab_index(-3).tab_stop(true),
            quarantine_refresh_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            quarantine_policy_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            quarantine_list_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            quarantine_gap_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            quarantine_page_prev_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            quarantine_page_next_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            quarantine_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            quarantine_verify_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            quarantine_inspect_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            recovery_history_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            recovery_manifest_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            quarantine_retention_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(6 + i as isize).tab_stop(true)
            }),
            quarantine_quota_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(11 + i as isize).tab_stop(true)
            }),
            quarantine_save_focus: cx.focus_handle().tab_index(16).tab_stop(true),
            settings_quarantine_focus: cx.focus_handle().tab_index(20).tab_stop(true),
            startup: crate::startup::StartupView::default(),
            startup_search,
            _startup_search: startup_search_subscription,
            startup_focus: cx.focus_handle().tab_index(-4).tab_stop(true),
            startup_consent_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            startup_start_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            startup_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            startup_cancel_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            startup_list_focus: cx.focus_handle().tab_index(18).tab_stop(true),
            startup_filter_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(8 + i as isize).tab_stop(true)
            }),
            services: crate::services::ServiceView::default(),
            services_search,
            _services_search: services_search_subscription,
            services_focus: cx.focus_handle().tab_index(-4).tab_stop(true),
            services_consent_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            services_start_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            services_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            services_cancel_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            services_list_focus: cx.focus_handle().tab_index(18).tab_stop(true),
            services_config_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            services_filter_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(8 + i as isize).tab_stop(true)
            }),
            packages: crate::packages::PackageState::default(),
            packages_search,
            _packages_search: packages_search_subscription,
            packages_focus: cx.focus_handle().tab_index(-5).tab_stop(true),
            packages_reload_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            packages_scan_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            packages_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            packages_list_focus: cx.focus_handle().tab_index(15).tab_stop(true),
            package_removal_open_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            package_removal_start_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            package_dependency_load_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            package_dependency_review_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            package_dependency_start_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            package_family_open_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            package_family_load_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            package_family_review_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            package_family_start_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            package_family_category_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(6 + i as isize).tab_stop(true)
            }),
            packages_filter_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(9 + i as isize).tab_stop(true)
            }),
            portable: crate::portable::PortableState::default(),
            portable_focus: cx.focus_handle().tab_index(-4).tab_stop(true),
            portable_choose_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(5 + i as isize).tab_stop(true)
            }),
            portable_refresh_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            portable_list_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            portable_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            portable_pe_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            portable_start_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            portable_save_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            portable_forget_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            table_focus,
            details_focus: cx.focus_handle().tab_index(14).tab_stop(true),
            filter_focus: std::array::from_fn(|i| {
                cx.focus_handle().tab_index(7 + i as isize).tab_stop(true)
            }),
            cancel_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            selection_focus: cx.focus_handle().tab_index(12).tab_stop(true),
            coverage_focus: cx.focus_handle().tab_index(15).tab_stop(true),
            sort_focus: cx.focus_handle().tab_index(16).tab_stop(true),
            overview_programs_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            _search: search_subscription,
            overview_focus: cx.focus_handle().tab_index(-6).tab_stop(true),
            history_focus: cx.focus_handle().tab_index(-2).tab_stop(true),
            history: HistoryView::default(),
            history_row_focus: Vec::new(),
            history_row_scroll: ScrollHandle::new(),
            history_detail_scroll: ScrollHandle::new(),
            history_row_subscriptions: Vec::new(),
            history_copy_focus: Vec::new(),
            history_back_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            history_refresh_focus: cx.focus_handle().tab_index(6).tab_stop(true),
            history_list_prev_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            history_list_next_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            history_step_prev_focus: cx.focus_handle().tab_index(7).tab_stop(true),
            history_step_next_focus: cx.focus_handle().tab_index(8).tab_stop(true),
            history_audit_prev_focus: cx.focus_handle().tab_index(9).tab_stop(true),
            history_audit_next_focus: cx.focus_handle().tab_index(10).tab_stop(true),
            settings_focus: cx.focus_handle().tab_index(-1).tab_stop(true),
            refresh_focus: cx.focus_handle().tab_index(5).tab_stop(true),
            theme_focus: [
                cx.focus_handle().tab_index(5).tab_stop(true),
                cx.focus_handle().tab_index(6).tab_stop(true),
                cx.focus_handle().tab_index(7).tab_stop(true),
            ],
            closing_since: None,
            _appearance: appearance,
            _activation: activation,
            _table_blur: table_blur,
            _bounds: bounds,
        };
        let view = cx.weak_entity();
        // Never block the native close callback on SQLite. Flush the newest
        // shell/theme/table writes and defer exit while acknowledgement is pending.
        window.on_window_should_close(cx, move |window, cx| {
            let Some(view) = view.upgrade() else {
                return true;
            };
            view.update(cx, |this, cx| {
                // A possible accepted local export create cannot be hidden by
                // the preferences five-second fallback. Wait for the factual
                // outcome, then require its explicit acknowledgement.
                if this.snapshot_export.writing() {
                    this.snapshot_export.leave();
                    this.closing_since = None;
                    cx.notify();
                    return false;
                }
                if this.snapshot_export.receipt.is_some() {
                    this.closing_since = None;
                    cx.notify();
                    return false;
                }
                if this.manual_capture.writing() || this.snapshots.abandoning() {
                    this.manual_capture.leave();
                    this.evidence.leave();
                    this.snapshots.leave();
                    this.closing_since = None;
                    cx.notify();
                    return false;
                }
                if this.manual_capture.receipt.is_some() || this.snapshots.abandon_receipt.is_some()
                {
                    this.closing_since = None;
                    cx.notify();
                    return false;
                }
                this.manual_capture.leave();
                this.snapshot_export.leave();
                this.startup.leave();
                this.startup_search.update(cx, |input, cx| input.clear(cx));
                this.services.leave();
                this.backup_copy.close();
                this.standard.close();
                this.disk.leave();
                this.snapshots.leave();
                this.quarantine.leave();
                this.packages.leave();
                this.portable.leave();
                this.loaded_scope.leave();
                this.helper_diagnostics.leave();
                this.rules.leave();
                this.evidence.leave();
                this.history.leave();
                this.history.active = this.page == Page::History;
                this.storage.cancel_history();
                this.history_row_focus.clear();
                this.history_row_subscriptions.clear();
                this.history_copy_focus.clear();
                // A final own-window sample includes movement immediately
                // before closing, even while the debounce timer is pending.
                this.capture_shell_bounds(window, cx);
                if this.shell.dirty() {
                    if this.shell.known {
                        this.save_shell_now(window, cx, false);
                    } else {
                        // A request behind another operation is coalesced by
                        // the same actor; never abandon dirty unknown fields.
                        this.storage.refresh();
                    }
                } else if this.closing_since.is_none()
                    && this.shell.edited
                    && this.shell.known
                    && matches!(this.storage.shell, ShellState::Error(_))
                {
                    // Retry a failed latest shell write once on explicit close.
                    this.save_shell_now(window, cx, true);
                }
                this.poll_storage(window, cx);
                if !this.shell_unconfirmed()
                    && !this.storage.saving()
                    && !this.storage.layout_saving()
                    && this.inventory.phase != ScanPhase::Saving
                    && !this.quarantine.writing()
                    && !this.packages.writing()
                    && !this.portable.writing()
                {
                    return true;
                }
                if this
                    .closing_since
                    .is_some_and(|start| start.elapsed() >= Duration::from_secs(5))
                {
                    return true;
                }
                this.closing_since.get_or_insert_with(Instant::now);
                cx.notify();
                false
            })
        });
        window.focus(&desktop.overview_focus);
        desktop.accept_loaded_layout(window, cx);
        desktop.refresh_host(cx);
        desktop.poll_storage(window, cx);
        desktop
    }

    fn open_page(
        &mut self,
        page: Page,
        history_operation: Option<OperationId>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let disk_target = (page == Page::Disk)
            .then(|| self.disk_route_target())
            .flatten();
        let snapshot_target = (page == Page::Snapshots)
            .then(|| self.snapshot_route_target())
            .flatten();
        self.manual_capture.leave();
        if page != Page::Snapshots {
            self.manual_snapshot_return = None;
        }
        self.snapshot_export.leave();
        self.disk.leave();
        self.startup.leave();
        self.startup_search.update(cx, |input, cx| input.clear(cx));
        self.services.leave();
        self.services_search.update(cx, |input, cx| input.clear(cx));
        self.snapshots.leave();
        self.backup_copy.close();
        self.standard.close();
        self.quarantine.leave();
        self.packages.leave();
        self.packages_search.update(cx, |input, cx| input.clear(cx));
        self.portable.leave();
        self.rules.leave();
        self.evidence.leave();
        if page != self.page {
            self.helper_diagnostics.leave();
        }
        if self.loaded_scope.active {
            self.loaded_scope.leave();
        }
        self.review.close();
        self.program_menu = None;
        self.path_actions.cancel();
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.history.leave();
        self.history_row_focus.clear();
        self.history_row_subscriptions.clear();
        self.history_copy_focus.clear();
        self.storage.cancel_history();
        self.page = page;
        if page == Page::Disk {
            if let Some(job) = self.disk.enter(disk_target) {
                self.queue_disk(job, window, cx);
            }
        } else if page == Page::Startup {
            self.startup.enter();
        } else if page == Page::Services {
            self.services.enter();
        } else if page == Page::Snapshots {
            if let Some(job) = self.snapshots.enter(snapshot_target) {
                self.queue_snapshot(job, window, cx);
            }
        } else if page == Page::Quarantine {
            if let Some(job) = self.quarantine.enter() {
                self.queue_quarantine(job, window, cx);
            }
        } else if page == Page::Packages {
            if let Some(job) = self.packages.enter() {
                self.queue_packages(job, window, cx);
            }
        } else if page == Page::Portable {
            if let Some(job) = self.portable.enter() {
                self.queue_portable(job, window, cx);
            }
        } else if page == Page::History {
            let request = match history_operation {
                Some(id) => self.history.enter_detail(id),
                None => self.history.enter(),
            };
            self.queue_history(request, window, cx);
        }
    }

    pub(super) fn dispatch(
        &mut self,
        command: Command,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Export drain and acknowledgement are independent of active route.
        match command {
            Command::ManualCaptureAck(generation) => {
                if self.manual_capture.acknowledge(generation) {
                    window.focus(&self.sidebar_toggle_focus);
                    cx.notify();
                }
                return;
            }
            Command::ManualAbandonAck(generation) => {
                if self.snapshots.acknowledge_abandon(generation) {
                    window.focus(&self.sidebar_toggle_focus);
                    cx.notify();
                }
                return;
            }
            Command::ExportCancel(generation) => {
                self.export_cancel(generation, window, cx);
                return;
            }
            Command::ExportAcknowledge(generation) => {
                self.export_ack(generation, window, cx);
                return;
            }
            _ => {}
        }
        if self.snapshot_export.visible()
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::ExportSelectFormat(_, _)
                    | Command::ExportPrepare(_, _)
                    | Command::ExportChoose(_, _)
                    | Command::ExportSave(_, _)
                    | Command::ExportBack(_)
            )
        {
            return;
        }
        if self.page == Page::Packages
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::Refresh
                    | Command::PackagesReload(_)
                    | Command::PackagesConsent(_)
                    | Command::PackagesStart(_)
                    | Command::PackagesBack(_)
                    | Command::PackagesCancel(_)
                    | Command::PackagesFilter(_, _)
                    | Command::PackagesRemovalOpen(_, _)
                    | Command::PackagesRemovalStart(_, _)
                    | Command::PackagesDependencyLoad(_, _)
                    | Command::PackagesDependencyReview(_, _)
                    | Command::PackagesDependencyStart(_, _)
                    | Command::PackagesFamilyOpen(_, _)
                    | Command::PackagesFamilyLoad(_, _)
                    | Command::PackagesFamilyReview(_, _)
                    | Command::PackagesFamilyToggle(_, _, _)
                    | Command::PackagesFamilyStart(_, _, _)
            )
        {
            return;
        }
        if self.page == Page::Disk
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::Refresh
                    | Command::DiskRefresh(_)
                    | Command::DiskMove(_, _)
                    | Command::DiskAnalyze(_, _)
                    | Command::DiskMode(_, _)
                    | Command::DiskSort(_, _)
                    | Command::DiskBack(_)
                    | Command::DiskCancel(_)
            )
        {
            return;
        }
        if self.page == Page::Startup
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::Refresh
                    | Command::StartupConsent(_)
                    | Command::StartupStart(_)
                    | Command::StartupFilter(_, _)
                    | Command::StartupBack(_)
                    | Command::StartupCancel(_)
            )
        {
            return;
        }
        if self.page == Page::Services
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::Refresh
                    | Command::ServiceConsent(_)
                    | Command::ServiceStart(_)
                    | Command::ServiceConfigConsent(_, _)
                    | Command::ServiceConfigStart(_, _)
                    | Command::ServiceFilter(_, _)
                    | Command::ServiceBack(_)
                    | Command::ServiceCancel(_)
            )
        {
            return;
        }
        if self.manual_capture.active()
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::OpenEvidence(_)
                    | Command::CloseReview
                    | Command::StartEvidence(_)
                    | Command::CancelEvidence(_)
                    | Command::BackEvidence(_)
                    | Command::CloseEvidenceInspector(_)
                    | Command::ToggleEvidenceCoverage(_)
                    | Command::FilterEvidence(_, _)
            )
        {
            return;
        }
        if self.page == Page::Snapshots
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::Refresh
                    | Command::SnapshotRefresh(_)
                    | Command::SnapshotMove(_, _)
                    | Command::SnapshotChoose(_, _, _)
                    | Command::SnapshotCompare(_, _, _)
                    | Command::SnapshotFilter(_, _)
                    | Command::SnapshotBack(_)
                    | Command::SnapshotCancel(_)
                    | Command::ManualSessionsOpen(_)
                    | Command::ManualSessionsBack(_)
                    | Command::ManualSessionsStep(_, _)
                    | Command::ManualCaptureOpen(_, _)
                    | Command::ManualAbandonReview(_, _)
                    | Command::ManualAbandon(_, _)
                    | Command::ManualChoosePair(_, _)
                    | Command::ExportOpen(_, _, _)
                    | Command::ExportSelectFormat(_, _)
                    | Command::ExportPrepare(_, _)
                    | Command::ExportChoose(_, _)
                    | Command::ExportSave(_, _)
                    | Command::ExportBack(_)
            )
        {
            return;
        }
        // The quarantine catalogue never grants a hidden inventory or cleanup
        // control authority; its verification and policy commands are local.
        if self.page == Page::Quarantine
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::Refresh
                    | Command::QuarantineRefresh(_)
                    | Command::QuarantinePageMove(_, _)
                    | Command::QuarantineShowRecovery(_)
                    | Command::QuarantineRecoveryMove(_, _)
                    | Command::QuarantineRecoveryHistory(_, _)
                    | Command::QuarantineRecoveryManifest(_, _)
                    | Command::QuarantineBack(_)
                    | Command::QuarantineCancel(_)
                    | Command::QuarantineEditPolicy(_)
                    | Command::QuarantineRetention(_, _)
                    | Command::QuarantineQuota(_, _)
                    | Command::QuarantineSavePolicy(_)
                    | Command::QuarantineReviewVerify(_, _, _)
                    | Command::QuarantineStartVerify(_, _, _)
            )
        {
            return;
        }
        // A hidden installed-inventory control cannot launch an action from
        // the independent manually-added Portable route.
        if self.page == Page::Portable
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::Refresh
                    | Command::PortableChoose(_, _)
                    | Command::PortableCatalog(_)
                    | Command::PortableTogglePe(_)
                    | Command::PortableStart(_)
                    | Command::PortableSave(_)
                    | Command::PortableRefresh(_, _)
                    | Command::PortableReviewForget(_, _)
                    | Command::PortableForget(_, _)
                    | Command::PortableBack(_)
                    | Command::PortableCancel(_)
            )
        {
            return;
        }
        // Loaded-profile mode has no current-catalogue commands or implicit
        // refresh. Even queued callbacks from the hidden page are ignored.
        if !self.loaded_scope.active
            && matches!(
                command,
                Command::ListLoadedProfiles(_)
                    | Command::ScanLoadedProfile(_)
                    | Command::CancelLoadedScope
                    | Command::LeaveLoadedScope
            )
        {
            return;
        }
        if self.loaded_scope.active
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::ListLoadedProfiles(_)
                    | Command::ScanLoadedProfile(_)
                    | Command::CancelLoadedScope
                    | Command::LeaveLoadedScope
            )
        {
            return;
        }
        if self.rules.active.is_some()
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::Refresh
                    | Command::CloseRules(_)
                    | Command::BackRules(_)
                    | Command::RefreshRules(_)
                    | Command::RulesInspect(_, _, _)
                    | Command::RulesEvaluation(_)
                    | Command::RulesSelectRevision(_, _)
                    | Command::RulesConfigure(_, _)
                    | Command::RulesEffect(_, _)
                    | Command::RulesRequirement(_, _)
                    | Command::RulesPrepareDraft(_)
                    | Command::RulesSaveDraft(_, _)
                    | Command::RulesPrepareActivation(_)
                    | Command::RulesActivate(_)
                    | Command::RulesReviewDeactivate(_)
                    | Command::RulesDeactivate(_)
            )
        {
            return;
        }
        if self.backup_copy.visible()
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::StartBackupCopy(_, _)
                    | Command::CloseBackupCopy(_)
                    | Command::CancelBackupCopy(_)
            )
        {
            return;
        }
        if self.standard.visible()
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::StartStandard(_, _)
                    | Command::CloseStandard(_)
                    | Command::CancelStandard(_)
            )
        {
            return;
        }
        if self
            .review
            .active
            .as_ref()
            .is_some_and(|session| session.provider.visible())
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::BackProvider(_, _)
                    | Command::CancelProvider(_, _)
                    | Command::StartProvider(_, _, _)
                    | Command::OpenStandard(_)
                    | Command::StartStandard(_, _)
                    | Command::CloseStandard(_)
                    | Command::CancelStandard(_)
            )
        {
            return;
        }
        // A selected evidence screen is independent of underlying program
        // table/review actions. Hidden/stale controls cannot launch a scan,
        // open a path, re-plan or adjust object selection for mutation.
        if self.evidence.active.is_some()
            && !matches!(
                command,
                Command::Open(_)
                    | Command::SetTheme(_)
                    | Command::SetSidebarPreference(_)
                    | Command::ToggleSidebarCompact
                    | Command::ToggleSidebarGroup(_)
                    | Command::RetryShellSave
                    | Command::Refresh
                    | Command::OpenBackupCopy(_)
                    | Command::StartBackupCopy(_, _)
                    | Command::CloseBackupCopy(_)
                    | Command::CancelBackupCopy(_)
                    | Command::StartEvidence(_)
                    | Command::SelectEvidenceMode(_, _)
                    | Command::SelectEvidenceFileScope(_, _)
                    | Command::SelectEvidenceMsiScope(_, _)
                    | Command::SelectEvidenceMsiRegistryScope(_, _)
                    | Command::SelectEvidenceMsiServiceScope(_, _)
                    | Command::CancelEvidence(_)
                    | Command::ResetEvidence(_)
                    | Command::BackEvidence(_)
                    | Command::CloseEvidenceInspector(_)
                    | Command::ToggleEvidenceCoverage(_)
                    | Command::ToggleEvidenceMsi(_)
                    | Command::ToggleEvidenceMsiCoverage(_)
                    | Command::CloseEvidenceMsiInspector(_)
                    | Command::FilterEvidence(_, _)
                    | Command::OpenRulesEvidence(_, _)
                    | Command::CloseRules(_)
                    | Command::BackRules(_)
                    | Command::RefreshRules(_)
                    | Command::RulesInspect(_, _, _)
                    | Command::RulesEvaluation(_)
                    | Command::RulesSelectRevision(_, _)
                    | Command::RulesConfigure(_, _)
                    | Command::RulesEffect(_, _)
                    | Command::RulesRequirement(_, _)
                    | Command::RulesPrepareDraft(_)
                    | Command::RulesSaveDraft(_, _)
                    | Command::RulesPrepareActivation(_)
                    | Command::RulesActivate(_)
                    | Command::RulesReviewDeactivate(_)
                    | Command::RulesDeactivate(_)
            )
        {
            return;
        }
        match command {
            Command::Open(page) => self.open_page(page, None, window, cx),
            Command::ExportOpen(generation, a, b) => self.export_open(generation, a, b, window, cx),
            Command::ExportSelectFormat(generation, format) => {
                self.export_select_format(generation, format, window, cx)
            }
            Command::ExportPrepare(generation, format) => {
                self.export_prepare(generation, format, window, cx)
            }
            Command::ExportChoose(generation, format) => {
                self.export_choose(generation, format, window, cx)
            }
            Command::ExportSave(generation, format) => {
                self.export_save(generation, format, window, cx)
            }
            Command::ExportBack(generation) => self.export_back(generation, window, cx),
            Command::ExportCancel(_)
            | Command::ExportAcknowledge(_)
            | Command::ManualCaptureAck(_)
            | Command::ManualAbandonAck(_) => {}
            Command::OpenDisk(key) => {
                if self.page == Page::Programs
                    && self.disk_route_target().is_some_and(|app| app.key == key)
                {
                    self.open_page(Page::Disk, None, window, cx);
                    window.focus(&self.disk_focus);
                }
            }
            Command::DiskRefresh(generation) => {
                if self.disk_current()
                    && let Some(job) = self.disk.refresh(generation)
                {
                    window.focus(&self.disk_focus);
                    self.queue_disk(job, window, cx);
                }
            }
            Command::DiskMove(generation, next) => {
                if self.disk_current()
                    && let Some(job) = self.disk.move_page(generation, next)
                {
                    window.focus(&self.disk_focus);
                    self.queue_disk(job, window, cx);
                }
            }
            Command::DiskAnalyze(generation, id) => {
                if self.disk_current()
                    && window.is_window_active()
                    && let Some(job) = self.disk.analyze(generation, id)
                {
                    window.focus(&self.disk_focus);
                    self.queue_disk(job, window, cx);
                }
            }
            Command::DiskMode(generation, mode) => {
                if self.disk_current() {
                    self.disk.set_mode(generation, mode);
                }
            }
            Command::DiskSort(generation, sort) => {
                if self.disk_current() {
                    self.disk.set_sort(generation, sort);
                }
            }
            Command::DiskBack(generation) => {
                if self.disk_current() && self.disk.back(generation) {
                    window.focus(&self.disk_list_focus);
                }
            }
            Command::DiskCancel(generation) => {
                if self.disk_current() {
                    self.disk.cancel(generation);
                    window.focus(&self.disk_focus);
                }
            }
            Command::StartupConsent(generation) => self.startup_consent(generation, window, cx),
            Command::StartupStart(generation) => self.startup_start(generation, window, cx),
            Command::StartupFilter(generation, filter) => {
                if self.page == Page::Startup {
                    self.startup.set_filter(generation, filter);
                }
            }
            Command::StartupBack(generation) => self.startup_back(generation, window, cx),
            Command::StartupCancel(generation) => self.startup_cancel(generation, window, cx),
            Command::ServiceConsent(generation) => self.service_consent(generation, window, cx),
            Command::ServiceStart(generation) => self.service_start(generation, window, cx),
            Command::ServiceConfigConsent(generation, index) => {
                self.service_config_consent(generation, index, window, cx)
            }
            Command::ServiceConfigStart(generation, index) => {
                self.service_config_start(generation, index, window, cx)
            }
            Command::ServiceFilter(generation, filter) => {
                if self.page == Page::Services {
                    self.services.set_filter(generation, filter);
                }
            }
            Command::ServiceBack(generation) => self.service_back(generation, window, cx),
            Command::ServiceCancel(generation) => self.service_cancel(generation, window, cx),
            Command::OpenSnapshots(key) => {
                if self.page == Page::Programs
                    && self
                        .snapshot_route_target()
                        .is_some_and(|app| app.key == key)
                {
                    self.open_page(Page::Snapshots, None, window, cx);
                    window.focus(&self.snapshot_focus);
                }
            }
            Command::SnapshotRefresh(generation) => {
                if self.snapshot_current()
                    && let Some(job) = self.snapshots.refresh(generation)
                {
                    window.focus(&self.snapshot_focus);
                    self.queue_snapshot(job, window, cx);
                }
            }
            Command::SnapshotMove(generation, next) => {
                if self.snapshot_current()
                    && let Some(job) = self.snapshots.move_page(generation, next)
                {
                    window.focus(&self.snapshot_focus);
                    self.queue_snapshot(job, window, cx);
                }
            }
            Command::SnapshotChoose(generation, id, side) => {
                if self.snapshot_current() {
                    self.snapshots.choose(generation, id, side);
                }
            }
            Command::SnapshotCompare(generation, a, b) => {
                if self.snapshot_current()
                    && window.is_window_active()
                    && let Some(job) = self.snapshots.compare(generation, a, b)
                {
                    window.focus(&self.snapshot_focus);
                    self.queue_snapshot(job, window, cx);
                }
            }
            Command::SnapshotFilter(generation, filter) => {
                if self.snapshot_current() {
                    self.snapshots.set_filter(generation, filter);
                }
            }
            Command::ManualSessionsOpen(generation) => {
                if self.snapshot_current() && self.snapshots.open_manual(generation) {
                    window.focus(&self.snapshot_back_focus);
                }
            }
            Command::ManualSessionsBack(generation) => {
                if self.snapshot_current() && self.snapshots.close_manual(generation) {
                    window.focus(&self.snapshot_back_focus);
                }
            }
            Command::ManualSessionsStep(generation, next) => {
                if self.snapshot_current() {
                    self.snapshots.step_manual(generation, next);
                }
            }
            Command::ManualCaptureOpen(generation, purpose) => {
                self.manual_capture_open(generation, purpose, window, cx)
            }
            Command::ManualAbandonReview(generation, target) => {
                if self.snapshot_current()
                    && window.is_window_active()
                    && self.snapshots.prepare_abandon(generation, target)
                {
                    window.focus(&self.snapshot_back_focus);
                }
            }
            Command::ManualAbandon(generation, target) => {
                self.manual_abandon(generation, target, window, cx)
            }
            Command::ManualChoosePair(generation, target) => {
                if self.snapshot_current() && self.snapshots.select_manual_pair(generation, target)
                {
                    window.focus(&self.snapshot_compare_focus);
                }
            }
            Command::SnapshotBack(generation) => {
                if self.snapshot_current() && self.snapshots.manual_open {
                    if self.snapshots.close_manual(generation) {
                        window.focus(&self.snapshot_back_focus);
                    }
                } else if self.snapshot_current() && self.snapshots.back(generation) {
                    window.focus(&self.snapshot_list_focus);
                }
            }
            Command::SnapshotCancel(generation) => {
                if self.snapshot_current() {
                    self.snapshots.cancel(generation);
                    window.focus(&self.snapshot_focus);
                }
            }

            Command::SetTheme(mode) => {
                if self.theme != mode || !matches!(self.storage.theme, ThemeState::Saved) {
                    self.theme = mode;
                    self.storage.select_theme(mode);
                }
            }
            Command::Refresh => {
                if self.rules.active.is_some() {
                    self.validate_rule_target();
                    if let Some(job) = self.rules.refresh(self.rules.generation()) {
                        self.queue_rule(job, window, cx);
                    }
                } else if self.evidence.active.is_some() {
                    self.reset_evidence(self.evidence.generation(), window, cx);
                } else if self.page == Page::Programs {
                    if self.review.active.is_some() {
                        let current = self.inventory.review_target();
                        if !self.review.invalidated()
                            && current.as_ref().is_some_and(|target| {
                                self.review.eligible(target) && self.review.current(Some(target))
                            })
                        {
                            self.start_review(true, window, cx);
                        } else {
                            // Explicit Refresh on an invalid preview refreshes the
                            // actual inventory, rather than retrying stale evidence.
                            self.review.close();
                            window.focus(&self.refresh_focus);
                            self.start_inventory(window, cx);
                        }
                    } else {
                        self.start_inventory(window, cx);
                    }
                } else if self.page == Page::Disk {
                    if self.disk_current()
                        && let Some(job) = self.disk.refresh(self.disk.generation())
                    {
                        window.focus(&self.disk_focus);
                        self.queue_disk(job, window, cx);
                    }
                } else if self.page == Page::Startup {
                    self.startup_consent(self.startup.generation(), window, cx);
                } else if self.page == Page::Services {
                    self.service_consent(self.services.generation(), window, cx);
                } else if self.page == Page::Snapshots {
                    if self.snapshot_current()
                        && let Some(job) = self.snapshots.refresh(self.snapshots.generation())
                    {
                        window.focus(&self.snapshot_focus);
                        self.queue_snapshot(job, window, cx);
                    }
                } else if self.page == Page::Quarantine {
                    if let Some(job) = self.quarantine.refresh(self.quarantine.generation()) {
                        window.focus(&self.quarantine_back_focus);
                        self.queue_quarantine(job, window, cx);
                    }
                } else if self.page == Page::Packages {
                    if let Some(job) = self.packages.load(self.packages.generation()) {
                        window.focus(&self.packages_focus);
                        self.queue_packages(job, window, cx);
                    }
                } else if self.page == Page::Portable {
                    if let Some(job) = self.portable.catalog(self.portable.generation()) {
                        window.focus(&self.portable_back_focus);
                        self.queue_portable(job, window, cx);
                    }
                } else if self.page == Page::History {
                    self.refresh_history(window, cx);
                } else {
                    if self.page == Page::Overview {
                        self.refresh_host(cx);
                    }
                    self.storage.refresh();
                }
            }
            Command::CancelScan => self.inventory.cancel(),
            Command::CycleFilter(filter) => {
                self.inventory.filter(filter);
                self.queue_query(window, cx);
            }
            Command::ClearSelection => {
                self.path_actions.cancel();
                self.inventory.selection.clear();
                self.validate_review_target();
            }
            Command::ToggleCoverage => self.inventory.show_coverage = !self.inventory.show_coverage,
            Command::CycleSort => {
                let sort = self.inventory.query.sort;
                let column = if sort.descending {
                    let index = ProgramColumn::ALL
                        .iter()
                        .position(|column| *column == sort.column)
                        .unwrap_or(0);
                    (1..=6)
                        .map(|offset| ProgramColumn::ALL[(index + offset) % 6])
                        .find(|c| self.inventory.columns.is_visible(*c))
                        .unwrap_or(ProgramColumn::Name)
                } else {
                    sort.column
                };
                self.sort_programs(column, window, cx);
            }
            Command::StartReview => self.start_review(false, window, cx),
            Command::RecheckReview => self.start_review(true, window, cx),
            Command::OpenBackupCopy(selection) => self.open_backup_copy(selection, window, cx),
            Command::StartBackupCopy(generation, selection) => {
                self.start_backup_copy(generation, selection, window, cx)
            }
            Command::CloseBackupCopy(generation) => self.close_backup_copy(generation, window, cx),
            Command::CancelBackupCopy(generation) => {
                self.cancel_backup_copy(generation, window, cx)
            }
            Command::OpenStandard(selection) => self.open_standard(selection, window, cx),
            Command::StartStandard(generation, selection) => {
                self.start_standard(generation, selection, window, cx)
            }
            Command::CloseStandard(generation) => self.close_standard(generation, window, cx),
            Command::CancelStandard(generation) => self.cancel_standard(generation, window, cx),
            Command::OpenProvider(sequence, target) => {
                self.open_provider(sequence, target, window, cx)
            }
            Command::StartProvider(sequence, generation, target) => {
                self.start_provider(sequence, generation, target, window, cx)
            }
            Command::BackProvider(sequence, generation) => {
                self.back_provider(sequence, generation, window, cx)
            }
            Command::CancelProvider(sequence, generation) => {
                self.cancel_provider(sequence, generation, window, cx)
            }
            Command::CloseReview => {
                if self.manual_capture.active() {
                    self.manual_return(window, cx);
                } else {
                    self.close_review(window, cx);
                }
            }
            Command::ToggleColumn(c) => self.toggle_column(c, window, cx),
            Command::ToggleDensity => self.toggle_density(window, cx),
            Command::ToggleColumns => {
                self.inventory.layout.show_columns = !self.inventory.layout.show_columns
            }
            Command::ResetLayout => self.reset_layout(window, cx),
            Command::RetryLayoutSave => self.save_layout(window, cx),
            Command::SetSidebarPreference(preference) => {
                self.set_sidebar_preference(preference, window, cx)
            }
            Command::ToggleSidebarCompact => {
                let selected = if self
                    .sidebar_preference
                    .compact(window.viewport_size().width)
                {
                    SidebarPreference::Wide
                } else {
                    SidebarPreference::Compact
                };
                self.set_sidebar_preference(selected, window, cx);
            }
            Command::ToggleSidebarGroup(group) => {
                if !self
                    .sidebar_preference
                    .compact(window.viewport_size().width)
                {
                    let index = group.index();
                    self.sidebar_groups[index] = !self.sidebar_groups[index];
                    self.shell.mark_group(index, Instant::now());
                    self.sync_sidebar_focus(window);
                    self.schedule_shell_save(window, cx);
                }
            }
            Command::HistoryRefresh(generation) => {
                if self.history_current(generation) {
                    self.refresh_history(window, cx);
                }
            }
            Command::HistoryListMove(generation, next) => {
                if self.history_current(generation)
                    && let Some(request) = self.history.list_move(next)
                {
                    self.queue_history(request, window, cx);
                }
            }
            Command::HistoryStepMove(generation, next) => {
                if self.history_current(generation)
                    && let Some(request) = self.history.step_move(next)
                {
                    self.queue_history(request, window, cx);
                }
            }
            Command::HistoryAuditMove(generation, next) => {
                if self.history_current(generation)
                    && let Some(request) = self.history.audit_move(next)
                {
                    self.queue_history(request, window, cx);
                }
            }
            Command::HistoryBack(generation) => {
                if self.history_current(generation)
                    && let Some(request) = self.history.back()
                {
                    window.focus(&self.history_refresh_focus);
                    self.queue_history(request, window, cx);
                }
            }
            Command::CheckProtectedHelper(generation) => {
                self.check_protected_helper(generation, window, cx)
            }
            Command::CancelProtectedHelper(generation) => {
                if self.page == Page::Settings && self.helper_diagnostics.cancel(generation) {
                    window.focus(&self.settings_focus);
                }
            }
            Command::OpenEvidence(sequence) => self.open_evidence(sequence, window, cx),
            Command::StartEvidence(stamp) => self.start_evidence(stamp, window, cx),
            Command::SelectEvidenceMode(generation, mode) => {
                self.select_evidence_mode(generation, mode, window, cx)
            }
            Command::SelectEvidenceFileScope(generation, file_scope) => {
                self.select_evidence_file_scope(generation, file_scope, window, cx)
            }
            Command::SelectEvidenceMsiScope(generation, msi_scope) => {
                self.select_evidence_msi_scope(generation, msi_scope, window, cx)
            }
            Command::SelectEvidenceMsiServiceScope(generation, scope) => {
                self.select_evidence_msi_service_scope(generation, scope, window, cx)
            }
            Command::SelectEvidenceMsiRegistryScope(generation, scope) => {
                self.select_evidence_msi_registry_scope(generation, scope, window, cx)
            }
            Command::CancelEvidence(generation) => {
                if self.evidence.cancel(generation) {
                    window.focus(&self.evidence_back_focus);
                }
            }
            Command::ResetEvidence(generation) => self.reset_evidence(generation, window, cx),
            Command::BackEvidence(generation) => {
                if self.evidence.generation() == generation && self.evidence.active.is_some() {
                    if self.manual_capture.active() {
                        self.manual_return(window, cx);
                        return;
                    }
                    self.capture_provider_graph();
                    self.rules.leave();
                    self.evidence.leave();
                    if self.evidence_binding().is_some() {
                        window.focus(&self.evidence_open_focus);
                    } else {
                        window.focus(&self.review_back_focus);
                    }
                }
            }
            Command::CloseEvidenceInspector(generation) => {
                if self.evidence.generation() == generation && self.evidence.close_inspector() {
                    window.focus(&self.evidence_list_focus);
                }
            }
            Command::ToggleEvidenceCoverage(generation) => {
                if self.evidence.generation() == generation
                    && let Some(session) = self.evidence.active.as_mut()
                    && session.phase == EvidencePhase::Ready
                    && !session.show_msi
                {
                    session.show_coverage = !session.show_coverage;
                    window.focus(&self.evidence_coverage_focus);
                }
            }
            Command::ToggleEvidenceMsi(generation) => {
                if self.evidence.toggle_msi(generation) {
                    window.focus(&self.evidence_msi_focus);
                }
            }
            Command::ToggleEvidenceMsiCoverage(generation) => {
                if self.evidence.toggle_msi_coverage(generation) {
                    window.focus(&self.evidence_msi_coverage_focus);
                }
            }
            Command::CloseEvidenceMsiInspector(generation) => {
                if self.evidence.close_msi_inspector(generation) {
                    window.focus(&self.evidence_msi_list_focus);
                }
            }
            Command::FilterEvidence(generation, filter) => {
                if self.evidence.filter(generation, filter) {
                    window.focus(&self.evidence_list_focus);
                }
            }
            Command::OpenRulesSettings => {
                if self.page == Page::Settings
                    && window.is_window_active()
                    && !self.rules.busy()
                    && !self.evidence.busy()
                {
                    self.helper_diagnostics.leave();
                    if let Some(job) = self.rules.open(RuleOrigin::Settings) {
                        window.focus(&self.rules_close_focus);
                        self.queue_rule(job, window, cx);
                    }
                }
            }
            Command::OpenRulesEvidence(generation, id) => {
                self.validate_evidence_target();
                if self.evidence.generation() == generation
                    && !self.rules.busy()
                    && window.is_window_active()
                    && let Some(target) = self.current_rule_target()
                    && target.candidate_id == id
                    && let Some(job) = self.rules.open(RuleOrigin::Evidence(Box::new(target)))
                {
                    window.focus(&self.rules_close_focus);
                    self.queue_rule(job, window, cx);
                }
            }
            Command::CloseRules(generation) => self.close_rules(generation, window),
            Command::BackRules(generation) => {
                if self.rules.back(generation) {
                    window.focus(&self.rules_close_focus);
                } else if self.rules.generation() == generation && !self.rules.busy() {
                    self.close_rules(generation, window);
                }
            }
            Command::RefreshRules(generation) => {
                self.validate_rule_target();
                if let Some(job) = self.rules.refresh(generation) {
                    self.queue_rule(job, window, cx);
                }
            }
            Command::RulesInspect(generation, index, id) => {
                self.validate_rule_target();
                if let Some(job) = self.rules.inspect(generation, index, id) {
                    window.focus(&self.rules_close_focus);
                    self.queue_rule(job, window, cx);
                }
            }
            Command::RulesEvaluation(generation) => {
                self.validate_rule_target();
                if self.rules.show_evaluation(generation) {
                    window.focus(&self.rules_back_focus);
                }
            }
            Command::RulesSelectRevision(generation, revision) => {
                self.validate_rule_target();
                if self.rules.select_revision(generation, revision)
                    && let Some(focus) = revision
                        .checked_sub(1)
                        .and_then(|index| self.rules_revision_focus.get(index as usize))
                {
                    window.focus(focus);
                }
            }
            Command::RulesConfigure(generation, edit) => {
                self.validate_rule_target();
                if self.rules.configure(generation, edit) {
                    window.focus(&self.rules_effect_focus[0]);
                }
            }
            Command::RulesEffect(generation, effect) => {
                if self.rules.set_effect(generation, effect) {
                    window.focus(
                        &self.rules_effect_focus[usize::from(effect == RuleEffect::Exclude)],
                    );
                }
            }
            Command::RulesRequirement(generation, requirement) => {
                if self.rules.toggle_requirement(generation, requirement)
                    && let Some(index) = Requirement::ALL
                        .iter()
                        .position(|choice| *choice == requirement)
                {
                    window.focus(&self.rules_requirement_focus[index]);
                }
            }
            Command::RulesPrepareDraft(generation) => {
                self.validate_rule_target();
                if let Some(job) = self.rules.prepare_draft(generation) {
                    window.focus(&self.rules_close_focus);
                    self.queue_rule(job, window, cx);
                }
            }
            Command::RulesSaveDraft(generation, activate) => {
                self.validate_rule_target();
                if window.is_window_active()
                    && let Some(job) = self.rules.save_draft(
                        generation,
                        if activate {
                            rustyclear_storage::RuleSaveMode::ActivateReviewed
                        } else {
                            rustyclear_storage::RuleSaveMode::KeepInactive
                        },
                    )
                {
                    window.focus(&self.rules_close_focus);
                    self.queue_rule(job, window, cx);
                }
            }
            Command::RulesPrepareActivation(generation) => {
                self.validate_rule_target();
                if let Some(job) = self.rules.prepare_activation(generation) {
                    window.focus(&self.rules_close_focus);
                    self.queue_rule(job, window, cx);
                }
            }
            Command::RulesActivate(generation) => {
                self.validate_rule_target();
                if window.is_window_active()
                    && let Some(job) = self.rules.activate(generation)
                {
                    window.focus(&self.rules_close_focus);
                    self.queue_rule(job, window, cx);
                }
            }
            Command::RulesReviewDeactivate(generation) => {
                self.validate_rule_target();
                if self.rules.review_deactivation(generation) {
                    window.focus(&self.rules_back_focus);
                }
            }
            Command::RulesDeactivate(generation) => {
                self.validate_rule_target();
                if window.is_window_active()
                    && let Some(job) = self.rules.deactivate(generation)
                {
                    window.focus(&self.rules_close_focus);
                    self.queue_rule(job, window, cx);
                }
            }
            Command::QuarantineRefresh(generation) => {
                if self.page == Page::Quarantine
                    && let Some(job) = self.quarantine.refresh(generation)
                {
                    window.focus(&self.quarantine_back_focus);
                    self.queue_quarantine(job, window, cx);
                }
            }
            Command::QuarantinePageMove(generation, next) => {
                if self.page == Page::Quarantine
                    && let Some(job) = self.quarantine.page_move(generation, next)
                {
                    window.focus(&self.quarantine_back_focus);
                    self.queue_quarantine(job, window, cx);
                }
            }
            Command::QuarantineShowRecovery(generation) => {
                if self.page == Page::Quarantine
                    && let Some(job) = self.quarantine.show_recovery(generation)
                {
                    window.focus(&self.quarantine_back_focus);
                    self.queue_quarantine(job, window, cx);
                }
            }
            Command::QuarantineRecoveryMove(generation, next) => {
                if self.page == Page::Quarantine
                    && let Some(job) = self.quarantine.move_recovery(generation, next)
                {
                    window.focus(&self.quarantine_back_focus);
                    self.queue_quarantine(job, window, cx);
                }
            }
            Command::QuarantineRecoveryHistory(generation, key) => {
                if self.page == Page::Quarantine
                    && let Some(operation) = self.quarantine.recovery_history(generation, key)
                {
                    self.open_page(Page::History, Some(operation), window, cx);
                }
            }
            Command::QuarantineRecoveryManifest(generation, key) => {
                if self.page == Page::Quarantine
                    && let Some(job) = self.quarantine.recovery_manifest(generation, key)
                {
                    window.focus(&self.quarantine_back_focus);
                    self.queue_quarantine(job, window, cx);
                }
            }
            Command::QuarantineBack(generation) => {
                if self.page == Page::Quarantine && self.quarantine.back(generation) {
                    self.quarantine_focus_current(window);
                }
            }
            Command::QuarantineCancel(generation) => {
                if self.page == Page::Quarantine {
                    self.quarantine.cancel(generation);
                    window.focus(&self.quarantine_focus);
                }
            }
            Command::QuarantineEditPolicy(generation) => {
                if self.page == Page::Quarantine && self.quarantine.edit_policy(generation) {
                    window.focus(&self.quarantine_back_focus);
                }
            }
            Command::QuarantineRetention(generation, retention) => {
                if self.page == Page::Quarantine {
                    self.quarantine.select_retention(generation, retention);
                }
            }
            Command::QuarantineQuota(generation, quota) => {
                if self.page == Page::Quarantine {
                    self.quarantine.select_quota(generation, quota);
                }
            }
            Command::QuarantineSavePolicy(generation) => {
                if self.page == Page::Quarantine
                    && window.is_window_active()
                    && let Some(job) = self.quarantine.save_policy(generation)
                {
                    window.focus(&self.quarantine_back_focus);
                    self.queue_quarantine(job, window, cx);
                }
            }
            Command::QuarantineReviewVerify(generation, stamp, mode) => {
                if self.page == Page::Quarantine
                    && self.quarantine.review_verify(generation, stamp, mode)
                {
                    window.focus(&self.quarantine_back_focus);
                }
            }
            Command::QuarantineStartVerify(generation, stamp, mode) => {
                self.quarantine_start_verify(generation, stamp, mode, window, cx)
            }
            Command::PackagesReload(generation) => {
                if self.page == Page::Packages
                    && let Some(job) = self.packages.load(generation)
                {
                    window.focus(&self.packages_focus);
                    self.queue_packages(job, window, cx);
                }
            }
            Command::PackagesConsent(generation) => {
                if self.page == Page::Packages
                    && self.native_scan_available()
                    && self.packages.consent(generation)
                {
                    window.focus(&self.packages_back_focus)
                }
            }
            Command::PackagesStart(generation) => self.packages_start(generation, window, cx),
            Command::PackagesBack(generation) => {
                if self.page == Page::Packages && self.packages.back(generation) {
                    self.packages_focus_current(window)
                }
            }
            Command::PackagesCancel(generation) => {
                if self.page == Page::Packages && self.packages.generation() == generation {
                    self.packages.cancel(generation);
                    window.focus(&self.packages_focus)
                }
            }
            Command::PackagesRemovalOpen(generation, target) => {
                if self.page == Page::Packages
                    && self.native_scan_available()
                    && window.is_window_active()
                    && self.packages.removal_open(generation, target)
                {
                    window.focus(&self.packages_back_focus);
                }
            }
            Command::PackagesRemovalStart(generation, target) => {
                if self.page == Page::Packages
                    && self.native_scan_available()
                    && window.is_window_active()
                    && let Some(job) = self.packages.removal_start(generation, target)
                {
                    window.focus(&self.packages_back_focus);
                    self.queue_packages(job, window, cx);
                }
            }
            Command::PackagesDependencyLoad(generation, target) => {
                if self.page == Page::Packages
                    && let Some(job) = self.packages.dependency_load(generation, target)
                {
                    window.focus(&self.packages_back_focus);
                    self.queue_packages(job, window, cx);
                }
            }
            Command::PackagesDependencyReview(generation, target) => {
                if self.page == Page::Packages
                    && self.native_scan_available()
                    && window.is_window_active()
                    && self.packages.dependency_review(generation, target)
                {
                    window.focus(&self.packages_back_focus);
                }
            }
            Command::PackagesDependencyStart(generation, target) => {
                if self.page == Page::Packages
                    && self.native_scan_available()
                    && window.is_window_active()
                    && let Some(job) = self.packages.dependency_start(generation, target)
                {
                    window.focus(&self.packages_back_focus);
                    self.queue_packages(job, window, cx);
                }
            }
            Command::PackagesFamilyOpen(generation, target) => {
                if self.page == Page::Packages
                    && let Some(job) = self.packages.family_data_open(generation, target)
                {
                    window.focus(&self.packages_back_focus);
                    self.queue_packages(job, window, cx);
                }
            }
            Command::PackagesFamilyLoad(generation, target) => {
                if self.page == Page::Packages
                    && let Some(job) = self.packages.family_data_load(generation, target)
                {
                    window.focus(&self.packages_back_focus);
                    self.queue_packages(job, window, cx);
                }
            }
            Command::PackagesFamilyReview(generation, target) => {
                if self.page == Page::Packages
                    && self.native_scan_available()
                    && window.is_window_active()
                    && self.packages.family_data_review(generation, target)
                {
                    window.focus(&self.packages_back_focus);
                }
            }
            Command::PackagesFamilyToggle(generation, target, category) => {
                if self.page == Page::Packages {
                    self.packages
                        .family_data_toggle(generation, target, category);
                }
            }
            Command::PackagesFamilyStart(generation, target, scope) => {
                if self.page == Page::Packages
                    && self.native_scan_available()
                    && window.is_window_active()
                    && let Some(job) = self.packages.family_data_start(generation, target, scope)
                {
                    window.focus(&self.packages_back_focus);
                    self.queue_packages(job, window, cx);
                }
            }
            Command::PackagesFilter(generation, filter) => {
                if self.page == Page::Packages {
                    self.packages.set_filter(generation, filter)
                }
            }
            Command::PortableChoose(generation, kind) => {
                self.portable_choose(generation, kind, window, cx)
            }
            Command::PortableCatalog(generation) => {
                if self.page == Page::Portable
                    && let Some(job) = self.portable.catalog(generation)
                {
                    window.focus(&self.portable_back_focus);
                    self.queue_portable(job, window, cx);
                }
            }
            Command::PortableTogglePe(generation) => {
                if self.page == Page::Portable && self.portable.toggle_pe(generation) {
                    window.focus(&self.portable_pe_focus);
                }
            }
            Command::PortableStart(generation) => self.portable_start(generation, window, cx),
            Command::PortableSave(generation) => {
                if self.page == Page::Portable
                    && window.is_window_active()
                    && let Some(job) = self.portable.save(generation)
                {
                    window.focus(&self.portable_back_focus);
                    self.queue_portable(job, window, cx);
                }
            }
            Command::PortableRefresh(generation, stamp) => {
                if self.page == Page::Portable && self.portable.refresh_consent(generation, stamp) {
                    window.focus(&self.portable_back_focus);
                }
            }
            Command::PortableReviewForget(generation, stamp) => {
                if self.page == Page::Portable && self.portable.review_forget(generation, stamp) {
                    window.focus(&self.portable_back_focus);
                }
            }
            Command::PortableForget(generation, stamp) => {
                if self.page == Page::Portable
                    && window.is_window_active()
                    && let Some(job) = self.portable.forget(generation, stamp)
                {
                    window.focus(&self.portable_back_focus);
                    self.queue_portable(job, window, cx);
                }
            }
            Command::PortableBack(generation) => {
                if self.page == Page::Portable && self.portable.back(generation) {
                    self.portable_focus_current(window);
                }
            }
            Command::PortableCancel(generation) => {
                if self.page == Page::Portable {
                    self.portable.cancel(generation);
                    window.focus(&self.portable_focus);
                }
            }
            Command::RetryShellSave => {
                if self.shell.known {
                    self.save_shell_now(window, cx, true);
                } else {
                    self.storage.refresh();
                }
            }
            Command::EnterLoadedScope => self.enter_loaded_scope(window),
            Command::ListLoadedProfiles(generation) => {
                self.list_loaded_profiles(generation, window, cx)
            }
            Command::ScanLoadedProfile(confirmation) => {
                self.scan_loaded_profile(confirmation, window, cx)
            }
            Command::CancelLoadedScope => {
                self.loaded_scope.cancel();
                window.focus(&self.loaded_scope_return_focus);
            }
            Command::LeaveLoadedScope => {
                self.loaded_scope.leave();
                window.focus(&self.loaded_scope_open_focus);
            }
        }
        self.poll_storage(window, cx);
        cx.notify();
    }

    fn enter_loaded_scope(&mut self, window: &mut Window) {
        if self.page != Page::Programs || self.inventory.busy() || self.loaded_scope.active {
            return;
        }
        self.backup_copy.close();
        self.standard.close();
        self.review.close();
        self.program_menu = None;
        self.path_actions.cancel();
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.loaded_scope.enter();
        window.focus(&self.loaded_scope_return_focus);
    }

    fn list_loaded_profiles(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Programs
            || !self.native_scan_available()
            || self.loaded_scope.generation() != generation
        {
            return;
        }
        let Some((generation, cancelled)) = self.loaded_scope.begin_listing() else {
            return;
        };
        window.focus(&self.loaded_scope_return_focus);
        let task = cx
            .background_executor()
            .spawn(async move { rustyclear_windows::discovery::list_loaded_profiles(&cancelled) });
        cx.spawn_in(window, async move |view, cx| {
            let listing = task.await;
            let _ = view.update_in(cx, |this, _, cx| {
                this.loaded_scope
                    .finish_listing(generation, listing, |count| {
                        (0..count)
                            .map(|i| cx.focus_handle().tab_index(9 + i as isize).tab_stop(true))
                            .collect()
                    });
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn choose_loaded_profile(
        &mut self,
        generation: u64,
        index: usize,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page == Page::Programs && self.loaded_scope.choose(generation, index) {
            // Focus remains on the choice: a held Enter cannot trigger the
            // separate confirmation button through automatic focus movement.
            cx.notify();
        }
    }

    fn scan_loaded_profile(
        &mut self,
        confirmation: ScopeConfirmation,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.page != Page::Programs || !self.native_scan_available() {
            return;
        }
        let Some(job) = self.loaded_scope.begin_scan(confirmation) else {
            return;
        };
        let generation = job.generation;
        window.focus(&self.loaded_scope_return_focus);
        let task = cx.background_executor().spawn(async move { job.run() });
        cx.spawn_in(window, async move |view, cx| {
            let completed = task.await;
            let _ = view.update_in(cx, |this, _, cx| {
                this.loaded_scope.finish_scan(generation, completed);
                cx.notify();
            });
        })
        .detach();
    }

    fn set_sidebar_preference(
        &mut self,
        preference: SidebarPreference,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.sidebar_preference != preference {
            self.sidebar_preference = preference;
            self.shell.mark_sidebar(Instant::now());
            self.sync_sidebar_focus(window);
            self.schedule_shell_save(window, cx);
        }
    }

    fn sync_sidebar_focus(&mut self, window: &mut Window) {
        let compact = self
            .sidebar_preference
            .compact(window.viewport_size().width);
        if compact
            && compact != self.effective_sidebar_compact
            && self
                .sidebar_group_focus
                .iter()
                .any(|handle| handle.is_focused(window))
        {
            window.focus(&self.sidebar_toggle_focus);
        } else if !compact {
            // A late preference load or a rail-to-wide transition can hide
            // an inactive route that still owns keyboard focus. The active
            // route is always visible; move hidden route focus to its header.
            let applications = SidebarGroup::Applications.index();
            let tools = SidebarGroup::Tools.index();
            let system = SidebarGroup::System.index();
            if !self.sidebar_groups[applications]
                && ((self.page != Page::Overview && self.overview_focus.is_focused(window))
                    || (self.page != Page::Programs && self.programs_focus.is_focused(window))
                    || (self.page != Page::Packages && self.packages_focus.is_focused(window))
                    || (self.page != Page::Portable && self.portable_focus.is_focused(window)))
            {
                window.focus(&self.sidebar_group_focus[applications]);
            } else if !self.sidebar_groups[system]
                && ((self.page != Page::Disk && self.disk_focus.is_focused(window))
                    || (self.page != Page::Startup && self.startup_focus.is_focused(window))
                    || (self.page != Page::Services && self.services_focus.is_focused(window)))
            {
                window.focus(&self.sidebar_group_focus[system]);
            } else if !self.sidebar_groups[tools]
                && ((self.page != Page::History && self.history_focus.is_focused(window))
                    || (self.page != Page::Quarantine && self.quarantine_focus.is_focused(window))
                    || (self.page != Page::Snapshots && self.snapshot_focus.is_focused(window)))
            {
                window.focus(&self.sidebar_group_focus[tools]);
            }
        }
        self.effective_sidebar_compact = compact;
    }

    fn capture_shell_bounds(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self
            .shell
            .record_normal(shell::capture(window), Instant::now())
        {
            cx.notify();
        }
    }

    fn accept_loaded_shell(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(loaded) = self.storage.loaded_shell.take() {
            self.shell.merge_loaded(
                loaded,
                &mut self.sidebar_preference,
                &mut self.sidebar_groups,
            );
            self.sync_sidebar_focus(window);
            if self.closing_since.is_some() && self.shell.dirty() {
                self.save_shell_now(window, cx, false);
            } else {
                self.schedule_shell_save(window, cx);
            }
            cx.notify();
        }
    }

    fn shell_unconfirmed(&self) -> bool {
        self.shell.dirty()
            || self.storage.shell_saving()
            || (self.shell.edited && matches!(self.storage.shell, ShellState::Error(_)))
    }

    fn schedule_shell_save(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.shell_save_running || !self.shell.known || !self.shell.dirty() {
            return;
        }
        self.shell_save_running = true;
        let timer = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                timer.timer(Duration::from_millis(100)).await;
                let step = view.update_in(cx, |this, window, cx| {
                    if this.shell.due(Instant::now()) {
                        this.save_shell_now(window, cx, false);
                    }
                    let waiting = this.shell.known && this.shell.dirty();
                    if !waiting {
                        this.shell_save_running = false;
                    }
                    waiting
                });
                if !matches!(step, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn save_shell_now(&mut self, window: &Window, cx: &mut Context<Self>, force: bool) {
        if let Some(preferences) =
            self.shell
                .take_save(self.sidebar_preference, self.sidebar_groups, force)
        {
            self.storage.save_shell(preferences);
            self.poll_storage(window, cx);
            cx.notify();
        }
    }

    fn history_current(&self, generation: u64) -> bool {
        self.page == Page::History && self.history.active && self.history.generation() == generation
    }

    fn refresh_history(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.page == Page::History
            && let Some(request) = self.history.refresh()
        {
            self.queue_history(request, window, cx);
        }
    }

    fn queue_history(
        &mut self,
        request: HistoryRequest,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.history_copy_focus.clear();
        self.history_row_subscriptions.clear();
        if self.history.detail_id.is_some() {
            self.history_detail_scroll.set_offset(point(px(0.), px(0.)));
        } else {
            if self.history.return_focus.is_none() {
                self.history_row_scroll.set_offset(point(px(0.), px(0.)));
            }
            if self
                .history_row_focus
                .iter()
                .any(|focus| focus.is_focused(window))
                || self.history_list_prev_focus.is_focused(window)
                || self.history_list_next_focus.is_focused(window)
            {
                window.focus(&self.history_refresh_focus);
            }
        }
        if self.history.detail_id.is_some()
            && !self.history_back_focus.is_focused(window)
            && !self.history_refresh_focus.is_focused(window)
        {
            window.focus(&self.history_back_focus);
        }
        self.storage.queue_history(request);
        self.accept_history_result(window, cx);
        self.poll_storage(window, cx);
        cx.notify();
    }

    pub(crate) fn open_history_detail(
        &mut self,
        generation: u64,
        index: usize,
        operation: OperationId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.history_current(generation) {
            return;
        }
        if let Some(request) = self.history.open(generation, index, operation) {
            window.focus(&self.history_back_focus);
            self.queue_history(request, window, cx);
        }
    }

    fn accept_history_result(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(result) = self.storage.history_result.take() else {
            return;
        };
        if self.page != Page::History || !self.history.accept(result) {
            return;
        }
        self.history_copy_focus.clear();
        if self.history.ready() {
            if let Some(detail) = &self.history.detail {
                if self.native_scan_available() {
                    let mut keys = vec![HistoryErrorLocation::Operation];
                    keys.extend(
                        detail
                            .steps
                            .rows
                            .iter()
                            .map(|step| HistoryErrorLocation::Step(step.intent.key.step_index)),
                    );
                    keys.extend(
                        detail
                            .audit
                            .rows
                            .iter()
                            .map(|event| HistoryErrorLocation::Audit(event.sequence.get())),
                    );
                    let generation = self.history.generation();
                    let id = detail.entry.operation_id;
                    self.history_copy_focus = keys
                        .into_iter()
                        .filter(|key| self.history.error_code(generation, id, *key).is_some())
                        .enumerate()
                        .map(|(index, key)| {
                            (
                                key,
                                cx.focus_handle()
                                    .tab_index(11 + index as isize)
                                    .tab_stop(true),
                            )
                        })
                        .collect();
                }
            } else if let Some(page) = &self.history.page {
                self.history_row_focus = (0..page.rows.len())
                    .map(|index| {
                        cx.focus_handle()
                            .tab_index(9 + index as isize)
                            .tab_stop(true)
                    })
                    .collect();
                let generation = self.history.generation();
                self.history_row_subscriptions = self
                    .history_row_focus
                    .iter()
                    .enumerate()
                    .map(|(index, focus)| {
                        cx.on_focus_in(focus, window, move |this, window, cx| {
                            if this.history_current(generation)
                                && this.history.ready()
                                && this.history.detail_id.is_none()
                                && this
                                    .history_row_focus
                                    .get(index)
                                    .is_some_and(|focus| focus.is_focused(window))
                            {
                                this.history_row_scroll.scroll_to_item(index);
                                cx.notify();
                            }
                        })
                    })
                    .collect();
                if let Some(operation) = self.history.return_focus.take()
                    && self.history_refresh_focus.is_focused(window)
                {
                    if let Some(index) = page
                        .rows
                        .iter()
                        .position(|row| row.operation_id == operation)
                    {
                        self.history_row_scroll.scroll_to_item(index);
                        window.focus(&self.history_row_focus[index]);
                    } else {
                        window.focus(&self.history_refresh_focus);
                    }
                }
            }
        }
        cx.notify();
    }

    pub(crate) fn copy_history_code(
        &mut self,
        generation: u64,
        operation: OperationId,
        location: HistoryErrorLocation,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.native_scan_available()
            || !self.history_current(generation)
            || !window.is_window_active()
            || !self
                .history_copy_focus
                .iter()
                .any(|(key, focus)| *key == location && focus.is_focused(window))
        {
            return;
        }
        if let Some(code) = self.history.error_code(generation, operation, location) {
            cx.write_to_clipboard(ClipboardItem::new_string(code.to_string()));
            self.history.copy_feedback = Some("Код ошибки передан буферу обмена.");
            cx.notify();
        }
    }

    fn check_protected_helper(
        &mut self,
        rendered_generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Only this explicit Settings control may request the fixed-path
        // diagnostic. Synthetic fixtures, startup and all other pages do not.
        if self.page != Page::Settings
            || !self.native_scan_available()
            || !window.is_window_active()
        {
            return;
        }
        let Some((generation, cancelled)) = self.helper_diagnostics.begin(rendered_generation)
        else {
            return;
        };
        let task = cx
            .background_executor()
            .spawn(async move { rustyclear_windows::helper::check_protected_helper(&cancelled) });
        cx.spawn_in(window, async move |view, cx| {
            let result = task.await;
            let _ = view.update_in(cx, |this, _, cx| {
                if this.helper_diagnostics.finish(generation, result) {
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    pub(crate) fn evidence_binding(&self) -> Option<EvidenceBinding> {
        if self.page != Page::Programs || self.loaded_scope.active || !self.native_scan_available()
        {
            return None;
        }
        let session = self.review.active.as_ref()?;
        let ReviewContent::Ready(report) = &session.content else {
            return None;
        };
        if report.comparison != ReviewComparison::Matched
            || !self.review.eligible(&session.target)
            || !self.review.current(self.inventory.review_target().as_ref())
        {
            return None;
        }
        Some(EvidenceBinding {
            target: session.target.clone(),
            review_sequence: session.sequence,
            version: PlanVersion {
                id: report.plan.id(),
                revision: report.plan.revision(),
            },
        })
    }

    /// Only actual complete native MSI source observations for the same
    /// selected current application, never ARP flags or a GUID-shaped key.
    fn evidence_msi_identity(&self, binding: &EvidenceBinding) -> Option<IdentityKey> {
        let row = self.inventory.current_row(binding.target.application_id)?;
        // This is the actual current observed primary identity, not a
        // historical canonical ID or ARP alias that resembles a product code.
        if !matches!(&binding.target.identity, IdentityKey::Msi { .. })
            || row.application.identity != binding.target.identity
            || row.application.installation_source
                != rustyclear_domain::InstallationSource::WindowsInstaller
        {
            return None;
        }
        let mut selected = None;
        for registration in &row.details.registrations {
            let IdentityKey::Msi { context, .. } = &registration.identity else {
                continue;
            };
            let (source, native) = match context {
                MsiContext::Machine => (InventorySource::MsiMachine, DiscoverySource::MsiMachine),
                MsiContext::UserManaged(_) => (
                    InventorySource::MsiUserManaged,
                    DiscoverySource::MsiUserManaged,
                ),
                MsiContext::UserUnmanaged(_) => (
                    InventorySource::MsiUserUnmanaged,
                    DiscoverySource::MsiUserUnmanaged,
                ),
            };
            if registration.source != source
                || !row.sources.contains(&source)
                || !registration.identity.matches_scope(&binding.target.scope)
                || registration.identity.validate().is_err()
                || !self.inventory.coverage.iter().any(|coverage| {
                    coverage.source == native && coverage.status == SourceStatus::Complete
                })
            {
                return None;
            }
            if selected
                .as_ref()
                .is_some_and(|identity| identity != &registration.identity)
            {
                return None;
            }
            selected = Some(registration.identity.clone());
        }
        selected.filter(|identity| identity == &binding.target.identity)
    }
    fn evidence_inputs(
        &self,
        binding: &EvidenceBinding,
        mode: EvidenceScanMode,
        file_scope: EvidenceFileScope,
        msi_scope: EvidenceMsiScope,
        msi_registry_scope: EvidenceMsiRegistryScope,
        msi_service_scope: EvidenceMsiServiceScope,
    ) -> Option<(EvidencePrepareRequest, EvidenceScopeHint)> {
        if msi_scope == EvidenceMsiScope::NotRequested
            && (msi_registry_scope != EvidenceMsiRegistryScope::NotRequested
                || msi_service_scope != EvidenceMsiServiceScope::NotRequested)
        {
            return None;
        }
        let row = self.inventory.current_row(binding.target.application_id)?;
        let msi_eligible = self.evidence_msi_identity(binding);
        let msi_selected = match msi_scope {
            EvidenceMsiScope::NotRequested => None,
            EvidenceMsiScope::SelectedProductComponents => Some(msi_eligible.clone()?),
        };
        if msi_service_scope == EvidenceMsiServiceScope::SelectedMachineServices
            && !matches!(
                msi_selected.as_ref(),
                Some(IdentityKey::Msi {
                    context: MsiContext::Machine,
                    ..
                })
            )
        {
            return None;
        }
        let mut competing = Vec::new();
        let mut path_units = 0usize;
        let mut overflow = false;
        let mut conflicting = false;
        for other in self
            .inventory
            .catalog
            .iter()
            .filter(|other| other.application.id != binding.target.application_id)
        {
            let Some(path) = other.application.install_location.as_ref() else {
                continue;
            };
            if !other.stable_id || other.observation.is_none() {
                // A known RAM-only/conflicting registration cannot be
                // authenticated by the Store. Do not silently drop its root.
                conflicting = true;
                break;
            }
            path_units = path_units.saturating_add(path.as_wide().len());
            if competing.len() >= MAX_EVIDENCE_COMPETING_ROOTS
                || path_units > MAX_EVIDENCE_PATH_UNITS
            {
                overflow = true;
                break;
            }
            competing.push(EvidenceDeclaredRoot {
                application_id: other.application.id,
                path: path.clone(),
            });
        }
        let competing_count = competing.len();
        let declared_unrenderable = row
            .application
            .install_location
            .as_ref()
            .is_some_and(|path| {
                String::from_utf16(path.as_wide()).map_or(true, |text| {
                    crate::evidence_scan::safe_display(&text) != text
                })
            });
        let declared_install_location = if overflow || conflicting || declared_unrenderable {
            competing.clear();
            None
        } else {
            row.application.install_location.clone()
        };
        // An expanded registry link uses only a physically observed F03
        // executable, never guessed from display name or an uninstall string.
        let executable = row
            .details
            .executable
            .as_ref()
            .filter(|exe| exe.identity.file_id != [0; 16]);
        let expanded_files = file_scope == EvidenceFileScope::ExpandedVerifiedFiles;
        let wants_executable = mode == EvidenceScanMode::ExpandedRegistry || expanded_files;
        let executable_unrenderable = wants_executable
            && executable.is_some_and(|exe| {
                String::from_utf16(exe.path.as_wide()).map_or(true, |text| {
                    crate::evidence_scan::safe_display(&text) != text
                })
            });
        let executable_hint = if wants_executable
            && declared_install_location.is_some()
            && !executable_unrenderable
        {
            executable.map(|exe| EvidenceExecutableHint {
                path: exe.path.clone(),
                identity: exe.identity,
            })
        } else {
            None
        };
        // Preserve the complete prior selected F03 shortcut evidence, or
        // disable it rather than truncate, guess, or cross profile scope.
        let mut shortcut_hints = Vec::new();
        let mut shortcut_hints_limited = false;
        if expanded_files && let Some(exe) = executable {
            let paths = &exe.shortcuts;
            shortcut_hints_limited = exe.shortcut_hints_limited
                || validate_shortcut_hints(paths, false, &binding.target.scope).is_err()
                || paths.iter().any(|hint| {
                    String::from_utf16(hint.path.as_wide()).map_or(true, |text| {
                        crate::evidence_scan::safe_display(&text) != text
                    })
                });
            if !shortcut_hints_limited && executable_hint.is_some() {
                shortcut_hints = paths.clone();
            }
        }
        let scope = EvidenceScopeHint {
            mode,
            file_scope,
            msi_scope,
            msi_registry_scope,
            msi_service_scope,
            msi_eligible,
            msi_selected: msi_selected.clone(),
            shortcut_hints: shortcut_hints.clone(),
            shortcut_hints_limited,
            executable_hint: executable_hint
                .as_ref()
                .map(|hint| (hint.path.clone(), hint.identity)),
            executable_unrenderable,
            declared_path: declared_install_location.clone(),
            exact_competing_roots: competing
                .iter()
                .map(|root| (root.application_id, root.path.clone()))
                .collect(),
            competing_count,
            competing_overflow: overflow,
            competing_conflict: conflicting,
            declared_unrenderable,
        };
        Some((
            EvidencePrepareRequest {
                review: DryRunRequest {
                    observation: binding.target.observation,
                    application_id: binding.target.application_id,
                    expected_identity: binding.target.identity.clone(),
                    expected_scope: binding.target.scope.clone(),
                    expected_observed_at: binding.target.observed_at,
                    previous: Some(binding.version),
                },
                version: binding.version,
                mode,
                file_scope,
                msi_scope,
                msi_registry_scope,
                msi_service_scope,
                msi_selected,
                shortcut_hints,
                shortcut_hints_limited,
                executable_hint,
                declared_install_location,
                competing_roots: competing,
            },
            scope,
        ))
    }

    fn open_evidence(&mut self, sequence: u64, window: &mut Window, cx: &mut Context<Self>) {
        if self.standard.busy()
            || self.backup_copy.busy()
            || self.evidence.active.is_some()
            || self
                .review
                .active
                .as_ref()
                .is_some_and(|s| s.provider.busy())
            || !window.is_window_active()
        {
            return;
        }
        let Some(binding) = self
            .evidence_binding()
            .filter(|binding| binding.review_sequence == sequence)
        else {
            return;
        };
        let Some((_, scope)) = self.evidence_inputs(
            &binding,
            EvidenceScanMode::Quick,
            EvidenceFileScope::InstallTreeOnly,
            EvidenceMsiScope::NotRequested,
            EvidenceMsiRegistryScope::NotRequested,
            EvidenceMsiServiceScope::NotRequested,
        ) else {
            return;
        };
        if let Some(review) = self.review.active.as_mut() {
            review.provider.invalidate();
        }
        let purpose = if let Some(intent) = self.manual_capture.intent.as_ref() {
            if intent.target != binding.target {
                self.validate_manual_capture();
                return;
            }
            Some(intent.purpose)
        } else {
            None
        };
        self.evidence.enter(binding, scope, purpose);
        window.focus(&self.evidence_back_focus);
        cx.notify();
    }
    pub(crate) fn current_rule_target(&self) -> Option<RuleTarget> {
        if self.manual_capture.active() {
            return None;
        }
        let session = self.evidence.active.as_ref()?;
        if session.phase != EvidencePhase::Ready
            || session.show_msi
            || session.show_coverage
            || self.evidence_binding().as_ref() != Some(&session.binding)
            || self.evidence.busy()
        {
            return None;
        }
        crate::local_rules::identity_label(&session.binding.target.identity)?;
        let row = session.inspected_row()?;
        let result = session.result.as_ref()?;
        let exact = |text: &rustyclear_domain::WindowsText| {
            String::from_utf16(text.as_wide())
                .ok()
                .filter(|value| crate::evidence_scan::safe_display(value) == *value)
        };
        let object = &row.candidate.object;
        let (kind, location, is_file, hint) = match &object.location {
            ObjectLocation::File {
                path,
                identity: Some(identity),
                ..
            } if row
                .file_origin
                .is_some_and(|origin| origin != EvidenceFileOrigin::DirectShortcut)
                && session
                    .scope
                    .declared_path
                    .as_ref()
                    .is_some_and(|root| root != path) =>
            {
                let kind = if row.kind == EvidenceObjectKind::Directory {
                    "Каталог (контекст)"
                } else {
                    "Файл"
                };
                (
                    kind.to_owned(),
                    exact(path)?,
                    row.kind == EvidenceObjectKind::File,
                    RuleTargetHint::File {
                        origin: row.file_origin?,
                        identity: *identity,
                        kind: row.kind,
                    },
                )
            }
            ObjectLocation::RegistryKey { hive, view, key }
                if row.registry_proof.is_some() && row.origins.len() == 1 =>
            {
                let hive_label = match hive {
                    RegistryHive::Machine => "HKLM",
                    RegistryHive::User(_) => "HKCU (текущий пользователь)",
                };
                let view_label = match view {
                    RegistryView::View32 => "32-bit",
                    RegistryView::View64 => "64-bit",
                    RegistryView::Shared => "Shared",
                };
                (
                    "Ключ реестра".into(),
                    format!(r"{hive_label} [{view_label}]\{}", exact(key)?),
                    false,
                    RuleTargetHint::Registry(rustyclear_domain::RuleReference::RegistryKey {
                        hive: hive.clone(),
                        view: *view,
                        key: key.clone(),
                        origin: *row.origins.first()?,
                        proof: row.registry_proof?,
                    }),
                )
            }
            ObjectLocation::RegistryValue {
                hive,
                view,
                key,
                value,
                value_type,
            } if row.registry_proof.is_some() && row.origins.len() == 1 => {
                let hive_label = match hive {
                    RegistryHive::Machine => "HKLM",
                    RegistryHive::User(_) => "HKCU (текущий пользователь)",
                };
                let view_label = match view {
                    RegistryView::View32 => "32-bit",
                    RegistryView::View64 => "64-bit",
                    RegistryView::Shared => "Shared",
                };
                let value_label = match value {
                    RegistryValueName::Default => "Безымянное (по умолчанию)".into(),
                    RegistryValueName::Named(name) => format!("Именованное: {}", exact(name)?),
                };
                (
                    "Значение реестра".into(),
                    format!(
                        r"{hive_label} [{view_label}]\{} · {value_label} · тип {value_type}",
                        exact(key)?
                    ),
                    false,
                    RuleTargetHint::Registry(rustyclear_domain::RuleReference::RegistryValue {
                        hive: hive.clone(),
                        view: *view,
                        key: key.clone(),
                        value: value.clone(),
                        value_type: *value_type,
                        byte_count: u32::try_from(object.snapshot.logical_bytes?).ok()?,
                        origin: *row.origins.first()?,
                        proof: row.registry_proof?,
                    }),
                )
            }
            _ => return None,
        };
        if crate::evidence_scan::safe_display(&location) != location {
            return None;
        }
        Some(RuleTarget {
            evidence_generation: self.evidence.generation(),
            binding: session.binding.clone(),
            scan_id: result.id,
            candidate_id: row.candidate.id,
            object_id: object.id,
            application: crate::evidence_scan::safe_display(&session.binding.target.name),
            location,
            kind,
            is_file,
            hint,
        })
    }
    fn validate_rule_target(&mut self) {
        if let Some(target) = self
            .rules
            .active
            .as_ref()
            .and_then(|session| session.origin.target())
            && self.current_rule_target().as_ref() != Some(target)
        {
            self.rules.invalidate();
        }
    }
    fn validate_evidence_target(&mut self) {
        self.validate_manual_capture();
        if let Some(session) = &self.evidence.active
            && self.evidence_binding().as_ref() != Some(&session.binding)
        {
            self.evidence.invalidate();
        }
        self.validate_rule_target();
        self.validate_standard_target();
        self.validate_backup_copy_target();
    }
    fn propagate_evidence_invalidation(&mut self) {
        if self
            .evidence
            .active
            .as_ref()
            .is_some_and(|session| session.phase == EvidencePhase::Invalidated)
        {
            self.review.invalidate("Точная область или регистрационные сведения больше не подтверждены. Обновите список программ.");
        }
    }
    fn select_evidence_mode(
        &mut self,
        generation: u64,
        mode: EvidenceScanMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.validate_evidence_target();
        let Some(binding) = self.evidence_binding() else {
            return;
        };
        let Some((file_scope, msi_scope, msi_registry_scope, msi_service_scope)) = self
            .evidence
            .active
            .as_ref()
            .filter(|session| {
                self.evidence.generation() == generation && session.phase == EvidencePhase::Consent
            })
            .map(|session| {
                (
                    session.scope.file_scope,
                    session.scope.msi_scope,
                    session.scope.msi_registry_scope,
                    session.scope.msi_service_scope,
                )
            })
        else {
            return;
        };
        let Some((_, scope)) = self.evidence_inputs(
            &binding,
            mode,
            file_scope,
            msi_scope,
            msi_registry_scope,
            msi_service_scope,
        ) else {
            return;
        };
        if self.evidence.select_mode(generation, scope) {
            window.focus(
                &self.evidence_mode_focus[usize::from(mode == EvidenceScanMode::ExpandedRegistry)],
            );
            cx.notify();
        }
    }
    fn select_evidence_file_scope(
        &mut self,
        generation: u64,
        file_scope: EvidenceFileScope,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.validate_evidence_target();
        let Some(binding) = self.evidence_binding() else {
            return;
        };
        let Some((mode, msi_scope, msi_registry_scope, msi_service_scope)) = self
            .evidence
            .active
            .as_ref()
            .filter(|session| {
                self.evidence.generation() == generation && session.phase == EvidencePhase::Consent
            })
            .map(|session| {
                (
                    session.scope.mode,
                    session.scope.msi_scope,
                    session.scope.msi_registry_scope,
                    session.scope.msi_service_scope,
                )
            })
        else {
            return;
        };
        let Some((_, scope)) = self.evidence_inputs(
            &binding,
            mode,
            file_scope,
            msi_scope,
            msi_registry_scope,
            msi_service_scope,
        ) else {
            return;
        };
        if self.evidence.select_mode(generation, scope) {
            window.focus(
                &self.evidence_file_scope_focus
                    [usize::from(file_scope == EvidenceFileScope::ExpandedVerifiedFiles)],
            );
            cx.notify();
        }
    }
    fn select_evidence_msi_scope(
        &mut self,
        generation: u64,
        msi_scope: EvidenceMsiScope,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.validate_evidence_target();
        let Some(binding) = self.evidence_binding() else {
            return;
        };
        let Some((mode, file_scope, previous_registry_scope, previous_service_scope)) = self
            .evidence
            .active
            .as_ref()
            .filter(|session| {
                self.evidence.generation() == generation && session.phase == EvidencePhase::Consent
            })
            .map(|session| {
                (
                    session.scope.mode,
                    session.scope.file_scope,
                    session.scope.msi_registry_scope,
                    session.scope.msi_service_scope,
                )
            })
        else {
            return;
        };
        let msi_registry_scope = retained_msi_registry_scope(msi_scope, previous_registry_scope);
        let msi_service_scope = retained_msi_service_scope(msi_scope, previous_service_scope);
        let Some((_, scope)) = self.evidence_inputs(
            &binding,
            mode,
            file_scope,
            msi_scope,
            msi_registry_scope,
            msi_service_scope,
        ) else {
            return;
        };
        if self.evidence.select_mode(generation, scope) {
            window.focus(
                &self.evidence_msi_scope_focus
                    [usize::from(msi_scope == EvidenceMsiScope::SelectedProductComponents)],
            );
            cx.notify();
        }
    }
    fn select_evidence_msi_registry_scope(
        &mut self,
        generation: u64,
        msi_registry_scope: EvidenceMsiRegistryScope,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.validate_evidence_target();
        let Some(binding) = self.evidence_binding() else {
            return;
        };
        let Some((mode, file_scope, msi_scope, msi_service_scope)) = self
            .evidence
            .active
            .as_ref()
            .filter(|session| {
                self.evidence.generation() == generation && session.phase == EvidencePhase::Consent
            })
            .map(|session| {
                (
                    session.scope.mode,
                    session.scope.file_scope,
                    session.scope.msi_scope,
                    session.scope.msi_service_scope,
                )
            })
        else {
            return;
        };
        let Some((_, scope)) = self.evidence_inputs(
            &binding,
            mode,
            file_scope,
            msi_scope,
            msi_registry_scope,
            msi_service_scope,
        ) else {
            return;
        };
        if self.evidence.select_mode(generation, scope) {
            window.focus(
                &self.evidence_msi_registry_scope_focus[usize::from(
                    msi_registry_scope == EvidenceMsiRegistryScope::SelectedSharedKeyContexts,
                )],
            );
            cx.notify();
        }
    }
    fn select_evidence_msi_service_scope(
        &mut self,
        generation: u64,
        msi_service_scope: EvidenceMsiServiceScope,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.validate_evidence_target();
        let Some(binding) = self.evidence_binding() else {
            return;
        };
        let Some((mode, file_scope, msi_scope, msi_registry_scope)) = self
            .evidence
            .active
            .as_ref()
            .filter(|session| {
                self.evidence.generation() == generation && session.phase == EvidencePhase::Consent
            })
            .map(|session| {
                (
                    session.scope.mode,
                    session.scope.file_scope,
                    session.scope.msi_scope,
                    session.scope.msi_registry_scope,
                )
            })
        else {
            return;
        };
        let Some((_, scope)) = self.evidence_inputs(
            &binding,
            mode,
            file_scope,
            msi_scope,
            msi_registry_scope,
            msi_service_scope,
        ) else {
            return;
        };
        if self.evidence.select_mode(generation, scope) {
            window.focus(
                &self.evidence_msi_service_scope_focus[usize::from(
                    msi_service_scope == EvidenceMsiServiceScope::SelectedMachineServices,
                )],
            );
            cx.notify();
        }
    }
    fn reset_evidence(&mut self, generation: u64, window: &mut Window, cx: &mut Context<Self>) {
        self.validate_evidence_target();
        let Some(binding) = self.evidence_binding() else {
            return;
        };
        let Some((_, scope)) = self.evidence_inputs(
            &binding,
            EvidenceScanMode::Quick,
            EvidenceFileScope::InstallTreeOnly,
            EvidenceMsiScope::NotRequested,
            EvidenceMsiRegistryScope::NotRequested,
            EvidenceMsiServiceScope::NotRequested,
        ) else {
            return;
        };
        if self.evidence.reset(generation, scope) {
            window.focus(&self.evidence_mode_focus[0]);
            cx.notify();
        }
    }
    fn start_evidence(
        &mut self,
        stamp: EvidenceConsentStamp,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (generation, mode, file_scope, msi_scope, msi_registry_scope, msi_service_scope) =
            stamp;
        if !window.is_window_active()
            || self.rules.busy()
            || self.backup_copy.busy()
            || self.evidence.generation() != generation
        {
            return;
        }
        self.validate_evidence_target();
        let Some(binding) = self.evidence_binding() else {
            return;
        };
        if self.evidence.active.as_ref().is_none_or(|session| {
            session.manual_purpose
                != self
                    .manual_capture
                    .intent
                    .as_ref()
                    .map(|intent| intent.purpose)
                || session.manual_purpose.is_some()
                    && !self.manual_capture.accepts_target(&binding.target)
                || !mode_stamp_matches(
                    (
                        self.evidence.generation(),
                        session.scope.mode,
                        session.scope.file_scope,
                        session.scope.msi_scope,
                        session.scope.msi_registry_scope,
                        session.scope.msi_service_scope,
                    ),
                    stamp,
                )
                || session.phase != EvidencePhase::Consent
        }) {
            return;
        }
        let Some((request, scope)) = self.evidence_inputs(
            &binding,
            mode,
            file_scope,
            msi_scope,
            msi_registry_scope,
            msi_service_scope,
        ) else {
            return;
        };
        if self
            .evidence
            .active
            .as_ref()
            .is_none_or(|session| session.binding != binding || session.scope != scope)
        {
            self.evidence.invalidate();
            return;
        }
        if let Some(job) = self.evidence.begin(generation, request) {
            window.focus(&self.evidence_back_focus);
            self.storage
                .queue_evidence(EvidenceStorageJob::Prepare(Box::new(job)));
            self.accept_evidence_storage(window, cx);
            self.poll_storage(window, cx);
        }
    }
    fn accept_evidence_storage(&mut self, window: &Window, cx: &mut Context<Self>) {
        let Some(completion) = self.storage.evidence_result.take() else {
            return;
        };
        self.validate_evidence_target();
        match completion {
            EvidenceStorageCompletion::Prepare(completion) => {
                if let Some(job) = self.evidence.accept_prepare(*completion) {
                    self.run_evidence(job, window, cx);
                }
            }
            EvidenceStorageCompletion::Commit(completion) => {
                self.manual_capture.accept_commit(&completion);
                self.evidence.accept_commit(*completion);
            }
            EvidenceStorageCompletion::Provider(completion) => self.accept_provider(*completion),
            EvidenceStorageCompletion::Standard(completion) => self.accept_standard(*completion),
            EvidenceStorageCompletion::BackupCopy(completion) => {
                self.accept_backup_copy(*completion)
            }
            EvidenceStorageCompletion::Snapshots(completion) => self.accept_snapshot(*completion),
            EvidenceStorageCompletion::Export(completion) => {
                self.accept_export(*completion, window, cx)
            }
            EvidenceStorageCompletion::Disk(completion) => self.accept_disk(*completion),
            EvidenceStorageCompletion::Rule(completion) => {
                self.rules.accept(*completion);
                if self.rules.active.as_ref().is_some_and(|session| {
                    matches!(session.page, RulePage::Invalidated)
                        && session.origin.target().is_some()
                }) {
                    self.evidence.invalidate();
                }
                if let Some(session) = self.rules.active.as_ref()
                    && let Some(target) = session.origin.target()
                    && let Some(evidence) = self.evidence.active.as_mut()
                    && evidence
                        .result
                        .as_ref()
                        .is_some_and(|result| result.id == target.scan_id)
                {
                    evidence.rule_evaluation = session.evaluation.clone();
                }
            }
        }
        self.propagate_evidence_invalidation();
        cx.notify();
    }
    fn queue_rule(&mut self, job: RuleJob, window: &Window, cx: &mut Context<Self>) {
        self.storage
            .queue_evidence(EvidenceStorageJob::Rule(Box::new(job)));
        self.accept_evidence_storage(window, cx);
        self.poll_storage(window, cx);
    }
    fn close_rules(&mut self, generation: u64, window: &mut Window) {
        if self.rules.generation() != generation || self.rules.active.is_none() {
            return;
        }
        let from_evidence = self
            .rules
            .active
            .as_ref()
            .is_some_and(|session| session.origin.target().is_some());
        let writing = self.rules.writing();
        self.rules.leave();
        if from_evidence {
            if writing && let Some(evidence) = self.evidence.active.as_mut() {
                evidence.rule_evaluation=crate::local_rules::RuleEvaluationState::Error("Изменение правила могло завершиться после выхода; прежняя оценка не применяется. Откройте каталог правил или обновите наблюдение.".into());
            }
            if self.current_rule_target().is_some() {
                window.focus(&self.evidence_rules_focus);
            } else {
                window.focus(&self.evidence_back_focus);
            }
        } else {
            window.focus(&self.settings_rules_focus);
        }
    }
    pub(crate) fn step_rules(&mut self, down: bool, cx: &mut Context<Self>) {
        self.validate_rule_target();
        if let Some(index) = self.rules.step(down)
            && let Some(session) = self.rules.active.as_ref()
        {
            session.scroll.scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
    pub(crate) fn inspect_focused_rule(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.validate_rule_target();
        if let Some(job) = self.rules.inspect_focused() {
            window.focus(&self.rules_close_focus);
            self.queue_rule(job, window, cx);
        }
    }
    fn run_evidence(&mut self, job: EvidenceNativeJob, window: &Window, cx: &mut Context<Self>) {
        let generation = job.generation;
        let (send, receive) = EvidenceNativeJob::progress_channel();
        let executor = cx.background_executor().clone();
        let task = executor.spawn(async move { job.run(send) });
        let timer = executor.clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                timer.timer(Duration::from_millis(80)).await;
                let update = view.update_in(cx, |this, _, cx| {
                    this.validate_evidence_target();
                    if this.evidence.poll_progress(generation, &receive) {
                        cx.notify();
                    }
                    this.evidence.actively_scanning(generation)
                });
                if !matches!(update, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
        cx.spawn_in(window, async move |view, cx| {
            let result = task.await;
            let _ = view.update_in(cx, |this, window, cx| {
                this.validate_evidence_target();
                if let Some(job) = this.evidence.accept_scan(result) {
                    if this.manual_capture.admit_commit(&job) {
                        this.storage.queue_evidence(EvidenceStorageJob::Commit(Box::new(job)));
                        this.accept_evidence_storage(window,cx);
                        this.poll_storage(window,cx);
                    } else {
                        this.evidence.accept_commit(crate::evidence_scan::EvidenceCommitCompletion {
                            generation: job.generation,
                            delivery: crate::evidence_scan::EvidenceCommitDelivery::RejectedBeforeCommit,
                            result: Err(crate::evidence_scan::EvidenceFailure::new(EvidencePhase::Invalidated,"Точная ручная сессия или её связь перестала подтверждаться; снимок не передан на сохранение.")),
                        });
                    }
                }
                this.propagate_evidence_invalidation();
                cx.notify();
            });
        })
        .detach();
    }
    pub(crate) fn inspect_evidence(
        &mut self,
        generation: u64,
        index: usize,
        id: CandidateId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.rules.active.is_some() {
            return;
        }
        self.validate_evidence_target();
        if self.evidence.inspect(generation, index, id) {
            window.focus(&self.evidence_details_focus);
            cx.notify();
        }
    }
    pub(crate) fn evidence_step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.rules.active.is_some() {
            return;
        }
        self.validate_evidence_target();
        if let Some(index) = self.evidence.step(down)
            && let Some(session) = &self.evidence.active
        {
            session.scroll.scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
    pub(crate) fn inspect_focused_evidence(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.rules.active.is_some() {
            return;
        }
        self.validate_evidence_target();
        if self.evidence.inspect_focused() {
            window.focus(&self.evidence_details_focus);
            cx.notify();
        }
    }

    pub(crate) fn inspect_evidence_msi(
        &mut self,
        generation: u64,
        index: usize,
        component_code: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.rules.active.is_some() {
            return;
        }
        self.validate_evidence_target();
        if self.evidence.inspect_msi(generation, index, component_code) {
            window.focus(&self.evidence_msi_detail_focus);
            cx.notify();
        }
    }
    pub(crate) fn step_evidence_msi(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.rules.active.is_some() {
            return;
        }
        self.validate_evidence_target();
        if let Some(index) = self.evidence.step_msi(down)
            && let Some(session) = &self.evidence.active
        {
            session
                .msi_scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }
    pub(crate) fn inspect_focused_evidence_msi(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.rules.active.is_some() {
            return;
        }
        self.validate_evidence_target();
        if self.evidence.inspect_focused_msi() {
            window.focus(&self.evidence_msi_detail_focus);
            cx.notify();
        }
    }
    fn poll_storage(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.storage.polling || !self.storage.busy() {
            return;
        }
        self.storage.polling = true;
        let timer = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                timer.timer(Duration::from_millis(40)).await;
                let result = view.update_in(cx, |this, window, cx| {
                    let changed = this.storage.poll(&mut this.theme);
                    this.accept_loaded_layout(window, cx);
                    this.accept_loaded_shell(window, cx);
                    this.accept_inventory_commit(window, cx);
                    this.accept_review_result(window, cx);
                    this.accept_history_result(window, cx);
                    this.accept_evidence_storage(window, cx);
                    this.accept_packages_storage(window, cx);
                    this.accept_portable_storage(window, cx);
                    this.accept_quarantine_storage(window, cx);
                    let busy = this.storage.busy();
                    if !busy {
                        this.storage.polling = false;
                    }
                    if this.closing_since.is_some()
                        && !this.snapshot_export.writing()
                        && this.snapshot_export.receipt.is_none()
                        && !this.manual_capture.writing()
                        && this.manual_capture.receipt.is_none()
                        && !this.snapshots.abandoning()
                        && this.snapshots.abandon_receipt.is_none()
                        && !this.shell_unconfirmed()
                        && !this.storage.saving()
                        && !this.storage.layout_saving()
                        && this.inventory.phase != ScanPhase::Saving
                        && !this.quarantine.writing()
                        && !this.packages.writing()
                        && !this.portable.writing()
                        && !matches!(this.storage.theme, ThemeState::Error(_))
                        && !matches!(this.storage.layout, LayoutState::Error(_))
                        && this.inventory.error.is_none()
                    {
                        this.closing_since = None;
                        window.remove_window();
                        return false;
                    }
                    if changed {
                        cx.notify();
                    }
                    busy
                });
                if !matches!(result, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    #[cfg(test)]
    pub(crate) fn seed_fixture(
        &mut self,
        catalog: crate::inventory::Catalog,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.fixture_mode = true;
        self.inventory.seed_fixture(catalog);
        self.page = Page::Programs;
        self.queue_query(window, cx);
        window.focus(&self.programs_focus);
        cx.notify()
    }
    pub(crate) fn native_scan_available(&self) -> bool {
        #[cfg(test)]
        {
            !self.fixture_mode
        }
        #[cfg(not(test))]
        {
            true
        }
    }
    fn start_inventory(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active
            || self.evidence.active.is_some()
            || !self.native_scan_available()
        {
            return;
        }
        if self.inventory.busy() {
            return;
        }
        self.review
            .invalidate("Список программ обновляется. Прежняя проверка недействительна.");
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.program_menu = None;
        self.path_actions.cancel();
        self.inventory.start();
        self.icons.reset(self.inventory.generation());
        if !self.inventory.scanning() {
            return;
        }
        let timer = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                timer.timer(Duration::from_millis(30)).await;
                let update = view.update_in(cx, |this, window, cx| {
                    let (changed, commit) = this.inventory.poll_scan();
                    if let Some(commit) = commit {
                        this.storage.queue_inventory(commit);
                        this.accept_loaded_layout(window, cx);
                        this.accept_inventory_commit(window, cx);
                        this.accept_review_result(window, cx);
                        this.poll_storage(window, cx);
                    }
                    if changed {
                        cx.notify();
                    }
                    this.inventory.scanning()
                });
                if !matches!(update, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn accept_inventory_commit(&mut self, window: &Window, cx: &mut Context<Self>) {
        if let Some(result) = self.storage.inventory_result.take()
            && self.inventory.accept_commit(result)
        {
            self.queue_query(window, cx);
        }
    }

    pub(crate) fn sort_programs(
        &mut self,
        column: ProgramColumn,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active
            || matches!(self.storage.layout, LayoutState::Loading)
            || !self.inventory.columns.is_visible(column)
        {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.inventory.sort(column);
        self.queue_query(window, cx);
        self.save_layout(window, cx);
        cx.notify();
    }

    fn queue_query(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.inventory.query_running {
            return;
        }
        self.inventory.query_running = true;
        let executor = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                executor.timer(Duration::from_millis(180)).await;
                let Ok((revision, catalog, query)) =
                    view.update_in(cx, |this, _, _| this.inventory.query_job())
                else {
                    break;
                };
                let visible = executor
                    .spawn(async move { query.evaluate(&catalog) })
                    .await;
                let applied = view.update_in(cx, |this, window, cx| {
                    if this.inventory.apply_query(revision, visible) {
                        this.inventory.query_running = false;
                        this.validate_review_target();
                        this.validate_path_target();
                        if this
                            .program_menu
                            .as_ref()
                            .is_some_and(|m| this.inventory.current_row(m.id).is_none())
                        {
                            this.close_program_menu(window, cx);
                        }
                        if this.inventory.selection.inspector.is_none()
                            && this.details_focus.is_focused(window)
                        {
                            window.focus(&this.table_focus);
                        }
                        cx.notify();
                        true
                    } else {
                        false
                    }
                });
                if !matches!(applied, Ok(false)) {
                    break;
                }
            }
        })
        .detach();
    }

    pub(crate) fn program_row(
        &mut self,
        id: ApplicationId,
        event: ProgramRowEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active || self.evidence.active.is_some() {
            return;
        }
        self.inventory.row_event(id, event);
        self.validate_review_target();
        self.validate_path_target();
        if let ProgramRowEvent::ContextMenu { at } = event {
            self.open_program_menu(id, at, window, cx);
            return;
        }
        if matches!(
            event,
            ProgramRowEvent::Details
                | ProgramRowEvent::Click {
                    double_click: true,
                    ..
                }
        ) {
            window.focus(&self.details_focus);
        } else {
            window.focus(&self.table_focus);
        }
        cx.notify();
    }

    pub(crate) fn list_step(&mut self, down: bool, extend: bool, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        if let Some(index) = self.inventory.step(down, extend) {
            self.validate_path_target();
            self.inventory
                .scroll
                .scroll_to_item(index, ScrollStrategy::Top);
            cx.notify();
        }
    }

    pub(crate) fn open_focused(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        self.inventory.open_focused();
        self.validate_path_target();
        self.validate_review_target();
        if self.inventory.selection.inspector.is_some() {
            window.focus(&self.details_focus);
        }
        cx.notify();
    }

    pub(crate) fn close_details(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        if self.inventory.selection.inspector.take().is_some() {
            self.path_actions.cancel();
            self.inventory.layout.cancel(&mut self.inventory.columns);
            self.validate_review_target();
            window.focus(&self.table_focus);
            cx.notify();
        }
    }

    pub(crate) fn focus_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        self.inventory.selection.inspector = None;
        self.path_actions.cancel();
        self.validate_review_target();
        cx.notify();
        window.focus(&self.search.read(cx).focus_handle(cx));
    }

    fn start_review(&mut self, recheck: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.standard.busy()
            || self.loaded_scope.active
            || self.evidence.active.is_some()
            || self
                .review
                .active
                .as_ref()
                .is_some_and(|s| s.provider.busy())
        {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.path_actions.cancel();
        if self.review.loading() {
            return;
        }
        let Some(target) = self.inventory.review_target() else {
            self.review.invalidate("Выбранная запись больше не подтверждена текущим каталогом. Вернитесь к списку программ.");
            cx.notify();
            return;
        };
        if recheck && (self.review.invalidated() || !self.review.current(Some(&target))) {
            self.review
                .invalidate("Наблюдение устарело или изменилось. Обновите список программ.");
            cx.notify();
            return;
        }
        self.backup_copy.close();
        self.standard.close();
        let Some(request) = self.review.begin(target, recheck) else {
            cx.notify();
            return;
        };
        self.storage.queue_review(request);
        self.accept_review_result(window, cx);
        self.poll_storage(window, cx);
        window.focus(&self.review_back_focus);
        cx.notify();
    }

    fn validate_review_target(&mut self) {
        if self.review.active.is_some()
            && !self.review.current(self.inventory.review_target().as_ref())
        {
            self.review.invalidate(
                "Выбранное приложение или наблюдение изменилось. Прежняя проверка недействительна.",
            );
        }
        self.validate_evidence_target();
        if self.page == Page::Snapshots {
            self.snapshot_current();
        }
        self.validate_snapshot_export();
        if self.page == Page::Disk {
            self.disk_current();
        }
    }

    fn accept_review_result(&mut self, window: &Window, cx: &mut Context<Self>) {
        let Some(result) = self.storage.review_result.take() else {
            return;
        };
        self.validate_review_target();
        let sequence = result.sequence;
        if !self.review.accept(result) {
            return;
        }
        cx.notify();
        if !self
            .review
            .active
            .as_ref()
            .is_some_and(|session| matches!(session.content, ReviewContent::Ready(_)))
        {
            return;
        }
        let timer = cx.background_executor().clone();
        cx.spawn_in(window, async move |view, cx| {
            loop {
                timer.timer(Duration::from_millis(500)).await;
                let update = view.update_in(cx, |this, _, cx| {
                    let fresh = this.review.check_expiry(sequence);
                    if !fresh {
                        this.validate_evidence_target();
                        cx.notify();
                    }
                    fresh
                });
                if !matches!(update, Ok(true)) {
                    break;
                }
            }
        })
        .detach();
    }

    fn close_review(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.backup_copy.close();
        self.standard.close();
        self.rules.leave();
        self.evidence.leave();
        self.review.close();
        if self
            .inventory
            .review_target()
            .is_some_and(|target| self.review.eligible(&target))
        {
            window.focus(&self.review_open_focus);
        } else if self.inventory.inspected().is_some() {
            window.focus(&self.details_focus);
        } else {
            window.focus(&self.table_focus);
        }
        cx.notify();
    }

    fn accept_loaded_layout(&mut self, window: &Window, cx: &mut Context<Self>) {
        if let Some(p) = self.storage.loaded_layout.take() {
            let sort = self.inventory.layout.apply(&mut self.inventory.columns, p);
            if self.inventory.query.sort != sort {
                self.inventory.query.sort = sort;
                self.inventory.invalidate_query();
                self.queue_query(window, cx);
            }
            cx.notify();
        }
    }
    fn save_layout(&mut self, window: &Window, cx: &mut Context<Self>) {
        if matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        if self.inventory.layout.dragging() {
            self.inventory.layout.cancel(&mut self.inventory.columns);
        }
        self.storage.save_layout(
            self.inventory
                .layout
                .preferences(&self.inventory.columns, self.inventory.query.sort),
        );
        self.poll_storage(window, cx);
        cx.notify();
    }
    pub(crate) fn resize_column(
        &mut self,
        e: ProgramResizeEvent,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active || matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        if self
            .inventory
            .layout
            .column_event(&mut self.inventory.columns, e)
        {
            self.save_layout(window, cx)
        }
        cx.notify();
    }
    pub(crate) fn resize_inspector(
        &mut self,
        e: ProgramInspectorResizeEvent,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active || matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        if self
            .inventory
            .layout
            .inspector_event(&mut self.inventory.columns, e)
        {
            self.save_layout(window, cx)
        }
        cx.notify();
    }
    fn toggle_column(&mut self, c: ProgramColumn, window: &Window, cx: &mut Context<Self>) {
        if c == ProgramColumn::Name || matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        let v = !self.inventory.columns.is_visible(c);
        self.inventory.columns.set_visible(c, v);
        if !v && self.inventory.query.sort.column == c {
            self.inventory.query.sort = Default::default();
            self.inventory.invalidate_query();
            self.queue_query(window, cx);
        }
        self.save_layout(window, cx)
    }
    fn toggle_density(&mut self, window: &Window, cx: &mut Context<Self>) {
        if matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.inventory.layout.density = if self.inventory.layout.density == Density::Standard {
            Density::Compact
        } else {
            Density::Standard
        };
        if let Some(i) = self.inventory.focused_position() {
            self.inventory.scroll.scroll_to_item(i, ScrollStrategy::Top);
        }
        self.save_layout(window, cx)
    }
    fn reset_layout(&mut self, window: &Window, cx: &mut Context<Self>) {
        if matches!(self.storage.layout, LayoutState::Loading) {
            return;
        }
        let sort = self.inventory.layout.apply(
            &mut self.inventory.columns,
            rustyclear_storage::ProgramTablePreferences::default(),
        );
        if self.inventory.query.sort != sort {
            self.inventory.query.sort = sort;
            self.inventory.invalidate_query();
            self.queue_query(window, cx);
        }
        self.save_layout(window, cx)
    }
    pub(crate) fn program_icon(
        &mut self,
        index: usize,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> ProgramIcon {
        if self.loaded_scope.active
            || self.evidence.active.is_some()
            || !self.native_scan_available()
        {
            return ProgramIcon::Unavailable;
        }
        let Some(row) = self.inventory.row(index) else {
            return ProgramIcon::Unavailable;
        };
        if self.inventory.phase != ScanPhase::Ready {
            return self.icons.peek(row.application.id);
        }
        let icon = self.icons.request(row, self.inventory.generation());
        if self.icons.busy() && !self.icons.polling {
            self.icons.polling = true;
            let timer = cx.background_executor().clone();
            cx.spawn_in(window, async move |view, cx| {
                loop {
                    timer.timer(Duration::from_millis(40)).await;
                    let r = view.update_in(cx, |this, _, cx| {
                        let changed = this.icons.poll();
                        let busy = this.icons.busy();
                        if !busy {
                            this.icons.polling = false
                        }
                        if changed {
                            cx.notify()
                        }
                        busy
                    });
                    if !matches!(r, Ok(true)) {
                        break;
                    }
                }
            })
            .detach();
        }
        icon
    }
    pub(crate) fn escape_programs(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.loaded_scope.active {
            return;
        }
        if self.path_actions.busy() {
            self.path_actions.cancel();
            cx.notify();
            return;
        }
        if self.program_menu.is_some() {
            self.close_program_menu(window, cx)
        } else if self.inventory.layout.cancel(&mut self.inventory.columns) {
            cx.notify()
        } else if self.inventory.selection.inspector.is_some() {
            self.close_details(window, cx)
        } else {
            self.inventory.selection.clear();
            self.validate_review_target();
            cx.notify()
        }
    }
    pub(crate) fn open_focused_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.inventory.selection.focused {
            let v = window.viewport_size();
            self.open_program_menu(id, point(v.width / 2., v.height / 2.), window, cx)
        }
    }
    fn open_program_menu(
        &mut self,
        id: ApplicationId,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active
            || self.evidence.active.is_some()
            || self.inventory.current_row(id).is_none()
        {
            return;
        }
        self.inventory.layout.cancel(&mut self.inventory.columns);
        self.inventory.selection.focused = Some(id);
        self.validate_path_target();
        let path = self.native_scan_available()
            && self.inventory.path_target(id).is_some()
            && !self.path_actions.busy();
        let review = self
            .inventory
            .review_target_for(id)
            .is_some_and(|t| self.review.eligible(&t));
        self.program_menu = Some(ProgramMenu {
            id,
            at,
            enabled: [true, path, path, review],
        });
        window.focus(&self.menu_focus[0]);
        cx.notify()
    }
    pub(crate) fn close_program_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.program_menu.take().is_some() {
            window.focus(&self.table_focus);
            cx.notify()
        }
    }
    pub(crate) fn menu_step(&self, forward: bool, window: &mut Window) {
        let Some(m) = &self.program_menu else { return };
        let start = self
            .menu_focus
            .iter()
            .position(|f| f.is_focused(window))
            .unwrap_or(if forward { 3 } else { 0 });
        for n in 1..=4 {
            let i = if forward {
                (start + n) % 4
            } else {
                (start + 4 - n) % 4
            };
            if m.enabled[i] {
                window.focus(&self.menu_focus[i]);
                break;
            }
        }
    }
    pub(crate) fn menu_action(
        &mut self,
        a: ProgramMenuAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(m) = self.program_menu.take() else {
            return;
        };
        window.focus(&self.table_focus);
        if !m.enabled(a) || self.inventory.current_row(m.id).is_none() {
            cx.notify();
            return;
        }
        match a {
            ProgramMenuAction::Details => {
                self.program_row(m.id, ProgramRowEvent::Details, window, cx)
            }
            ProgramMenuAction::Review => {
                self.inventory.row_event(m.id, ProgramRowEvent::Details);
                self.start_review(false, window, cx)
            }
            ProgramMenuAction::CopyPath => {
                self.start_path_action(m.id, PathAction::Copy, window, cx)
            }
            ProgramMenuAction::OpenFolder => {
                self.start_path_action(m.id, PathAction::Open, window, cx)
            }
        }
        cx.notify();
    }
    pub(crate) fn copy_focused_path(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.inventory.selection.focused {
            self.start_path_action(id, PathAction::Copy, window, cx)
        }
    }
    fn validate_path_target(&mut self) {
        if self.path_actions.busy()
            && !self.inventory.selection.focused.is_some_and(|id| {
                self.inventory.path_target(id).is_some()
                    && self.path_actions.matches(id, self.inventory.generation())
            })
        {
            self.path_actions.cancel();
        }
    }
    fn start_path_action(
        &mut self,
        id: ApplicationId,
        action: PathAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.loaded_scope.active
            || self.evidence.active.is_some()
            || !self.native_scan_available()
            || !window.is_window_active()
            || !self.table_focus.is_focused(window)
            || self.inventory.selection.focused != Some(id)
            || self.path_actions.busy()
        {
            return;
        }
        let Some(row) = self.inventory.path_target(id) else {
            self.path_actions.message = Some("Нет актуальной известной папки.");
            cx.notify();
            return;
        };
        let application = row.application.clone();
        let g = self.inventory.generation();
        let Some((seq, cancel)) = self.path_actions.begin(id, g, action) else {
            return;
        };
        let task = cx
            .background_executor()
            .spawn(async move { perform(application, action, cancel) });
        cx.spawn_in(window, async move |view, cx| {
            let r = task.await;
            let _ = view.update_in(cx, |this, window, cx| {
                let current = this.page == Page::Programs
                    && this.inventory.generation() == g
                    && this.inventory.selection.focused == Some(id)
                    && this.inventory.path_target(id).is_some()
                    && (action == PathAction::Open
                        || (window.is_window_active() && this.table_focus.is_focused(window)));
                if let Some(text) = this.path_actions.finish(seq, current, r) {
                    cx.write_to_clipboard(ClipboardItem::new_string(text))
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
    fn refresh_host(&mut self, cx: &mut Context<Self>) {
        if self.probing {
            return;
        }
        self.probing = true;
        self.probe_error = None;
        let worker = cx.background_executor().spawn(async { probe_host() });
        cx.spawn(async move |view, cx| {
            let result = worker.await;
            let _ = view.update(cx, |this, cx| {
                this.probing = false;
                match result {
                    Ok(host) => this.found_host = Some(host),
                    Err(error) => this.probe_error = Some(error.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

impl Render for Desktop {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let overlay = window.viewport_size().width
            < gpui::px(rustyclear_ui::theme::geometry::INSPECTOR_OVERLAY_THRESHOLD);
        if overlay != self.inspector_overlay {
            self.inspector_overlay = overlay;
            self.inventory.layout.cancel(&mut self.inventory.columns);
        }
        let palette = Palette::for_appearance(self.theme, window.appearance());
        if self.search_palette != palette {
            self.search_palette = palette;
            self.search
                .update(cx, |search, cx| search.set_palette(palette, cx));
            self.packages_search
                .update(cx, |search, cx| search.set_palette(palette, cx));
            self.startup_search
                .update(cx, |search, cx| search.set_palette(palette, cx));
            self.services_search
                .update(cx, |search, cx| search.set_palette(palette, cx));
        }
        self.validate_snapshot_export();
        self.validate_manual_capture();
        self.validate_backup_copy_target();
        views::render(self, window, cx)
    }
}
