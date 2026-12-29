use gpui::{Pixels, Point};
use rustyclear_domain::ApplicationId;
use rustyclear_ui::components::programs::ProgramMenuAction;
pub(crate) const MENU_ACTIONS: [ProgramMenuAction; 4] = [
    ProgramMenuAction::Details,
    ProgramMenuAction::CopyPath,
    ProgramMenuAction::OpenFolder,
    ProgramMenuAction::Review,
];
pub(crate) struct ProgramMenu {
    pub id: ApplicationId,
    pub at: Point<Pixels>,
    pub enabled: [bool; 4],
}
impl ProgramMenu {
    pub fn enabled(&self, a: ProgramMenuAction) -> bool {
        MENU_ACTIONS
            .iter()
            .position(|v| *v == a)
            .is_some_and(|i| self.enabled[i])
    }
}
