use rustyclear_domain::{Application, ApplicationId};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathAction {
    Copy,
    Open,
}
pub(crate) enum PathResult {
    Copy(String),
    Opened,
}
struct Pending {
    id: ApplicationId,
    generation: u64,
    sequence: u64,
    action: PathAction,
    cancel: Arc<AtomicBool>,
}
#[derive(Default)]
pub(crate) struct PathActions {
    sequence: u64,
    pending: Option<Pending>,
    pub message: Option<&'static str>,
}
impl PathActions {
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn begin(
        &mut self,
        id: ApplicationId,
        generation: u64,
        action: PathAction,
    ) -> Option<(u64, Arc<AtomicBool>)> {
        if self.busy() {
            return None;
        }
        self.sequence = self.sequence.wrapping_add(1);
        let cancel = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            id,
            generation,
            sequence: self.sequence,
            action,
            cancel: cancel.clone(),
        });
        self.message = Some("Проверяем выбранную папку…");
        Some((self.sequence, cancel))
    }
    pub fn matches(&self, id: ApplicationId, g: u64) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|r| r.id == id && r.generation == g && !r.cancel.load(Ordering::Acquire))
    }
    pub fn cancel(&mut self) {
        if let Some(r) = &self.pending {
            r.cancel.store(true, Ordering::Release);
            self.message = Some("Запрос остановлен; уже начатое открытие не отзывается.");
        }
    }
    pub fn finish(
        &mut self,
        sequence: u64,
        current: bool,
        result: Result<PathResult, &'static str>,
    ) -> Option<String> {
        if self.pending.as_ref().is_none_or(|r| r.sequence != sequence) {
            return None;
        }
        let r = self.pending.take()?;
        if !current || r.cancel.load(Ordering::Acquire) {
            self.message = Some(
                if matches!(
                    (&r.action, &result),
                    (PathAction::Open, Ok(PathResult::Opened))
                ) {
                    "Запрос уже передан проводнику; его нельзя отозвать."
                } else {
                    "Запрос отменён или выбор изменился; результат не применяется."
                },
            );
            return None;
        }
        match (r.action, result) {
            (PathAction::Copy, Ok(PathResult::Copy(text))) => {
                self.message = Some("Текст пути передан буферу обмена.");
                Some(text)
            }
            (PathAction::Open, Ok(PathResult::Opened)) => {
                self.message = Some("Запрос открытия проверенной папки передан проводнику.");
                None
            }
            (_, Err(e)) => {
                self.message = Some(e);
                None
            }
            _ => {
                self.message = Some("Несоответствующий результат.");
                None
            }
        }
    }
}
impl Drop for PathActions {
    fn drop(&mut self) {
        self.cancel();
    }
}
pub(crate) fn perform(
    application: Application,
    action: PathAction,
    cancel: Arc<AtomicBool>,
) -> Result<PathResult, &'static str> {
    if cancel.load(Ordering::Acquire) {
        return Err("Запрос отменён.");
    }
    let location = rustyclear_windows::metadata::verify_install_location(&application)
        .map_err(|_| "Не удалось безопасно проверить выбранную папку.")?;
    if cancel.load(Ordering::Acquire) {
        return Err("Запрос отменён.");
    }
    match action {
        PathAction::Copy => String::from_utf16(location.display_text().as_wide())
            .map(PathResult::Copy)
            .map_err(|_| "Путь содержит неподдерживаемый текст."),
        PathAction::Open => rustyclear_windows::metadata::open_verified_install_folder(
            &application,
            &location,
            &cancel,
        )
        .map(|()| PathResult::Opened)
        .map_err(|_| "Не удалось безопасно открыть выбранную папку."),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_path_result_does_not_authorize_copy() {
        let mut s = PathActions::default();
        let id = ApplicationId::new();
        let (seq, c) = s.begin(id, 7, PathAction::Copy).unwrap();
        s.cancel();
        assert!(c.load(Ordering::Acquire));
        assert!(s.begin(id, 8, PathAction::Copy).is_none());
        assert!(
            s.finish(seq, true, Ok(PathResult::Copy("synthetic".into())))
                .is_none()
        );
        let (seq, _) = s.begin(id, 8, PathAction::Open).unwrap();
        s.cancel();
        assert!(s.finish(seq, false, Ok(PathResult::Opened)).is_none());
        assert!(s.message.unwrap().contains("уже передан проводнику"));
    }
}
