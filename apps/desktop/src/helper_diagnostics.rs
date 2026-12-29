//! Explicit read-only installed-helper diagnostics, local session state only.
//! No process launch, IPC session, elevation or mutation capability is exposed
//! by this module. A cancelled old worker must drain before any new check.
use rustyclear_windows::helper::{HelperError, ProtectedHelperReadiness};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub(crate) enum HelperDiagnosticContent {
    Idle,
    Loading,
    Cancelled,
    Ready(ProtectedHelperReadiness),
    Error(HelperError),
}
struct Pending {
    generation: u64,
    cancelled: Arc<AtomicBool>,
}
pub(crate) struct HelperDiagnostics {
    pub content: HelperDiagnosticContent,
    generation: u64,
    pending: Option<Pending>,
}
impl Default for HelperDiagnostics {
    fn default() -> Self {
        Self {
            content: HelperDiagnosticContent::Idle,
            generation: 0,
            pending: None,
        }
    }
}
impl HelperDiagnostics {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }
    pub fn loading(&self) -> bool {
        matches!(self.content, HelperDiagnosticContent::Loading)
    }
    pub fn begin(&mut self, rendered_generation: u64) -> Option<(u64, Arc<AtomicBool>)> {
        if self.busy() || self.generation != rendered_generation {
            return None;
        }
        self.generation = self.generation.wrapping_add(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        self.pending = Some(Pending {
            generation: self.generation,
            cancelled: cancelled.clone(),
        });
        self.content = HelperDiagnosticContent::Loading;
        Some((self.generation, cancelled))
    }
    fn invalidate(&mut self, content: HelperDiagnosticContent) {
        if let Some(pending) = &self.pending {
            pending.cancelled.store(true, Ordering::Release);
        }
        self.generation = self.generation.wrapping_add(1);
        self.content = content;
    }
    pub fn cancel(&mut self, rendered_generation: u64) -> bool {
        if self.generation != rendered_generation || !self.loading() {
            return false;
        }
        self.invalidate(HelperDiagnosticContent::Cancelled);
        true
    }
    pub fn leave(&mut self) {
        self.invalidate(HelperDiagnosticContent::Idle);
    }
    pub fn finish(
        &mut self,
        generation: u64,
        result: Result<ProtectedHelperReadiness, HelperError>,
    ) -> bool {
        if self
            .pending
            .as_ref()
            .is_none_or(|pending| pending.generation != generation)
        {
            return false;
        }
        let Some(pending) = self.pending.take() else {
            return false;
        };
        if self.generation != generation || pending.cancelled.load(Ordering::Acquire) {
            // Old worker drained, but its result cannot repopulate the route.
            return true;
        }
        self.content = match result {
            Ok(report) => HelperDiagnosticContent::Ready(report),
            Err(HelperError::Cancelled) => HelperDiagnosticContent::Cancelled,
            Err(error) => HelperDiagnosticContent::Error(error),
        };
        true
    }
}
impl Drop for HelperDiagnostics {
    fn drop(&mut self) {
        self.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abandoned_check_cannot_restore_old_helper_readiness() {
        let mut state = HelperDiagnostics::default();
        let (generation, cancelled) = state.begin(0).unwrap();
        assert!(!state.cancel(0));
        assert!(state.cancel(generation));
        assert!(cancelled.load(Ordering::Acquire));
        state.leave();
        assert!(state.begin(state.generation()).is_none());
        assert!(state.finish(generation, Ok(ProtectedHelperReadiness {
            installation: rustyclear_windows::helper::ProtectedInstallationStatus::PhysicalChecksPassed,
            release: rustyclear_windows::helper::ProtectedReleaseStatus::OfflineReleaseVerified,
            launch: rustyclear_windows::helper::ProtectedLaunchStatus::LaunchQualificationUnavailable,
        })));
        assert!(matches!(state.content, HelperDiagnosticContent::Idle));
        let (new, _) = state.begin(state.generation()).unwrap();
        assert!(!state.finish(generation, Err(HelperError::Unsupported)));
        assert!(state.loading());
        assert!(state.finish(new, Err(HelperError::Unsupported)));
        assert!(matches!(
            state.content,
            HelperDiagnosticContent::Error(HelperError::Unsupported)
        ));
    }
}
