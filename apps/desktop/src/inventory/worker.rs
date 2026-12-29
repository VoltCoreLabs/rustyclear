//! One native read-only scan thread, bounded messages, cooperative cancellation.
use std::{
    ops::ControlFlow,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread,
    time::Duration,
};

use super::{Catalog, query::IndexedApplication};
use rustyclear_engine::inventory::{InventoryProgress, InventoryScan, scan_installed};

pub(super) struct FinishedScan {
    pub generation: u64,
    pub result: InventoryScan,
    pub fallback: Catalog,
    pub cancelled: bool,
}

pub(super) enum ScanMessage {
    Progress(InventoryProgress),
    Finished(Box<FinishedScan>),
}

pub(super) struct ScanTask {
    cancel: Arc<AtomicBool>,
    receiver: Receiver<ScanMessage>,
}

impl ScanTask {
    pub fn start(generation: u64) -> Result<Self, &'static str> {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let (sender, receiver) = mpsc::sync_channel(2);
        thread::Builder::new()
            .name("rustyclear-inventory".into())
            .spawn(move || {
                let result = scan_installed(&worker_cancel, |progress| {
                    send_progress(&sender, &worker_cancel, ScanMessage::Progress(progress))
                });
                let cancelled = worker_cancel.load(Ordering::Acquire);
                let fallback = if !cancelled && result.can_commit() {
                    Arc::new(
                        result
                            .records
                            .iter()
                            .map(|record| IndexedApplication::new(record.ram_item()))
                            .collect(),
                    )
                } else {
                    Arc::new(Vec::new())
                };
                // The final message remains bounded. Dropping the UI receiver also
                // stops a producer waiting on backpressure; no detach leaks data.
                let _ = sender.send(ScanMessage::Finished(Box::new(FinishedScan {
                    generation,
                    result,
                    fallback,
                    cancelled: cancelled || worker_cancel.load(Ordering::Acquire),
                })));
            })
            .map_err(|_| "Не удалось запустить поток обнаружения программ.")?;
        Ok(Self { cancel, receiver })
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }
    pub fn next(&self) -> Result<ScanMessage, TryRecvError> {
        self.receiver.try_recv()
    }
}

impl Drop for ScanTask {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn send_progress(
    sender: &SyncSender<ScanMessage>,
    cancel: &AtomicBool,
    mut message: ScanMessage,
) -> ControlFlow<()> {
    loop {
        if cancel.load(Ordering::Acquire) {
            return ControlFlow::Break(());
        }
        match sender.try_send(message) {
            Ok(()) => return ControlFlow::Continue(()),
            Err(TrySendError::Full(queued)) => {
                message = queued;
                thread::sleep(Duration::from_millis(10));
            }
            Err(TrySendError::Disconnected(_)) => return ControlFlow::Break(()),
        }
    }
}
