//! Supplemental metadata only corroborates existing registrations.
use super::InventoryProgress;
use rustyclear_domain::Architecture;
use rustyclear_storage::{
    ArchitectureOrigin, EmbeddedSignatureState, ExecutableOrigin, InventoryRecord,
    ObservedExecutable,
};
use rustyclear_windows::metadata::{
    AssociatedExecutable, AssociationSource, EmbeddedSignature, SupplementalCoverage,
    gather_supplemental, inspect_associated_executable,
};
use std::{
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
const ENRICHMENT_BUDGET: Duration = Duration::from_secs(8);
pub(super) fn enrich(
    records: &mut [InventoryRecord],
    cancel: &AtomicBool,
    emit: &mut impl FnMut(InventoryProgress) -> ControlFlow<()>,
) -> (Vec<SupplementalCoverage>, u32, bool) {
    if records.is_empty() {
        return (vec![], 0, false);
    }
    if cancel.load(Ordering::Acquire) || emit(InventoryProgress::SupplementalStarted).is_break() {
        return (vec![], records.len() as u32, true);
    }
    let index = gather_supplemental(cancel);
    let started = Instant::now();
    let mut unchecked = 0u32;
    let total = records.len() as u32;
    for (index_row, record) in records.iter_mut().enumerate() {
        if cancel.load(Ordering::Acquire) {
            return (
                index.coverage,
                unchecked.saturating_add(total - index_row as u32),
                true,
            );
        }
        if started.elapsed() >= ENRICHMENT_BUDGET {
            unchecked = unchecked.saturating_add(total - index_row as u32);
            break;
        }
        if record.application.install_location.is_none() {
            unchecked = unchecked.saturating_add(1);
        } else {
            match inspect_associated_executable(&record.application, &index) {
                Ok(Some(observed)) => apply_associated(record, observed),
                Ok(None) | Err(_) => unchecked = unchecked.saturating_add(1),
            }
        }
        if ((index_row + 1).is_multiple_of(64) || index_row + 1 == total as usize)
            && emit(InventoryProgress::MetadataProgress {
                processed: (index_row + 1) as u32,
                total,
            })
            .is_break()
        {
            return (
                index.coverage,
                unchecked.saturating_add(total - index_row as u32 - 1),
                true,
            );
        }
    }
    (index.coverage, unchecked, cancel.load(Ordering::Acquire))
}
fn apply_associated(record: &mut InventoryRecord, observed: AssociatedExecutable) {
    if observed.architecture != Architecture::Unknown {
        if record.details.architecture_conflict
            || (record.application.architecture != Architecture::Unknown
                && record.application.architecture != observed.architecture)
        {
            record.details.architecture_conflict = true;
            record.application.architecture = Architecture::Unknown;
            record.details.architecture_origin = None;
        } else if record.application.architecture == Architecture::Unknown {
            record.application.architecture = observed.architecture;
            record.details.architecture_origin = Some(ArchitectureOrigin::VerifiedExecutablePe);
        }
    }
    record.application.signature = observed.signature;
    record.application.executable = Some(observed.path.clone());
    let source = match observed.provenance {
        AssociationSource::AppPathsMachine => ExecutableOrigin::AppPathsMachine,
        AssociationSource::AppPathsCurrentUser => ExecutableOrigin::AppPathsCurrentUser,
        AssociationSource::StartMenuCurrentUser => ExecutableOrigin::StartMenuCurrentUser,
        AssociationSource::StartMenuCommon => ExecutableOrigin::StartMenuCommon,
        AssociationSource::DesktopCurrentUser => ExecutableOrigin::DesktopCurrentUser,
        AssociationSource::DesktopCommon => ExecutableOrigin::DesktopCommon,
    };
    let embedded_signature = match observed.embedded_signature {
        EmbeddedSignature::Present => EmbeddedSignatureState::Present,
        EmbeddedSignature::Absent => EmbeddedSignatureState::Absent,
        EmbeddedSignature::Unknown => EmbeddedSignatureState::Unknown,
    };
    record.details.executable = Some(ObservedExecutable {
        path: observed.path,
        identity: observed.identity,
        architecture: observed.architecture,
        signature: observed.signature,
        embedded_signature,
        version: observed.version.as_deref().and_then(safe_version),
        source,
        shortcuts: observed.shortcuts,
        shortcut_hints_limited: observed.shortcut_hints_limited,
    });
}
fn safe_version(text: &str) -> Option<String> {
    let mut value = String::new();
    for ch in text.chars().filter(|ch| !ch.is_control()) {
        if value.len() + ch.len_utf8() > 16384 {
            break;
        }
        value.push(ch);
    }
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}
