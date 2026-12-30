//! Strict current selected own file review. The only foreground command
//! requests metadata proof: no copy permit or durable attempt is exposed.
use super::{Desktop, Page};
use crate::{
    backup_copy::{BackupCompletion, BackupSelection},
    evidence_scan::EvidencePhase,
    storage_worker::EvidenceStorageJob,
};
use gpui::{Context, Window};
use rustyclear_domain::{
    ApplicationScope, EvidenceFileOrigin, EvidenceFileScope, EvidenceMsiRegistryScope,
    EvidenceMsiScope, EvidenceMsiServiceScope, EvidenceObjectKind, EvidenceScanMode,
    EvidenceSourceKind, IdentityKey, InstallationSource, MAX_QUARANTINE_COPY_BYTES, ObjectLocation,
    Protection, RegistryHive, RegistryView, quarantine_copy_path_safe,
};
use rustyclear_storage::{QuarantineCopyRequest, evidence_same_declared_path};

impl Desktop {
    pub(crate) fn backup_copy_selection(&self) -> Option<(BackupSelection, String)> {
        if self.page != Page::Programs
            || self.manual_capture.active()
            || self.rules.active.is_some()
            || self.rules.busy()
            || self.standard.busy()
            || self.evidence.busy()
        {
            return None;
        }
        let session = self.evidence.active.as_ref()?;
        if session.phase != EvidencePhase::Ready
            || session.manual_purpose.is_some()
            || session.show_msi
            || session.show_coverage
            || self.evidence_binding().as_ref() != Some(&session.binding)
            || session.scope.mode != EvidenceScanMode::Quick
            || session.scope.file_scope != EvidenceFileScope::InstallTreeOnly
            || session.scope.msi_scope != EvidenceMsiScope::NotRequested
            || session.scope.msi_registry_scope != EvidenceMsiRegistryScope::NotRequested
            || session.scope.msi_service_scope != EvidenceMsiServiceScope::NotRequested
            || session.scope.competing_conflict
            || session.scope.competing_overflow
            || session.scope.declared_unrenderable
        {
            return None;
        }
        let binding = &session.binding;
        let (
            ApplicationScope::User(owner),
            IdentityKey::Arp {
                hive: RegistryHive::User(hive),
                view: RegistryView::Shared,
                ..
            },
        ) = (&binding.target.scope, &binding.target.identity)
        else {
            return None;
        };
        let observed = self.inventory.current_row(binding.target.application_id)?;
        if hive != owner
            || observed.application.identity != binding.target.identity
            || observed.application.installation_source != InstallationSource::Arp
            || observed.application.protection == Protection::Protected
        {
            return None;
        }
        let result = session.result.as_ref()?;
        if result.application_id != binding.target.application_id
            || result.mode != EvidenceScanMode::Quick
            || result.file_scope != EvidenceFileScope::InstallTreeOnly
            || result.msi_scope != EvidenceMsiScope::NotRequested
            || result.msi_registry_scope != EvidenceMsiRegistryScope::NotRequested
            || result.msi_service_scope != EvidenceMsiServiceScope::NotRequested
        {
            return None;
        }
        let file = session.inspected_row()?;
        if file.kind != EvidenceObjectKind::File
            || file.source != EvidenceSourceKind::InstallTree
            || file.file_origin != Some(EvidenceFileOrigin::StandardInstallRoot)
            || file.link_count != Some(1)
            || file.candidate.protection == Protection::Protected
        {
            return None;
        }
        let object = &file.candidate.object;
        let ObjectLocation::File {
            path,
            identity: Some(identity),
            owner_sid: Some(file_owner),
        } = &object.location
        else {
            return None;
        };
        let bytes = object.snapshot.logical_bytes?;
        if file_owner != owner
            || bytes > MAX_QUARANTINE_COPY_BYTES
            || object.snapshot.allocated_bytes.is_none()
            || object.snapshot.content_sha256.is_some()
            || !quarantine_copy_path_safe(path)
        {
            return None;
        }
        // The root must be an actual ordinary observed directory, never a
        // path guessed from the selected file. Store independently rederives it.
        let declared = session.scope.declared_path.as_ref()?;
        let mut roots = result.rows.iter().filter_map(|row| {
            if row.kind != EvidenceObjectKind::Directory
                || row.source != EvidenceSourceKind::InstallTree
                || row.file_origin != Some(EvidenceFileOrigin::StandardInstallRoot)
            {
                return None;
            }
            let ObjectLocation::File {
                path,
                identity: Some(identity),
                owner_sid: Some(root_owner),
            } = &row.candidate.object.location
            else {
                return None;
            };
            (root_owner == owner
                && evidence_same_declared_path(path, declared)
                && quarantine_copy_path_safe(path))
            .then_some((&row.candidate.object, path, identity))
        });
        let (root, root_path, root_identity) = roots.next()?;
        if roots.next().is_some()
            || root.id == object.id
            || root_identity == identity
            || root_identity.volume_serial != identity.volume_serial
            || root.snapshot.content_sha256.is_some()
            || path.as_wide().len() <= root_path.as_wide().len() + 1
            || path.as_wide().get(..root_path.as_wide().len()) != Some(root_path.as_wide())
            || path.as_wide().get(root_path.as_wide().len()) != Some(&92)
        {
            return None;
        }
        let source = String::from_utf16(path.as_wide()).ok()?;
        Some((
            BackupSelection {
                evidence_generation: self.evidence.generation(),
                review_sequence: binding.review_sequence,
                application_id: binding.target.application_id,
                version: binding.version,
                graph_id: result.id,
                candidate_id: file.candidate.id,
                object_id: object.id,
                bytes,
            },
            source,
        ))
    }
    pub(super) fn validate_backup_copy_target(&mut self) {
        if self.backup_copy.visible()
            && self
                .backup_copy_selection()
                .is_none_or(|(selection, label)| {
                    self.backup_copy.selection != Some(selection)
                        || self.backup_copy.label.as_deref() != Some(label.as_str())
                })
        {
            self.backup_copy.close();
        }
    }
    pub(super) fn open_backup_copy(
        &mut self,
        selection: BackupSelection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active() || !self.review.check_expiry(selection.review_sequence) {
            return;
        }
        let Some((actual, label)) = self.backup_copy_selection() else {
            return;
        };
        if actual == selection && self.backup_copy.open(selection, label) {
            window.focus(&self.backup_copy_back_focus);
            cx.notify();
        }
    }
    pub(super) fn start_backup_copy(
        &mut self,
        generation: u64,
        selection: BackupSelection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !window.is_window_active() || !self.review.check_expiry(selection.review_sequence) {
            self.validate_backup_copy_target();
            cx.notify();
            return;
        }
        let Some((actual, label)) = self.backup_copy_selection() else {
            self.validate_backup_copy_target();
            cx.notify();
            return;
        };
        if actual != selection || self.backup_copy.label.as_deref() != Some(label.as_str()) {
            return;
        }
        let Some(session) = self.evidence.active.as_ref() else {
            return;
        };
        // Recreate exact current competitor scope from same observed
        // catalogue before sending the sealed request. No new source scan.
        let Some((request, hint)) = self.evidence_inputs(
            &session.binding,
            EvidenceScanMode::Quick,
            EvidenceFileScope::InstallTreeOnly,
            EvidenceMsiScope::NotRequested,
            EvidenceMsiRegistryScope::NotRequested,
            EvidenceMsiServiceScope::NotRequested,
        ) else {
            self.backup_copy.close();
            cx.notify();
            return;
        };
        if hint != session.scope || request.declared_install_location.is_none() {
            self.backup_copy.close();
            cx.notify();
            return;
        }
        let request = QuarantineCopyRequest {
            review: request.review,
            version: request.version,
            graph_id: selection.graph_id,
            object_id: selection.object_id,
            expected_source: label,
            expected_bytes: selection.bytes,
            competing_roots: request.competing_roots,
        };
        let Some(job) = self.backup_copy.begin(generation, selection, request) else {
            return;
        };
        window.focus(&self.backup_copy_back_focus);
        self.storage
            .queue_evidence(EvidenceStorageJob::BackupCopy(Box::new(job)));
        self.accept_evidence_storage(window, cx);
        self.poll_storage(window, cx);
        cx.notify();
    }
    pub(super) fn close_backup_copy(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if generation != self.backup_copy.generation() || !self.backup_copy.visible() {
            return;
        }
        self.backup_copy.close();
        window.focus(&self.evidence_details_focus);
        cx.notify();
    }
    pub(super) fn cancel_backup_copy(
        &mut self,
        generation: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.backup_copy.cancel(generation) {
            window.focus(&self.backup_copy_back_focus);
            cx.notify();
        }
    }
    pub(super) fn accept_backup_copy(&mut self, completion: BackupCompletion) {
        let current = self.backup_copy_selection().map(|(selection, _)| selection);
        self.validate_backup_copy_target();
        if self.backup_copy.accept(completion, current) && self.backup_copy.binding_lost() {
            self.backup_copy.close();
            self.evidence.invalidate();
            self.review.invalidate("Владелец, регистрация или выбранное наблюдение больше не подтверждены. Обновите список программ.");
        }
    }
}
