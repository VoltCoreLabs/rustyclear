//! MSI key path only, never every file belonging to a component. An installer
//! registry/source/outside/unobserved path is typed status, never followed.
use super::{
    api::{self, Budget, Context, Failure, KeyPath},
    registry_context::{self, Proof as RegistryProof},
    service::{self, Proof as ServiceProof},
};
use crate::evidence::{
    app_paths,
    files::HeldTree,
    limits::{ObservedFile, ObservedFiles, Scan, exact_dos_key},
    relative::{self, Stamp},
};
use crate::storage_guard::native::{HeldPath, qualified_prefixes};
use rustyclear_domain::{
    EvidenceMsiFileLink, EvidenceMsiKeyPathStatus as Status, EvidenceMsiRegistryObservation,
    EvidenceMsiRegistryOutcome as RegistryOutcome, EvidenceMsiServiceObservation,
    EvidenceMsiServiceOutcome as ServiceOutcome, EvidenceNativeEvent, TimestampMs, UserSid,
    WindowsText,
};
use std::{ffi::OsString, ops::ControlFlow, os::windows::ffi::OsStringExt, path::PathBuf};
use uuid::Uuid;

fn numeric_registry(units: &[u16]) -> bool {
    units.len() >= 4
        && units[2..4] == [58, 92]
        && matches!(units[0], 48 | 50)
        && matches!(units[1], 48..=51)
}
fn observed<'a>(path: &WindowsText, index: &'a ObservedFiles) -> Result<&'a ObservedFile, Status> {
    let raw = path.as_wide();
    if numeric_registry(raw) {
        return Err(Status::RegistryReference);
    }
    if raw
        .iter()
        .any(|unit| *unit < 32 || matches!(*unit, 34 | 37 | 126))
    {
        return Err(Status::OutsideOrUnobserved);
    }
    let local = PathBuf::from(OsString::from_wide(raw));
    if qualified_prefixes(&local).is_err() {
        return Err(Status::OutsideOrUnobserved);
    }
    index
        .get(exact_dos_key(path))
        .and_then(Option::as_ref)
        .ok_or(Status::OutsideOrUnobserved)
}
struct Physical {
    chain: Vec<HeldPath>,
    stamp: Stamp,
    link: EvidenceMsiFileLink,
}
pub(super) struct PathProof {
    pub status: Status,
    physical: Option<Physical>,
    registry: Option<RegistryProof>,
    service: Option<ServiceProof>,
    file_checked: bool,
}
impl PathProof {
    fn status(status: Status) -> Self {
        Self {
            status,
            physical: None,
            registry: None,
            service: None,
            file_checked: status != Status::NotChecked,
        }
    }
    pub(super) fn parts(
        self,
        component_code: Uuid,
        observed_at: TimestampMs,
    ) -> (
        Option<EvidenceMsiFileLink>,
        Option<EvidenceMsiRegistryObservation>,
        Option<EvidenceMsiServiceObservation>,
    ) {
        (
            self.physical.map(|proof| proof.link),
            self.registry.map(|proof| EvidenceMsiRegistryObservation {
                component_code,
                observed_at,
                outcome: proof.outcome,
                key: proof.key(),
            }),
            self.service
                .map(|proof| proof.observation(component_code, observed_at)),
        )
    }
}
pub(super) struct PathRequest<'a, 'owner> {
    pub context: &'a Context<'owner>,
    pub product: Uuid,
    pub component: Uuid,
    pub held: Option<&'a HeldTree>,
    pub index: &'a ObservedFiles,
    pub deadline: std::time::Instant,
    /// Actual current owner only when explicit D2 registry scope is on.
    pub registry_owner: Option<&'owner UserSid>,
    pub service_requested: bool,
    pub service_file_scope: bool,
}
impl PathRequest<'_, '_> {
    fn read<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &self,
        budget: &mut Budget,
        scan: &mut Scan<'_, F>,
    ) -> Result<KeyPath, Failure> {
        api::key_path(
            self.context,
            self.product,
            self.component,
            budget,
            &mut || std::time::Instant::now() < self.deadline && scan.binding_checkpoint(),
        )
    }
    /// One actual selected LOCAL locator query shared between requested D1
    /// prior-file proof and separately consented D2 containing-key context.
    /// With D2 off and no prior file candidates there is still no path query.
    pub(super) fn initial<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &self,
        budget: &mut Budget,
        registry_budget: &mut registry_context::Budget,
        service_budget: &mut service::Budget,
        scan: &mut Scan<'_, F>,
    ) -> Result<PathProof, Failure> {
        let held = self
            .held
            .filter(|_| self.index.values().any(Option::is_some));
        if held.is_none() && self.registry_owner.is_none() {
            let mut proof = PathProof::status(Status::NotChecked);
            if self.service_requested {
                proof.service = Some(ServiceProof::status(ServiceOutcome::NoObservedRoot));
            }
            return Ok(proof);
        }
        let read = self.read(budget, scan);
        if matches!(&read, Err(Failure::Stopped)) {
            return Err(Failure::Stopped);
        }
        if matches!(&read, Err(Failure::Limit)) && budget.remaining() == 0 {
            return Err(Failure::Limit);
        }
        let registry = self.registry_owner.map(|owner| match &read {
            Ok(KeyPath::Local(raw)) => {
                RegistryProof::initial(raw, self.context.tag, owner, registry_budget, &mut || {
                    std::time::Instant::now() < self.deadline && scan.binding_checkpoint()
                })
            }
            Ok(KeyPath::NotLocal) => RegistryProof::status(RegistryOutcome::NoLocalRegistryLocator),
            Err(_) => RegistryProof::status(RegistryOutcome::LocatorUnavailable),
        });
        let mut proof = if let Some(held) = held {
            match &read {
                Ok(KeyPath::Local(raw)) => self.file_initial(raw, held, scan),
                Ok(KeyPath::NotLocal) => PathProof::status(Status::NotLocal),
                Err(_) => PathProof::status(Status::Unavailable),
            }
        } else {
            let mut proof = PathProof::status(Status::NotChecked);
            // D2 explicitly obtained a selected numeric key locator even
            // without a file index. Report that actual registry reference,
            // but never manufacture a requested D1 file check.
            if matches!(&read,Ok(KeyPath::Local(raw)) if numeric_registry(raw.as_wide())) {
                proof.status = Status::RegistryReference;
            }
            proof
        };
        proof.registry = registry;
        if self.service_requested {
            // No rootless service query (including when D2a independently
            // obtained a numeric locator). Only the already requested D1
            // path reply is shared with this optional SCM source.
            proof.service = Some(match held.filter(|_| self.service_file_scope) {
                Some(held) => match &read {
                    Ok(KeyPath::Local(raw)) => ServiceProof::initial(
                        raw,
                        self.context.tag,
                        held,
                        self.index,
                        self.deadline,
                        service_budget,
                        scan,
                    ),
                    Ok(KeyPath::NotLocal) => {
                        ServiceProof::status(ServiceOutcome::NoExactTerminalLocator)
                    }
                    Err(_) => ServiceProof::status(ServiceOutcome::LocatorUnavailable),
                },
                None => ServiceProof::status(ServiceOutcome::NoObservedRoot),
            });
        }
        Ok(proof)
    }
    // Existing D1 exact prior-file proof; no new candidate or arbitrary path.
    fn file_initial<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &self,
        raw: &WindowsText,
        held: &HeldTree,
        scan: &mut Scan<'_, F>,
    ) -> PathProof {
        let file = match observed(raw, self.index) {
            Ok(file) => file,
            Err(status) => return PathProof::status(status),
        };
        let path = PathBuf::from(OsString::from_wide(file.path.as_wide()));
        let Some(root) = held.root.last() else {
            return PathProof::status(Status::PhysicalMismatch);
        };
        let Some(chain) = relative::exact_reference_chain(
            root,
            &path,
            file.identity,
            |path, part| !held.tree.competing(path) && !held.tree.excluded(part),
            || std::time::Instant::now() < self.deadline && scan.binding_checkpoint(),
        ) else {
            return PathProof::status(Status::PhysicalMismatch);
        };
        let Some(leaf) = chain.last() else {
            return PathProof::status(Status::PhysicalMismatch);
        };
        let Some(stamp) = relative::recheck(leaf, false).filter(|stamp| {
            stamp.identity == file.identity
                && stamp.logical == file.logical
                && stamp.allocated == file.allocated
                && stamp.links == 1
                && stamp.attributes & 4 == 0
        }) else {
            return PathProof::status(Status::PhysicalMismatch);
        };
        PathProof {
            status: Status::MatchedObservedFile,
            physical: Some(Physical {
                chain,
                stamp,
                link: EvidenceMsiFileLink {
                    path: file.path.clone(),
                    identity: file.identity,
                },
            }),
            registry: None,
            service: None,
            file_checked: true,
        }
    }
    /// A positive file link survives only the second exact selected key-path
    /// reply plus same already held physical metadata chain. Other statuses do
    /// not retain a raw locator or invent a new file proof if it changed.
    pub(super) fn finish<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &self,
        proof: &mut PathProof,
        budget: &mut Budget,
        registry_budget: &mut registry_context::Budget,
        service_budget: &mut service::Budget,
        scan: &mut Scan<'_, F>,
    ) -> Result<bool, Failure> {
        if !proof.file_checked && proof.registry.is_none() {
            return Ok(true);
        }
        let final_read = self.read(budget, scan);
        if matches!(&final_read, Err(Failure::Stopped)) {
            return Err(Failure::Stopped);
        }
        if matches!(&final_read, Err(Failure::Limit)) && budget.remaining() == 0 {
            return Err(Failure::Limit);
        }
        if let (Some(registry), Some(owner)) = (proof.registry.as_mut(), self.registry_owner) {
            let raw = match &final_read {
                Ok(KeyPath::Local(raw)) => Ok(Some(raw)),
                Ok(KeyPath::NotLocal) => Ok(None),
                Err(_) => Err(()),
            };
            registry.finish(raw, self.context.tag, owner, registry_budget, &mut || {
                std::time::Instant::now() < self.deadline && scan.binding_checkpoint()
            });
        }
        if let Some(service) = proof.service.as_mut() {
            let raw = match &final_read {
                Ok(KeyPath::Local(raw)) => Ok(Some(raw)),
                Ok(KeyPath::NotLocal) => Ok(None),
                Err(_) => Err(()),
            };
            service.finish(raw, self.context.tag, self.deadline, service_budget, scan);
        }
        // D2-only locator observation does not fabricate a requested D1 file
        // status or let key-context omissions invalidate selected membership.
        if !proof.file_checked {
            return Ok(true);
        }
        if let Some(physical) = proof.physical.as_ref() {
            let stable = matches!(&final_read,Ok(KeyPath::Local(raw)) if app_paths::same_exact_dos_spelling(raw.as_wide(),physical.link.path.as_wide()))
                && app_paths::exe_chain_current(&physical.chain, physical.stamp, scan);
            if !stable {
                proof.physical = None;
                proof.status = Status::PhysicalMismatch;
            }
            return Ok(stable);
        }
        let final_status = match final_read {
            Ok(KeyPath::NotLocal) => Status::NotLocal,
            Ok(KeyPath::Local(raw)) => match observed(&raw, self.index) {
                Ok(_) => Status::PhysicalMismatch,
                Err(status) => status,
            },
            Err(_) => Status::Unavailable,
        };
        if final_status != proof.status {
            proof.status = Status::Unavailable;
            return Ok(false);
        }
        Ok(true)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keypath_only_exact_prior_file_and_no_registry_or_casefold() {
        let text =
            |value: &str| WindowsText::new(value.encode_utf16().collect()).expect("synthetic text");
        let path = text(r"C:\Synthetic\File.dat");
        let identity = rustyclear_domain::FileIdentity {
            volume_serial: 42,
            file_id: [1; 16],
        };
        let index = ObservedFiles::from([(
            exact_dos_key(&path).to_vec(),
            Some(ObservedFile {
                path: path.clone(),
                identity,
                logical: 9,
                allocated: 4096,
            }),
        )]);
        assert!(observed(&path, &index).is_ok());
        assert!(observed(&text(r"\\?\C:\Synthetic\File.dat"), &index).is_ok());
        assert!(matches!(
            observed(&text(r"C:\Synthetic\file.dat"), &index),
            Err(Status::OutsideOrUnobserved)
        ));
        assert!(matches!(
            observed(&text(r"21:\Software\Synthetic"), &index),
            Err(Status::RegistryReference)
        ));
        assert!(matches!(
            observed(&text(r"\\server\share\File.dat"), &index),
            Err(Status::OutsideOrUnobserved)
        ));
    }
}
