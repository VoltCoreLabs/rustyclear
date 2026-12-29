//! MSI key path only, never every file belonging to a component. An installer
//! registry/source/outside/unobserved path is typed status, never followed.
use super::api::{self, Budget, Context, Failure, KeyPath};
use crate::evidence::{
    app_paths,
    files::HeldTree,
    limits::{ObservedFile, ObservedFiles, Scan, exact_dos_key},
    relative::{self, Stamp},
};
use crate::storage_guard::native::{HeldPath, qualified_prefixes};
use rustyclear_domain::{
    EvidenceMsiFileLink, EvidenceMsiKeyPathStatus as Status, EvidenceNativeEvent, WindowsText,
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
}
impl PathProof {
    fn status(status: Status) -> Self {
        Self {
            status,
            physical: None,
        }
    }
    pub(super) fn link(self) -> Option<EvidenceMsiFileLink> {
        self.physical.map(|proof| proof.link)
    }
}
pub(super) struct PathRequest<'a, 'owner> {
    pub context: &'a Context<'owner>,
    pub product: Uuid,
    pub component: Uuid,
    pub held: Option<&'a HeldTree>,
    pub index: &'a ObservedFiles,
    pub deadline: std::time::Instant,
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
    /// No call at all without a previously accepted physically held root and
    /// actual emitted ordinary file candidates. All unmatched paths are discarded
    /// after lexical comparison, with no arbitrary/registry/outside handle open.
    pub(super) fn initial<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &self,
        budget: &mut Budget,
        scan: &mut Scan<'_, F>,
    ) -> Result<PathProof, Failure> {
        let Some(held) = self
            .held
            .filter(|_| self.index.values().any(Option::is_some))
        else {
            return Ok(PathProof::status(Status::NotChecked));
        };
        let raw = match self.read(budget, scan) {
            Ok(KeyPath::NotLocal) => return Ok(PathProof::status(Status::NotLocal)),
            Ok(KeyPath::Local(raw)) => raw,
            Err(Failure::Stopped) => return Err(Failure::Stopped),
            Err(Failure::Limit) if budget.remaining() == 0 => return Err(Failure::Limit),
            Err(_) => return Ok(PathProof::status(Status::Unavailable)),
        };
        let file = match observed(&raw, self.index) {
            Ok(file) => file,
            Err(status) => return Ok(PathProof::status(status)),
        };
        let path = PathBuf::from(OsString::from_wide(file.path.as_wide()));
        let Some(root) = held.root.last() else {
            return Ok(PathProof::status(Status::PhysicalMismatch));
        };
        let Some(chain) = relative::exact_reference_chain(
            root,
            &path,
            file.identity,
            |path, part| !held.tree.competing(path) && !held.tree.excluded(part),
            || std::time::Instant::now() < self.deadline && scan.binding_checkpoint(),
        ) else {
            return Ok(PathProof::status(Status::PhysicalMismatch));
        };
        let Some(leaf) = chain.last() else {
            return Ok(PathProof::status(Status::PhysicalMismatch));
        };
        let Some(stamp) = relative::recheck(leaf, false).filter(|stamp| {
            stamp.identity == file.identity
                && stamp.logical == file.logical
                && stamp.allocated == file.allocated
                && stamp.links == 1
                && stamp.attributes & 4 == 0
        }) else {
            return Ok(PathProof::status(Status::PhysicalMismatch));
        };
        Ok(PathProof {
            status: Status::MatchedObservedFile,
            physical: Some(Physical {
                chain,
                stamp,
                link: EvidenceMsiFileLink {
                    path: file.path.clone(),
                    identity: file.identity,
                },
            }),
        })
    }
    /// A positive file link survives only the second exact selected key-path
    /// reply plus same already held physical metadata chain. Other statuses do
    /// not retain a raw locator or invent a new file proof if it changed.
    pub(super) fn finish<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &self,
        proof: &mut PathProof,
        budget: &mut Budget,
        scan: &mut Scan<'_, F>,
    ) -> Result<bool, Failure> {
        if proof.status == Status::NotChecked {
            return Ok(true);
        }
        let final_read = self.read(budget, scan);
        if matches!(&final_read, Err(Failure::Stopped)) {
            return Err(Failure::Stopped);
        }
        if matches!(&final_read, Err(Failure::Limit)) && budget.remaining() == 0 {
            return Err(Failure::Limit);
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
