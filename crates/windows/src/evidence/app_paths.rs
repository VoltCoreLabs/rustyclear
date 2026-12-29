//! One exact documented App Paths registration reference. The leaf basename is
//! derived from the current F03 executable hint only after independent physical
//! metadata revalidation beneath the selected exact current application root.
//! No sibling enumeration, EXE contents, Path value, commands or expansion.
use super::{files::HeldTree, limits::Scan, registry, relative};
use crate::{
    discovery::{
        RawRegistryValue, SelectedAppPath, SelectedReferenceError, open_selected_app_path,
    },
    storage_guard::native::{HeldPath, qualified_prefixes},
};
use rustyclear_domain::{
    EvidenceCoverageStatus as Status, EvidenceNativeEvent, EvidenceNativeObject,
    EvidenceObjectKind as Kind, EvidenceOrigin as Origin, EvidenceOriginReason as Reason,
    EvidenceScanScope, EvidenceSourceKind as Source, EvidenceValueRead, ObjectLocation,
    RegistryLinkProof, RegistryValueName, RegistryView, WindowsText,
};
use std::{
    ffi::OsString,
    ops::ControlFlow,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
};
const SOURCE: Source = Source::Registration;
const ORIGIN: Origin = Origin::AppPaths;

pub(super) struct AppPathResult {
    pub status: Status,
    pub reason: Reason,
}
fn unavailable(reason: Reason) -> AppPathResult {
    AppPathResult {
        status: Status::Unavailable,
        reason,
    }
}
fn failed(error: SelectedReferenceError) -> AppPathResult {
    match error {
        SelectedReferenceError::Missing => unavailable(Reason::NoMatchingReference),
        SelectedReferenceError::Denied => unavailable(Reason::AccessDenied),
        SelectedReferenceError::Changed => AppPathResult {
            status: Status::Partial,
            reason: Reason::Changed,
        },
        SelectedReferenceError::Unsafe => unavailable(Reason::ReferenceMismatch),
        SelectedReferenceError::Limit => AppPathResult {
            status: Status::Truncated,
            reason: Reason::Limit,
        },
        SelectedReferenceError::Stopped => AppPathResult {
            status: Status::Partial,
            reason: Reason::ScopeUnavailable,
        },
    }
}
pub(super) fn literal_path(text: &WindowsText) -> Option<PathBuf> {
    let units = text.as_wide();
    if units.len() > 32767
        || units
            .iter()
            .any(|unit| *unit < 32 || matches!(*unit, 34 | 37 | 126))
    {
        return None;
    }
    let path = PathBuf::from(OsString::from_wide(units));
    qualified_prefixes(&path).ok()?;
    if !path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return None;
    }
    Some(path)
}
/// Exact DOS spelling, not a case-insensitive alias inference. NTFS may
/// have case-sensitive directories; different code units can be distinct files.
/// Only an exact optional verbatim DOS prefix is removed (validated beforehand).
pub(super) fn same_exact_dos_spelling(a: &[u16], b: &[u16]) -> bool {
    let prefix = [92, 92, 63, 92];
    a.strip_prefix(&prefix).unwrap_or(a) == b.strip_prefix(&prefix).unwrap_or(b)
}
fn raw_literal(value: &RawRegistryValue) -> Option<WindowsText> {
    let bytes = value.bytes();
    if value.registry_type != 1 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    // RegQueryValueEx may omit the terminator. Accept no terminator or exactly
    // one trailing NUL; embedded/double terminators are not a literal path proof.
    if units.last() == Some(&0) {
        units.pop();
    }
    let text = WindowsText::new(units).ok()?;
    literal_path(&text)?;
    Some(text)
}
fn read_default<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    key: &SelectedAppPath,
    scan: &mut Scan<'_, F>,
) -> Result<Option<RawRegistryValue>, SelectedReferenceError> {
    let cancel = scan.cancel();
    let deadline = scan.native_deadline();
    key.default_value(cancel, deadline, scan.proof_tally(ORIGIN))
}
pub(super) fn exe_chain_current<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    chain: &[HeldPath],
    expected: relative::Stamp,
    scan: &mut Scan<'_, F>,
) -> bool {
    chain.iter().enumerate().all(|(index, entry)| {
        let directory = index + 1 < chain.len();
        scan.binding_checkpoint()
            && relative::recheck(entry, directory)
                .is_some_and(|actual| directory || actual == expected)
    })
}
pub(super) fn scan<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    request: &EvidenceScanScope,
    root_confirmed: bool,
    scan: &mut Scan<'_, F>,
) -> AppPathResult {
    let Some(hint) = request.executable_hint.as_ref() else {
        return unavailable(Reason::NoExactAnchor);
    };
    if !root_confirmed {
        return unavailable(Reason::ScopeUnavailable);
    }
    if !scan.checkpoint() {
        return unavailable(Reason::ScopeUnavailable);
    }
    if !registry::verify_root(request, scan) {
        scan.invalidate_binding(SOURCE);
        return unavailable(Reason::Invalidated);
    }
    let Some(executable) = literal_path(&hint.path) else {
        scan.issue(SOURCE);
        return unavailable(Reason::ReferenceMismatch);
    };
    let Some(held) = HeldTree::open(request, false, scan) else {
        scan.issue(SOURCE);
        return unavailable(Reason::ScopeUnavailable);
    };
    let Some(root) = held.root.last() else {
        scan.issue(SOURCE);
        return unavailable(Reason::ScopeUnavailable);
    };
    // Exact known EXE only. No open of a guessed sibling or any competing root.
    let Some(chain) = relative::exact_reference_chain(
        root,
        &executable,
        hint.identity,
        |path, name| !held.tree.competing(path) && !held.tree.excluded(name),
        || scan.checkpoint(),
    ) else {
        scan.issue(SOURCE);
        return unavailable(Reason::ReferenceMismatch);
    };
    let Some(file) = chain.last() else {
        scan.issue(SOURCE);
        return unavailable(Reason::ReferenceMismatch);
    };
    let Some(file_stamp) = relative::recheck(file, false) else {
        scan.issue(SOURCE);
        return unavailable(Reason::ReferenceMismatch);
    };
    if file_stamp.identity != hint.identity
        || file_stamp.links != 1
        || file_stamp.attributes & 4 != 0
    {
        scan.issue(SOURCE);
        return unavailable(Reason::ReferenceMismatch);
    }
    let Some(basename) = file
        .path
        .file_name()
        .and_then(|name| WindowsText::new(name.encode_wide().collect()).ok())
    else {
        scan.issue(SOURCE);
        return unavailable(Reason::NoExactAnchor);
    };
    if !scan.checkpoint() {
        return unavailable(Reason::ScopeUnavailable);
    }
    let key = match open_selected_app_path(
        &request.application.scope,
        &basename,
        scan.cancel(),
        scan.native_deadline(),
    ) {
        Ok(key) => key,
        Err(error) => {
            if error != SelectedReferenceError::Missing {
                scan.issue(SOURCE);
            }
            return failed(error);
        }
    };
    if !scan.observe(SOURCE) {
        return unavailable(Reason::ScopeUnavailable);
    }
    let Some(before) = key.handle().and_then(registry::stamp) else {
        scan.skip(SOURCE);
        return unavailable(Reason::Changed);
    };
    let raw = match read_default(&key, scan) {
        Ok(Some(raw)) => raw,
        Ok(None) => {
            scan.skip(SOURCE);
            return unavailable(Reason::NoMatchingReference);
        }
        Err(error) => {
            scan.skip(SOURCE);
            return failed(error);
        }
    };
    if !scan.observe(SOURCE) {
        scan.skip(SOURCE);
        return unavailable(Reason::ScopeUnavailable);
    }
    let held_spelling: Vec<u16> = file.path.as_os_str().encode_wide().collect();
    let matched = raw_literal(&raw)
        .is_some_and(|text| same_exact_dos_spelling(text.as_wide(), &held_spelling));
    if !matched {
        scan.skip(SOURCE);
        scan.skip(SOURCE);
        return unavailable(Reason::ReferenceMismatch);
    }
    // Proof observations only. Do not query or count the other values or children
    // of this key; this origin is the exact key/default link, not its subtree.
    if !scan.checkpoint()
        || !key.still_ordinary(scan.cancel(), scan.native_deadline())
        || key.handle().and_then(registry::stamp) != Some(before)
        || relative::recheck(file, false) != Some(file_stamp)
    {
        scan.skip(SOURCE);
        scan.skip(SOURCE);
        return AppPathResult {
            status: Status::Partial,
            reason: Reason::Changed,
        };
    }
    let Some(key_snapshot) = registry::snapshot(None) else {
        scan.skip(SOURCE);
        scan.skip(SOURCE);
        return unavailable(Reason::ScopeUnavailable);
    };
    let Some(value_snapshot) = registry::snapshot(Some(raw.bytes().len() as u64)) else {
        scan.skip(SOURCE);
        scan.skip(SOURCE);
        return unavailable(Reason::ScopeUnavailable);
    };
    let key_observation = EvidenceNativeObject {
        source: SOURCE,
        kind: Kind::RegistryKey,
        location: ObjectLocation::RegistryKey {
            hive: key.hive.clone(),
            view: RegistryView::Shared,
            key: key.key.clone(),
        },
        snapshot: key_snapshot,
        link_count: None,
        origins: vec![ORIGIN],
        registry_proof: Some(RegistryLinkProof::ExactExecutableReference),
        value_read: None,
        file_origin: None,
        shortcut_proof: None,
    };
    let value_observation = EvidenceNativeObject {
        source: SOURCE,
        kind: Kind::RegistryValue,
        location: ObjectLocation::RegistryValue {
            hive: key.hive.clone(),
            view: RegistryView::Shared,
            key: key.key.clone(),
            value: RegistryValueName::Default,
            value_type: 1,
        },
        snapshot: value_snapshot,
        link_count: None,
        origins: vec![ORIGIN],
        registry_proof: Some(RegistryLinkProof::ExactExecutableReference),
        value_read: Some(EvidenceValueRead::RawBytesValidated),
        file_origin: None,
        shortcut_proof: None,
    };
    if !scan.push_reference_pair(key_observation, value_observation) {
        return AppPathResult {
            status: Status::Partial,
            reason: Reason::ScopeUnavailable,
        };
    }
    // Final exact key/value and physical selected scope verification with all
    // handles still held, including callback delivery. Raw bytes are compared
    // only in this function and never persisted/emitted. No exclusive ownership.
    let stable = scan.binding_checkpoint()
        && key.still_ordinary(scan.cancel(), scan.native_deadline())
        && key.handle().and_then(registry::stamp) == Some(before)
        && read_default(&key, scan).is_ok_and(|after| after.as_ref() == Some(&raw))
        && key.handle().and_then(registry::stamp) == Some(before)
        && exe_chain_current(&chain, file_stamp, scan)
        && held.binding_still_current(request, scan);
    if !stable {
        scan.invalidate_binding(SOURCE);
        return AppPathResult {
            status: Status::Partial,
            reason: Reason::Invalidated,
        };
    }
    AppPathResult {
        status: Status::Complete,
        reason: Reason::Completed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn raw(path: &str) -> RawRegistryValue {
        let bytes = path
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        RawRegistryValue::new(1, bytes).expect("synthetic literal")
    }
    #[test]
    fn exact_app_path_proof_never_case_folds_or_interprets_command_strings() {
        let lower = raw_literal(&raw(r"C:\Synthetic\foo.exe")).expect("literal");
        let upper = raw_literal(&raw(r"C:\Synthetic\Foo.exe")).expect("literal");
        assert!(!same_exact_dos_spelling(lower.as_wide(), upper.as_wide()));
        let verbatim = raw_literal(&raw(r"\\?\C:\Synthetic\foo.exe")).expect("literal verbatim");
        assert!(same_exact_dos_spelling(lower.as_wide(), verbatim.as_wide()));
        for path in [
            r#""C:\Synthetic\foo.exe""#,
            r"C:\Synthetic\foo.exe /S",
            r"%ProgramFiles%\foo.exe",
            r"C:\PROGRA~1\foo.exe",
        ] {
            assert!(raw_literal(&raw(path)).is_none());
        }
    }
}
