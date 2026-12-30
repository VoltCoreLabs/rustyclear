//! Read only fixed uninstall registrations; refuse registry symbolic links.
use super::{
    limits::{MAX_ENUMERATED_PER_SOURCE, Scan},
    record::*,
};
use rustyclear_domain::{
    ApplicationScope, IdentityKey, NativeErrorCode, RegistryHive, RegistryValueName, RegistryView,
    UserSid, WindowsText,
};
use std::{
    collections::HashSet,
    ops::ControlFlow,
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_MORE_DATA,
            ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, FILETIME,
        },
        System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE,
            KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_LINK, REG_OPTION_OPEN_LINK, REG_SAM_FLAGS,
            REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryInfoKeyW,
            RegQueryValueExW,
        },
    },
    core::{PCWSTR, PWSTR, w},
};

const PARTS: [&str; 5] = [
    "Software",
    "Microsoft",
    "Windows",
    "CurrentVersion",
    "Uninstall",
];
const PATH_PREFIX: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\";
const MAX_KEY_UNITS: usize = 1024;
const RETRIES: usize = 3;

struct OwnedKey(HKEY);
impl Drop for OwnedKey {
    fn drop(&mut self) {
        // SAFETY: this is a non-predefined, successfully opened HKEY.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

#[derive(Clone, Copy)]
enum ReadFailure {
    Native(u32),
    SymbolicLink,
    Malformed,
    Limit,
    Stopped,
}

impl ReadFailure {
    fn absent(self) -> bool {
        matches!(self, Self::Native(code) if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0)
    }

    fn report<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
        self,
        scan: &mut Scan<'_, F>,
        source: DiscoverySource,
        stage: IssueStage,
    ) {
        let (kind, code) = match self {
            Self::Native(code) => {
                let kind = if code == ERROR_ACCESS_DENIED.0 {
                    IssueKind::AccessDenied
                } else if code == ERROR_FILE_NOT_FOUND.0
                    || code == ERROR_PATH_NOT_FOUND.0
                    || code == ERROR_KEY_DELETED.0
                {
                    IssueKind::ChangedDuringScan
                } else {
                    IssueKind::NativeFailure
                };
                (kind, Some(NativeErrorCode::Win32(code)))
            }
            Self::SymbolicLink => (IssueKind::SymbolicLink, None),
            Self::Malformed => (IssueKind::MalformedValue, None),
            Self::Limit => (IssueKind::LimitExceeded, None),
            Self::Stopped => return,
        };
        scan.issue(source, stage, kind, code);
    }
}

fn checkpoint<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
) -> Result<(), ReadFailure> {
    if scan.checkpoint(source) {
        Ok(())
    } else {
        Err(ReadFailure::Stopped)
    }
}

fn link_check<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    key: HKEY,
) -> Result<(), ReadFailure> {
    checkpoint(scan, source)?;
    let mut value_type = REG_VALUE_TYPE::default();
    let mut size = 0;
    // SAFETY: live borrowed HKEY, fixed NUL-terminated property and writable type/size.
    // Query metadata only; never read the link's destination string.
    let code = unsafe {
        RegQueryValueExW(
            key,
            w!("SymbolicLinkValue"),
            None,
            Some(&mut value_type),
            None,
            Some(&mut size),
        )
    };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    if code != ERROR_SUCCESS {
        return Err(ReadFailure::Native(code.0));
    }
    if value_type == REG_LINK {
        Err(ReadFailure::SymbolicLink)
    } else {
        Ok(())
    }
}

fn open_key<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    parent: HKEY,
    name: &[u16],
    view: REG_SAM_FLAGS,
    enumerate: bool,
) -> Result<OwnedKey, ReadFailure> {
    checkpoint(scan, source)?;
    if name.is_empty() || name.contains(&0) || name.contains(&92) {
        return Err(ReadFailure::Malformed);
    }
    let mut name = name.to_vec();
    name.push(0);
    let access = KEY_QUERY_VALUE
        | view
        | if enumerate {
            KEY_ENUMERATE_SUB_KEYS
        } else {
            REG_SAM_FLAGS(0)
        };
    let mut opened = HKEY::default();
    // SAFETY: live borrowed parent, single NUL-terminated component, read-only view
    // access and initialized output. OPEN_LINK deliberately opens the link itself.
    let code = unsafe {
        RegOpenKeyExW(
            parent,
            PCWSTR(name.as_ptr()),
            Some(REG_OPTION_OPEN_LINK.0),
            access,
            &mut opened,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(ReadFailure::Native(code.0));
    }
    if opened.is_invalid() {
        return Err(ReadFailure::Malformed);
    }
    let owned = OwnedKey(opened);
    link_check(scan, source, owned.0)?;
    Ok(owned)
}

/// Exact one already-observed ARP registration with every ancestor HKEY held.
/// Only its own fixed Uninstall path, no generic key traversal or write rights.
pub(crate) struct SelectedArp {
    keys: Vec<OwnedKey>,
    source: DiscoverySource,
}
impl SelectedArp {
    pub(crate) fn handle(&self) -> Option<HKEY> {
        self.keys.last().map(|key| key.0)
    }
    pub(crate) fn install_location(
        &self,
        cancel: &AtomicBool,
        deadline: Instant,
        tally: &mut ProofReadTally,
    ) -> Result<Option<WindowsText>, ()> {
        let mut scan = Scan::selected_evidence(cancel, deadline, |_| ControlFlow::Continue(()));
        let key = self.handle().ok_or(())?;
        let unit = RegistryValueName::Named(
            WindowsText::new("InstallLocation".encode_utf16().collect()).map_err(|_| ())?,
        );
        let result = read_exact_value(
            &mut scan,
            self.source,
            key,
            &unit,
            Some(tally),
            Some(&[1, 2]),
        )
        .map_err(|_| ())?;
        result.map_or(Ok(None), |value| value.text_utf16().map_err(|_| ()))
    }
    pub(crate) fn still_ordinary(&self, cancel: &AtomicBool, deadline: Instant) -> bool {
        let mut scan = Scan::selected_evidence(cancel, deadline, |_| ControlFlow::Continue(()));
        // Recheck each held key's literal link metadata; never query link destinations.
        self.keys
            .iter()
            .all(|key| link_check(&mut scan, self.source, key.0).is_ok())
    }
}
/// Native exact ARP evidence only; current process SID is independently read.
/// The identity must be the full fixed discovery prefix plus ONE leaf. Never
/// accepts another user's hive, merged HKCR, arbitrary path or fallback.
pub(crate) fn open_selected_arp(
    identity: &IdentityKey,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<SelectedArp, ()> {
    if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
        return Err(());
    }
    let IdentityKey::Arp { hive, view, key } = identity else {
        return Err(());
    };
    let prefix: Vec<u16> = PATH_PREFIX.encode_utf16().collect();
    let leaf = key.as_wide().strip_prefix(prefix.as_slice()).ok_or(())?;
    if leaf.is_empty() || leaf.len() > MAX_KEY_UNITS || leaf.contains(&0) || leaf.contains(&92) {
        return Err(());
    }
    super::sid::ensure_unimpersonated().map_err(|_| ())?;
    let own = super::sid::current_user_sid().map_err(|_| ())?;
    let (source, root, flag, user) = match (hive, view) {
        (RegistryHive::Machine, RegistryView::View32) => (
            DiscoverySource::ArpMachine32,
            HKEY_LOCAL_MACHINE,
            KEY_WOW64_32KEY,
            false,
        ),
        (RegistryHive::Machine, RegistryView::View64) => (
            DiscoverySource::ArpMachine64,
            HKEY_LOCAL_MACHINE,
            KEY_WOW64_64KEY,
            false,
        ),
        (RegistryHive::User(sid), RegistryView::Shared) if *sid == own => (
            DiscoverySource::ArpCurrentUser,
            HKEY_USERS,
            REG_SAM_FLAGS(0),
            true,
        ),
        _ => return Err(()),
    };
    let mut scan = Scan::selected_evidence(cancel, deadline, |_| ControlFlow::Continue(()));
    let mut keys = Vec::with_capacity(PARTS.len() + 2);
    if user {
        let sid: Vec<u16> = own.as_str().encode_utf16().collect();
        keys.push(open_key(&mut scan, source, root, &sid, flag, true).map_err(|_| ())?);
    }
    for component in PARTS {
        let parent = keys.last().map_or(root, |key| key.0);
        let name: Vec<u16> = component.encode_utf16().collect();
        keys.push(open_key(&mut scan, source, parent, &name, flag, true).map_err(|_| ())?);
    }
    let parent = keys.last().ok_or(())?.0;
    keys.push(open_key(&mut scan, source, parent, leaf, flag, false).map_err(|_| ())?);
    let selected = SelectedArp { keys, source };
    if !selected.still_ordinary(cancel, deadline) {
        return Err(());
    }
    Ok(selected)
}

fn open_uninstall<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    root: HKEY,
    view: REG_SAM_FLAGS,
) -> Result<OwnedKey, ReadFailure> {
    // Open each path component separately so a symbolic link in an intermediate
    // component cannot silently divert the read into an unrelated registry hive.
    let mut current: Option<OwnedKey> = None;
    for component in PARTS {
        let parent = current.as_ref().map_or(root, |key| key.0);
        let name: Vec<u16> = component.encode_utf16().collect();
        current = Some(open_key(scan, source, parent, &name, view, true)?);
    }
    current.ok_or(ReadFailure::Malformed)
}

fn next_key<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    root: HKEY,
    index: u32,
) -> Result<Option<Vec<u16>>, ReadFailure> {
    let mut capacity = 256usize;
    for _ in 0..RETRIES {
        checkpoint(scan, source)?;
        let mut buffer = vec![0u16; capacity];
        let mut units = capacity as u32;
        // SAFETY: live opened enumeration key, initialized UTF-16 output and size.
        // No class data, metadata pointers or writes requested.
        let code = unsafe {
            RegEnumKeyExW(
                root,
                index,
                Some(PWSTR(buffer.as_mut_ptr())),
                &mut units,
                None,
                None,
                None,
                None,
            )
        };
        if code == ERROR_NO_MORE_ITEMS {
            return Ok(None);
        }
        if code == ERROR_MORE_DATA {
            capacity = capacity
                .saturating_mul(2)
                .max((units as usize).saturating_add(1));
            if capacity > MAX_KEY_UNITS {
                return Err(ReadFailure::Limit);
            }
            continue;
        }
        if code != ERROR_SUCCESS {
            return Err(ReadFailure::Native(code.0));
        }
        let length = units as usize;
        if length == 0 || length >= buffer.len() {
            return Err(ReadFailure::Malformed);
        }
        buffer.truncate(length);
        if buffer.contains(&0) || buffer.contains(&92) {
            return Err(ReadFailure::Malformed);
        }
        return Ok(Some(buffer));
    }
    Err(ReadFailure::Limit)
}

/// Successful proof payload counters only, independent from ordinary inventory.
/// No content, hashes, paths or names in this accounting. Hard per-origin cap.
#[derive(Default)]
pub(crate) struct ProofReadTally {
    pub reads: u32,
    pub bytes: u64,
    attempts: u32,
    reserved_bytes: u64,
}
impl ProofReadTally {
    fn permits(&self, size: u32) -> bool {
        self.attempts < 256
            && self
                .reserved_bytes
                .checked_add(u64::from(size))
                .is_some_and(|sum| sum <= 4 * 1024 * 1024)
    }
    // Reserve every actual attempt, including zero, failures and retries. Do
    // not refund; the public counters remain only successful payload reads.
    fn reserve(&mut self, size: u32) -> bool {
        if !self.permits(size) {
            return false;
        }
        self.attempts += 1;
        self.reserved_bytes += u64::from(size);
        true
    }
    fn record(&mut self, bytes: u32) {
        self.reads += 1;
        self.bytes += u64::from(bytes);
    }
}
fn value_name_units(name: &RegistryValueName) -> Option<Vec<u16>> {
    match name {
        RegistryValueName::Default => None,
        RegistryValueName::Named(text) => Some(text.as_wide().iter().copied().chain([0]).collect()),
    }
}
fn read_value<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    key: HKEY,
    property: ArpProperty,
) -> Result<Option<RawRegistryValue>, ReadFailure> {
    let name = RegistryValueName::Named(
        WindowsText::new(property.name().encode_utf16().collect())
            .map_err(|_| ReadFailure::Malformed)?,
    );
    read_exact_value(scan, source, key, &name, None, None)
}
/// Exact value of a held, independently qualified registration key. Only the
/// existing fixed inventory properties or proof-specific wrappers below call
/// this private reader; no arbitrary caller key/value access API is exposed.
/// All raw types and zero bytes remain exact, no expansion or interpretation.
fn read_exact_value<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    key: HKEY,
    value: &RegistryValueName,
    mut tally: Option<&mut ProofReadTally>,
    allowed_types: Option<&[u32]>,
) -> Result<Option<RawRegistryValue>, ReadFailure> {
    let owned = value_name_units(value);
    let name = owned
        .as_ref()
        .map_or(PCWSTR::null(), |units| PCWSTR(units.as_ptr()));
    for _ in 0..RETRIES {
        checkpoint(scan, source)?;
        let mut kind = REG_VALUE_TYPE::default();
        let mut size = 0u32;
        // SAFETY: held read/query key, exact typed default (NULL) or NUL-terminated
        // named value, initialized metadata output; no data buffer in sizing call.
        let code =
            unsafe { RegQueryValueExW(key, name, None, Some(&mut kind), None, Some(&mut size)) };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if code != ERROR_SUCCESS {
            return Err(ReadFailure::Native(code.0));
        }
        if size as usize > MAX_VALUE_BYTES
            || tally.as_ref().is_some_and(|tally| !tally.permits(size))
        {
            return Err(ReadFailure::Limit);
        }
        // Proof readers avoid fetching unrelated/wrong-typed payloads. Normal
        // F03 fixed-property inventory retains its pre-existing byte behavior.
        if allowed_types.is_some_and(|types| !types.contains(&kind.0)) {
            return Err(ReadFailure::Malformed);
        }
        let mut bytes = vec![0u8; (size as usize).max(1)];
        let mut actual_kind = REG_VALUE_TYPE::default();
        let mut written = size;
        checkpoint(scan, source)?;
        if let Some(tally) = tally.as_deref_mut()
            && !tally.reserve(size)
        {
            return Err(ReadFailure::Limit);
        }
        // SAFETY: exact held key/name and bounded initialized payload buffer;
        // zero-length values still have a valid pointer. No command execution.
        let code = unsafe {
            RegQueryValueExW(
                key,
                name,
                None,
                Some(&mut actual_kind),
                Some(bytes.as_mut_ptr()),
                Some(&mut written),
            )
        };
        if code == ERROR_MORE_DATA {
            continue;
        }
        if code != ERROR_SUCCESS {
            return Err(ReadFailure::Native(code.0));
        }
        if written > size || written as usize > bytes.len() {
            return Err(ReadFailure::Malformed);
        }
        if let Some(tally) = tally.as_deref_mut() {
            tally.record(written);
        }
        if actual_kind != kind || (tally.is_some() && written != size) {
            return Err(ReadFailure::Malformed);
        }
        bytes.truncate(written as usize);
        return RawRegistryValue::new(actual_kind.0, bytes)
            .map(Some)
            .map_err(|_| ReadFailure::Limit);
    }
    Err(ReadFailure::Limit)
}

/// Redacted result of opening only the one source-specific App Paths leaf.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectedReferenceError {
    Missing,
    Denied,
    Changed,
    Unsafe,
    Limit,
    Stopped,
}
impl From<ReadFailure> for SelectedReferenceError {
    fn from(error: ReadFailure) -> Self {
        match error {
            ReadFailure::Native(code)
                if code == ERROR_FILE_NOT_FOUND.0 || code == ERROR_PATH_NOT_FOUND.0 =>
            {
                Self::Missing
            }
            ReadFailure::Native(code) if code == ERROR_ACCESS_DENIED.0 => Self::Denied,
            ReadFailure::Native(code) if code == ERROR_KEY_DELETED.0 => Self::Changed,
            ReadFailure::Limit => Self::Limit,
            ReadFailure::Stopped => Self::Stopped,
            _ => Self::Unsafe,
        }
    }
}
pub(crate) struct SelectedAppPath {
    keys: Vec<OwnedKey>,
    source: DiscoverySource,
    pub hive: RegistryHive,
    pub key: WindowsText,
}
impl SelectedAppPath {
    pub(crate) fn handle(&self) -> Option<HKEY> {
        self.keys.last().map(|key| key.0)
    }
    pub(crate) fn default_value(
        &self,
        cancel: &AtomicBool,
        deadline: Instant,
        tally: &mut ProofReadTally,
    ) -> Result<Option<RawRegistryValue>, SelectedReferenceError> {
        let mut scan = Scan::selected_evidence(cancel, deadline, |_| ControlFlow::Continue(()));
        read_exact_value(
            &mut scan,
            self.source,
            self.handle().ok_or(SelectedReferenceError::Unsafe)?,
            &RegistryValueName::Default,
            Some(tally),
            Some(&[1]),
        )
        .map_err(Into::into)
    }
    pub(crate) fn still_ordinary(&self, cancel: &AtomicBool, deadline: Instant) -> bool {
        let mut scan = Scan::selected_evidence(cancel, deadline, |_| ControlFlow::Continue(()));
        self.keys
            .iter()
            .all(|key| link_check(&mut scan, self.source, key.0).is_ok())
    }
}
/// Exact documented Shared App Paths leaf derived from the separately held
/// selected EXE basename, not a free-form key. This only opens that leaf; caller
/// must validate its literal default against exact verified physical EXE before
/// any evidence emission. No sibling/root enumeration, Path value or merged hive.
pub(crate) fn open_selected_app_path(
    scope: &ApplicationScope,
    basename: &WindowsText,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<SelectedAppPath, SelectedReferenceError> {
    use crate::storage_guard::native::proper_component;
    if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
        return Err(SelectedReferenceError::Stopped);
    }
    let name = basename.as_wide();
    if name.len() < 5
        || name.len() > 255
        || !proper_component(name)
        || name.contains(&92)
        || !name[name.len() - 4..]
            .iter()
            .copied()
            .zip([46, 101, 120, 101])
            .all(|(unit, ascii)| unit == ascii || (ascii >= 97 && unit == ascii - 32))
    {
        return Err(SelectedReferenceError::Unsafe);
    }
    super::sid::ensure_unimpersonated().map_err(|_| SelectedReferenceError::Unsafe)?;
    let own = super::sid::current_user_sid().map_err(|_| SelectedReferenceError::Unsafe)?;
    let (source, hive, root, user) = match scope {
        ApplicationScope::Machine => (
            DiscoverySource::ArpMachine64,
            RegistryHive::Machine,
            HKEY_LOCAL_MACHINE,
            false,
        ),
        ApplicationScope::User(sid) if *sid == own => (
            DiscoverySource::ArpCurrentUser,
            RegistryHive::User(own.clone()),
            HKEY_USERS,
            true,
        ),
        _ => return Err(SelectedReferenceError::Unsafe),
    };
    let mut scan = Scan::selected_evidence(cancel, deadline, |_| ControlFlow::Continue(()));
    let shared = REG_SAM_FLAGS(0);
    let mut keys = Vec::with_capacity(7);
    if user {
        let sid: Vec<u16> = own.as_str().encode_utf16().collect();
        keys.push(open_key(&mut scan, source, root, &sid, shared, false)?);
    }
    for part in [
        "Software",
        "Microsoft",
        "Windows",
        "CurrentVersion",
        "App Paths",
    ] {
        let parent = keys.last().map_or(root, |key| key.0);
        let part: Vec<u16> = part.encode_utf16().collect();
        keys.push(open_key(&mut scan, source, parent, &part, shared, false)?);
    }
    let parent = keys.last().ok_or(SelectedReferenceError::Unsafe)?.0;
    keys.push(open_key(&mut scan, source, parent, name, shared, false)?);
    let mut key: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\"
        .encode_utf16()
        .collect();
    key.extend_from_slice(name);
    let selected = SelectedAppPath {
        keys,
        source,
        hive,
        key: WindowsText::new(key).map_err(|_| SelectedReferenceError::Unsafe)?,
    };
    if !selected.still_ordinary(cancel, deadline) {
        return Err(SelectedReferenceError::Changed);
    }
    Ok(selected)
}

#[cfg(test)]
mod proof_value_tests {
    use super::*;
    #[test]
    fn exact_raw_value_container_preserves_default_named_unknown_and_zero_bytes() {
        assert_eq!(value_name_units(&RegistryValueName::Default), None);
        let name = RegistryValueName::Named(
            WindowsText::new(vec![0xd800, 65]).expect("exact fixture name"),
        );
        assert_eq!(value_name_units(&name), Some(vec![0xd800, 65, 0]));
        for (kind, bytes) in [
            (1, vec![65, 0, 0, 0]),
            (2, vec![37, 0, 0, 0]),
            (7, vec![65, 0, 0, 0, 0, 0]),
            (4, vec![0, 1, 2, 3]),
            (11, vec![1, 2, 3, 4, 5, 6, 7, 8]),
            (3, vec![0, 255, 1]),
            (0xffff, vec![7, 0, 9]),
            (0, vec![]),
        ] {
            let raw = RawRegistryValue::new(kind, bytes.clone()).expect("bounded synthetic raw");
            assert_eq!(raw.registry_type, kind);
            assert_eq!(raw.bytes(), bytes.as_slice());
        }
        let mut tally = ProofReadTally::default();
        for _ in 0..64 {
            assert!(tally.reserve(65536));
            tally.record(65536);
        }
        assert!(!tally.permits(1));
        assert_eq!(tally.bytes, 4 * 1024 * 1024);
        let mut zero = ProofReadTally::default();
        for _ in 0..256 {
            assert!(zero.reserve(0));
            zero.record(0);
        }
        assert!(!zero.permits(0));
        assert_eq!(zero.bytes, 0);
        let mut failed = ProofReadTally::default();
        for _ in 0..64 {
            assert!(failed.reserve(65536));
        }
        assert!(!failed.reserve(1));
        assert_eq!((failed.reads, failed.bytes), (0, 0));
        let mut failed_zero = ProofReadTally::default();
        for _ in 0..256 {
            assert!(failed_zero.reserve(0));
        }
        assert!(!failed_zero.reserve(0));
        assert_eq!(failed_zero.reads, 0);
    }
}

/// Foreign-profile scope deliberately has the minimum eight catalog fields.
/// Paths, commands, URLs, icon references and parent metadata are never queried.
fn foreign_property(property: ArpProperty) -> bool {
    matches!(
        property,
        ArpProperty::DisplayName
            | ArpProperty::DisplayVersion
            | ArpProperty::Publisher
            | ArpProperty::InstallDate
            | ArpProperty::EstimatedSize
            | ArpProperty::WindowsInstaller
            | ArpProperty::SystemComponent
            | ArpProperty::NoRemove
    )
}

fn read_row<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    root: HKEY,
    view: REG_SAM_FLAGS,
    hive: &RegistryHive,
    logical_view: RegistryView,
    name: &[u16],
) -> Result<ArpRecord, ReadFailure> {
    let key = open_key(scan, source, root, name, view, false)?;
    let mut full: Vec<u16> = PATH_PREFIX.encode_utf16().collect();
    full.extend_from_slice(name);
    let key_text = WindowsText::new(full).map_err(|_| ReadFailure::Malformed)?;
    let mut total_bytes = key_text.as_wide().len() * 2
        + match hive {
            RegistryHive::Machine => 0,
            RegistryHive::User(sid) => sid.as_str().len(),
        };
    let mut values = Vec::new();
    let mut unavailable = Vec::new();
    for property in ArpProperty::ALL {
        if source == DiscoverySource::ArpExplicitLoadedUser && !foreign_property(property) {
            unavailable.push(property);
            continue;
        }
        let raw = match read_value(scan, source, key.0, property) {
            Ok(Some(raw)) => raw,
            Ok(None) => continue,
            Err(ReadFailure::Stopped) => return Err(ReadFailure::Stopped),
            Err(error) => {
                error.report(scan, source, IssueStage::ReadValue);
                unavailable.push(property);
                continue;
            }
        };
        let valid_type = if property.is_dword() {
            raw.dword().is_ok()
        } else {
            raw.text_utf16().is_ok()
        };
        if !valid_type {
            scan.issue(source, IssueStage::Decode, IssueKind::MalformedValue, None);
        }
        let updated_bytes = total_bytes.saturating_add(raw.bytes().len());
        if updated_bytes > super::limits::MAX_ROW_BYTES {
            scan.issue(source, IssueStage::Limit, IssueKind::LimitExceeded, None);
            unavailable.push(property);
            continue;
        }
        total_bytes = updated_bytes;
        values.push(ArpValue {
            property,
            value: raw,
        });
    }
    Ok(ArpRecord {
        source,
        identity: IdentityKey::Arp {
            hive: hive.clone(),
            view: logical_view,
            key: key_text,
        },
        values,
        unavailable,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RootStamp {
    subkeys: u32,
    last_write: u64,
}

fn root_stamp<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    root: HKEY,
) -> Result<RootStamp, ReadFailure> {
    checkpoint(scan, source)?;
    let mut subkeys = 0u32;
    let mut last_write = FILETIME::default();
    // SAFETY: live query/enumeration handle, initialized writable count/time,
    // no key class or security metadata data requested.
    let code = unsafe {
        RegQueryInfoKeyW(
            root,
            None,
            None,
            None,
            Some(&mut subkeys),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut last_write),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(ReadFailure::Native(code.0));
    }
    Ok(RootStamp {
        subkeys,
        last_write: (u64::from(last_write.dwHighDateTime) << 32)
            | u64::from(last_write.dwLowDateTime),
    })
}

fn enumerate<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
    root: OwnedKey,
    view: REG_SAM_FLAGS,
    logical_view: RegistryView,
    hive: RegistryHive,
) -> SourceStatus {
    let initial = match root_stamp(scan, source, root.0) {
        Ok(stamp) => Some(stamp),
        Err(ReadFailure::Stopped) => return SourceStatus::Partial,
        Err(error) => {
            error.report(scan, source, IssueStage::Enumerate);
            None
        }
    };
    let mut seen = HashSet::new();
    for index in 0..MAX_ENUMERATED_PER_SOURCE {
        let name = match next_key(scan, source, root.0, index) {
            Ok(Some(name)) => name,
            Ok(None) => {
                match root_stamp(scan, source, root.0) {
                    Ok(final_stamp)
                        if initial.is_some_and(|first| first != final_stamp)
                            || final_stamp.subkeys as usize != seen.len() =>
                    {
                        scan.issue(
                            source,
                            IssueStage::Enumerate,
                            IssueKind::ChangedDuringScan,
                            None,
                        );
                    }
                    Ok(_) => {}
                    Err(ReadFailure::Stopped) => return SourceStatus::Partial,
                    Err(error) => error.report(scan, source, IssueStage::Enumerate),
                }
                return SourceStatus::Complete;
            }
            Err(error) => {
                error.report(scan, source, IssueStage::Enumerate);
                return SourceStatus::Partial;
            }
        };
        scan.observe(source);
        if !seen.insert(name.clone()) {
            scan.issue(
                source,
                IssueStage::Enumerate,
                IssueKind::ChangedDuringScan,
                None,
            );
            scan.skip(source);
            continue;
        }
        match read_row(scan, source, root.0, view, &hive, logical_view, &name) {
            Ok(row) => {
                if !scan.push(DiscoveryRecord::Arp(row)) {
                    return SourceStatus::Partial;
                }
            }
            Err(ReadFailure::Stopped) => return SourceStatus::Partial,
            Err(error) => {
                error.report(scan, source, IssueStage::Open);
                scan.skip(source);
            }
        }
    }
    scan.truncate(source);
    SourceStatus::Truncated
}

pub(super) fn scan_machine<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    source: DiscoverySource,
) -> SourceStatus {
    let (view, logical_view) = if source == DiscoverySource::ArpMachine32 {
        (KEY_WOW64_32KEY, RegistryView::View32)
    } else {
        (KEY_WOW64_64KEY, RegistryView::View64)
    };
    match open_uninstall(scan, source, HKEY_LOCAL_MACHINE, view) {
        Ok(root) => enumerate(
            scan,
            source,
            root,
            view,
            logical_view,
            RegistryHive::Machine,
        ),
        Err(error) if error.absent() => SourceStatus::Complete,
        Err(error) => {
            error.report(scan, source, IssueStage::Open);
            SourceStatus::Unavailable
        }
    }
}

pub(super) struct UserScan {
    pub status: SourceStatus,
    pub hive_verified: bool,
}

// Missing an already-qualified Uninstall key is ordinary absence. Missing the
// exact own SID root itself is not evidence that the user has zero applications.
fn root_failure_status(error: ReadFailure, hive_verified: bool) -> SourceStatus {
    if hive_verified && error.absent() {
        SourceStatus::Complete
    } else {
        SourceStatus::Unavailable
    }
}

pub(super) fn scan_current_user<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    sid: &UserSid,
) -> UserScan {
    scan_loaded_user_hive(scan, sid, DiscoverySource::ArpCurrentUser)
}

/// Called only after the consumed explicit request verifies the actual owner,
/// expiry, and one selected account SID. No external generic path/hive API.
pub(super) fn scan_selected_user<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    sid: &UserSid,
) -> SourceStatus {
    scan_loaded_user_hive(scan, sid, DiscoverySource::ArpExplicitLoadedUser).status
}

fn scan_loaded_user_hive<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
    scan: &mut Scan<'_, F>,
    sid: &UserSid,
    source: DiscoverySource,
) -> UserScan {
    // HKCU\Software\...\Uninstall is a shared WOW64 key on supported Windows.
    // Open only the validated exact loaded HKEY_USERS SID (current or separately
    // selected foreign profile). In particular,
    // RegOpenCurrentUser may fall back to .DEFAULT when a profile is unavailable,
    // so using that convenience API would misattribute another registry hive.
    let view = REG_SAM_FLAGS(0);
    let sid_name: Vec<u16> = sid.as_str().encode_utf16().collect();
    let selected_hive = match open_key(scan, source, HKEY_USERS, &sid_name, view, true) {
        Ok(key) => key,
        Err(error) => {
            error.report(scan, source, IssueStage::Open);
            return UserScan {
                status: root_failure_status(error, false),
                hive_verified: false,
            };
        }
    };
    let root = open_uninstall(scan, source, selected_hive.0, view);
    match root {
        Ok(root) => UserScan {
            status: enumerate(
                scan,
                source,
                root,
                view,
                RegistryView::Shared,
                RegistryHive::User(sid.clone()),
            ),
            hive_verified: true,
        },
        Err(error) if error.absent() => UserScan {
            status: root_failure_status(error, true),
            hive_verified: true,
        },
        Err(error) => {
            error.report(scan, source, IssueStage::Open);
            UserScan {
                status: SourceStatus::Unavailable,
                hive_verified: true,
            }
        }
    }
}

/// Explicit list gesture only. Enumerate loaded root key names, never subkeys
/// or application fields; for each account-shaped SID open that root read-only
/// with OPEN_LINK and query only literal SymbolicLinkValue type/size, then close.
/// No account-name/profile path lookup and no foreign root chosen automatically.
pub(super) fn list_accessible_profiles(
    cancel: &AtomicBool,
    owner: &UserSid,
) -> super::LoadedProfileListing {
    use super::loaded_scope::{LIST_BUDGET, MAX_PROFILE_KEYS, choice_from_key};
    use super::{LoadedProfileListing, LoadedProfileStatus as Status};
    let source = DiscoverySource::ArpExplicitLoadedUser;
    let started = Instant::now();
    let mut scan = Scan::explicit_loaded(cancel, |_| ControlFlow::Continue(()));
    let mut result = LoadedProfileListing {
        status: Status::Complete,
        choices: Vec::new(),
        observed: 0,
        issue_count: 0,
    };
    // HKEY_USERS is predefined/borrowed; never close it or enumerate a subkey.
    let before = root_stamp(&mut scan, source, HKEY_USERS).ok();
    let mut seen = HashSet::new();
    let mut reached_end = false;
    for index in 0..MAX_PROFILE_KEYS {
        if cancel.load(Ordering::Acquire) {
            result.status = Status::Cancelled;
            break;
        }
        if started.elapsed() >= LIST_BUDGET
            || result.choices.len() >= super::MAX_LOADED_PROFILE_CHOICES
        {
            result.status = Status::Truncated;
            break;
        }
        let key = match next_key(&mut scan, source, HKEY_USERS, index) {
            Ok(None) => {
                reached_end = true;
                break;
            }
            Ok(Some(key)) => key,
            Err(ReadFailure::Stopped) => {
                result.status = if cancel.load(Ordering::Acquire) {
                    Status::Cancelled
                } else {
                    Status::Truncated
                };
                break;
            }
            Err(_) => {
                result.issue_count += 1;
                result.status = if result.observed == 0 {
                    Status::Unavailable
                } else {
                    Status::Partial
                };
                break;
            }
        };
        result.observed += 1;
        let Some(choice) = choice_from_key(&key, owner, started) else {
            continue;
        };
        if !seen.insert(choice.sid().clone()) {
            result.issue_count += 1;
            continue;
        }
        // Verify root accessibility with exact read-only rights. Drop the
        // owned handle right away; no retention, value data, subkey enumeration.
        match open_key(&mut scan, source, HKEY_USERS, &key, REG_SAM_FLAGS(0), true) {
            Ok(_root) => result.choices.push(choice),
            Err(ReadFailure::Stopped) => {
                result.status = if cancel.load(Ordering::Acquire) {
                    Status::Cancelled
                } else {
                    Status::Truncated
                };
                break;
            }
            Err(_) => result.issue_count += 1,
        }
    }
    if cancel.load(Ordering::Acquire) {
        result.status = Status::Cancelled;
    } else if result.status == Status::Complete && !reached_end {
        result.status = Status::Truncated;
    }
    if matches!(result.status, Status::Complete | Status::Partial) {
        if started.elapsed() >= LIST_BUDGET {
            result.status = Status::Truncated;
        } else if before.is_none() || before != root_stamp(&mut scan, source, HKEY_USERS).ok() {
            result.issue_count += 1;
        }
    }
    if result.status == Status::Complete && result.issue_count > 0 {
        result.status = Status::Partial;
    }
    if cancel.load(Ordering::Acquire) || result.status == Status::Cancelled {
        result.status = Status::Cancelled;
        result.choices.clear();
    } else {
        result
            .choices
            .sort_unstable_by(|a, b| a.sid().as_str().cmp(b.sid().as_str()));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn foreign_metadata_whitelist_never_reads_paths_or_commands() {
        let actual: Vec<_> = ArpProperty::ALL
            .into_iter()
            .filter(|property| foreign_property(*property))
            .collect();
        assert_eq!(
            actual,
            [
                ArpProperty::DisplayName,
                ArpProperty::DisplayVersion,
                ArpProperty::Publisher,
                ArpProperty::InstallDate,
                ArpProperty::EstimatedSize,
                ArpProperty::WindowsInstaller,
                ArpProperty::SystemComponent,
                ArpProperty::NoRemove
            ]
        );
    }
    #[test]
    fn missing_own_hive_is_not_empty_verified_user_inventory() {
        let missing = ReadFailure::Native(ERROR_FILE_NOT_FOUND.0);
        assert_eq!(
            root_failure_status(missing, false),
            SourceStatus::Unavailable
        );
        assert_eq!(root_failure_status(missing, true), SourceStatus::Complete);
        assert_eq!(
            root_failure_status(ReadFailure::SymbolicLink, true),
            SourceStatus::Unavailable
        );
        assert_eq!(
            root_failure_status(ReadFailure::Native(ERROR_ACCESS_DENIED.0), true),
            SourceStatus::Unavailable
        );
    }
}

/// F07 B post-state only: exact own Shared primary leaf, metadata-only,
/// same held qualified parent twice and fresh literal parent corroboration.
/// No enumeration, aliases, values, deletion or PATH_NOT_FOUND inference.
/// This is a bounded observation, not an atomic registry snapshot.
pub(crate) fn selected_own_arp_present(
    identity: &IdentityKey,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Option<bool> {
    let IdentityKey::Arp {
        hive: RegistryHive::User(sid),
        view: RegistryView::Shared,
        key,
    } = identity
    else {
        return None;
    };
    if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
        return None;
    }
    super::sid::ensure_unimpersonated().ok()?;
    if &super::sid::current_user_sid().ok()? != sid {
        return None;
    }
    let prefix: Vec<_> = PATH_PREFIX.encode_utf16().collect();
    let leaf = key.as_wide().strip_prefix(prefix.as_slice())?;
    if leaf.is_empty() || leaf.len() > MAX_KEY_UNITS || leaf.contains(&0) || leaf.contains(&92) {
        return None;
    }
    let source = DiscoverySource::ArpCurrentUser;
    let flag = REG_SAM_FLAGS(0);
    let mut scan = Scan::selected_evidence(cancel, deadline, |_| ControlFlow::Continue(()));
    fn parent<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
        scan: &mut Scan<'_, F>,
        source: DiscoverySource,
        sid: &UserSid,
        flag: REG_SAM_FLAGS,
    ) -> Option<Vec<OwnedKey>> {
        let units: Vec<_> = sid.as_str().encode_utf16().collect();
        let mut keys = vec![open_key(scan, source, HKEY_USERS, &units, flag, false).ok()?];
        for component in PARTS {
            let parent = keys.last()?.0;
            let name: Vec<_> = component.encode_utf16().collect();
            keys.push(open_key(scan, source, parent, &name, flag, false).ok()?);
        }
        Some(keys)
    }
    fn ordinary<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
        scan: &mut Scan<'_, F>,
        source: DiscoverySource,
        keys: &[OwnedKey],
    ) -> bool {
        keys.iter()
            .all(|key| link_check(scan, source, key.0).is_ok())
    }
    fn probe<F: FnMut(DiscoveryEvent) -> ControlFlow<()>>(
        scan: &mut Scan<'_, F>,
        source: DiscoverySource,
        parent: HKEY,
        leaf: &[u16],
        flag: REG_SAM_FLAGS,
    ) -> Option<bool> {
        match open_key(scan, source, parent, leaf, flag, false) {
            Ok(_exact) => Some(true),
            Err(ReadFailure::Native(code)) if code == ERROR_FILE_NOT_FOUND.0 => Some(false),
            Err(_) => None,
        }
    }
    let held = parent(&mut scan, source, sid, flag)?;
    let parent_key = held.last()?.0;
    let stamp = root_stamp(&mut scan, source, parent_key).ok()?;
    let first = probe(&mut scan, source, parent_key, leaf, flag)?;
    if !ordinary(&mut scan, source, &held)
        || root_stamp(&mut scan, source, parent_key).ok()? != stamp
    {
        return None;
    }
    let fresh = parent(&mut scan, source, sid, flag)?;
    let fresh_key = fresh.last()?.0;
    if root_stamp(&mut scan, source, fresh_key).ok()? != stamp {
        return None;
    }
    let second = probe(&mut scan, source, parent_key, leaf, flag)?;
    if first != second
        || !ordinary(&mut scan, source, &held)
        || !ordinary(&mut scan, source, &fresh)
        || root_stamp(&mut scan, source, parent_key).ok()? != stamp
        || root_stamp(&mut scan, source, fresh_key).ok()? != stamp
        || !scan.checkpoint(source)
    {
        return None;
    }
    super::sid::ensure_unimpersonated().ok()?;
    if &super::sid::current_user_sid().ok()? != sid || !scan.checkpoint(source) {
        return None;
    }
    Some(first)
}
