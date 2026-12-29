//! Optional machine MSI terminal service-key reference. The SCM name comes only
//! from the exact selected LOCAL key locator; never open that registry key,
//! infer a name from a file, enumerate services, or use command/execute rights.
mod config;
use crate::{
    evidence::{
        files::HeldTree,
        limits::{ObservedFiles, Scan, exact_dos_key},
        relative::{self, Stamp},
    },
    storage_guard::native::{HeldPath, qualified_prefixes},
};
use rustyclear_domain::{
    EvidenceMsiContext, EvidenceMsiFileLink, EvidenceMsiServiceObservation,
    EvidenceMsiServiceOutcome as Outcome, EvidenceNativeEvent, EvidenceServiceMetadata,
    EvidenceServiceState as State, MAX_EVIDENCE_SERVICE_ATTEMPTS, MAX_EVIDENCE_SERVICE_LOCATORS,
    TimestampMs, WindowsText, validate_service_name,
};
use std::{
    ffi::OsString, ops::ControlFlow, os::windows::ffi::OsStringExt, path::PathBuf, time::Instant,
};
use uuid::Uuid;
use windows::{
    Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
        SC_MANAGER_CONNECT, SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED,
        SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS,
    },
    core::PCWSTR,
};

fn ascii_prefix(units: &[u16], prefix: &[u8]) -> bool {
    units.get(..prefix.len()).is_some_and(|head| {
        head.iter().zip(prefix).all(|(&unit, &byte)| {
            u8::try_from(unit).is_ok_and(|actual| actual.eq_ignore_ascii_case(&byte))
        })
    })
}
/// Microsoft documents numeric root and terminal backslash for a key path;
/// the Services database's single child name is the SCM service key. Standard
/// MSI ServiceInstall uses an executable KeyPath, not an available name here.
fn locator(raw: &WindowsText, context: EvidenceMsiContext) -> Result<WindowsText, Outcome> {
    let units = raw.as_wide();
    const PREFIX: &[u8] = b"SYSTEM\\CurrentControlSet\\Services\\";
    if units.len() < 4
        || !matches!(units[0], 48..=57)
        || !matches!(units[1], 48..=57)
        || units[2..4] != [58, 92]
        || !ascii_prefix(&units[4..], PREFIX)
    {
        return Err(Outcome::NoExactTerminalLocator);
    }
    let rest = &units[4 + PREFIX.len()..];
    if context != EvidenceMsiContext::Machine
        || !matches!(&units[..2], [48 | 50, 50])
        || rest.last() != Some(&92)
    {
        return Err(Outcome::UnsupportedLocator);
    }
    let name = WindowsText::new(rest[..rest.len() - 1].to_vec())
        .map_err(|_| Outcome::UnsupportedLocator)?;
    if !validate_service_name(&name) {
        return Err(Outcome::UnsupportedLocator);
    }
    Ok(name)
}
fn literal_exe(raw: &[u16]) -> Option<WindowsText> {
    // Exactly a direct DOS drive path; the existing admitted file path must
    // have the same literal case. No shell namespace, expansion, short alias,
    // percent, ADS, environment/relative path or UNC/device fallback.
    if raw.len() < 8
        || !matches!(raw[0], 65..=90 | 97..=122)
        || raw[1..3] != [58, 92]
        || raw.iter().any(|&u| u < 32 || matches!(u, 34 | 37 | 126))
        || !ascii_prefix(&raw[raw.len() - 4..], b".exe")
        || char::decode_utf16(raw.iter().copied()).any(|unit| unit.is_err())
    {
        return None;
    }
    let path = PathBuf::from(OsString::from_wide(raw));
    qualified_prefixes(&path).ok()?;
    WindowsText::new(raw.to_vec()).ok()
}
/// Strict subset: unquoted entire no-space path or quoted literal path with
/// optional ASCII-space-separated opaque suffix. The suffix is never parsed,
/// expanded or interpreted, and only its presence is projected.
fn configured_exe(raw: &[u16]) -> Option<(WindowsText, bool)> {
    if raw.first() == Some(&34) {
        let end = raw.get(1..)?.iter().position(|&unit| unit == 34)? + 1;
        let suffix = raw.get(end + 1..)?;
        if !suffix.is_empty()
            && (suffix.first() != Some(&32)
                || suffix.iter().all(|&unit| unit == 32)
                || suffix.iter().any(|&unit| unit < 32))
        {
            return None;
        }
        Some((literal_exe(&raw[1..end])?, !suffix.is_empty()))
    } else {
        if raw.contains(&32) {
            return None;
        }
        Some((literal_exe(raw)?, false))
    }
}
/// An actual retained, accepted tree with at least one ordinary previously
/// emitted one-link candidate .exe. No SCM call merely to learn a service
/// command when no matching file could have been observed.
pub(super) fn file_scope(held: Option<&HeldTree>, index: &ObservedFiles) -> bool {
    held.is_some()
        && index
            .values()
            .flatten()
            .any(|file| literal_exe(exact_dos_key(&file.path)).is_some())
}

struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // Mandatory ownership cleanup is not an observation request and is
        // never curtailed by an exhausted query budget.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}
#[derive(Default)]
pub(super) struct Budget {
    manager: Option<Handle>,
    manager_failed: bool,
    locators: u32,
    attempts: u32,
    limited: bool,
}
impl Budget {
    pub(super) fn attempts(&self) -> u32 {
        self.attempts
    }
    pub(super) fn locators(&self) -> u32 {
        self.locators
    }
    pub(super) fn limited(&self) -> bool {
        self.limited
    }
    fn attempt(&mut self, checkpoint: &mut impl FnMut() -> bool) -> Result<(), Outcome> {
        if self.attempts >= MAX_EVIDENCE_SERVICE_ATTEMPTS || !checkpoint() {
            self.limited = true;
            return Err(Outcome::Limit);
        }
        self.attempts += 1;
        Ok(())
    }
    fn initial_handle(
        &mut self,
        name: &WindowsText,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Result<Handle, Outcome> {
        // A failed unique manager connect never triggers another attempt.
        if self.manager_failed {
            return Err(Outcome::ServiceUnavailable);
        }
        // Reserve both open/status/config passes and a possible initial
        // manager connect before the first admitted relation. No refund.
        let needed = 6 + u32::from(self.manager.is_none());
        if self.locators >= MAX_EVIDENCE_SERVICE_LOCATORS
            || needed > MAX_EVIDENCE_SERVICE_ATTEMPTS.saturating_sub(self.attempts)
            || !checkpoint()
        {
            self.limited = true;
            return Err(Outcome::Limit);
        }
        self.locators += 1;
        if self.manager.is_none() {
            self.attempts += 1;
            // SAFETY: local computer, active DB, connect only. No credentials,
            // remote endpoint, enumeration or create/change/lock rights.
            let manager =
                unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
                    .map(Handle);
            if !checkpoint() {
                self.limited = true;
                return Err(Outcome::Limit);
            }
            match manager {
                Ok(handle) => self.manager = Some(handle),
                Err(_) => {
                    self.manager_failed = true;
                    return Err(Outcome::ServiceUnavailable);
                }
            }
            self.reopen(name, checkpoint)
        } else {
            // The admission checkpoint immediately precedes this first call.
            self.attempts += 1;
            self.open(name, checkpoint)
        }
    }
    fn reopen(
        &mut self,
        name: &WindowsText,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Result<Handle, Outcome> {
        self.attempt(checkpoint)?;
        self.open(name, checkpoint)
    }
    fn open(
        &mut self,
        name: &WindowsText,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Result<Handle, Outcome> {
        if !validate_service_name(name) {
            return Err(Outcome::UnsupportedLocator);
        }
        let manager = self.manager.as_ref().ok_or(Outcome::ServiceUnavailable)?;
        let mut name = name.as_wide().to_vec();
        name.push(0);
        // SAFETY: exact strict terminal locator-derived name, retained local
        // manager handle, two query rights only. No display-name lookup.
        let result = unsafe {
            OpenServiceW(
                manager.0,
                PCWSTR(name.as_ptr()),
                SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
            )
        }
        .map(Handle);
        if !checkpoint() {
            self.limited = true;
            return Err(Outcome::Limit);
        }
        result.map_err(|_| Outcome::ServiceUnavailable)
    }
    fn status(
        &mut self,
        handle: &Handle,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Result<State, Outcome> {
        self.attempt(checkpoint)?;
        let mut status = SERVICE_STATUS::default();
        // SAFETY: held exact service query-status handle, fixed typed output.
        // QueryServiceStatus has no PID or running image data.
        let result = unsafe { QueryServiceStatus(handle.0, &mut status) };
        if !checkpoint() {
            self.limited = true;
            return Err(Outcome::Limit);
        }
        result.map_err(|_| Outcome::ServiceUnavailable)?;
        if status.dwServiceType != SERVICE_WIN32_OWN_PROCESS {
            return Err(Outcome::UnsupportedConfig);
        }
        match status.dwCurrentState {
            SERVICE_STOPPED => Ok(State::Stopped),
            SERVICE_START_PENDING => Ok(State::StartPending),
            SERVICE_STOP_PENDING => Ok(State::StopPending),
            SERVICE_RUNNING => Ok(State::Running),
            SERVICE_CONTINUE_PENDING => Ok(State::ContinuePending),
            SERVICE_PAUSE_PENDING => Ok(State::PausePending),
            SERVICE_PAUSED => Ok(State::Paused),
            _ => Err(Outcome::UnsupportedConfig),
        }
    }
    fn configuration(
        &mut self,
        handle: &Handle,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Result<config::Config, Outcome> {
        self.attempt(checkpoint)?;
        let result = config::query(handle.0);
        if !checkpoint() {
            self.limited = true;
            return Err(Outcome::Limit);
        }
        result.map_err(|error| match error {
            config::QueryError::Native => Outcome::ServiceUnavailable,
            config::QueryError::Unsupported => Outcome::UnsupportedConfig,
        })
    }
}

struct Physical {
    chain: Vec<HeldPath>,
    stamp: Stamp,
    link: EvidenceMsiFileLink,
}
fn existing_file<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    path: &WindowsText,
    held: &HeldTree,
    index: &ObservedFiles,
    deadline: Instant,
    scan: &mut Scan<'_, F>,
) -> Option<Physical> {
    let file = index.get(exact_dos_key(path))?.as_ref()?;
    let root = held.root.last()?;
    let path = PathBuf::from(OsString::from_wide(file.path.as_wide()));
    let chain = relative::exact_reference_chain(
        root,
        &path,
        file.identity,
        |path, part| !held.tree.competing(path) && !held.tree.excluded(part),
        || Instant::now() < deadline && scan.binding_checkpoint(),
    )?;
    if Instant::now() >= deadline || !scan.binding_checkpoint() {
        return None;
    }
    let stamp = relative::recheck(chain.last()?, false)?;
    if Instant::now() >= deadline
        || !scan.binding_checkpoint()
        || stamp.identity != file.identity
        || stamp.logical != file.logical
        || stamp.allocated != file.allocated
        || stamp.links != 1
        || stamp.attributes & 4 != 0
    {
        return None;
    }
    Some(Physical {
        chain,
        stamp,
        link: EvidenceMsiFileLink {
            path: file.path.clone(),
            identity: file.identity,
        },
    })
}
fn physical_current<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    physical: &Physical,
    deadline: Instant,
    scan: &mut Scan<'_, F>,
) -> bool {
    physical.chain.iter().enumerate().all(|(index, entry)| {
        let directory = index + 1 < physical.chain.len();
        Instant::now() < deadline
            && scan.binding_checkpoint()
            && relative::recheck(entry, directory)
                .is_some_and(|actual| directory || actual == physical.stamp)
    }) && Instant::now() < deadline
        && scan.binding_checkpoint()
}
struct Active {
    // Keep the original service object handle alive through re-open, rather
    // than accepting a new unrelated SCM object with a reused name.
    _handle: Handle,
    config: config::Config,
    name: WindowsText,
    arguments: bool,
    physical: Physical,
}
pub(super) struct Proof {
    outcome: Outcome,
    locator: Option<WindowsText>, // only exact approved literal; transient
    active: Option<Active>,
    confirmed: Option<(EvidenceServiceMetadata, EvidenceMsiFileLink)>,
}
impl Proof {
    pub(super) fn status(outcome: Outcome) -> Self {
        Self {
            outcome,
            locator: None,
            active: None,
            confirmed: None,
        }
    }
    pub(super) fn initial<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        raw: &WindowsText,
        context: EvidenceMsiContext,
        held: &HeldTree,
        index: &ObservedFiles,
        deadline: Instant,
        budget: &mut Budget,
        scan: &mut Scan<'_, F>,
    ) -> Self {
        let name = match locator(raw, context) {
            Ok(name) => name,
            Err(outcome) => return Self::status(outcome),
        };
        let mut proof = Self::status(Outcome::ServiceUnavailable);
        proof.locator = Some(raw.clone());
        let result = (|| {
            let mut checkpoint = || Instant::now() < deadline && scan.binding_checkpoint();
            let handle = budget.initial_handle(&name, &mut checkpoint)?;
            // Reject shared/driver/user-instance/interactive types before
            // requesting the full potentially sensitive configuration.
            budget.status(&handle, &mut checkpoint)?;
            let config = budget.configuration(&handle, &mut checkpoint)?;
            let (path, arguments) =
                configured_exe(&config.binary).ok_or(Outcome::UnsupportedConfig)?;
            let physical = existing_file(&path, held, index, deadline, scan)
                .ok_or(Outcome::NoMatchingObservedFile)?;
            Ok::<_, Outcome>(Active {
                _handle: handle,
                config,
                name,
                arguments,
                physical,
            })
        })();
        match result {
            Ok(active) => proof.active = Some(active),
            Err(outcome) => proof.outcome = outcome,
        }
        proof
    }
    pub(super) fn finish<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
        &mut self,
        raw: Result<Option<&WindowsText>, ()>,
        context: EvidenceMsiContext,
        deadline: Instant,
        budget: &mut Budget,
        scan: &mut Scan<'_, F>,
    ) {
        // No root/index meant no permitted SCM scope, irrespective of other
        // simultaneously requested locator reads.
        if self.outcome == Outcome::NoObservedRoot {
            return;
        }
        let final_raw = match raw {
            Ok(Some(raw)) => raw,
            Ok(None) if self.locator.is_none() => return,
            Ok(None) => {
                self.outcome = Outcome::Changed;
                self.active = None;
                return;
            }
            Err(()) => {
                self.outcome = if self.locator.is_some() {
                    Outcome::Changed
                } else {
                    Outcome::LocatorUnavailable
                };
                self.active = None;
                return;
            }
        };
        if let Some(initial) = &self.locator {
            if initial != final_raw {
                self.outcome = Outcome::Changed;
                self.active = None;
                return;
            }
        } else {
            // Never open a newly observed final-only locator. Report an
            // incomplete reference, not a late positive or a guessed name.
            match locator(final_raw, context) {
                Ok(_) => self.outcome = Outcome::Changed,
                Err(Outcome::UnsupportedLocator) => self.outcome = Outcome::UnsupportedLocator,
                _ => {}
            }
            return;
        }
        let Some(active) = self.active.take() else {
            return;
        };
        let result = (|| {
            let mut checkpoint = || Instant::now() < deadline && scan.binding_checkpoint();
            let handle = budget.reopen(&active.name, &mut checkpoint)?;
            let state = budget.status(&handle, &mut checkpoint)?;
            let config = budget.configuration(&handle, &mut checkpoint)?;
            if config != active.config {
                return Err(Outcome::Changed);
            }
            if !physical_current(&active.physical, deadline, scan) {
                return Err(Outcome::Changed);
            }
            let metadata = EvidenceServiceMetadata {
                name: active.name,
                start: config.start,
                state,
                account: config.account(),
                dependency_count: config.dependency_count(),
                arguments_present: active.arguments,
            };
            Ok::<_, Outcome>((metadata, active.physical.link))
        })();
        match result {
            Ok(confirmed) => {
                self.confirmed = Some(confirmed);
                self.outcome = Outcome::ObservedService;
            }
            Err(outcome) => self.outcome = outcome,
        }
    }
    pub(super) fn observation(
        self,
        component_code: Uuid,
        observed_at: TimestampMs,
    ) -> EvidenceMsiServiceObservation {
        let (metadata, file) = self.confirmed.map_or((None, None), |(metadata, file)| {
            (Some(metadata), Some(file))
        });
        EvidenceMsiServiceObservation {
            component_code,
            observed_at,
            outcome: self.outcome,
            metadata,
            file,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_terminal_locator_and_inert_command_subset() {
        let text = |value: &str| WindowsText::new(value.encode_utf16().collect()).expect("fixture");
        let context = EvidenceMsiContext::Machine;
        assert!(
            locator(
                &text(r"22:\SYSTEM\CurrentControlSet\Services\FixtureAgent\"),
                context
            )
            .is_ok()
        );
        assert!(
            locator(
                &text(r"02:\system\currentcontrolset\services\FixtureAgent\"),
                context
            )
            .is_ok()
        );
        for bad in [
            r"21:\SYSTEM\CurrentControlSet\Services\FixtureAgent\",
            r"22:\SYSTEM\CurrentControlSet\Services\FixtureAgent",
            r"22:\SYSTEM\CurrentControlSet\Services\FixtureAgent\Value\",
            r"22:\SYSTEM\CurrentControlSet\Services\WinDefend\",
        ] {
            assert!(locator(&text(bad), context).is_err());
        }
        assert!(
            locator(
                &text(r"22:\SYSTEM\CurrentControlSet\Services\FixtureAgent\"),
                EvidenceMsiContext::CurrentUserManaged
            )
            .is_err()
        );
        assert!(
            configured_exe(text(r#""C:\Synthetic Folder\Agent.exe" --opaque"#).as_wide()).is_some()
        );
        assert!(configured_exe(text(r"C:\Synthetic\Agent.exe").as_wide()).is_some());
        for bad in [
            r"C:\Synthetic Folder\Agent.exe",
            r"C:\Synthetic\Agent.exe --opaque",
            r"%ROOT%\Agent.exe",
            r"\\Server\Share\Agent.exe",
            r#""C:\Synthetic\Agent.exe"suffix"#,
            r#""C:\Synthetic\Agent.exe" "#,
        ] {
            assert!(configured_exe(text(bad).as_wide()).is_none());
        }
    }
}
