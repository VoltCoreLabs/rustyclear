//! Separately consented exact previously returned ordinary service key.
//! Two status-first fresh read-only opens, full transient config equality;
//! only the typed projection leaves the worker. No PID/path/file access.
use super::{Budget, Handle, QA_PROFILE, finish, kind, now, owner, state, string, tail};
use crate::storage_guard::native::proper_component;
use rustyclear_domain::{
    EvidenceServiceAccount as Account, EvidenceServiceStart as Start,
    EvidenceServiceState as State, MAX_SERVICE_CONFIG_DEPENDENCIES, ServiceCatalogueRow,
    ServiceConfigNative, ServiceConfigObservation as Observation, ServiceConfigReport as Report,
    ServiceConfigStatus as S, ServiceKind, UserSid, service_config_binary_leaf_safe,
};
use std::{
    mem::{align_of, size_of},
    sync::atomic::AtomicBool,
    time::Instant,
};
use windows::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST,
        },
        System::Services::{
            OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
            QueryServiceStatus, SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_AUTO_START,
            SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
            SERVICE_STATUS,
        },
    },
    core::{HRESULT, PCWSTR, PWSTR},
};

const CONFIG_BYTES: usize = 8192;
const _: () = assert!(align_of::<usize>() >= align_of::<QUERY_SERVICE_CONFIGW>());

fn dependencies(base: &[u16], pointer: PWSTR) -> Option<Option<Vec<Vec<u16>>>> {
    let Some(mut tail) = tail(base, size_of::<QUERY_SERVICE_CONFIGW>(), pointer)? else {
        return Some(None);
    };
    let mut result = Vec::new();
    loop {
        let end = tail.iter().position(|&u| u == 0)?;
        if end == 0 {
            return Some(Some(result));
        }
        if result.len() >= usize::from(MAX_SERVICE_CONFIG_DEPENDENCIES)
            || char::decode_utf16(tail[..end].iter().copied()).any(|unit| unit.is_err())
        {
            return None;
        }
        result.push(tail[..end].to_vec());
        tail = tail.get(end + 1..)?;
    }
}

/// No Debug/Serialize; optional raw NULL distinct from empty and every
/// returned config field (including configured command/args/account/groups/
/// dependencies/display) remains transient only for exact repeated equality.
#[derive(PartialEq, Eq)]
struct RawConfig {
    kind: ServiceKind,
    start: u32,
    error_control: u32,
    tag: u32,
    binary: Option<Vec<u16>>,
    account: Option<Vec<u16>>,
    dependencies: Option<Vec<Vec<u16>>>,
    load_order: Option<Vec<u16>>,
    display: Option<Vec<u16>>,
}
impl RawConfig {
    fn parse(
        base: &[u16],
        header: QUERY_SERVICE_CONFIGW,
        expected: ServiceKind,
    ) -> Result<Self, S> {
        // Exclude per-user/driver/interactive/other flags BEFORE any
        // returned pointer field. Exact previous ordinary type required.
        if kind(header.dwServiceType) != Some(expected) {
            return Err(S::Changed);
        }
        let text = |pointer| {
            string(
                base,
                size_of::<QUERY_SERVICE_CONFIGW>(),
                pointer,
                CONFIG_BYTES / 2,
            )
            .ok_or(S::InvalidMetadata)
        };
        Ok(Self {
            kind: expected,
            start: header.dwStartType.0,
            error_control: header.dwErrorControl.0,
            tag: header.dwTagId,
            binary: text(header.lpBinaryPathName)?,
            account: text(header.lpServiceStartName)?,
            dependencies: dependencies(base, header.lpDependencies).ok_or(S::InvalidMetadata)?,
            load_order: text(header.lpLoadOrderGroup)?,
            display: text(header.lpDisplayName)?,
        })
    }
    fn startup(&self) -> Option<Start> {
        if self.start == SERVICE_AUTO_START.0 {
            Some(Start::Automatic)
        } else if self.start == SERVICE_DEMAND_START.0 {
            Some(Start::Demand)
        } else if self.start == SERVICE_DISABLED.0 {
            Some(Start::Disabled)
        } else {
            None
        }
    }
    fn account(&self) -> Option<Account> {
        let value = String::from_utf16(self.account.as_ref()?).ok()?;
        if value.is_empty() {
            None
        } else if value.eq_ignore_ascii_case("LocalSystem") {
            Some(Account::LocalSystem)
        } else if value.eq_ignore_ascii_case(r"NT AUTHORITY\LocalService") {
            Some(Account::LocalService)
        } else if value.eq_ignore_ascii_case(r"NT AUTHORITY\NetworkService") {
            Some(Account::NetworkService)
        } else {
            Some(Account::Other)
        }
    }
    fn project(&self, state_before: State, state_after: State) -> Observation {
        let token = self.binary.as_deref().and_then(configured_leaf);
        let (binary_leaf, arguments_present) = match token {
            Some((leaf, args)) => (Some(leaf), Some(args)),
            None => (None, None),
        };
        Observation {
            kind: self.kind,
            state_before,
            state_after,
            startup: self.startup(),
            account: self.account(),
            dependency_count: self
                .dependencies
                .as_ref()
                .map_or(0, |deps| deps.len() as u16),
            binary_leaf,
            arguments_present,
        }
    }
}

/// Pure lexical subset only. A quoted literal full DOS .exe may have an
/// opaque space-separated suffix; an unquoted command must be an entire
/// no-space path. Ambiguous forms are omitted, never expanded or opened.
fn configured_leaf(raw: &[u16]) -> Option<(String, bool)> {
    let text = String::from_utf16(raw).ok()?;
    if text.chars().any(|c|c.is_control()||matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')){
        return None;
    }
    let (path, args) = if raw.first() == Some(&34) {
        let end = raw.get(1..)?.iter().position(|&u| u == 34)? + 1;
        let suffix = raw.get(end + 1..)?;
        if !suffix.is_empty() && (suffix.first() != Some(&32) || suffix.iter().all(|&u| u == 32)) {
            return None;
        }
        (&raw[1..end], !suffix.is_empty())
    } else {
        if raw.contains(&32) {
            return None;
        }
        (raw, false)
    };
    if path.len() < 8
        || !matches!(path[0],65..=90|97..=122)
        || path[1..3] != [58, 92]
        || path.iter().any(|&u| matches!(u, 34 | 37 | 126))
    {
        return None;
    }
    let mut components = path[3..].split(|&u| u == 92);
    let mut leaf = None;
    if components.clone().count() > 127 {
        return None;
    }
    for component in &mut components {
        if !proper_component(component) {
            return None;
        }
        leaf = Some(component);
    }
    let leaf = String::from_utf16(leaf?).ok()?;
    service_config_binary_leaf_safe(&leaf).then_some((leaf, args))
}
fn error(error: windows::core::Error) -> S {
    if error.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
        S::AccessDenied
    } else if error.code() == HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0) {
        S::InvalidMetadata
    } else {
        S::Unavailable
    }
}
fn open_error(native: windows::core::Error) -> S {
    // Only the exact OpenServiceW key lookup can establish this typed
    // negative registration observation, not a manager/status/config failure.
    if native.code() == HRESULT::from_win32(ERROR_SERVICE_DOES_NOT_EXIST.0) {
        S::NotFound
    } else {
        error(native)
    }
}
fn query_config(
    handle: SC_HANDLE,
    expected: ServiceKind,
    report: &mut Report,
    budget: &Budget<'_>,
) -> Result<RawConfig, S> {
    budget.work_check().map_err(|s| s.config())?;
    let mut buffer = [usize::MAX; CONFIG_BYTES / size_of::<usize>()];
    let header = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    let mut needed = 0;
    report.config_calls += 1;
    // SAFETY: exact live selected query-only handle, initialized aligned
    // fixed 8KiB documented maximum, no resizes or fallback.
    let result =
        unsafe { QueryServiceConfigW(handle, Some(header), CONFIG_BYTES as u32, &mut needed) };
    budget.final_check().map_err(|s| s.config())?;
    result.map_err(error)?;
    // SAFETY: API success returned header; all pointers read by value and
    // subsequently converted to offsets inside this same owned allocation.
    let header = unsafe { header.read() };
    let base =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u16>(), CONFIG_BYTES / 2) };
    RawConfig::parse(base, header, expected)
}
fn sample(
    manager: &Handle,
    name: &[u16],
    expected: ServiceKind,
    report: &mut Report,
    budget: &Budget<'_>,
) -> Result<(State, RawConfig), S> {
    budget.work_check().map_err(|s| s.config())?;
    // SAFETY: exact previously returned ASCII safe service key, local live
    // manager, only QUERY_STATUS|QUERY_CONFIG. No controls or enum.
    let handle = unsafe {
        OpenServiceW(
            manager.0,
            PCWSTR(name.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        )
    }
    .map(Handle);
    budget.final_check().map_err(|s| s.config())?;
    let handle = handle.map_err(open_error)?;
    budget.work_check().map_err(|s| s.config())?;
    let mut native = SERVICE_STATUS::default();
    report.status_calls += 1;
    // SAFETY: read-only actual selected service and initialized fixed status;
    // QueryServiceStatus supplies no PID unlike QueryServiceStatusEx.
    let result = unsafe { QueryServiceStatus(handle.0, &mut native) };
    budget.final_check().map_err(|s| s.config())?;
    result.map_err(error)?;
    if kind(native.dwServiceType) != Some(expected) {
        return Err(S::Changed);
    }
    let sampled = state(native.dwCurrentState).ok_or(S::InvalidMetadata)?;
    let config = query_config(handle.0, expected, report, budget)?;
    Ok((sampled, config))
}
fn collect(
    row: &ServiceCatalogueRow,
    report: &mut Report,
    budget: &Budget<'_>,
) -> Result<Observation, S> {
    budget.work_check().map_err(|s| s.config())?;
    // SAFETY: local active manager, connect only, no enum/mutation.
    let manager =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.map(Handle);
    budget.final_check().map_err(|s| s.config())?;
    let manager = manager.map_err(error)?;
    let name: Vec<u16> = row.key.encode_utf16().chain([0]).collect();
    let (before, first) = sample(&manager, &name, row.kind, report, budget)?;
    // Open exactly the same actual key fresh. No other service names.
    let (after, second) = sample(&manager, &name, row.kind, report, budget)
        .map_err(|e| if e == S::NotFound { S::Changed } else { e })?;
    if first != second {
        return Err(S::Changed);
    }
    Ok(second.project(before, after))
}
pub(super) fn inspect(
    expected: &UserSid,
    row: &ServiceCatalogueRow,
    deadline: Instant,
    cancel: &AtomicBool,
) -> ServiceConfigNative {
    if row.validate().is_err() {
        return ServiceConfigNative {
            owner: None,
            report: Report::unobserved(None, S::InvalidMetadata),
        };
    }
    let mut report = Report::unobserved(Some(row.key.clone()), S::Unavailable);
    let budget = match Budget::new(cancel, Some(deadline)) {
        Ok(budget) => budget,
        Err(stop) => {
            report.status = stop.config();
            return ServiceConfigNative {
                owner: None,
                report,
            };
        }
    };
    report.started_at = now();
    if report.started_at.is_none() || std::env::var_os(QA_PROFILE).is_some() {
        report.finished_at = finish(report.started_at);
        return ServiceConfigNative {
            owner: None,
            report,
        };
    }
    if let Err(stop) = budget.work_check() {
        report.status = stop.config();
        report.finished_at = finish(report.started_at);
        return ServiceConfigNative {
            owner: None,
            report,
        };
    }
    if owner().as_ref() != Some(expected) {
        report.status = S::OwnerChanged;
        report.finished_at = finish(report.started_at);
        return ServiceConfigNative {
            owner: None,
            report,
        };
    }
    let sampled = collect(row, &mut report, &budget);
    let mut final_owner = None;
    if let Err(stop) = budget.final_check() {
        report.status = stop.config();
    } else {
        let actual = owner();
        if let Err(stop) = budget.final_check() {
            report.status = stop.config();
        } else if actual.as_ref() != Some(expected) {
            report.status = S::OwnerChanged;
        } else {
            final_owner = actual;
            match sampled {
                Ok(observed) => {
                    report.status = S::Observed;
                    report.observation = Some(observed);
                }
                Err(e) => report.status = e,
            }
        }
    }
    report.finished_at = finish(report.started_at);
    if report.status == S::Observed && report.finished_at.is_none() {
        report.discard(S::InvalidMetadata);
        final_owner = None;
    }
    let result = ServiceConfigNative {
        owner: final_owner,
        report,
    };
    if result.validate_for(expected, row).is_err() {
        ServiceConfigNative {
            owner: None,
            report: Report::unobserved(Some(row.key.clone()), S::InvalidMetadata),
        }
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn synthetic_config_pointer_bounds_and_literal_projection() {
        let text = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        assert_eq!(
            configured_leaf(&text(r#""C:\Fixture Folder\child.exe" opaque"#)),
            Some(("child.exe".into(), true))
        );
        assert_eq!(
            configured_leaf(&text(r"C:\Fixture\child.exe")),
            Some(("child.exe".into(), false))
        );
        for invalid in [
            r"C:\Fixture Folder\child.exe",
            r"C:\Fixture\child.exe -a",
            r"%SystemRoot%\child.exe",
            r"\\server\share\child.exe",
            r"C:\Fixture\NUL .exe",
        ] {
            assert!(configured_leaf(&text(invalid)).is_none());
        }
        let start = size_of::<QUERY_SERVICE_CONFIGW>() / 2;
        let mut words = [u16::MAX; 96];
        words[start..start + 5].copy_from_slice(&[65, 0, 66, 0, 0]);
        let ptr = |index: usize| PWSTR(words.as_ptr().wrapping_add(index).cast_mut());
        assert_eq!(
            dependencies(&words, ptr(start)),
            Some(Some(vec![vec![65], vec![66]]))
        );
        assert!(dependencies(&words, ptr(0)).is_none());
        assert!(dependencies(&words, ptr(words.len())).is_none());
        assert_eq!(dependencies(&words, PWSTR::null()), Some(None));
    }
}
