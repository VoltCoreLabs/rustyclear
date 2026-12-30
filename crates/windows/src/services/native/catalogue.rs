//! EnumServicesStatusW only: accessible status/name metadata, no PID,
//! process handles, configuration, commands, account or filesystem paths.
use super::{Budget, Handle, QA_PROFILE, Stop, finish, kind, now, owner, state, string};
use rustyclear_domain::{
    MAX_SERVICE_CATALOGUE_ROWS, MAX_SERVICE_ENUM_CALLS, ServiceCatalogueCoverage as Coverage,
    ServiceCatalogueNative, ServiceCatalogueReport as Report, ServiceCatalogueRow as Row,
    ServiceCatalogueStatus as C, normalize_service_catalogue_rows, service_catalogue_display_safe,
    service_catalogue_key_safe,
};
use std::{
    collections::HashSet,
    mem::{align_of, size_of},
    sync::atomic::AtomicBool,
};
use windows::{
    Win32::{
        Foundation::{ERROR_ACCESS_DENIED, ERROR_MORE_DATA},
        System::Services::{
            ENUM_SERVICE_STATUSW, EnumServicesStatusW, OpenSCManagerW,
            SC_MANAGER_ENUMERATE_SERVICE, SERVICE_STATE_ALL, SERVICE_WIN32,
        },
    },
    core::{HRESULT, PCWSTR},
};

const BUFFER_BYTES: usize = 256 * 1024;
const _: () = assert!(align_of::<usize>() >= align_of::<ENUM_SERVICE_STATUSW>());

enum Parsed {
    Row(Row),
    Skipped,
    Malformed,
}
fn parse(base: &[u16], header_bytes: usize, entry: ENUM_SERVICE_STATUSW) -> Parsed {
    // Do not dereference either name pointer before exact allowed machine
    // Win32 type and state. No user service instance, driver or combined flag.
    let Some(kind) = kind(entry.ServiceStatus.dwServiceType) else {
        return Parsed::Skipped;
    };
    let Some(state) = state(entry.ServiceStatus.dwCurrentState) else {
        return Parsed::Malformed;
    };
    let Some(Some(key)) = string(base, header_bytes, entry.lpServiceName, 256) else {
        return Parsed::Malformed;
    };
    let Ok(key) = String::from_utf16(&key) else {
        return Parsed::Malformed;
    };
    if !service_catalogue_key_safe(&key) {
        return Parsed::Skipped;
    }
    let display_name = string(base, header_bytes, entry.lpDisplayName, 256)
        .flatten()
        .and_then(|wide| String::from_utf16(&wide).ok())
        .filter(|text| service_catalogue_display_safe(text));
    Parsed::Row(Row {
        key,
        display_name,
        kind,
        state,
    })
}
fn truncated(c: Coverage) -> C {
    if c.examined == 0 {
        C::Limit
    } else {
        C::Truncated
    }
}
fn interrupted(stop: Stop, c: Coverage) -> C {
    if stop == Stop::Limit {
        truncated(c)
    } else {
        stop.catalogue()
    }
}
fn failed(c: &mut Coverage, reason: C) -> C {
    c.issues += 1;
    if c.examined > 0 { C::Partial } else { reason }
}
fn scan(report: &mut Report, budget: &Budget<'_>) -> C {
    if let Err(stop) = budget.work_check() {
        return interrupted(stop, report.coverage);
    }
    // SAFETY: local machine and active database only; enumerate status,
    // no service create/change/lock controls or remote credentials.
    let manager =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) }
            .map(Handle);
    if let Err(stop) = budget.final_check() {
        return stop.catalogue();
    }
    let manager = match manager {
        Ok(handle) => handle,
        Err(error) => {
            return failed(
                &mut report.coverage,
                if error.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
                    C::AccessDenied
                } else {
                    C::Unavailable
                },
            );
        }
    };
    let mut buffer = vec![usize::MAX; BUFFER_BYTES / size_of::<usize>()];
    let mut resume = 0u32;
    let mut seen = HashSet::from([resume]);
    loop {
        if let Err(stop) = budget.work_check() {
            return interrupted(stop, report.coverage);
        }
        if report.coverage.enum_calls >= MAX_SERVICE_ENUM_CALLS
            || report.coverage.examined >= MAX_SERVICE_CATALOGUE_ROWS
        {
            return truncated(report.coverage);
        }
        buffer.fill(usize::MAX);
        let mut needed = 0;
        let mut returned = u32::MAX;
        report.coverage.enum_calls += 1;
        // SAFETY: bounded aligned initialized caller allocation, exact local
        // live manager, fixed ordinary Win32 status filter. The API may
        // return rows and ERROR_MORE_DATA; no foreign pointer dereference.
        let result = unsafe {
            EnumServicesStatusW(
                manager.0,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(buffer.as_mut_ptr().cast()),
                BUFFER_BYTES as u32,
                &mut needed,
                &mut returned,
                Some(&mut resume),
            )
        };
        if let Err(stop) = budget.final_check() {
            return stop.catalogue();
        }
        let more = match result {
            Ok(()) => false,
            Err(error) if error.code() == HRESULT::from_win32(ERROR_MORE_DATA.0) => true,
            Err(error) => {
                return failed(
                    &mut report.coverage,
                    if error.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
                        C::AccessDenied
                    } else {
                        C::Unavailable
                    },
                );
            }
        };
        let Some(header_bytes) = (returned as usize)
            .checked_mul(size_of::<ENUM_SERVICE_STATUSW>())
            .filter(|&n| n <= BUFFER_BYTES)
        else {
            return failed(&mut report.coverage, C::InvalidMetadata);
        };
        // SAFETY: all words initialized before call; actual validated header
        // extent, remaining UTF-16 offsets derived within same allocation.
        let base =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u16>(), BUFFER_BYTES / 2) };
        for index in 0..returned as usize {
            if let Err(stop) = budget.work_check() {
                return interrupted(stop, report.coverage);
            }
            if report.coverage.examined >= MAX_SERVICE_CATALOGUE_ROWS {
                return truncated(report.coverage);
            }
            // SAFETY: initialized and aligned returned header entry within
            // validated header array. No pointed-to data accessed here.
            let entry = unsafe {
                buffer
                    .as_ptr()
                    .cast::<ENUM_SERVICE_STATUSW>()
                    .add(index)
                    .read()
            };
            report.coverage.examined += 1;
            match parse(base, header_bytes, entry) {
                Parsed::Row(row) => {
                    report.rows.push(row);
                    report.coverage.emitted += 1;
                }
                Parsed::Skipped => report.coverage.skipped += 1,
                Parsed::Malformed => {
                    report.coverage.skipped += 1;
                    report.coverage.issues += 1;
                }
            }
        }
        if !more {
            if resume != 0 {
                return failed(&mut report.coverage, C::InvalidMetadata);
            }
            report.coverage.exhausted = true;
            return C::Complete;
        }
        // Resume is an opaque cursor, not a row number. Any repeated,
        // zero or no-progress continuation ends the bounded observation.
        if returned == 0 || needed == 0 || resume == 0 || !seen.insert(resume) {
            return failed(&mut report.coverage, C::InvalidMetadata);
        }
    }
}
fn discard(report: &mut Report, status: C) {
    report.coverage.display_unavailable = report
        .rows
        .iter()
        .filter(|row| row.display_name.is_none())
        .count() as u32;
    report.coverage.discarded += report.coverage.emitted;
    report.coverage.emitted = 0;
    report.rows.clear();
    report.status = status;
}
pub(super) fn inspect(cancel: &AtomicBool) -> ServiceCatalogueNative {
    let mut report = Report::unobserved(C::Unavailable);
    let budget = match Budget::new(cancel, None) {
        Ok(budget) => budget,
        Err(stop) => {
            return ServiceCatalogueNative {
                owner: None,
                report: Report::unobserved(stop.catalogue()),
            };
        }
    };
    report.started_at = now();
    if report.started_at.is_none() || std::env::var_os(QA_PROFILE).is_some() {
        report.finished_at = finish(report.started_at);
        return ServiceCatalogueNative {
            owner: None,
            report,
        };
    }
    if let Err(stop) = budget.work_check() {
        report.status = stop.catalogue();
        report.finished_at = finish(report.started_at);
        return ServiceCatalogueNative {
            owner: None,
            report,
        };
    }
    let Some(initial) = owner() else {
        report.finished_at = finish(report.started_at);
        return ServiceCatalogueNative {
            owner: None,
            report,
        };
    };
    let status = scan(&mut report, &budget);
    let mut final_owner = None;
    if status.usable() {
        if normalize_service_catalogue_rows(&mut report.rows, &mut report.coverage).is_err() {
            return ServiceCatalogueNative {
                owner: None,
                report: Report::unobserved(C::InvalidMetadata),
            };
        }
        // Reserve final time for real ordinary owner proof; never retain
        // partial results if cancellation, scope loss or hard deadline wins.
        if let Err(stop) = budget.final_check() {
            discard(&mut report, stop.catalogue());
        } else {
            let actual = owner();
            if let Err(stop) = budget.final_check() {
                discard(&mut report, stop.catalogue());
            } else if actual.as_ref() != Some(&initial) {
                discard(&mut report, C::OwnerChanged);
            } else {
                report.status = if status == C::Complete && !report.coverage.completed() {
                    C::Partial
                } else {
                    status
                };
                final_owner = Some(initial);
            }
        }
    } else {
        discard(&mut report, status);
    }
    report.finished_at = finish(report.started_at);
    if report.status.usable() && report.finished_at.is_none() {
        discard(&mut report, C::InvalidMetadata);
        final_owner = None;
    }
    let result = ServiceCatalogueNative {
        owner: final_owner,
        report,
    };
    if result.validate().is_err() {
        ServiceCatalogueNative {
            owner: None,
            report: Report::unobserved(C::InvalidMetadata),
        }
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::{
        Win32::System::Services::{
            ENUM_SERVICE_TYPE, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_WIN32_OWN_PROCESS,
        },
        core::PWSTR,
    };
    #[test]
    fn bounded_synthetic_status_rows_filter_before_names() {
        let header = size_of::<ENUM_SERVICE_STATUSW>();
        let mut words = [u16::MAX; 256];
        let key = header / 2;
        words[key..key + 8].copy_from_slice(&[70, 105, 120, 116, 117, 114, 101, 0]);
        let ptr = |index: usize| PWSTR(words.as_ptr().wrapping_add(index).cast_mut());
        let mut entry = ENUM_SERVICE_STATUSW {
            lpServiceName: ptr(key),
            lpDisplayName: PWSTR::null(),
            ServiceStatus: SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: SERVICE_RUNNING,
                ..Default::default()
            },
        };
        assert!(
            matches!(parse(&words,header,entry),Parsed::Row(row) if row.key=="Fixture"&&row.display_name.is_none())
        );
        entry.lpServiceName = ptr(0);
        assert!(matches!(parse(&words, header, entry), Parsed::Malformed));
        entry.ServiceStatus.dwServiceType = ENUM_SERVICE_TYPE(0x50); // user service, not ordinary
        assert!(matches!(parse(&words, header, entry), Parsed::Skipped));
    }
}
