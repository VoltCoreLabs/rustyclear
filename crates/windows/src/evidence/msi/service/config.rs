//! Private transient configuration returned by the exact read-only SCM handle.
//! No raw strings leave the private service proof. The full configured command
//! (including opaque arguments) is transient for literal file proof/equality.
use rustyclear_domain::{EvidenceServiceAccount, EvidenceServiceStart};
use std::mem::{align_of, size_of};
use windows::Win32::System::Services::{
    QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_HANDLE, SERVICE_AUTO_START,
    SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_WIN32_OWN_PROCESS,
};
use windows::core::PWSTR;

const MAX_CONFIG_BYTES: usize = 8192; // documented QueryServiceConfigW maximum
const MAX_DEPENDENCIES: usize = 128;
const _: () = assert!(align_of::<usize>() >= align_of::<QUERY_SERVICE_CONFIGW>());

/// The SCM fills pointers into the caller's single buffer. Never dereference a
/// returned pointer; derive a checked offset into our own initialized memory.
fn tail(base: &[u16], pointer: PWSTR) -> Option<Option<&[u16]>> {
    if pointer.is_null() {
        return Some(None);
    }
    let bytes = pointer.0.addr().checked_sub(base.as_ptr().addr())?;
    if bytes < size_of::<QUERY_SERVICE_CONFIGW>() || !bytes.is_multiple_of(2) {
        return None;
    }
    Some(Some(base.get(bytes / 2..).filter(|tail| !tail.is_empty())?))
}
fn valid_utf16(units: &[u16]) -> bool {
    char::decode_utf16(units.iter().copied()).all(|unit| unit.is_ok())
}
fn string(base: &[u16], pointer: PWSTR) -> Option<Vec<u16>> {
    let Some(tail) = tail(base, pointer)? else {
        return Some(vec![]);
    };
    let raw = &tail[..tail.iter().position(|&unit| unit == 0)?];
    valid_utf16(raw).then(|| raw.to_vec())
}
fn dependencies(base: &[u16], pointer: PWSTR) -> Option<Vec<Vec<u16>>> {
    let Some(mut tail) = tail(base, pointer)? else {
        return Some(vec![]);
    };
    let mut result = Vec::new();
    loop {
        // NULL or an empty string is the documented no-dependencies case.
        // A nonempty MULTI_SZ must terminate after its last string's NUL.
        let end = tail.iter().position(|&unit| unit == 0)?;
        if end == 0 {
            return Some(result);
        }
        let name = &tail[..end];
        if result.len() >= MAX_DEPENDENCIES || !valid_utf16(name) {
            return None;
        }
        result.push(name.to_vec());
        tail = tail.get(end + 1..)?;
    }
}

/// No Debug/Serialize. Both sampled configurations live only until the
/// selected component relation has passed or failed the repeated proof.
#[derive(PartialEq, Eq)]
pub(super) struct Config {
    pub binary: Vec<u16>,
    pub start: EvidenceServiceStart,
    account: Vec<u16>,
    dependencies: Vec<Vec<u16>>,
    load_order: Vec<u16>,
    error_control: u32,
    tag: u32,
}
impl Config {
    fn parse(base: &[u16], header: QUERY_SERVICE_CONFIGW) -> Option<Self> {
        if header.dwServiceType != SERVICE_WIN32_OWN_PROCESS {
            return None;
        }
        let start = match header.dwStartType {
            SERVICE_AUTO_START => EvidenceServiceStart::Automatic,
            SERVICE_DEMAND_START => EvidenceServiceStart::Demand,
            SERVICE_DISABLED => EvidenceServiceStart::Disabled,
            _ => return None,
        };
        let binary = string(base, header.lpBinaryPathName)?;
        if binary.is_empty() {
            return None;
        }
        Some(Self {
            binary,
            start,
            account: string(base, header.lpServiceStartName)?,
            dependencies: dependencies(base, header.lpDependencies)?,
            load_order: string(base, header.lpLoadOrderGroup)?,
            error_control: header.dwErrorControl.0,
            tag: header.dwTagId,
        })
    }
    pub(super) fn account(&self) -> EvidenceServiceAccount {
        // The API returns a configured account, not a resolved account or a
        // live process owner. Do not retain/display any custom account name.
        let value = String::from_utf16_lossy(&self.account);
        if value.eq_ignore_ascii_case("LocalSystem") {
            EvidenceServiceAccount::LocalSystem
        } else if value.eq_ignore_ascii_case(r"NT AUTHORITY\LocalService") {
            EvidenceServiceAccount::LocalService
        } else if value.eq_ignore_ascii_case(r"NT AUTHORITY\NetworkService") {
            EvidenceServiceAccount::NetworkService
        } else {
            EvidenceServiceAccount::Other
        }
    }
    pub(super) fn dependency_count(&self) -> u32 {
        self.dependencies.len() as u32
    }
}
pub(super) enum QueryError {
    Native,
    Unsupported,
}
/// Exactly one call, no retry/size-probe fallback. The caller reserves its
/// attempt and verifies deadline/cancellation immediately before/after it.
pub(super) fn query(handle: SC_HANDLE) -> Result<Config, QueryError> {
    // Native x64 only. Align for the returned header and initialize untouched
    // string bytes to a non-NUL sentinel, so unwritten padding isn't mistaken
    // for a valid terminating string.
    let mut buffer = [usize::MAX; MAX_CONFIG_BYTES / size_of::<usize>()];
    let header = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    let mut needed = 0u32;
    // SAFETY: this is the exact read-only service handle, with aligned,
    // initialized caller memory of the documented maximum size.
    unsafe { QueryServiceConfigW(handle, Some(header), MAX_CONFIG_BYTES as u32, &mut needed) }
        .map_err(|_| QueryError::Native)?;
    // SAFETY: success returned a complete header. Each field is a raw pointer
    // or a transparent integer wrapper; all are read by value. String slices
    // are subsequently bounded to this same owned allocation, never foreign
    // addresses. The buffer remains alive and unmodified through parse.
    let header = unsafe { header.read() };
    let words =
        unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u16>(), MAX_CONFIG_BYTES / 2) };
    Config::parse(words, header).ok_or(QueryError::Unsupported)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_pointer_and_multisz_parser() {
        let header_units = size_of::<QUERY_SERVICE_CONFIGW>() / 2;
        let mut words = [u16::MAX; 96];
        words[header_units..header_units + 5].copy_from_slice(&[65, 0, 66, 0, 0]);
        let pointer = |index: usize| PWSTR(words.as_ptr().wrapping_add(index).cast_mut());
        assert_eq!(
            dependencies(&words, pointer(header_units)),
            Some(vec![vec![65], vec![66]])
        );
        assert!(string(&words, pointer(0)).is_none());
        assert!(string(&words, pointer(words.len())).is_none());
        assert!(string(&words, pointer(header_units + 6)).is_none());
        assert_eq!(dependencies(&words, PWSTR::null()), Some(vec![]));
        let mut bad = [u16::MAX; 96];
        bad[header_units..header_units + 2].copy_from_slice(&[65, 0]);
        assert!(
            dependencies(
                &bad,
                PWSTR(bad.as_ptr().wrapping_add(header_units).cast_mut())
            )
            .is_none()
        );
    }
}
