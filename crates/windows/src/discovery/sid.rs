//! Own-process SID lookup; discovery rejects impersonating threads.
use super::IssueKind;
use rustyclear_domain::{NativeErrorCode, UserSid};
use std::fmt::Write;
use windows::{
    Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, HANDLE},
        Security::{
            GetLengthSid, GetTokenInformation, IsValidSid, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        System::Threading::{
            GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
        },
    },
    core::HRESULT,
};

#[derive(Clone, Copy)]
pub(super) struct ScopeFailure {
    pub kind: IssueKind,
    pub code: Option<NativeErrorCode>,
}

impl ScopeFailure {
    fn native(error: windows::core::Error) -> Self {
        Self {
            kind: IssueKind::NativeFailure,
            code: Some(NativeErrorCode::HResult(error.code().0)),
        }
    }

    fn malformed() -> Self {
        Self {
            kind: IssueKind::ScopeMismatch,
            code: None,
        }
    }
}

struct OwnedToken(HANDLE);
impl Drop for OwnedToken {
    fn drop(&mut self) {
        // SAFETY: this wrapper uniquely owns the successful token handle.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

pub(super) fn ensure_unimpersonated() -> Result<(), ScopeFailure> {
    let mut handle = HANDLE::default();
    // SAFETY: borrowed current-thread pseudo-handle, TOKEN_QUERY only, writable output.
    match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut handle) } {
        Ok(()) => {
            if handle.is_invalid() {
                return Err(ScopeFailure::malformed());
            }
            let _token = OwnedToken(handle);
            Err(ScopeFailure {
                kind: IssueKind::ImpersonatedThread,
                code: None,
            })
        }
        Err(error) if error.code() == HRESULT::from_win32(ERROR_NO_TOKEN.0) => Ok(()),
        Err(error) => Err(ScopeFailure::native(error)),
    }
}

pub(super) fn current_user_sid() -> Result<UserSid, ScopeFailure> {
    let mut handle = HANDLE::default();
    // SAFETY: borrowed own-process pseudo-handle, TOKEN_QUERY, initialized output slot.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) }
        .map_err(ScopeFailure::native)?;
    if handle.is_invalid() {
        return Err(ScopeFailure::malformed());
    }
    let token = OwnedToken(handle);
    let mut required = 0u32;
    // SAFETY: documented sizing query; no writable token-information buffer requested.
    match unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut required) } {
        Err(error) if error.code() == HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0) => {}
        Err(error) => return Err(ScopeFailure::native(error)),
        Ok(()) => return Err(ScopeFailure::malformed()),
    }
    let size = required as usize;
    if size < size_of::<TOKEN_USER>() || size > 16 * 1024 {
        return Err(ScopeFailure::malformed());
    }
    // usize alignment satisfies TOKEN_USER (pointer + DWORD) on Windows.
    let mut buffer = vec![0usize; size.div_ceil(size_of::<usize>())];
    let mut written = 0;
    // SAFETY: aligned, initialized allocation contains at least required bytes,
    // lifetime spans the call and all subsequent inspections.
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            required,
            &mut written,
        )
    }
    .map_err(ScopeFailure::native)?;
    let written = written as usize;
    if written < size_of::<TOKEN_USER>() || written > size {
        return Err(ScopeFailure::malformed());
    }
    // SAFETY: successful response initialized TOKEN_USER within an aligned, live buffer.
    let info = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let sid = info.User.Sid;
    let offset = (sid.0 as usize)
        .checked_sub(buffer.as_ptr() as usize)
        .ok_or_else(ScopeFailure::malformed)?;
    if offset < size_of::<TOKEN_USER>()
        || !offset.is_multiple_of(align_of::<u32>())
        || offset.checked_add(8).is_none_or(|end| end > written)
    {
        return Err(ScopeFailure::malformed());
    }
    // SAFETY: pointer lies in the allocation; inspect its bounded byte header
    // using the allocation base, not an unchecked external pointer.
    let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), written) };
    let count = usize::from(bytes[offset + 1]);
    let length = 8 + 4 * count;
    if count == 0 || count > 15 || offset.checked_add(length).is_none_or(|end| end > written) {
        return Err(ScopeFailure::malformed());
    }
    // SAFETY: complete SID header/subauthority extent is within initialized bytes.
    // The Windows API now receives only this bounded SID.
    if !unsafe { IsValidSid(sid) }.as_bool() || unsafe { GetLengthSid(sid) } as usize != length {
        return Err(ScopeFailure::malformed());
    }
    decode_sid(&bytes[offset..offset + length])
}

fn decode_sid(bytes: &[u8]) -> Result<UserSid, ScopeFailure> {
    if bytes.len() < 8 || bytes[0] != 1 {
        return Err(ScopeFailure::malformed());
    }
    let count = usize::from(bytes[1]);
    if count == 0 || count > 15 || bytes.len() != 8 + 4 * count {
        return Err(ScopeFailure::malformed());
    }
    let authority = u64::from_be_bytes([
        0, 0, bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let mut text = format!("S-1-{authority}");
    for &part in bytes[8..].as_chunks::<4>().0 {
        let subauthority = u32::from_le_bytes(part);
        write!(&mut text, "-{subauthority}").map_err(|_| ScopeFailure::malformed())?;
    }
    UserSid::new(text).map_err(|_| ScopeFailure::malformed())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sid_binary_bounds_and_authority_are_exact() {
        let sid = [1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            decode_sid(&sid)
                .map(|sid| sid.as_str().to_owned())
                .ok()
                .as_deref(),
            Some("S-1-5-21-4294967295")
        );
        assert!(decode_sid(&sid[..12]).is_err());
        let mut malformed = sid;
        malformed[1] = 16;
        assert!(decode_sid(&malformed).is_err());
    }
}
