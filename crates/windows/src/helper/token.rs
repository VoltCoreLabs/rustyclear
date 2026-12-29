//! Exact token scope checks for a same-owner, non-elevated diagnostic pipe.
use super::{HelperError, OwnedHandle, native_error};
use rustyclear_domain::UserSid;
use windows::{
    Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, HANDLE},
        Security::{
            GetLengthSid, GetTokenInformation, IsValidSid, PSID, RevertToSelf,
            SecurityIdentification, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_LINKED_TOKEN,
            TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_STATISTICS, TOKEN_USER, TokenElevation,
            TokenElevationType, TokenElevationTypeFull, TokenElevationTypeLimited,
            TokenImpersonation, TokenImpersonationLevel, TokenIntegrityLevel, TokenLinkedToken,
            TokenLogonSid, TokenPrimary, TokenSessionId, TokenStatistics, TokenType, TokenUser,
        },
        System::{
            Pipes::ImpersonateNamedPipeClient,
            Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
        },
    },
    core::HRESULT,
};

const MAX_TOKEN_BYTES: usize = 16 * 1024;
const SE_GROUP_LOGON_ID: u32 = 0xc000_0000;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) user: UserSid,
    pub logon: UserSid,
    session: u32,
}

struct TokenBytes {
    words: Vec<usize>,
    written: usize,
}

impl TokenBytes {
    fn query(
        token: HANDLE,
        class: TOKEN_INFORMATION_CLASS,
        minimum: usize,
    ) -> Result<Self, HelperError> {
        let mut required = 0u32;
        // SAFETY: documented sizing query, live TOKEN_QUERY handle, writable length.
        match unsafe { GetTokenInformation(token, class, None, 0, &mut required) } {
            Err(error) if error.code() == HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0) => {}
            Err(error) => return Err(native_error("GetTokenInformation(size)", error)),
            Ok(()) => return Err(HelperError::MalformedNativeResponse),
        }
        let size = required as usize;
        if size < minimum || size > MAX_TOKEN_BYTES {
            return Err(HelperError::MalformedNativeResponse);
        }
        let mut words = vec![0usize; size.div_ceil(size_of::<usize>())];
        let mut written = 0u32;
        // SAFETY: aligned, initialized allocation of >= required bytes, live
        // read-only token handle and writable returned-size slot.
        unsafe {
            GetTokenInformation(
                token,
                class,
                Some(words.as_mut_ptr().cast()),
                required,
                &mut written,
            )
        }
        .map_err(|error| native_error("GetTokenInformation", error))?;
        let written = written as usize;
        if written < minimum || written > size {
            return Err(HelperError::MalformedNativeResponse);
        }
        Ok(Self { words, written })
    }

    fn sid_at(&self, sid: PSID, minimum_offset: usize) -> Result<UserSid, HelperError> {
        let offset = (sid.0 as usize)
            .checked_sub(self.words.as_ptr() as usize)
            .ok_or(HelperError::MalformedNativeResponse)?;
        if offset < minimum_offset
            || !offset.is_multiple_of(align_of::<u32>())
            || offset.checked_add(8).is_none_or(|end| end > self.written)
        {
            return Err(HelperError::MalformedNativeResponse);
        }
        // SAFETY: the successful native token reply is in one live initialized
        // allocation. SID header offsets were checked before inspection.
        let bytes =
            unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.written) };
        let count = usize::from(bytes[offset + 1]);
        let length = 8 + 4 * count;
        if count == 0
            || count > 15
            || offset
                .checked_add(length)
                .is_none_or(|end| end > self.written)
        {
            return Err(HelperError::MalformedNativeResponse);
        }
        // SAFETY: entire SID range was checked before the native validity/length queries.
        if !unsafe { IsValidSid(sid) }.as_bool() || unsafe { GetLengthSid(sid) } as usize != length
        {
            return Err(HelperError::MalformedNativeResponse);
        }
        crate::token_sid::decode_sid(&bytes[offset..offset + length])
            .ok_or(HelperError::MalformedNativeResponse)
    }
}

fn dword(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<u32, HelperError> {
    let mut value = 0u32;
    let mut written = 0u32;
    // SAFETY: call sites select fixed DWORD-sized token fields; initialized aligned
    // output of exactly 4 bytes, and exact returned byte count is checked.
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some((&mut value as *mut u32).cast()),
            size_of::<u32>() as u32,
            &mut written,
        )
    }
    .map_err(|error| native_error("GetTokenInformation(DWORD)", error))?;
    if written != size_of::<u32>() as u32 {
        return Err(HelperError::MalformedNativeResponse);
    }
    Ok(value)
}

fn token_user(token: HANDLE) -> Result<UserSid, HelperError> {
    let buffer = TokenBytes::query(token, TokenUser, size_of::<TOKEN_USER>())?;
    // SAFETY: aligned and sufficiently large initialized TokenUser reply.
    let info = unsafe { &*buffer.words.as_ptr().cast::<TOKEN_USER>() };
    buffer.sid_at(info.User.Sid, size_of::<TOKEN_USER>())
}

fn token_logon(token: HANDLE) -> Result<UserSid, HelperError> {
    let buffer = TokenBytes::query(token, TokenLogonSid, size_of::<TOKEN_GROUPS>())?;
    // SAFETY: TOKEN_GROUPS minimum includes its first SID_AND_ATTRIBUTES, which
    // is accessed only after the actual group count is validated as exactly one.
    let groups = unsafe { &*buffer.words.as_ptr().cast::<TOKEN_GROUPS>() };
    if groups.GroupCount != 1
        || groups.Groups[0].Attributes & SE_GROUP_LOGON_ID != SE_GROUP_LOGON_ID
    {
        return Err(HelperError::ScopeMismatch);
    }
    let sid = buffer.sid_at(groups.Groups[0].Sid, size_of::<TOKEN_GROUPS>())?;
    if !sid
        .as_str()
        .strip_prefix("S-1-5-5-")
        .is_some_and(|tail| tail.split('-').count() == 2)
    {
        return Err(HelperError::ScopeMismatch);
    }
    Ok(sid)
}

fn integrity_sid(token: HANDLE) -> Result<UserSid, HelperError> {
    let buffer = TokenBytes::query(
        token,
        TokenIntegrityLevel,
        size_of::<TOKEN_MANDATORY_LABEL>(),
    )?;
    // SAFETY: aligned and sufficiently large initialized integrity-label reply.
    let info = unsafe { &*buffer.words.as_ptr().cast::<TOKEN_MANDATORY_LABEL>() };
    buffer.sid_at(info.Label.Sid, size_of::<TOKEN_MANDATORY_LABEL>())
}
fn require_medium_integrity(token: HANDLE) -> Result<(), HelperError> {
    // Exact ordinary medium; never conflate low, high, system or special levels.
    if integrity_sid(token)?.as_str() != "S-1-16-8192" {
        return Err(HelperError::ScopeMismatch);
    }
    Ok(())
}

fn identity(token: HANDLE, impersonating: bool) -> Result<Identity, HelperError> {
    let expected_type = if impersonating {
        TokenImpersonation
    } else {
        TokenPrimary
    };
    if dword(token, TokenType)? != expected_type.0 as u32 || dword(token, TokenElevation)? != 0 {
        return Err(HelperError::ScopeMismatch);
    }
    if impersonating && dword(token, TokenImpersonationLevel)? != SecurityIdentification.0 as u32 {
        return Err(HelperError::ScopeMismatch);
    }
    require_medium_integrity(token)?;
    let session = dword(token, TokenSessionId)?;
    if session == 0 {
        return Err(HelperError::ScopeMismatch);
    }
    Ok(Identity {
        user: token_user(token)?,
        logon: token_logon(token)?,
        session,
    })
}

fn require_unimpersonated() -> Result<(), HelperError> {
    let mut token = HANDLE::default();
    // SAFETY: current-thread pseudo-handle, TOKEN_QUERY only, valid writable output.
    match unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) } {
        Ok(()) => {
            let _token = OwnedHandle::new(token)?;
            Err(HelperError::ScopeMismatch)
        }
        Err(error) if error.code() == HRESULT::from_win32(ERROR_NO_TOKEN.0) => Ok(()),
        Err(error) => Err(native_error("OpenThreadToken", error)),
    }
}

fn process_token(process: HANDLE) -> Result<OwnedHandle, HelperError> {
    let mut token = HANDLE::default();
    // SAFETY: caller provides a live own/actual peer process handle, TOKEN_QUERY
    // only, writable output. No privileges or token contents are modified.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }
        .map_err(|error| native_error("OpenProcessToken", error))?;
    OwnedHandle::new(token)
}
pub(super) fn primary_for_process(process: HANDLE) -> Result<Identity, HelperError> {
    let token = process_token(process)?;
    identity(token.0, false)
}

/// Gate only this supplied endpoint process; a same-owner untrusted peer token
/// does not independently establish a peer executable architecture.
pub(super) fn current_identity() -> Result<Identity, HelperError> {
    require_unimpersonated()?;
    let host = crate::probe_host().map_err(|_| HelperError::Unsupported)?;
    if host.elevated
        || host.native_arch != crate::Architecture::X64
        || host.process_arch != crate::Architecture::X64
    {
        return Err(HelperError::Unsupported);
    }
    // SAFETY: own current-process pseudo-handle, borrowed, never closed.
    primary_for_process(unsafe { GetCurrentProcess() })
}

struct RevertGuard;
impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: this thread successfully impersonated the actual message sender.
        // If reverting fails, continuing this process in the wrong identity is
        // unsafe. Microsoft documents that the application should shut down.
        if unsafe { RevertToSelf() }.is_err() {
            std::process::abort();
        }
    }
}

/// Only after reading a complete pipe message; the last message's actual
/// identification token, not request payload claims, supplies the peer identity.
fn query_message_peer<T>(
    pipe: HANDLE,
    check: impl FnOnce(HANDLE) -> Result<T, HelperError>,
) -> Result<T, HelperError> {
    require_unimpersonated()?;
    // SAFETY: live connected named-pipe server handle after a successful read.
    unsafe { ImpersonateNamedPipeClient(pipe) }
        .map_err(|error| native_error("ImpersonateNamedPipeClient", error))?;
    let _revert = RevertGuard;
    let mut token = HANDLE::default();
    // SAFETY: current impersonating thread, OpenAsSelf for query access only.
    unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) }
        .map_err(|error| native_error("OpenThreadToken(peer)", error))?;
    let token = OwnedHandle::new(token)?;
    check(token.0)
    // Token drops before RevertGuard; only private token query callbacks, no target I/O or logging.
}
pub(super) fn message_peer(pipe: HANDLE) -> Result<Identity, HelperError> {
    query_message_peer(pipe, |token| identity(token, true))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PairedRole {
    MediumLimited,
    HighFull,
}
impl PairedRole {
    fn opposite(self) -> Self {
        match self {
            Self::MediumLimited => Self::HighFull,
            Self::HighFull => Self::MediumLimited,
        }
    }
}

// Exact actual token scope, not a claimed PID or account supplied over the pipe.
// A UAC split token's linked logon session can have a DIFFERENT logon SID/LUID.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct PairedIdentity {
    scope: Identity,
    authentication_id: (u32, i32),
    role: PairedRole,
}
impl PairedIdentity {
    pub(super) fn logon(&self) -> &UserSid {
        &self.scope.logon
    }
    fn counterpart(&self, other: &Self) -> bool {
        self.role.opposite() == other.role
            && self.scope.user == other.scope.user
            && self.scope.session == other.scope.session
            && self.authentication_id != other.authentication_id
    }
}
pub(super) struct SplitPair {
    pub(super) own: PairedIdentity,
    pub(super) linked: PairedIdentity,
}
fn paired_identity(
    token: HANDLE,
    role: PairedRole,
    impersonating: bool,
) -> Result<PairedIdentity, HelperError> {
    let expected_type = if impersonating {
        TokenImpersonation
    } else {
        TokenPrimary
    };
    let (integrity, elevation, elevation_type) = match role {
        PairedRole::MediumLimited => ("S-1-16-8192", 0, TokenElevationTypeLimited),
        PairedRole::HighFull => ("S-1-16-12288", 1, TokenElevationTypeFull),
    };
    if dword(token, TokenType)? != expected_type.0 as u32
        || dword(token, TokenElevation)? != elevation
        || dword(token, TokenElevationType)? != elevation_type.0 as u32
        || integrity_sid(token)?.as_str() != integrity
        || (impersonating
            && dword(token, TokenImpersonationLevel)? != SecurityIdentification.0 as u32)
    {
        return Err(HelperError::ScopeMismatch);
    }
    let mut stats = TOKEN_STATISTICS::default();
    let mut written = 0u32;
    let size = size_of::<TOKEN_STATISTICS>() as u32;
    // SAFETY: exact initialized fixed type and size from read-only actual token.
    unsafe {
        GetTokenInformation(
            token,
            TokenStatistics,
            Some((&mut stats as *mut TOKEN_STATISTICS).cast()),
            size,
            &mut written,
        )
    }
    .map_err(|error| native_error("GetTokenInformation(TokenStatistics)", error))?;
    let authentication_id = (
        stats.AuthenticationId.LowPart,
        stats.AuthenticationId.HighPart,
    );
    let session = dword(token, TokenSessionId)?;
    if written != size
        || stats.TokenType != expected_type
        || authentication_id == (0, 0)
        || session == 0
    {
        return Err(HelperError::ScopeMismatch);
    }
    Ok(PairedIdentity {
        scope: Identity {
            user: token_user(token)?,
            logon: token_logon(token)?,
            session,
        },
        authentication_id,
        role,
    })
}
fn linked_primary(token: HANDLE) -> Result<OwnedHandle, HelperError> {
    let mut linked = TOKEN_LINKED_TOKEN::default();
    let mut written = 0u32;
    let size = size_of::<TOKEN_LINKED_TOKEN>() as u32;
    // SAFETY: primary token with TOKEN_QUERY, exact aligned output, Windows
    // returns one owned linked-token handle. Never duplicate, adjust or use it.
    unsafe {
        GetTokenInformation(
            token,
            TokenLinkedToken,
            Some((&mut linked as *mut TOKEN_LINKED_TOKEN).cast()),
            size,
            &mut written,
        )
    }
    .map_err(|error| native_error("GetTokenInformation(TokenLinkedToken)", error))?;
    let token = OwnedHandle::new(linked.LinkedToken)?;
    if written != size {
        return Err(HelperError::MalformedNativeResponse);
    }
    Ok(token)
}
/// Exact role-specific primary split pair. Unsupported alternate credentials or
/// non-split/identification-only linked primary are rejected, not downgraded.
pub(super) fn current_pair(role: PairedRole) -> Result<SplitPair, HelperError> {
    require_unimpersonated()?;
    let host = crate::probe_host().map_err(|_| HelperError::Unsupported)?;
    if host.native_arch != crate::Architecture::X64
        || host.process_arch != crate::Architecture::X64
        || host.elevated != (role == PairedRole::HighFull)
    {
        return Err(HelperError::Unsupported);
    }
    let own_token = process_token(unsafe { GetCurrentProcess() })?;
    let own = paired_identity(own_token.0, role, false)?;
    let linked_token = linked_primary(own_token.0)?;
    let linked = paired_identity(linked_token.0, role.opposite(), false)?;
    if !own.counterpart(&linked) {
        return Err(HelperError::ScopeMismatch);
    }
    Ok(SplitPair { own, linked })
}
pub(super) fn paired_primary_for_process(
    process: HANDLE,
    role: PairedRole,
) -> Result<PairedIdentity, HelperError> {
    let token = process_token(process)?;
    paired_identity(token.0, role, false)
}
pub(super) fn paired_message_peer(
    pipe: HANDLE,
    role: PairedRole,
) -> Result<PairedIdentity, HelperError> {
    // Linked-token query is never made while impersonating; compare separately
    // against the server's previously captured actual paired-primary snapshot.
    query_message_peer(pipe, |token| paired_identity(token, role, true))
}

#[cfg(test)]
mod paired_tests {
    use super::*;
    #[test]
    fn paired_roles_need_exact_account_session_and_distinct_authentication_ids() {
        let identity = |role, session, auth, user: &str, logon: &str| PairedIdentity {
            scope: Identity {
                user: UserSid::new(user.into()).expect("fixture SID"),
                logon: UserSid::new(logon.into()).expect("fixture logon"),
                session,
            },
            authentication_id: auth,
            role,
        };
        let medium = identity(
            PairedRole::MediumLimited,
            1,
            (1, 0),
            "S-1-5-21-1",
            "S-1-5-5-1-1",
        );
        let high = identity(PairedRole::HighFull, 1, (2, 0), "S-1-5-21-1", "S-1-5-5-1-2");
        assert!(medium.counterpart(&high));
        assert!(high.counterpart(&medium));
        assert!(!medium.counterpart(&medium));
        assert!(!medium.counterpart(&identity(
            PairedRole::HighFull,
            2,
            (2, 0),
            "S-1-5-21-1",
            "S-1-5-5-1-2"
        )));
        assert!(!medium.counterpart(&identity(
            PairedRole::HighFull,
            1,
            (2, 0),
            "S-1-5-21-2",
            "S-1-5-5-1-2"
        )));
        assert!(!medium.counterpart(&identity(
            PairedRole::HighFull,
            1,
            (1, 0),
            "S-1-5-21-1",
            "S-1-5-5-1-2"
        )));
        assert!(high != identity(PairedRole::HighFull, 1, (2, 0), "S-1-5-21-1", "S-1-5-5-1-3"));
    }
}
