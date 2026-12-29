//! The three documented read-only Windows Installer index/path APIs and exact
//! selected ProductState query. No database/cache/session open, product
//! configuration, source resolution or other-user context.
use rustyclear_domain::{
    EvidenceMsiContext, MAX_EVIDENCE_MSI_API_ATTEMPTS, MsiContext, UserSid, WindowsText,
};
use uuid::Uuid;
use windows::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
            ERROR_UNKNOWN_PRODUCT,
        },
        System::ApplicationInstallationAndServicing::{
            INSTALLPROPERTY_PRODUCTSTATE, INSTALLSTATE_ABSENT, INSTALLSTATE_LOCAL,
            INSTALLSTATE_MOREDATA, INSTALLSTATE_NOTUSED, INSTALLSTATE_SOURCE,
            INSTALLSTATE_SOURCEABSENT, MSIINSTALLCONTEXT, MSIINSTALLCONTEXT_MACHINE,
            MSIINSTALLCONTEXT_USERMANAGED, MSIINSTALLCONTEXT_USERUNMANAGED, MsiEnumClientsExW,
            MsiEnumComponentsExW, MsiGetComponentPathExW, MsiGetProductInfoExW,
        },
    },
    core::{PCWSTR, PWSTR},
};

const SID_CAPACITY: usize = 256;
const PATH_CAPACITY: usize = 32768;
pub(super) const SAME_INDEX_ATTEMPTS: u32 = 2;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Failure {
    Stopped,
    Limit,
    AccessDenied,
    Malformed,
    Native,
}
#[derive(Default)]
pub(super) struct Budget {
    attempts: u32,
    final_state: bool,
}
impl Budget {
    pub(super) fn attempts(&self) -> u32 {
        self.attempts
    }
    pub(super) fn remaining(&self) -> u32 {
        MAX_EVIDENCE_MSI_API_ATTEMPTS
            .saturating_sub(1)
            .saturating_sub(self.attempts)
    }
    pub(super) fn reserve_final_state(&mut self) {
        self.final_state = true;
    }
    pub(super) fn attempt(&mut self, checkpoint: &mut impl FnMut() -> bool) -> Result<(), Failure> {
        if !checkpoint() {
            return Err(Failure::Stopped);
        }
        let limit = MAX_EVIDENCE_MSI_API_ATTEMPTS - u32::from(!self.final_state);
        if self.attempts >= limit {
            return Err(Failure::Limit);
        }
        self.attempts += 1;
        Ok(())
    }
}
/// Only actual current own SID or machine NULL. The same exact selected
/// context is passed to the index and membership filter; peer contexts are
/// explicitly constructed from the same verified current owner.
pub(super) struct Context<'a> {
    pub tag: EvidenceMsiContext,
    pub native: MSIINSTALLCONTEXT,
    owner: Option<&'a UserSid>,
    sid_z: Vec<u16>,
}
impl<'a> Context<'a> {
    pub(super) fn new(tag: EvidenceMsiContext, owner: &'a UserSid) -> Self {
        let native = match tag {
            EvidenceMsiContext::Machine => MSIINSTALLCONTEXT_MACHINE,
            EvidenceMsiContext::CurrentUserManaged => MSIINSTALLCONTEXT_USERMANAGED,
            EvidenceMsiContext::CurrentUserUnmanaged => MSIINSTALLCONTEXT_USERUNMANAGED,
        };
        let owner = (tag != EvidenceMsiContext::Machine).then_some(owner);
        let sid_z = owner.map_or_else(Vec::new, |sid| {
            sid.as_str().encode_utf16().chain([0]).collect()
        });
        Self {
            tag,
            native,
            owner,
            sid_z,
        }
    }
    pub(super) fn selected(context: &MsiContext, owner: &'a UserSid) -> Option<Self> {
        // Defense in depth: no special all-users or built-in service SID can
        // become an explicit user-context MSI parameter, even if supplied by
        // an unexpectedly invalid caller. Production also verifies its token.
        if matches!(
            owner.as_str(),
            "S-1-1-0" | "S-1-5-18" | "S-1-5-19" | "S-1-5-20"
        ) {
            return None;
        }
        let tag = match context {
            MsiContext::Machine => EvidenceMsiContext::Machine,
            MsiContext::UserManaged(sid) if sid == owner => EvidenceMsiContext::CurrentUserManaged,
            MsiContext::UserUnmanaged(sid) if sid == owner => {
                EvidenceMsiContext::CurrentUserUnmanaged
            }
            _ => return None,
        };
        Some(Self::new(tag, owner))
    }
    fn pointer(&self) -> PCWSTR {
        if self.owner.is_some() {
            PCWSTR(self.sid_z.as_ptr())
        } else {
            PCWSTR::null()
        }
    }
    fn matches(&self, native: MSIINSTALLCONTEXT, sid: &[u16; SID_CAPACITY], units: u32) -> bool {
        if self.native != native {
            return false;
        }
        let units = units as usize;
        if units >= sid.len() || sid[units] != 0 || sid[..units].contains(&0) {
            return false;
        }
        match self.owner {
            None => units == 0,
            Some(_) => {
                units + 1 == self.sid_z.len()
                    && sid.first().is_some_and(|&unit| matches!(unit, 83 | 115))
                    && sid[1..units] == self.sid_z[1..units]
            }
        }
    }
}
fn guid(code: &[u16; 39]) -> Option<Uuid> {
    if code[0] != 123 || code[37] != 125 || code[38] != 0 || code[..38].contains(&0) {
        return None;
    }
    let value = Uuid::parse_str(&String::from_utf16(&code[..38]).ok()?).ok()?;
    (!value.is_nil()).then_some(value)
}
fn guid_string(id: Uuid) -> [u16; 39] {
    // UUID's canonical hyphenated representation has exactly 36 ASCII chars.
    let mut result = [0; 39];
    for (slot, unit) in result
        .iter_mut()
        .zip(format!("{{{}}}", id.hyphenated()).encode_utf16())
    {
        *slot = unit;
    }
    result
}
fn native_failure(code: u32) -> Failure {
    if code == ERROR_ACCESS_DENIED.0 {
        Failure::AccessDenied
    } else {
        Failure::Native
    }
}
/// Single index query. The caller increments only after a successful row;
/// retry only the same index and only within the fixed returned-SID bound.
fn enumeration(
    context: &Context<'_>,
    index: u32,
    component: Option<Uuid>,
    budget: &mut Budget,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<Option<Uuid>, Failure> {
    let component = component.map(guid_string);
    for _ in 0..SAME_INDEX_ATTEMPTS {
        budget.attempt(checkpoint)?;
        let mut code = [0u16; 39];
        let mut actual = MSIINSTALLCONTEXT(0);
        let mut sid = [0u16; SID_CAPACITY];
        let mut units = sid.len() as u32;
        // SAFETY: pinned windows0.61.3 signatures, explicit single context,
        // current exact SID or NULL machine, fixed initialized GUID/SID buffers.
        // No requested product properties, component paths or configuration here.
        let result = unsafe {
            if let Some(component) = &component {
                MsiEnumClientsExW(
                    PCWSTR(component.as_ptr()),
                    context.pointer(),
                    context.native,
                    index,
                    Some(&mut code),
                    Some(&mut actual),
                    Some(PWSTR(sid.as_mut_ptr())),
                    Some(&mut units),
                )
            } else {
                MsiEnumComponentsExW(
                    context.pointer(),
                    context.native.0 as u32,
                    index,
                    Some(&mut code),
                    Some(&mut actual),
                    Some(PWSTR(sid.as_mut_ptr())),
                    Some(&mut units),
                )
            }
        };
        if result == ERROR_NO_MORE_ITEMS.0 {
            return Ok(None);
        }
        if result == ERROR_MORE_DATA.0 {
            if units as usize >= SID_CAPACITY {
                return Err(Failure::Limit);
            }
            continue;
        }
        if result != ERROR_SUCCESS.0 {
            return Err(native_failure(result));
        }
        if !context.matches(actual, &sid, units) {
            return Err(Failure::Malformed);
        }
        return guid(&code).map(Some).ok_or(Failure::Malformed);
    }
    Err(Failure::Limit)
}
pub(super) fn component(
    context: &Context<'_>,
    index: u32,
    budget: &mut Budget,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<Option<Uuid>, Failure> {
    enumeration(context, index, None, budget, checkpoint)
}
pub(super) fn client(
    context: &Context<'_>,
    component: Uuid,
    index: u32,
    budget: &mut Budget,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<Option<Uuid>, Failure> {
    enumeration(context, index, Some(component), budget, checkpoint)
}
/// Exact selected installed ProductState only. No LocalPackage/other-client
/// properties; advertised/noninstalled states are not membership evidence.
pub(super) fn installed(
    context: &Context<'_>,
    product: Uuid,
    budget: &mut Budget,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<bool, Failure> {
    budget.attempt(checkpoint)?;
    let code = guid_string(product);
    let mut value = [0u16; 16];
    let mut units = value.len() as u32;
    // SAFETY: fixed exact selected ProductCode+context+actual own SID; only state.
    let result = unsafe {
        MsiGetProductInfoExW(
            PCWSTR(code.as_ptr()),
            context.pointer(),
            context.native,
            INSTALLPROPERTY_PRODUCTSTATE,
            Some(PWSTR(value.as_mut_ptr())),
            Some(&mut units),
        )
    };
    if result == ERROR_MORE_DATA.0 {
        return Err(Failure::Limit);
    }
    if result == ERROR_UNKNOWN_PRODUCT.0 {
        return Ok(false);
    }
    if result != ERROR_SUCCESS.0 {
        return Err(native_failure(result));
    }
    let length = units as usize;
    if length >= value.len() || value[length] != 0 || value[..length].contains(&0) {
        return Err(Failure::Malformed);
    }
    Ok(value[..length] == [53])
}
pub(super) enum KeyPath {
    NotLocal,
    Local(WindowsText),
}
/// Only a component already verified as registered to the selected installed
/// product, and only if a current emitted file index is available. The caller
/// must discard nonmatching/outside/registry paths without opening them.
pub(super) fn key_path(
    context: &Context<'_>,
    product: Uuid,
    component: Uuid,
    budget: &mut Budget,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<KeyPath, Failure> {
    budget.attempt(checkpoint)?;
    let product = guid_string(product);
    let component = guid_string(component);
    let mut path = vec![u16::MAX; PATH_CAPACITY];
    let mut units = path.len() as u32;
    // SAFETY: fixed exact selected product/component/context/SID only, bounded
    // writable UTF-16 metadata buffer. Never resolve sources or use MSI provide.
    let state = unsafe {
        MsiGetComponentPathExW(
            PCWSTR(product.as_ptr()),
            PCWSTR(component.as_ptr()),
            context.pointer(),
            Some(context.native),
            Some(PWSTR(path.as_mut_ptr())),
            Some(&mut units),
        )
    };
    if state == INSTALLSTATE_MOREDATA {
        return Err(Failure::Limit);
    }
    if state != INSTALLSTATE_LOCAL {
        return if [
            INSTALLSTATE_ABSENT,
            INSTALLSTATE_NOTUSED,
            INSTALLSTATE_SOURCE,
            INSTALLSTATE_SOURCEABSENT,
        ]
        .contains(&state)
        {
            Ok(KeyPath::NotLocal)
        } else {
            Err(Failure::Native)
        };
    }
    let length = path
        .iter()
        .position(|&unit| unit == 0)
        .ok_or(Failure::Malformed)?;
    // Strict actual terminator and consistent returned length (including or
    // excluding NUL); unchanged capacity or truncated response is not proof.
    if length == 0 || (units as usize != length && units as usize != length + 1) {
        return Err(Failure::Malformed);
    }
    path.truncate(length);
    WindowsText::new(path)
        .map(KeyPath::Local)
        .map_err(|_| Failure::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn index_guid_and_context_are_exact_and_budget_reserves_attempts() {
        let id = Uuid::from_u128(42);
        assert_eq!(guid(&guid_string(id)), Some(id));
        assert_eq!(guid(&guid_string(Uuid::nil())), None);
        let mut malformed = guid_string(id);
        malformed[38] = 65;
        assert_eq!(guid(&malformed), None);
        let owner = UserSid::new("S-1-5-21-1-2-3-1001".to_owned()).expect("synthetic SID");
        let everyone = UserSid::new("S-1-1-0".into()).expect("synthetic special SID");
        assert!(Context::selected(&MsiContext::UserManaged(everyone.clone()), &everyone).is_none());
        let ctx = Context::new(EvidenceMsiContext::CurrentUserManaged, &owner);
        let mut sid = [0; SID_CAPACITY];
        let count = ctx.sid_z.len() - 1;
        sid[..=count].copy_from_slice(&ctx.sid_z);
        assert!(ctx.matches(MSIINSTALLCONTEXT_USERMANAGED, &sid, count as u32));
        assert!(!ctx.matches(MSIINSTALLCONTEXT_USERUNMANAGED, &sid, count as u32));
        sid[count - 1] = 50;
        assert!(!ctx.matches(MSIINSTALLCONTEXT_USERMANAGED, &sid, count as u32));
        let mut budget = Budget {
            attempts: MAX_EVIDENCE_MSI_API_ATTEMPTS - 2,
            final_state: false,
        };
        assert!(budget.attempt(&mut || true).is_ok());
        assert!(matches!(budget.attempt(&mut || true), Err(Failure::Limit)));
        budget.reserve_final_state();
        assert!(budget.attempt(&mut || true).is_ok());
        assert!(matches!(budget.attempt(&mut || true), Err(Failure::Limit)));
    }
}
