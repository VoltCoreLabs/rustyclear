//! Explicit MSI registered containing-key context only. The numeric locator is
//! an ambiguous value syntax unless it has one documented terminal backslash.
//! No named/default/workaround probe, no registry enumeration or payload read.
use rustyclear_domain::{
    EvidenceMsiContext, EvidenceMsiRegistryKey, EvidenceMsiRegistryOrigin,
    EvidenceMsiRegistryOutcome as Outcome, MAX_EVIDENCE_MSI_REGISTRY_METADATA_ATTEMPTS,
    RegistryHive, RegistryView, UserSid, WindowsText, classify_shared_msi_registry_key,
};
use windows::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, FILETIME},
        System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_QUERY_VALUE, REG_LINK, REG_OPTION_OPEN_LINK,
            REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW,
        },
    },
    core::{PCWSTR, w},
};

#[derive(Default)]
pub(super) struct Budget {
    attempts: u32,
    limited: bool,
}
impl Budget {
    pub(super) fn attempts(&self) -> u32 {
        self.attempts
    }
    pub(super) fn limited(&self) -> bool {
        self.limited
    }
    fn enough(&mut self, calls: u32) -> bool {
        if calls > MAX_EVIDENCE_MSI_REGISTRY_METADATA_ATTEMPTS.saturating_sub(self.attempts) {
            self.limited = true;
            false
        } else {
            true
        }
    }
    fn attempt(&mut self, checkpoint: &mut impl FnMut() -> bool) -> bool {
        if !checkpoint() {
            return false;
        }
        if !self.enough(1) {
            return false;
        }
        self.attempts += 1;
        true
    }
}
/// A private, domain-classified literal shared key. No caller-supplied
/// arbitrary hive/view/path reaches the registry open function.
struct Locator {
    hive: RegistryHive,
    key: WindowsText,
    origin: EvidenceMsiRegistryOrigin,
}
fn parse(
    raw: &WindowsText,
    context: EvidenceMsiContext,
    owner: &UserSid,
) -> Result<Locator, Outcome> {
    let units = raw.as_wide();
    // Distinguish numeric registry syntax from ordinary drive/path outputs.
    // Unknown numeric roots are explicitly unsupported, never DOS paths.
    if units.len() < 3
        || !matches!(units[0], 48..=57)
        || !matches!(units[1], 48..=57)
        || units[2] != 58
    {
        return Err(Outcome::NoLocalRegistryLocator);
    }
    if units.get(3) != Some(&92) {
        return Err(Outcome::UnapprovedKey);
    }
    let hive = match &units[..2] {
        [48 | 50, 49] if context != EvidenceMsiContext::Machine => {
            RegistryHive::User(owner.clone())
        }
        [48 | 50, 50] if context == EvidenceMsiContext::Machine => RegistryHive::Machine,
        _ => return Err(Outcome::UnsupportedHiveView),
    };
    // Official MSI format distinguishes a subkey by a terminal slash. Never
    // split a nonterminal string into a value/default: value names can contain
    // backslashes and no structured value-name delimiter is returned.
    if units.last() != Some(&92) {
        return Err(Outcome::AmbiguousValue);
    }
    if units.len() < 6 || units.get(units.len() - 2) == Some(&92) {
        return Err(Outcome::UnapprovedKey);
    }
    let key =
        WindowsText::new(units[4..units.len() - 1].to_vec()).map_err(|_| Outcome::UnapprovedKey)?;
    let origin = classify_shared_msi_registry_key(&hive, &key).ok_or(Outcome::UnapprovedKey)?;
    Ok(Locator { hive, key, origin })
}
struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.0) };
    }
}
fn ordinary(key: &Key, budget: &mut Budget, checkpoint: &mut impl FnMut() -> bool) -> Option<bool> {
    if !budget.attempt(checkpoint) {
        return None;
    }
    let mut kind = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    // SAFETY: held read/query handle; reserved literal link marker type/size
    // only, lpData NULL. Never obtain a link destination or any value bytes.
    let result = unsafe {
        RegQueryValueExW(
            key.0,
            w!("SymbolicLinkValue"),
            None,
            Some(&mut kind),
            None,
            Some(&mut size),
        )
    };
    if result == ERROR_FILE_NOT_FOUND {
        Some(true)
    } else if result == ERROR_SUCCESS {
        Some(kind != REG_LINK)
    } else {
        None
    }
}
fn open_child(
    parent: HKEY,
    part: &[u16],
    budget: &mut Budget,
    checkpoint: &mut impl FnMut() -> bool,
) -> Option<Key> {
    if part.is_empty()
        || part.len() > 255
        || part.contains(&0)
        || part.contains(&92)
        || !budget.attempt(checkpoint)
    {
        return None;
    }
    let mut name = part.to_vec();
    name.push(0);
    let mut opened = HKEY::default();
    // SAFETY: exactly one domain-approved key name under the held parent.
    // Native x64 Shared branch, no guessed WOW64 flag/fallback; open the link
    // itself rather than follow it. No enumeration or mutation access.
    let status = unsafe {
        RegOpenKeyExW(
            parent,
            PCWSTR(name.as_ptr()),
            Some(REG_OPTION_OPEN_LINK.0),
            KEY_QUERY_VALUE,
            &mut opened,
        )
    };
    if status != ERROR_SUCCESS || opened.is_invalid() {
        return None;
    }
    let key = Key(opened);
    ordinary(&key, budget, checkpoint)
        .filter(|ordinary| *ordinary)
        .map(|_| key)
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    last_write: u64,
    subkeys: u32,
    values: u32,
}
fn stamp(key: &Key, budget: &mut Budget, checkpoint: &mut impl FnMut() -> bool) -> Option<Stamp> {
    if !budget.attempt(checkpoint) {
        return None;
    }
    let mut time = FILETIME::default();
    let mut subkeys = 0;
    let mut values = 0;
    // SAFETY: exact held approved leaf key, initialized metadata count/time
    // outputs only. No class, value name, byte length or child enumeration.
    let result = unsafe {
        RegQueryInfoKeyW(
            key.0,
            None,
            None,
            None,
            Some(&mut subkeys),
            None,
            None,
            Some(&mut values),
            None,
            None,
            None,
            Some(&mut time),
        )
    };
    if result != ERROR_SUCCESS {
        return None;
    }
    let last_write = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    (last_write != 0).then_some(Stamp {
        last_write,
        subkeys,
        values,
    })
}
/// Re-open only this already domain-approved exact containing-key locator.
/// Each component remains held during descent. Used both initially and for
/// final logical-name re-establishment, not to inspect alternative paths.
fn open_chain(
    locator: &Locator,
    owner: &UserSid,
    budget: &mut Budget,
    checkpoint: &mut impl FnMut() -> bool,
) -> Option<Vec<Key>> {
    let components = locator.key.as_wide().split(|unit| *unit == 92);
    let n = components.clone().count() + usize::from(matches!(locator.hive, RegistryHive::User(_)));
    let mut keys = Vec::with_capacity(n);
    let root = match &locator.hive {
        RegistryHive::Machine => HKEY_LOCAL_MACHINE,
        RegistryHive::User(sid) if sid == owner => {
            let sid: Vec<u16> = sid.as_str().encode_utf16().collect();
            keys.push(open_child(HKEY_USERS, &sid, budget, checkpoint)?);
            HKEY_USERS
        }
        _ => return None,
    };
    for part in components {
        let parent = keys.last().map_or(root, |key| key.0);
        keys.push(open_child(parent, part, budget, checkpoint)?);
    }
    Some(keys)
}
struct Held {
    raw: WindowsText,
    locator: Locator,
    keys: Vec<Key>,
    stamp: Stamp,
}
impl Held {
    fn open(
        raw: &WindowsText,
        locator: Locator,
        owner: &UserSid,
        budget: &mut Budget,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Option<Self> {
        let components = locator.key.as_wide().split(|unit| *unit == 92);
        let n = components.count() + usize::from(matches!(locator.hive, RegistryHive::User(_)));
        // Reserve worst-case quota for initial open+link+leaf stamp, final
        // same-held link/stamp, final exact same logical chain reopen+stamp and
        // one retained leaf stamp recheck. Actual attempts never refunded.
        if !budget.enough(u32::try_from(n.checked_mul(5)?.checked_add(4)?).ok()?) {
            return None;
        }
        let keys = open_chain(&locator, owner, budget, checkpoint)?;
        let stamp = stamp(keys.last()?, budget, checkpoint)?;
        Some(Self {
            raw: raw.clone(),
            locator,
            keys,
            stamp,
        })
    }
    fn current(
        &self,
        raw: &WindowsText,
        owner: &UserSid,
        budget: &mut Budget,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Outcome {
        if raw != &self.raw {
            return Outcome::KeyChanged;
        }
        for key in &self.keys {
            match ordinary(key, budget, checkpoint) {
                Some(true) => {}
                Some(false) => return Outcome::KeyChanged,
                None => return Outcome::KeyUnavailable,
            }
        }
        let Some(old_leaf) = self.keys.last() else {
            return Outcome::KeyUnavailable;
        };
        match stamp(old_leaf, budget, checkpoint) {
            Some(actual) if actual == self.stamp => {}
            Some(_) => return Outcome::KeyChanged,
            None => return Outcome::KeyUnavailable,
        }
        // A retained registry handle may remain valid after rename. Reopen
        // the EXACT same approved logical key, no alternative probe, and
        // compare its metadata with the original retained leaf. This is a
        // best-effort sampled logical context, not a physical key identity or
        // atomic guarantee against another writer/the same SID.
        let Some(fresh) = open_chain(&self.locator, owner, budget, checkpoint) else {
            return Outcome::KeyUnavailable;
        };
        let Some(new_leaf) = fresh.last() else {
            return Outcome::KeyUnavailable;
        };
        match (
            stamp(new_leaf, budget, checkpoint),
            stamp(old_leaf, budget, checkpoint),
        ) {
            (Some(actual), Some(retained)) if actual == self.stamp && retained == self.stamp => {
                Outcome::ObservedKey
            }
            (Some(_), Some(_)) => Outcome::KeyChanged,
            _ => Outcome::KeyUnavailable,
        }
    }
    fn project(self) -> EvidenceMsiRegistryKey {
        EvidenceMsiRegistryKey {
            origin: self.locator.origin,
            hive: self.locator.hive,
            view: RegistryView::Shared,
            key: self.locator.key,
            last_write: self.stamp.last_write,
            subkeys: self.stamp.subkeys,
            values: self.stamp.values,
        }
    }
}
pub(super) struct Proof {
    pub outcome: Outcome,
    held: Option<Held>,
}
impl Proof {
    pub(super) fn status(outcome: Outcome) -> Self {
        Self {
            outcome,
            held: None,
        }
    }
    pub(super) fn initial(
        raw: &WindowsText,
        context: EvidenceMsiContext,
        owner: &UserSid,
        budget: &mut Budget,
        checkpoint: &mut impl FnMut() -> bool,
    ) -> Self {
        let locator = match parse(raw, context, owner) {
            Ok(locator) => locator,
            Err(outcome) => return Self::status(outcome),
        };
        let Some(held) = Held::open(raw, locator, owner, budget, checkpoint) else {
            return Self::status(Outcome::KeyUnavailable);
        };
        Self {
            outcome: Outcome::ObservedKey,
            held: Some(held),
        }
    }
    /// No new registry open on final if initial was refused/unavailable. The
    /// exact raw returned by MSI is retained solely for an initially observed
    /// eligible key; no refused/outside/value locator is retained at all.
    pub(super) fn finish(
        &mut self,
        raw: Result<Option<&WindowsText>, ()>,
        context: EvidenceMsiContext,
        owner: &UserSid,
        budget: &mut Budget,
        checkpoint: &mut impl FnMut() -> bool,
    ) {
        if let Some(held) = self.held.as_ref() {
            let outcome = match raw {
                Ok(Some(raw)) => held.current(raw, owner, budget, checkpoint),
                Ok(None) => Outcome::KeyChanged,
                Err(()) => Outcome::KeyUnavailable,
            };
            if outcome != Outcome::ObservedKey {
                self.held = None;
                self.outcome = outcome;
            }
            return;
        }
        let final_outcome = match raw {
            Err(()) => Outcome::LocatorUnavailable,
            Ok(None) => Outcome::NoLocalRegistryLocator,
            Ok(Some(raw)) => match parse(raw, context, owner) {
                Ok(_) => Outcome::KeyUnavailable,
                Err(outcome) => outcome,
            },
        };
        if self.outcome != final_outcome {
            // Refused locator strings were intentionally not retained; do not
            // claim an actual key changed where no stable key was observed.
            self.outcome = Outcome::LocatorUnavailable;
        }
    }
    pub(super) fn key(self) -> Option<EvidenceMsiRegistryKey> {
        self.held.map(Held::project)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_shared_only_no_value_default_or_view_guess() {
        let owner = UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic owner");
        let text = |s: &str| WindowsText::new(s.encode_utf16().collect()).expect("synthetic path");
        let user = EvidenceMsiContext::CurrentUserManaged;
        let machine = EvidenceMsiContext::Machine;
        let own = text(r"21:\Software\SyntheticVendor\SyntheticProduct\");
        assert!(parse(&own, user, &owner).is_ok());
        assert!(matches!(
            parse(&own, machine, &owner),
            Err(Outcome::UnsupportedHiveView)
        ));
        for input in [
            r"21:\Software\SyntheticVendor\Product",
            r"21:\Software\Microsoft\Windows\CurrentVersion\Run\Foo",
        ] {
            assert!(matches!(
                parse(&text(input), user, &owner),
                Err(Outcome::AmbiguousValue)
            ));
        }
        for input in [
            r"21:\Software\Vendor\",
            r"21:\Software\Classes\Synthetic\",
            r"21:\Software\Vendor\Policies\",
            r"21:\Software\Vendor\Product\\",
        ] {
            assert!(matches!(
                parse(&text(input), user, &owner),
                Err(Outcome::UnapprovedKey)
            ));
        }
        assert!(matches!(
            parse(&text(r"22:\Software\Vendor\Product\"), machine, &owner),
            Err(Outcome::UnapprovedKey)
        ));
        assert!(
            parse(
                &text(r"22:\Software\Microsoft\Windows\CurrentVersion\App Paths\Synthetic.exe\"),
                machine,
                &owner
            )
            .is_ok()
        );
        assert!(
            parse(
                &text(r"02:\Software\Classes\TypeLib\{12345678-1234-1234-1234-123456789abc}\"),
                machine,
                &owner
            )
            .is_ok()
        );
        for input in [
            r"20:\Synthetic\",
            r"23:\Software\Vendor\Product\",
            r"04:\Synthetic\",
        ] {
            assert!(matches!(
                parse(&text(input), machine, &owner),
                Err(Outcome::UnsupportedHiveView)
            ));
        }
    }
}
