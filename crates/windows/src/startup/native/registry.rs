//! Fixed current-owner logical paths only. Actual no-link held/fresh key
//! metadata is a best-effort namespace proof, not an atomic registry snapshot.
use super::{Budget, Source, Status, Stop};
use rustyclear_domain::UserSid;
use windows::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED, ERROR_SUCCESS, FILETIME,
        },
        System::Registry::{
            HKEY, HKEY_USERS, KEY_QUERY_VALUE, REG_LINK, REG_OPTION_OPEN_LINK, REG_VALUE_TYPE,
            RegCloseKey, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW,
        },
    },
    core::{PCWSTR, w},
};

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: exactly one acquired non-predefined registry handle.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}
#[derive(Clone, Copy)]
enum OpenError {
    Missing,
    Status(Status),
}
impl OpenError {
    fn initial(self) -> Status {
        match self {
            Self::Missing => Status::Unavailable,
            Self::Status(status) => status,
        }
    }
}
fn checkpoint(budget: &Budget<'_>) -> Result<(), Status> {
    budget.check().map_err(Stop::source)
}
fn ordinary(key: &Key, budget: &Budget<'_>) -> Result<(), Status> {
    checkpoint(budget)?;
    let mut kind = REG_VALUE_TYPE::default();
    let mut size = 0u32;
    // SAFETY: held read/query handle, fixed reserved link marker metadata
    // only. Never fetch the symbolic link target or any other value payload.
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
    checkpoint(budget)?;
    if result == ERROR_FILE_NOT_FOUND || (result == ERROR_SUCCESS && kind != REG_LINK) {
        Ok(())
    } else if result == ERROR_ACCESS_DENIED {
        Err(Status::AccessDenied)
    } else if result == ERROR_KEY_DELETED {
        Err(Status::Changed)
    } else {
        Err(Status::UnsafeOrUnavailable)
    }
}
fn open_child(parent: HKEY, part: &str, budget: &Budget<'_>) -> Result<Key, OpenError> {
    checkpoint(budget).map_err(OpenError::Status)?;
    let name: Vec<u16> = part.encode_utf16().chain([0]).collect();
    if name.len() < 2
        || name.len() > 256
        || name[..name.len() - 1]
            .iter()
            .any(|unit| matches!(unit, 0 | 92))
    {
        return Err(OpenError::Status(Status::InvalidMetadata));
    }
    let mut handle = HKEY::default();
    // SAFETY: actual current SID or one fixed single component below a held
    // parent. Current-user Software is Shared; no WOW64 guessed view, no broad
    // enumeration, no create/write API. OPEN_LINK never follows final link.
    let result = unsafe {
        RegOpenKeyExW(
            parent,
            PCWSTR(name.as_ptr()),
            Some(REG_OPTION_OPEN_LINK.0),
            KEY_QUERY_VALUE,
            &mut handle,
        )
    };
    if result != ERROR_SUCCESS {
        checkpoint(budget).map_err(OpenError::Status)?;
        return Err(if result == ERROR_FILE_NOT_FOUND {
            OpenError::Missing
        } else if result == ERROR_ACCESS_DENIED {
            OpenError::Status(Status::AccessDenied)
        } else if result == ERROR_KEY_DELETED {
            OpenError::Status(Status::Changed)
        } else {
            OpenError::Status(Status::Unavailable)
        });
    }
    if handle.is_invalid() {
        return Err(OpenError::Status(Status::InvalidMetadata));
    }
    let key = Key(handle);
    // Own the successful handle before any late cancellation / deadline.
    ordinary(&key, budget).map_err(OpenError::Status)?;
    Ok(key)
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    subkeys: u32,
    values: u32,
    last_write: u64,
}
fn stamp(key: &Key, budget: &Budget<'_>) -> Result<Stamp, Status> {
    checkpoint(budget)?;
    let mut time = FILETIME::default();
    let mut subkeys = 0u32;
    let mut values = 0u32;
    // SAFETY: only exact held leaf/parent counts and last-write metadata,
    // no class text, value content or subkey enumeration.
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
    checkpoint(budget)?;
    if result == ERROR_ACCESS_DENIED {
        return Err(Status::AccessDenied);
    }
    if result == ERROR_KEY_DELETED {
        return Err(Status::Changed);
    }
    let last_write = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    if result != ERROR_SUCCESS || last_write == 0 {
        return Err(Status::Unavailable);
    }
    Ok(Stamp {
        subkeys,
        values,
        last_write,
    })
}
struct Chain {
    parents: Vec<Key>,
    leaf: Option<Key>,
    parent_stamp: Stamp,
    leaf_stamp: Option<Stamp>,
}
impl Chain {
    fn open(source: Source, owner: &UserSid, budget: &Budget<'_>) -> Result<Self, Status> {
        let mut parents = Vec::with_capacity(5);
        for part in [
            owner.as_str(),
            "Software",
            "Microsoft",
            "Windows",
            "CurrentVersion",
        ] {
            let parent = parents.last().map_or(HKEY_USERS, |key: &Key| key.0);
            parents.push(open_child(parent, part, budget).map_err(OpenError::initial)?);
        }
        let parent = parents.last().ok_or(Status::InvalidMetadata)?;
        // Capture immediate parent before checking the exact selected leaf.
        // Missing ancestors cannot be called a missing Startup source.
        let parent_stamp = stamp(parent, budget)?;
        let leaf = match open_child(
            parent.0,
            match source {
                Source::Run => "Run",
                Source::RunOnce => "RunOnce",
            },
            budget,
        ) {
            Ok(key) => Some(key),
            Err(OpenError::Missing) => None,
            Err(OpenError::Status(status)) => return Err(status),
        };
        let leaf_stamp = leaf.as_ref().map(|key| stamp(key, budget)).transpose()?;
        let chain = Self {
            parents,
            leaf,
            parent_stamp,
            leaf_stamp,
        };
        chain.held_current(budget)?;
        Ok(chain)
    }
    fn held_current(&self, budget: &Budget<'_>) -> Result<(), Status> {
        for key in &self.parents {
            ordinary(key, budget)?;
        }
        let parent = self.parents.last().ok_or(Status::InvalidMetadata)?;
        if stamp(parent, budget)? != self.parent_stamp {
            return Err(Status::Changed);
        }
        match (&self.leaf, self.leaf_stamp) {
            (Some(key), Some(expected)) => {
                ordinary(key, budget)?;
                if stamp(key, budget)? != expected {
                    return Err(Status::Changed);
                }
            }
            (None, None) => {}
            _ => return Err(Status::InvalidMetadata),
        }
        checkpoint(budget)
    }
}
/// Retained exact qualified chain. Existing and exact absent are disjoint;
/// both require repeated same literal path observation before positive output.
pub(super) struct Proof(Chain);
impl Proof {
    pub(super) fn open(
        source: Source,
        owner: &UserSid,
        budget: &Budget<'_>,
    ) -> Result<Self, Status> {
        Chain::open(source, owner, budget).map(Self)
    }
    pub(super) fn existing(&self) -> Option<(HKEY, u32)> {
        Some((self.0.leaf.as_ref()?.0, self.0.leaf_stamp?.values))
    }
    pub(super) fn current(
        &self,
        source: Source,
        owner: &UserSid,
        budget: &Budget<'_>,
    ) -> Result<(), Status> {
        // Fresh entire literal chain, not a held handle alone (renames may
        // otherwise preserve that handle). This is best-effort metadata proof.
        // Same-SID/privileged concurrent replacements are not made atomic.
        let prove = || {
            self.0.held_current(budget)?;
            let fresh = Chain::open(source, owner, budget)?;
            if fresh.parent_stamp != self.0.parent_stamp || fresh.leaf_stamp != self.0.leaf_stamp {
                return Err(Status::Changed);
            }
            self.0.held_current(budget)?;
            fresh.held_current(budget)?;
            checkpoint(budget)
        };
        prove().map_err(|status| match status {
            Status::Cancelled | Status::Limit => status,
            _ => Status::Changed,
        })
    }
}
