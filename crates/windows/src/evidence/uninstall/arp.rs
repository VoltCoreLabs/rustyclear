//! Fixed selected ARP metadata and bounded transient proof payloads. Nothing
//! from the raw command/locator is returned, logged, saved or executed.
use super::super::{app_paths, registry};
use super::{Budget, Status, command, physical};
use crate::discovery::{SelectedArp, open_selected_arp};
use rustyclear_domain::{
    FileIdentity, UninstallArpObservation, UninstallCommandStatus as C, UninstallFlagState as F,
    UninstallProviderBinding, UninstallValueMetadata as V,
};
use windows::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS},
        System::Registry::{HKEY, REG_VALUE_TYPE, RegQueryValueExW},
    },
    core::{PCWSTR, w},
};

const MAX_VALUE_BYTES: u32 = 64 * 1024;
const MAX_ATTEMPTS: u8 = 10;
const MAX_RESERVED: u64 = 2 * (3 * 4 + 2 * MAX_VALUE_BYTES as u64);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Property {
    SystemComponent,
    NoRemove,
    WindowsInstaller,
    Standard,
    Quiet,
    Locator,
}
impl Property {
    fn name(self) -> PCWSTR {
        match self {
            Self::SystemComponent => w!("SystemComponent"),
            Self::NoRemove => w!("NoRemove"),
            Self::WindowsInstaller => w!("WindowsInstaller"),
            Self::Standard => w!("UninstallString"),
            Self::Quiet => w!("QuietUninstallString"),
            Self::Locator => w!("InstallLocation"),
        }
    }
}

fn metadata(key: HKEY, property: Property, budget: &Budget<'_>) -> Result<V, Status> {
    let mut kind = REG_VALUE_TYPE(u32::MAX);
    let mut bytes = 0;
    // SAFETY: held exact selected key and fixed literal property name.
    // NULL payload buffer requests only actual value type/length.
    let result = budget.call(|| unsafe {
        RegQueryValueExW(
            key,
            property.name(),
            None,
            Some(&mut kind),
            None,
            Some(&mut bytes),
        )
    })?;
    Ok(if result == ERROR_SUCCESS {
        V::Present {
            registry_type: kind.0,
            byte_count: bytes,
        }
    } else if result == ERROR_FILE_NOT_FOUND {
        V::Missing
    } else {
        V::Unavailable
    })
}

#[derive(Default)]
struct Tally {
    attempts: u8,
    reserved: u64,
    command_reads: u8,
    command_bytes: u64,
}
impl Tally {
    fn reserve(&mut self, bytes: u32) -> Result<(), Status> {
        if self.attempts >= MAX_ATTEMPTS
            || bytes > MAX_VALUE_BYTES
            || self.reserved + u64::from(bytes) > MAX_RESERVED
        {
            return Err(Status::Limit);
        }
        // Reserve before each actual payload attempt, including zero/failed
        // reads. Never refund; no resize, alternative name or retry.
        self.attempts += 1;
        self.reserved += u64::from(bytes);
        Ok(())
    }
    fn payload(
        &mut self,
        key: HKEY,
        property: Property,
        expected: V,
        budget: &Budget<'_>,
    ) -> Result<Vec<u8>, Status> {
        let V::Present {
            registry_type,
            byte_count,
        } = expected
        else {
            return Err(Status::InvalidMetadata);
        };
        budget.check()?;
        self.reserve(byte_count)?;
        let mut bytes = vec![0u8; (byte_count as usize).max(1)];
        let mut kind = REG_VALUE_TYPE(u32::MAX);
        let mut written = byte_count;
        // SAFETY: selected held key, fixed approved property only, buffer
        // initialized and at least declared byte_count. No arbitrary value
        // reads, no data interpretation by registry APIs.
        let result = budget.call(|| unsafe {
            RegQueryValueExW(
                key,
                property.name(),
                None,
                Some(&mut kind),
                Some(bytes.as_mut_ptr()),
                Some(&mut written),
            )
        })?;
        if result == ERROR_MORE_DATA || result == ERROR_FILE_NOT_FOUND {
            return Err(Status::Changed);
        }
        if result != ERROR_SUCCESS {
            return Err(Status::Unavailable);
        }
        if kind.0 != registry_type || written != byte_count {
            return Err(Status::Changed);
        }
        bytes.truncate(written as usize);
        if property == Property::Standard {
            self.command_reads += 1;
            self.command_bytes += u64::from(written);
        }
        Ok(bytes)
    }
}

#[derive(PartialEq, Eq)]
struct Flag {
    state: F,
    metadata: V,
    raw: Option<Vec<u8>>,
}
fn flag(
    key: HKEY,
    property: Property,
    tally: &mut Tally,
    budget: &Budget<'_>,
) -> Result<Flag, Status> {
    let meta = metadata(key, property, budget)?;
    let (state, raw) = match meta {
        V::Missing => (F::Missing, None),
        V::Unavailable => (F::Unavailable, None),
        V::Present {
            registry_type: 4,
            byte_count: 4,
        } => {
            let raw = tally.payload(key, property, meta, budget)?;
            let state = match raw.as_slice() {
                [0, 0, 0, 0] => F::False,
                [1, 0, 0, 0] => F::True,
                _ => F::Invalid,
            };
            (state, Some(raw))
        }
        V::Present { .. } => (F::Invalid, None),
    };
    Ok(Flag {
        state,
        metadata: meta,
        raw,
    })
}

#[derive(PartialEq, Eq)]
struct Snapshot {
    flags: [Flag; 3],
    standard: V,
    quiet: V,
}
impl Snapshot {
    fn sample(key: HKEY, tally: &mut Tally, budget: &Budget<'_>) -> Result<Self, Status> {
        Ok(Self {
            flags: [
                flag(key, Property::SystemComponent, tally, budget)?,
                flag(key, Property::NoRemove, tally, budget)?,
                flag(key, Property::WindowsInstaller, tally, budget)?,
            ],
            standard: metadata(key, Property::Standard, budget)?,
            // Quiet is deliberately only metadata, never a payload read.
            quiet: metadata(key, Property::Quiet, budget)?,
        })
    }
    fn no_raw_reason(&self, empty: bool) -> Option<C> {
        if self.flags[0].state == F::True || self.flags[1].state == F::True {
            return Some(C::NotReadProtected);
        }
        if self
            .flags
            .iter()
            .any(|flag| matches!(flag.state, F::Invalid | F::Unavailable))
        {
            return Some(C::NotReadFlagsUnavailable);
        }
        if self.flags[2].state == F::True {
            return Some(C::NotReadMsiClaim);
        }
        match self.standard {
            V::Missing => Some(C::Missing),
            V::Unavailable => Some(C::Unavailable),
            V::Present { registry_type, .. } if registry_type != 1 => Some(C::WrongType),
            V::Present { byte_count, .. } if byte_count > MAX_VALUE_BYTES => Some(C::TooLarge),
            V::Present { byte_count, .. } if byte_count < 2 || !byte_count.is_multiple_of(2) => {
                Some(C::Malformed)
            }
            V::Present { .. } if empty => Some(C::NoEligibleObservedFile),
            V::Present { .. } => None,
        }
    }
}

#[derive(PartialEq, Eq)]
struct Locator {
    meta: V,
    raw: Option<Vec<u8>>,
}
impl Locator {
    fn sample(key: HKEY, tally: &mut Tally, budget: &Budget<'_>) -> Result<Self, Status> {
        let meta = metadata(key, Property::Locator, budget)?;
        // Literal REG_SZ/EXPAND_SZ only; no expansion. The exact already
        // accepted root must match the raw decoded literal before any open.
        let raw = match meta {
            V::Present {
                registry_type: 1 | 2,
                byte_count,
            } if (2..=MAX_VALUE_BYTES).contains(&byte_count) && byte_count.is_multiple_of(2) => {
                Some(tally.payload(key, Property::Locator, meta, budget)?)
            }
            _ => None,
        };
        Ok(Self { meta, raw })
    }
}

fn open(binding: &UninstallProviderBinding, budget: &Budget<'_>) -> Result<SelectedArp, Status> {
    budget
        .call(|| open_selected_arp(&binding.selected, budget.cancel, budget.end))?
        .map_err(|_| Status::Unavailable)
}
fn key_stamp(selected: &SelectedArp, budget: &Budget<'_>) -> Result<registry::Stamp, Status> {
    let ordinary = budget.call(|| selected.still_ordinary(budget.cancel, budget.end))?;
    if !ordinary {
        return Err(Status::Unavailable);
    }
    let key = selected.handle().ok_or(Status::Unavailable)?;
    budget
        .call(|| registry::stamp(key))?
        .ok_or(Status::Unavailable)
}
fn changed(status: Status) -> Status {
    match status {
        Status::Cancelled | Status::Limit | Status::OwnerChanged => status,
        _ => Status::Changed,
    }
}
pub(super) fn inspect(
    binding: &UninstallProviderBinding,
    budget: &Budget<'_>,
) -> Result<(UninstallArpObservation, Option<FileIdentity>), Status> {
    let arp = binding.arp.as_ref().ok_or(Status::InvalidMetadata)?;
    let selected = open(binding, budget)?;
    let original_stamp = key_stamp(&selected, budget)?;
    let key = selected.handle().ok_or(Status::Unavailable)?;
    let mut tally = Tally::default();
    let before = Snapshot::sample(key, &mut tally, budget)?;
    let mut standard_raw = None;
    let mut locator = None;
    let mut proof = None;
    let mut matched_object = None;
    let mut matched_identity = None;
    let mut arguments_present = None;
    let method = if let Some(reason) = before.no_raw_reason(arp.files.is_empty()) {
        reason
    } else {
        let raw = tally.payload(key, Property::Standard, before.standard, budget)?;
        let method = match command::parse(&raw) {
            Err(reason) => reason,
            Ok(literal) => {
                let witness = arp.files.iter().find(|file| {
                    app_paths::same_exact_dos_spelling(literal.path.as_wide(), file.path.as_wide())
                });
                if let Some(file) = witness {
                    // This is the only branch that reads the locator or opens
                    // a selected graph path. Unmatched text is never opened.
                    let live = Locator::sample(key, &mut tally, budget)?;
                    if live
                        .raw
                        .as_ref()
                        .is_some_and(|raw| command::locator_matches(raw, &arp.root.path))
                    {
                        proof = physical::Proof::open(arp, file, &binding.owner, budget);
                    }
                    locator = Some(live);
                    budget.check()?;
                    if proof.is_some() {
                        matched_object = Some(file.object_id);
                        matched_identity = Some(file.identity);
                        arguments_present = Some(literal.arguments_present);
                        C::MatchedMetadata
                    } else {
                        C::PhysicalUnavailableOrMismatch
                    }
                } else {
                    C::NoMatchedObservedFile
                }
            }
        };
        standard_raw = Some(raw);
        method
    };

    // Exact current selected primary still held, and re-open ONLY same
    // literal logical key. Retained handles alone do not prove rename/link
    // binding; repeating metadata and raw fixed proofs is best-effort,
    // not atomic or authority to run anything.
    budget.owner(&binding.owner, false)?;
    if key_stamp(&selected, budget).map_err(changed)? != original_stamp {
        return Err(Status::Changed);
    }
    let fresh = open(binding, budget).map_err(changed)?;
    if key_stamp(&fresh, budget).map_err(changed)? != original_stamp {
        return Err(Status::Changed);
    }
    let fresh_key = fresh.handle().ok_or(Status::Changed)?;
    if Snapshot::sample(fresh_key, &mut tally, budget)? != before {
        return Err(Status::Changed);
    }
    if let Some(raw) = standard_raw
        && tally.payload(fresh_key, Property::Standard, before.standard, budget)? != raw
    {
        return Err(Status::Changed);
    }
    if let Some(original) = locator
        && Locator::sample(fresh_key, &mut tally, budget)? != original
    {
        return Err(Status::Changed);
    }
    if proof
        .as_ref()
        .is_some_and(|proof| !proof.current(arp, &binding.owner, budget))
    {
        return Err(budget.failure(Status::Changed));
    }
    if key_stamp(&selected, budget).map_err(changed)? != original_stamp
        || key_stamp(&fresh, budget).map_err(changed)? != original_stamp
    {
        return Err(Status::Changed);
    }

    Ok((
        UninstallArpObservation {
            system_component: before.flags[0].state,
            no_remove: before.flags[1].state,
            windows_installer: before.flags[2].state,
            standard: before.standard,
            quiet: before.quiet,
            command: method,
            matched_object,
            arguments_present,
            command_reads: tally.command_reads,
            command_bytes_read: tally.command_bytes,
        },
        matched_identity,
    ))
}
