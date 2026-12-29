use std::{
    cmp::Ordering,
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
};

use rustyclear_domain::{
    Application, ApplicationId, ApplicationScope, Architecture, IdentityKey, InstallationSource,
    InstallationType, MetadataSource, MsiContext, ObservedDate, ObservedSize, Protection,
    RegistryHive, RegistryView, SignatureStatus, TimestampMs, UserSid, WindowsText,
};
use rustyclear_storage::{
    ArchitectureOrigin, InventoryDetails, InventoryObservation, InventoryRecord,
    RegistrationMetadata, arp_product_code,
};
use rustyclear_windows::discovery::{
    ArpProperty as P, ArpRecord, DiscoveryRecord, registry_key_order,
};
use uuid::Uuid;

use super::{InventoryOmissions, registration, source};

#[derive(Default)]
struct Metadata {
    name: Option<String>,
    version: Option<String>,
    publisher: Option<String>,
    location: Option<WindowsText>,
    date: Option<ObservedDate>,
    size: Option<ObservedSize>,
    protected: bool,
    architecture: Option<Architecture>,
}

pub(super) struct Observation {
    observation: InventoryObservation,
    metadata: Metadata,
    registration: RegistrationMetadata,
    display_icon_raw: Option<WindowsText>,
    at: TimestampMs,
}

impl Observation {
    pub(super) fn from_native(record: DiscoveryRecord, at: TimestampMs) -> Option<Self> {
        match record {
            DiscoveryRecord::Arp(record) => {
                if !matches!(record.identity, IdentityKey::Arp { .. })
                    || record.identity.validate().is_err()
                {
                    return None;
                }
                let metadata = Metadata {
                    name: display(arp_text(&record, P::DisplayName).as_ref()),
                    version: display(arp_text(&record, P::DisplayVersion).as_ref()),
                    publisher: display(arp_text(&record, P::Publisher).as_ref()),
                    location: arp_text(&record, P::InstallLocation),
                    date: date(
                        arp_text(&record, P::InstallDate).as_ref(),
                        MetadataSource::Arp,
                        at,
                    ),
                    size: arp_dword(&record, P::EstimatedSize).map(|kib| ObservedSize {
                        bytes: u64::from(kib) * 1024,
                        source: MetadataSource::Arp,
                    }),
                    protected: arp_dword(&record, P::SystemComponent) == Some(1)
                        || arp_dword(&record, P::NoRemove) == Some(1),
                    architecture: None,
                };
                let registration = arp_dword(&record, P::WindowsInstaller) == Some(1);
                let metadata_fields = registration::arp(&record);
                let display_icon_raw = arp_text(&record, P::DisplayIcon);
                Some(Self {
                    observation: InventoryObservation {
                        source: source(record.source),
                        identity: record.identity,
                        msi_registration: registration,
                    },
                    metadata,
                    registration: metadata_fields,
                    display_icon_raw,
                    at,
                })
            }
            DiscoveryRecord::Msi(record) => {
                if !matches!(record.identity, IdentityKey::Msi { .. })
                    || record.identity.validate().is_err()
                {
                    return None;
                }
                let metadata_fields = registration::msi(&record);
                let metadata = Metadata {
                    name: display(record.product_name.as_ref()),
                    version: display(record.version.as_ref()),
                    publisher: display(record.publisher.as_ref()),
                    location: record.install_location,
                    date: date(record.install_date.as_ref(), MetadataSource::Msi, at),
                    architecture: record
                        .template
                        .as_ref()
                        .map(|value| value.architecture)
                        .filter(|value| *value != Architecture::Unknown),
                    ..Metadata::default()
                };
                Some(Self {
                    observation: InventoryObservation {
                        source: source(record.source),
                        identity: record.identity,
                        msi_registration: false,
                    },
                    metadata,
                    registration: metadata_fields,
                    display_icon_raw: None,
                    at,
                })
            }
        }
    }
}

fn arp_text(record: &ArpRecord, property: P) -> Option<WindowsText> {
    record.value(property)?.text_utf16().ok().flatten()
}

fn arp_dword(record: &ArpRecord, property: P) -> Option<u32> {
    record.value(property)?.dword().ok()
}

fn display(value: Option<&WindowsText>) -> Option<String> {
    // Only display metadata is converted lossily, identifiers stay exact UTF-16.
    let mut text = String::new();
    for ch in value?.display_lossy().chars().filter(|ch| !ch.is_control()) {
        if text.len() + ch.len_utf8() > 16_384 {
            break;
        }
        text.push(ch);
    }
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn date(
    value: Option<&WindowsText>,
    source: MetadataSource,
    at: TimestampMs,
) -> Option<ObservedDate> {
    let value = value?.as_wide();
    if value.len() != 8 || !value.iter().all(|unit| (48..=57).contains(unit)) {
        return None;
    }
    let n = |start: usize, end: usize| {
        value[start..end]
            .iter()
            .fold(0i64, |acc, unit| acc * 10 + i64::from(*unit - 48))
    };
    let (year, month, day) = (n(0, 4), n(4, 6), n(6, 8));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let lengths = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year < 1970 || !(1..=12).contains(&month) || day < 1 || day > lengths[(month - 1) as usize] {
        return None;
    }
    let before = |year: i64| {
        let prior = year - 1;
        365 * prior + prior / 4 - prior / 100 + prior / 400
    };
    let days =
        before(year) - before(1970) + lengths[..(month - 1) as usize].iter().sum::<i64>() + day - 1;
    let timestamp = TimestampMs::new(days.checked_mul(86_400_000)?).ok()?;
    (timestamp <= at).then_some(ObservedDate { timestamp, source })
}

type RegistryScope = (RegistryHive, RegistryView);
type RegistryEntry = (WindowsText, usize);
type MsiScope = (Uuid, Option<UserSid>);

struct Group {
    primary: IdentityKey,
    metadata: Metadata,
    observations: Vec<InventoryObservation>,
    registrations: Vec<RegistrationMetadata>,
    display_icon_raw: Option<WindowsText>,
    architecture_conflict: bool,
    at: TimestampMs,
}

impl Group {
    fn new(observation: Observation) -> Self {
        Self {
            primary: observation.observation.identity.clone(),
            metadata: observation.metadata,
            observations: vec![observation.observation],
            registrations: vec![observation.registration],
            display_icon_raw: observation.display_icon_raw,
            architecture_conflict: false,
            at: observation.at,
        }
    }

    fn append(&mut self, mut other: Self) -> u32 {
        let mut omitted = 0;
        for observation in other.observations.drain(..) {
            if let Some(existing) = self.observations.iter_mut().find(|row| {
                row.source == observation.source && row.identity == observation.identity
            }) {
                existing.msi_registration &= observation.msi_registration;
                if let Some(incoming) = other.registrations.iter().find(|row| {
                    row.source == observation.source && row.identity == observation.identity
                }) && let Some(current) = self.registrations.iter_mut().find(|row| {
                    row.source == observation.source && row.identity == observation.identity
                }) {
                    registration::merge_duplicate_flags(current, incoming);
                }
                continue;
            }
            if self.observations.len() >= 16 {
                omitted += 1;
                continue;
            }
            if let Some(row) = other.registrations.iter().find(|row| {
                row.source == observation.source && row.identity == observation.identity
            }) {
                if self.display_icon_raw.is_none()
                    && row
                        .field(rustyclear_storage::RegistrationField::DisplayIcon)
                        .is_some_and(|state| {
                            matches!(state, rustyclear_storage::RegistrationState::Text { .. })
                        })
                {
                    self.display_icon_raw = other.display_icon_raw.clone();
                }
                self.registrations.push(row.clone());
            }
            self.observations.push(observation);
        }
        let other_architecture_conflict = other.architecture_conflict;
        let other = other.metadata;
        if self.metadata.name.is_none() {
            self.metadata.name = other.name;
        }
        if self.metadata.version.is_none() {
            self.metadata.version = other.version;
        }
        if self.metadata.publisher.is_none() {
            self.metadata.publisher = other.publisher;
        }
        if self.metadata.location.is_none() {
            self.metadata.location = other.location;
        }
        if self.metadata.date.is_none() {
            self.metadata.date = other.date;
        }
        if self.metadata.size.is_none() {
            self.metadata.size = other.size;
        }
        self.metadata.protected |= other.protected;
        self.architecture_conflict |= other_architecture_conflict;
        if let Some(arch) = other.architecture {
            if self
                .metadata
                .architecture
                .is_some_and(|current| current != arch)
            {
                self.architecture_conflict = true;
            } else if self.metadata.architecture.is_none() {
                self.metadata.architecture = Some(arch);
            }
        }
        if self.architecture_conflict {
            self.metadata.architecture = None;
        }
        omitted
    }

    fn registered_arp(&self) -> bool {
        matches!(self.primary, IdentityKey::Arp { .. })
            && self.observations.iter().all(|row| row.msi_registration)
    }

    fn into_record(self) -> Result<InventoryRecord, OmissionKind> {
        let scope = match &self.primary {
            IdentityKey::Arp {
                hive: RegistryHive::Machine,
                ..
            }
            | IdentityKey::Msi {
                context: MsiContext::Machine,
                ..
            } => ApplicationScope::Machine,
            IdentityKey::Arp {
                hive: RegistryHive::User(sid),
                ..
            }
            | IdentityKey::Msi {
                context: MsiContext::UserManaged(sid) | MsiContext::UserUnmanaged(sid),
                ..
            } => ApplicationScope::User(sid.clone()),
            _ => return Err(OmissionKind::Invalid),
        };
        let msi = matches!(self.primary, IdentityKey::Msi { .. });
        let registered = self.registered_arp();
        let data = self.metadata;
        let application = Application {
            id: ApplicationId::new(),
            identity: self.primary,
            name: data.name.ok_or(OmissionKind::Unnamed)?,
            version: data.version,
            publisher: data.publisher,
            architecture: data.architecture.unwrap_or(Architecture::Unknown),
            installation_type: if msi || registered {
                InstallationType::Msi
            } else {
                InstallationType::Win32
            },
            installation_source: if msi {
                InstallationSource::WindowsInstaller
            } else {
                InstallationSource::Arp
            },
            scope,
            install_location: data.location,
            executable: None,
            signature: SignatureStatus::Unknown,
            estimated_size: data.size,
            installation_date: data.date,
            observed_at: self.at,
            protection: if data.protected {
                Protection::Protected
            } else {
                Protection::Unknown
            },
            claims: vec![],
            dependencies: vec![],
        };
        application.validate().map_err(|_| OmissionKind::Invalid)?;
        Ok(InventoryRecord {
            application,
            observations: self.observations,
            details: InventoryDetails {
                registrations: self.registrations,
                display_icon_raw: self.display_icon_raw,
                architecture_origin: data
                    .architecture
                    .map(|_| ArchitectureOrigin::MsiSummaryTemplate),
                msi_template_architecture: data.architecture,
                architecture_conflict: self.architecture_conflict,
                executable: None,
            },
        })
    }
}

enum OmissionKind {
    Unnamed,
    Invalid,
}
#[derive(Default)]
pub(super) struct Catalog {
    groups: Vec<Option<Group>>,
    exact: HashMap<IdentityKey, usize>,
    registry: HashMap<RegistryScope, Vec<RegistryEntry>>,
    ambiguous: u32,
    omitted: InventoryOmissions,
}

impl Catalog {
    pub(super) fn omit_invalid(&mut self, count: u32) {
        self.omitted.invalid = self.omitted.invalid.saturating_add(count);
    }
    fn omit_limited(&mut self, count: u32) {
        self.omitted.limited = self.omitted.limited.saturating_add(count);
    }

    pub(super) fn add(&mut self, observation: Observation) {
        let key = observation.observation.identity.clone();
        let mut existing = self.exact.get(&key).copied();
        if existing.is_none()
            && let IdentityKey::Arp {
                hive,
                view,
                key: wide,
            } = &key
        {
            let entries = self.registry.entry((hive.clone(), *view)).or_default();
            match position(entries, wide) {
                Ok((position, true)) => existing = Some(entries[position].1),
                Ok((position, false)) => {
                    entries.insert(position, (wide.clone(), self.groups.len()))
                }
                Err(()) => self.ambiguous = self.ambiguous.saturating_add(1),
            }
        }
        let index = existing.unwrap_or(self.groups.len());
        self.exact.insert(key, index);
        let incoming = Group::new(observation);
        if let Some(Some(group)) = self.groups.get_mut(index) {
            let omitted = group.append(incoming);
            self.omit_limited(omitted);
        } else {
            self.groups.push(Some(incoming));
        }
    }

    pub(super) fn finish(
        mut self,
        cancel: &AtomicBool,
        user_contexts_complete: bool,
    ) -> (Vec<InventoryRecord>, u32, InventoryOmissions) {
        // Index verified installed products by exact ProductCode+scope, not
        // display names or the registry view. Distinct MSI contexts remain distinct.
        let mut msi: HashMap<MsiScope, Option<usize>> = HashMap::new();
        for (index, group) in self.groups.iter().enumerate() {
            if let Some(Group {
                primary:
                    IdentityKey::Msi {
                        product_code,
                        context,
                    },
                ..
            }) = group
            {
                let sid = match context {
                    MsiContext::Machine => None,
                    MsiContext::UserManaged(sid) | MsiContext::UserUnmanaged(sid) => {
                        Some(sid.clone())
                    }
                };
                msi.entry((*product_code, sid))
                    .and_modify(|owner| *owner = None)
                    .or_insert(Some(index));
            }
        }
        for index in 0..self.groups.len() {
            if cancel.load(AtomicOrdering::Acquire) {
                return (vec![], self.ambiguous, self.omitted);
            }
            let Some(group) = self.groups[index].as_ref() else {
                continue;
            };
            if !group.registered_arp() {
                continue;
            }
            let Some(code) = arp_product_code(&group.primary) else {
                continue;
            };
            let IdentityKey::Arp { hive, .. } = &group.primary else {
                continue;
            };
            let sid = match hive {
                RegistryHive::Machine => None,
                RegistryHive::User(sid) => Some(sid.clone()),
            };
            let user_scope = sid.is_some();
            match msi.get(&(code, sid)).copied() {
                Some(Some(target)) if !user_scope || user_contexts_complete => {
                    if let Some(other) = self.groups[index].take()
                        && let Some(primary) = self.groups[target].as_mut()
                    {
                        let omitted = primary.append(other);
                        self.omit_limited(omitted);
                    }
                }
                Some(_) => self.ambiguous = self.ambiguous.saturating_add(1),
                None => {}
            }
        }
        let mut records = Vec::with_capacity(self.groups.len());
        let mut omitted = self.omitted;
        for group in self.groups.into_iter().flatten() {
            if cancel.load(AtomicOrdering::Acquire) {
                return (vec![], self.ambiguous, omitted);
            }
            let count = group.observations.len() as u32;
            match group.into_record() {
                Ok(record) => records.push(record),
                Err(OmissionKind::Unnamed) => {
                    omitted.unnamed = omitted.unnamed.saturating_add(count)
                }
                Err(OmissionKind::Invalid) => {
                    omitted.invalid = omitted.invalid.saturating_add(count)
                }
            }
        }
        (records, self.ambiguous, omitted)
    }
}

fn position(entries: &[RegistryEntry], key: &WindowsText) -> Result<(usize, bool), ()> {
    let (mut low, mut high) = (0, entries.len());
    while low < high {
        let mid = low + (high - low) / 2;
        match registry_key_order(&entries[mid].0, key).map_err(|_| ())? {
            Ordering::Less => low = mid + 1,
            Ordering::Greater => high = mid,
            Ordering::Equal => return Ok((mid, true)),
        }
    }
    Ok((low, false))
}

#[cfg(test)]
mod tests;
