use std::{cmp::Ordering, collections::HashMap};

use rusqlite::Connection;
use rustyclear_domain::{ApplicationId, IdentityKey, RegistryHive, RegistryView, WindowsText};
use rustyclear_windows::discovery::registry_key_order;

use crate::{
    codec::decode,
    error::{StorageError, sql},
};

pub(crate) const MAX_IDENTITIES: usize = 40_000;
pub(crate) const MAX_IDENTITY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    One(ApplicationId),
    Conflict,
}

impl Owner {
    pub(super) fn merge(self, other: Self) -> Self {
        if self == other { self } else { Self::Conflict }
    }
}

type RegistryScope = (RegistryHive, RegistryView);
type RegistryEntry = (WindowsText, Owner);

enum MsiHistory {
    One(IdentityKey),
    Multiple,
}

pub(super) struct IdentityIndex {
    exact: HashMap<IdentityKey, Owner>,
    registry: HashMap<RegistryScope, Vec<RegistryEntry>>,
    msi_by_owner: HashMap<ApplicationId, MsiHistory>,
}

impl IdentityIndex {
    pub(super) fn empty() -> Self {
        Self {
            exact: HashMap::new(),
            registry: HashMap::new(),
            msi_by_owner: HashMap::new(),
        }
    }
    pub(super) fn load(connection: &Connection) -> Result<Self, StorageError> {
        let mut index = Self::empty();
        let mut statement=sql("identity_index",connection.prepare(
            "SELECT identity,application_id FROM identities UNION ALL SELECT identity,application_id FROM identity_aliases LIMIT ?1",
        ))?;
        let rows = sql(
            "identity_index_rows",
            statement.query_map([MAX_IDENTITIES as u32 + 1], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
            }),
        )?;
        let mut bytes = 0usize;
        for (ordinal, row) in rows.enumerate() {
            let (raw, owner) = sql("identity_index_row", row)?;
            bytes = bytes
                .checked_add(raw.len())
                .ok_or(StorageError::Limit("inventory identities"))?;
            if ordinal >= MAX_IDENTITIES || bytes > MAX_IDENTITY_BYTES {
                return Err(StorageError::Limit("inventory identities"));
            }
            let key: IdentityKey = decode(&raw)?;
            key.validate().map_err(|_| StorageError::CorruptDatabase)?;
            let id = ApplicationId::parse_str(&owner).map_err(|_| StorageError::CorruptDatabase)?;
            if index.exact.contains_key(&key) {
                return Err(StorageError::CorruptDatabase);
            }
            index.insert(key, id)?;
        }
        Ok(index)
    }

    pub(super) fn exact_owner(&self, key: &IdentityKey) -> Option<Owner> {
        self.exact.get(key).copied()
    }

    pub(super) fn owner(&self, key: &IdentityKey) -> Result<Option<Owner>, StorageError> {
        // Even exact lookup is checked against ordinal aliases. Two historical
        // owners with equivalent registry keys must never be merged or ignored.
        let exact = self.exact_owner(key);
        if let IdentityKey::Arp {
            hive,
            view,
            key: wide,
        } = key
            && let Some(entries) = self.registry.get(&(hive.clone(), *view))
        {
            let (index, found) = position(entries, wide)?;
            if found {
                return Ok(Some(
                    exact.map_or(entries[index].1, |owner| owner.merge(entries[index].1)),
                ));
            }
        }
        Ok(exact)
    }

    pub(super) fn conflicts_with_historical_msi(
        &self,
        id: ApplicationId,
        key: &IdentityKey,
    ) -> bool {
        if !matches!(key, IdentityKey::Msi { .. }) {
            return false;
        }
        match self.msi_by_owner.get(&id) {
            Some(MsiHistory::One(previous)) => previous != key,
            Some(MsiHistory::Multiple) => true,
            None => false,
        }
    }

    pub(super) fn insert(
        &mut self,
        key: IdentityKey,
        id: ApplicationId,
    ) -> Result<(), StorageError> {
        let owner = Owner::One(id);
        if matches!(key, IdentityKey::Msi { .. }) {
            self.msi_by_owner
                .entry(id)
                .and_modify(|history| {
                    if matches!(history,MsiHistory::One(previous) if previous!=&key) {
                        *history = MsiHistory::Multiple;
                    }
                })
                .or_insert_with(|| MsiHistory::One(key.clone()));
        }
        if let IdentityKey::Arp {
            hive,
            view,
            key: wide,
        } = &key
        {
            let entries = self.registry.entry((hive.clone(), *view)).or_default();
            let (position, found) = position(entries, wide)?;
            if found {
                entries[position].1 = entries[position].1.merge(owner);
            } else {
                entries.insert(position, (wide.clone(), owner));
            }
        }
        self.exact
            .entry(key)
            .and_modify(|existing| *existing = existing.merge(owner))
            .or_insert(owner);
        Ok(())
    }
}

fn position(entries: &[RegistryEntry], key: &WindowsText) -> Result<(usize, bool), StorageError> {
    // Fallible binary search. Never substitute a different comparator on a
    // Win32 failure, which could break the ordering and coalesce unrelated keys.
    let (mut low, mut high) = (0, entries.len());
    while low < high {
        let mid = low + (high - low) / 2;
        match registry_key_order(&entries[mid].0, key)
            .map_err(|_| StorageError::Conflict("registry ordinal comparison"))?
        {
            Ordering::Less => low = mid + 1,
            Ordering::Greater => high = mid,
            Ordering::Equal => return Ok((mid, true)),
        }
    }
    Ok((low, false))
}

pub(super) fn same_registry(left: &IdentityKey, right: &IdentityKey) -> Result<bool, StorageError> {
    match (left, right) {
        (
            IdentityKey::Arp {
                hive: l,
                view: lv,
                key: lk,
            },
            IdentityKey::Arp {
                hive: r,
                view: rv,
                key: rk,
            },
        ) if l == r && lv == rv => registry_key_order(lk, rk)
            .map(|ordering| ordering == Ordering::Equal)
            .map_err(|_| StorageError::Conflict("registry ordinal comparison")),
        _ => Ok(false),
    }
}
