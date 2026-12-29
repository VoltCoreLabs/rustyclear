//! Normalize real current-owner package observations by exact logical full
//! name. Package family and technical name are never identity merge keys.
use rustyclear_domain::{
    DomainError, MAX_PACKAGE_EXAMINED, MAX_PACKAGE_RETAINED_TEXT_BYTES, PackageNativeScan,
    PackageObservation, PackageScanId, PackageScanResult, PackageScanStatus, PackageScanSummary,
};
use std::collections::{BTreeMap, btree_map::Entry};

struct Group {
    first: Option<PackageObservation>,
    count: u32,
}

pub fn normalize_package_scan(native: PackageNativeScan) -> Result<PackageScanResult, DomainError> {
    if native.examined > MAX_PACKAGE_EXAMINED
        || native.skipped > native.examined
        || native.observations.len() > MAX_PACKAGE_EXAMINED as usize
    {
        return Err(DomainError::InvalidMetadata);
    }
    let mut summary = PackageScanSummary {
        id: PackageScanId::new(),
        owner: native.owner,
        started_at: native.started_at,
        finished_at: native.finished_at,
        status: native.status,
        examined: native.examined,
        emitted: 0,
        duplicates: 0,
        conflicting_observations: 0,
        skipped: native.skipped,
        issues: native.issues,
        unknown_fields: 0,
    };
    // Failed/cancelled/owner-lost material is not a new catalogue. Native has
    // discarded all rows and marks them in the skipped count.
    if !summary.status.usable() {
        if !native.observations.is_empty() || summary.skipped != summary.examined {
            return Err(DomainError::InvalidMetadata);
        }
        return Ok(PackageScanResult {
            summary,
            observations: Vec::new(),
        });
    }
    if native.observations.len() as u32 + summary.skipped != summary.examined {
        return Err(DomainError::InvalidMetadata);
    }
    let mut groups = BTreeMap::<String, Group>::new();
    let mut retained_text = 0usize;
    for observation in native.observations {
        observation.validate()?;
        retained_text = retained_text
            .checked_add(observation.retained_text_bytes())
            .ok_or(DomainError::InvalidMetadata)?;
        if retained_text > MAX_PACKAGE_RETAINED_TEXT_BYTES {
            return Err(DomainError::InvalidMetadata);
        }
        let key = observation.metadata.identity.logical_full_name();
        match groups.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(Group {
                    first: Some(observation),
                    count: 1,
                });
            }
            Entry::Occupied(mut slot) => {
                let group = slot.get_mut();
                group.count += 1;
                if group
                    .first
                    .as_ref()
                    .is_some_and(|first| !first.same_observation(&observation))
                {
                    group.first = None;
                }
            }
        }
    }
    let mut observations = Vec::new();
    for group in groups.into_values() {
        if let Some(first) = group.first {
            summary.duplicates += group.count - 1;
            summary.unknown_fields += first.metadata.unknown_fields();
            observations.push(first);
        } else {
            summary.conflicting_observations += group.count;
        }
    }
    summary.emitted = observations.len() as u32;
    if summary.status == PackageScanStatus::Complete
        && (summary.skipped != 0 || summary.conflicting_observations != 0 || summary.issues != 0)
    {
        summary.status = PackageScanStatus::Partial;
    }
    let result = PackageScanResult {
        summary,
        observations,
    };
    result.validate_usable()?;
    Ok(result)
}
