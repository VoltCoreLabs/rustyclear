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
    if summary.status.usable()
        && summary.status != PackageScanStatus::Complete
        && summary.examined == 0
    {
        summary.status = PackageScanStatus::Unavailable;
    }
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
    let owner = summary.owner.as_ref().ok_or(DomainError::InvalidMetadata)?;
    let mut groups = BTreeMap::<String, Group>::new();
    let mut retained_text = 0usize;
    for observation in native.observations {
        observation.validate_owner(owner)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::*;

    fn observation(name: &str, version: u16) -> PackageObservation {
        PackageObservation {
            metadata: PackageMetadata {
                identity: PackageIdentity {
                    full_name: format!("{name}_{version}.0.0.0_x64__0123456789abc"),
                    family_name: format!("{name}_0123456789abc"),
                    name: name.into(),
                },
                version: Some(PackageVersion {
                    major: version,
                    minor: 0,
                    build: 0,
                    revision: 0,
                }),
                architecture: PackageArchitecture::X64,
                publisher: Some("CN=Fixture".into()),
                framework: Some(false),
                resource: Some(false),
                bundle: Some(false),
                optional: Some(false),
                development: Some(false),
                signature: PackageSignatureKind::Store,
                status_ok: Some(true),
                location: PackageLocationStatus::ReportedAtScan,
            },
            install_location: Some(
                WindowsText::new(r"C:\Fixture\Package".encode_utf16().collect())
                    .expect("synthetic API text"),
            ),
        }
    }
    #[test]
    fn exact_package_instance_grouping_retains_only_nonconflicting_actual_rows() {
        let owner = UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic owner");
        let time = |value| TimestampMs::new(value).expect("time");
        let old = observation("Fixture.App", 1);
        let case = observation("fixture.app", 1);
        let newer = observation("Fixture.App", 2);
        let conflict = observation("Fixture.Other", 1);
        let mut other = conflict.clone();
        other.metadata.publisher = Some("CN=DifferentCaseSensitivePublisher".into());
        let result = normalize_package_scan(PackageNativeScan {
            owner: Some(owner.clone()),
            started_at: Some(time(10)),
            finished_at: Some(time(11)),
            status: PackageScanStatus::Complete,
            examined: 5,
            skipped: 0,
            issues: 0,
            observations: vec![old.clone(), case, newer.clone(), conflict, other],
        })
        .expect("actual synthetic normalization");
        assert_eq!(result.summary.status, PackageScanStatus::Partial);
        assert_eq!(
            (
                result.summary.emitted,
                result.summary.duplicates,
                result.summary.conflicting_observations
            ),
            (2, 1, 2)
        );
        assert!(result.observations.iter().any(|row| row == &old));
        assert!(result.observations.iter().any(|row| row == &newer));
        assert_eq!(old.metadata.protection(), Protection::Unknown);
        let mut protected = old.clone();
        protected.metadata.framework = Some(true);
        assert_eq!(protected.metadata.protection(), Protection::Protected);
        assert!(observation("Fixture.xn--Alias", 1).validate().is_err());
        let mut invalid = old.clone();
        invalid.metadata.architecture = PackageArchitecture::Arm64;
        assert!(invalid.validate().is_err());
        let mut invalid = old.clone();
        invalid.metadata.identity.family_name = "Different_0123456789abc".into();
        assert!(invalid.validate().is_err());
        assert!(!package_publisher_displayable("CN=S-1-5-21-1-2-3-1001"));
        assert!(!package_location_displayable(
            &WindowsText::new(r"C:\Fixture\S-1-5-21-1-2-3-1001".encode_utf16().collect())
                .expect("synthetic SID path")
        ));
        let embedded = observation("S-1-5-21-1-2-3-1001", 1);
        assert!(embedded.validate_owner(&owner).is_err());
        let empty_complete = normalize_package_scan(PackageNativeScan {
            owner: Some(owner.clone()),
            started_at: Some(time(10)),
            finished_at: Some(time(11)),
            status: PackageScanStatus::Complete,
            examined: 0,
            skipped: 0,
            issues: 0,
            observations: vec![],
        })
        .expect("actual exhausted empty enumeration");
        assert!(empty_complete.summary.status.usable());
        let empty_incomplete = normalize_package_scan(PackageNativeScan {
            owner: Some(owner.clone()),
            started_at: Some(time(10)),
            finished_at: Some(time(11)),
            status: PackageScanStatus::Truncated,
            examined: 0,
            skipped: 0,
            issues: 1,
            observations: vec![],
        })
        .expect("no actual observation");
        assert_eq!(
            empty_incomplete.summary.status,
            PackageScanStatus::Unavailable
        );
        let mut omitted = old.clone();
        omitted.metadata.publisher = None;
        assert!(
            normalize_package_scan(PackageNativeScan {
                owner: Some(owner.clone()),
                started_at: Some(time(10)),
                finished_at: Some(time(11)),
                status: PackageScanStatus::Complete,
                examined: 1,
                skipped: 0,
                issues: 0,
                observations: vec![omitted]
            })
            .is_err()
        );
        let cancelled = normalize_package_scan(PackageNativeScan {
            owner: Some(owner),
            started_at: Some(time(10)),
            finished_at: Some(time(11)),
            status: PackageScanStatus::Cancelled,
            examined: 1,
            skipped: 1,
            issues: 0,
            observations: vec![],
        })
        .expect("actual cancelled outcome");
        assert!(!cancelled.summary.status.usable() && cancelled.observations.is_empty());
    }
}
