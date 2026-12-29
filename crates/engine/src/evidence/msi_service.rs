//! Normalize exact current selected service references into separate inert
//! metadata relations. No extra Candidate or authority.
use super::*;
use rustyclear_domain::{
    EvidenceCoverageStatus as Status, EvidenceMsiFileLink, EvidenceMsiServiceNativeSummary,
    EvidenceMsiServiceNode, EvidenceMsiServiceOutcome as Outcome, EvidenceMsiServiceRelation,
    EvidenceMsiServiceReport, EvidenceMsiServiceScope, EvidenceOriginReason as Reason,
    EvidenceTaskAnchorAvailability, service_name_key,
};
use std::collections::{HashMap, HashSet};

fn existing_file(
    link: &EvidenceMsiFileLink,
    rows: &[EvidenceGraphRow],
) -> Result<ObjectId, EvidenceScanError> {
    let mut matching=rows.iter().filter(|row|row.source==EvidenceSourceKind::InstallTree&&row.kind==EvidenceObjectKind::File
        &&row.file_origin.is_some_and(|origin|origin!=EvidenceFileOrigin::DirectShortcut)&&row.link_count==Some(1)
        &&matches!(&row.candidate.object.location,ObjectLocation::File{path,identity:Some(id),..} if *id==link.identity&&evidence_same_declared_path(path,&link.path)));
    let row = matching
        .next()
        .ok_or(EvidenceScanError::InvalidNativeEvidence)?;
    if matching.next().is_some() {
        return Err(EvidenceScanError::InvalidNativeEvidence);
    }
    Ok(row.candidate.object.id)
}
fn normalize(
    positives: Vec<(usize, Vec<u16>, EvidenceMsiServiceNode)>,
    relations: &mut [EvidenceMsiServiceRelation],
) -> (Vec<EvidenceMsiServiceNode>, u32) {
    let mut first: HashMap<Vec<u16>, usize> = HashMap::new();
    let mut conflicting = HashSet::new();
    for (index, (_, key, node)) in positives.iter().enumerate() {
        if let Some(prior) = first.get(key).copied() {
            let other: &EvidenceMsiServiceNode = &positives[prior].2;
            if node.file_identity != other.file_identity
                || node.file_object != other.file_object
                || !node.metadata.same_metadata(&other.metadata)
            {
                conflicting.insert(key.clone());
            }
        } else {
            first.insert(key.clone(), index);
        }
    }
    let mut nodes = Vec::new();
    let mut ids = HashMap::new();
    let mut dropped = 0u32;
    for (index, key, mut node) in positives {
        if conflicting.contains(&key) {
            relations[index].outcome = Outcome::Changed;
            dropped += 1;
            continue;
        }
        let id = if let Some(id) = ids.get(&key) {
            *id
        } else {
            let id = nodes.len() as u32;
            node.id = id;
            nodes.push(node);
            ids.insert(key, id);
            id
        };
        relations[index].node = Some(id);
    }
    (nodes, dropped)
}
pub(super) fn project(
    scope: &EvidenceScanScope,
    msi: Option<&EvidenceMsiReport>,
    native: Option<EvidenceMsiServiceNativeSummary>,
    rows: &[EvidenceGraphRow],
) -> Result<Option<EvidenceMsiServiceReport>, EvidenceScanError> {
    let Some(native) = native else {
        return if scope.msi_service_scope == EvidenceMsiServiceScope::NotRequested {
            Ok(None)
        } else {
            Err(EvidenceScanError::InvalidNativeEvidence)
        };
    };
    if scope.msi_service_scope != EvidenceMsiServiceScope::SelectedMachineServices
        || scope.application.scope != ApplicationScope::Machine
    {
        return Err(EvidenceScanError::InvalidNativeEvidence);
    }
    let msi = msi.ok_or(EvidenceScanError::InvalidNativeEvidence)?;
    let mut coverage = native.coverage;
    coverage
        .validate()
        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
    if coverage.status == Status::Cancelled {
        return Err(EvidenceScanError::Cancelled);
    }
    if coverage.reason == Reason::Invalidated {
        return Err(EvidenceScanError::Invalidated);
    }
    if native.observations.len() != msi.components.len()
        || native.observations.len() != coverage.components as usize
    {
        return Err(EvidenceScanError::InvalidNativeEvidence);
    }
    let components: HashMap<_, _> = msi
        .components
        .iter()
        .map(|component| (component.component_code, component))
        .collect();
    let mut seen = HashSet::new();
    let mut counts = [0u32; 4];
    let mut relations = Vec::new();
    let mut positives: Vec<(usize, Vec<u16>, EvidenceMsiServiceNode)> = Vec::new();
    for observation in native.observations {
        let outcome = observation.outcome;
        let component = components
            .get(&observation.component_code)
            .ok_or(EvidenceScanError::InvalidNativeEvidence)?;
        if !seen.insert(observation.component_code)
            || observation.observed_at != component.observed_at
            || outcome.observed() != observation.metadata.is_some()
            || outcome.observed() != observation.file.is_some()
            || (outcome.observed()
                && component.key_path_status != EvidenceMsiKeyPathStatus::RegistryReference)
        {
            return Err(EvidenceScanError::InvalidNativeEvidence);
        }
        counts[0] += u32::from(outcome.encoded());
        counts[1] += u32::from(outcome.eligible());
        counts[2] += u32::from(outcome.observed());
        counts[3] += u32::from(!outcome.completed());
        let index = relations.len();
        relations.push(EvidenceMsiServiceRelation {
            component_code: observation.component_code,
            observed_at: observation.observed_at,
            outcome,
            node: None,
        });
        if let (Some(metadata), Some(file)) = (observation.metadata, observation.file) {
            metadata
                .validate()
                .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
            let key =
                service_name_key(&metadata.name).ok_or(EvidenceScanError::InvalidNativeEvidence)?;
            let node = EvidenceMsiServiceNode {
                id: 0,
                metadata,
                file_object: existing_file(&file, rows)?,
                file_identity: file.identity,
            };
            positives.push((index, key, node));
        }
    }
    if counts
        != [
            coverage.service_locators,
            coverage.eligible,
            coverage.emitted,
            coverage.issues,
        ]
        || (coverage.status == Status::Complete && msi.coverage.status != Status::Complete)
    {
        return Err(EvidenceScanError::InvalidNativeEvidence);
    }
    let (nodes, dropped) = normalize(positives, &mut relations);
    if dropped > 0 {
        coverage.emitted -= dropped;
        coverage.issues += dropped;
        if coverage.status == Status::Complete {
            coverage.status = Status::Partial;
            coverage.reason = Reason::Changed;
        }
    }
    let report = EvidenceMsiServiceReport {
        coverage,
        nodes,
        relations,
        task_anchor: EvidenceTaskAnchorAvailability::UnavailableNoExactAnchor,
    };
    report
        .validate(msi, Some(&scope.application.scope))
        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
    report
        .validate_file_rows(rows)
        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::{
        EvidenceServiceAccount, EvidenceServiceMetadata, EvidenceServiceStart,
        EvidenceServiceState, FileIdentity, WindowsText,
    };
    #[test]
    fn same_logical_service_deduplicates_but_disagreeing_state_disclaims_all_links() {
        let name =
            |value: &str| WindowsText::new(value.encode_utf16().collect()).expect("synthetic name");
        assert!(!rustyclear_domain::validate_service_name(&name(
            "WinDefend"
        )));
        assert!(!rustyclear_domain::validate_service_name(&name(
            "Fixture\\Sub"
        )));
        let base = EvidenceMsiServiceNode {
            id: 0,
            metadata: EvidenceServiceMetadata {
                name: name("FixtureUpdater"),
                start: EvidenceServiceStart::Demand,
                state: EvidenceServiceState::Stopped,
                account: EvidenceServiceAccount::Other,
                dependency_count: 0,
                arguments_present: false,
            },
            file_object: ObjectId::new(),
            file_identity: FileIdentity {
                volume_serial: 1,
                file_id: [1; 16],
            },
        };
        let mut duplicate = base.clone();
        duplicate.metadata.name = name("fixtureupdater");
        let key = service_name_key(&base.metadata.name).expect("valid exact name");
        assert_eq!(
            service_name_key(&duplicate.metadata.name),
            Some(key.clone())
        );
        let relations = || {
            (0..2)
                .map(|_| EvidenceMsiServiceRelation {
                    component_code: uuid::Uuid::new_v4(),
                    observed_at: TimestampMs::new(1).expect("fixture time"),
                    outcome: Outcome::ObservedService,
                    node: None,
                })
                .collect::<Vec<_>>()
        };
        let mut consistent = relations();
        let (nodes, dropped) = normalize(
            vec![
                (0, key.clone(), base.clone()),
                (1, key.clone(), duplicate.clone()),
            ],
            &mut consistent,
        );
        assert_eq!((nodes.len(), dropped), (1, 0));
        assert!(consistent.iter().all(|row| row.node == Some(0)));
        duplicate.metadata.state = EvidenceServiceState::Running;
        let mut changed = relations();
        let (nodes, dropped) = normalize(
            vec![(0, key.clone(), base), (1, key, duplicate)],
            &mut changed,
        );
        assert!(nodes.is_empty());
        assert_eq!(dropped, 2);
        assert!(
            changed
                .iter()
                .all(|row| row.node.is_none() && row.outcome == Outcome::Changed)
        );
    }
}
