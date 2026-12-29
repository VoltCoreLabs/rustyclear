//! Normalize actual selected component key-context observations. A duplicate
//! differing stamp/metadata invalidates all links to that logical key.
use super::*;
use rustyclear_domain::{
    EvidenceCoverageStatus as Status, EvidenceMsiRegistryKey, EvidenceMsiRegistryNativeSummary,
    EvidenceMsiRegistryNode, EvidenceMsiRegistryOutcome as Outcome, EvidenceMsiRegistryRelation,
    EvidenceMsiRegistryReport, EvidenceMsiRegistryScope, EvidenceOriginReason as Reason,
};
use std::cmp::Ordering;

fn same_key(
    a: &EvidenceMsiRegistryKey,
    b: &EvidenceMsiRegistryKey,
) -> Result<bool, EvidenceScanError> {
    same_location(a, &b.hive, b.view, &b.key)
}
fn same_location(
    a: &EvidenceMsiRegistryKey,
    hive: &RegistryHive,
    view: rustyclear_domain::RegistryView,
    key: &rustyclear_domain::WindowsText,
) -> Result<bool, EvidenceScanError> {
    if a.hive != *hive || a.view != view {
        return Ok(false);
    }
    rustyclear_windows::discovery::registry_key_order(&a.key, key)
        .map(|order| order == Ordering::Equal)
        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)
}
fn existing_key(
    key: &EvidenceMsiRegistryKey,
    rows: &[EvidenceGraphRow],
) -> Result<Option<ObjectId>, EvidenceScanError> {
    let mut existing = None;
    for row in rows {
        if row.kind != EvidenceObjectKind::RegistryKey {
            continue;
        }
        if let ObjectLocation::RegistryKey {
            hive,
            view,
            key: actual,
        } = &row.candidate.object.location
            && same_location(key, hive, *view, actual)?
            && existing.replace(row.candidate.object.id).is_some()
        {
            return Err(EvidenceScanError::InvalidNativeEvidence);
        }
    }
    Ok(existing)
}
pub(super) fn project(
    scope: &EvidenceScanScope,
    msi: Option<&rustyclear_domain::EvidenceMsiReport>,
    native: Option<EvidenceMsiRegistryNativeSummary>,
    rows: &[EvidenceGraphRow],
) -> Result<Option<EvidenceMsiRegistryReport>, EvidenceScanError> {
    let Some(native) = native else {
        return if scope.msi_registry_scope == EvidenceMsiRegistryScope::NotRequested {
            Ok(None)
        } else {
            Err(EvidenceScanError::InvalidNativeEvidence)
        };
    };
    if scope.msi_registry_scope != EvidenceMsiRegistryScope::SelectedSharedKeyContexts {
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
    if coverage.status == Status::Complete && msi.coverage.status != Status::Complete {
        return Err(EvidenceScanError::InvalidNativeEvidence);
    }
    let components: std::collections::HashMap<_, _> = msi
        .components
        .iter()
        .map(|component| (component.component_code, component))
        .collect();
    let mut seen = std::collections::HashSet::new();
    let mut counts = [0u32; 3];
    let mut nodes: Vec<EvidenceMsiRegistryNode> = Vec::new();
    let mut blocked: Vec<EvidenceMsiRegistryKey> = Vec::new();
    let mut relations: Vec<EvidenceMsiRegistryRelation> = Vec::new();
    let mut invalidated = 0u32;
    let mut minimum = 0u64;
    let mut issues = 0u32;
    for observation in native.observations {
        let outcome = observation.outcome;
        let component = components
            .get(&observation.component_code)
            .ok_or(EvidenceScanError::InvalidNativeEvidence)?;
        if !seen.insert(observation.component_code)
            || observation.observed_at != component.observed_at
            || (outcome.observed()
                && component.key_path_status
                    != rustyclear_domain::EvidenceMsiKeyPathStatus::RegistryReference)
            || (coverage.status == Status::Complete && !outcome.completed())
        {
            return Err(EvidenceScanError::InvalidNativeEvidence);
        }
        counts[0] += u32::from(outcome.encoded());
        counts[1] += u32::from(outcome.eligible());
        counts[2] += u32::from(outcome.observed());
        issues += u32::from(!outcome.completed());
        if outcome.observed() != observation.key.is_some() {
            return Err(EvidenceScanError::InvalidNativeEvidence);
        }
        let mut relation = EvidenceMsiRegistryRelation {
            component_code: observation.component_code,
            observed_at: observation.observed_at,
            outcome,
            node_id: None,
        };
        if let Some(key) = observation.key {
            key.validate_scope(&scope.application.scope)
                .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
            minimum += u64::from(key.minimum_metadata_attempts());
            let mut lost = false;
            for old in &blocked {
                if same_key(old, &key)? {
                    lost = true;
                    break;
                }
            }
            if lost {
                relation.outcome = Outcome::KeyChanged;
                invalidated += 1;
            } else {
                let mut same = None;
                for (index, node) in nodes.iter().enumerate() {
                    if same_key(&node.key, &key)? {
                        same = Some(index);
                        break;
                    }
                }
                if let Some(index) = same {
                    if nodes[index].key.same_metadata(&key) {
                        relation.node_id = Some(nodes[index].id);
                    } else {
                        let old = nodes.remove(index);
                        for previous in &mut relations {
                            if previous.node_id == Some(old.id) {
                                previous.node_id = None;
                                previous.outcome = Outcome::KeyChanged;
                                invalidated += 1;
                            }
                        }
                        blocked.push(old.key);
                        relation.outcome = Outcome::KeyChanged;
                        invalidated += 1;
                    }
                } else {
                    let existing_object = existing_key(&key, rows)?;
                    let id = existing_object.unwrap_or_else(ObjectId::new);
                    nodes.push(EvidenceMsiRegistryNode {
                        id,
                        key,
                        existing_object,
                    });
                    relation.node_id = Some(id);
                }
            }
        }
        relations.push(relation);
    }
    if minimum > u64::from(coverage.metadata_attempts)
        || issues != coverage.issues
        || counts
            != [
                coverage.registry_locators,
                coverage.eligible,
                coverage.emitted,
            ]
    {
        return Err(EvidenceScanError::InvalidNativeEvidence);
    }
    if invalidated != 0 {
        coverage.emitted = coverage
            .emitted
            .checked_sub(invalidated)
            .ok_or(EvidenceScanError::InvalidNativeEvidence)?;
        coverage.issues = coverage.issues.saturating_add(invalidated);
        if coverage.status != Status::Truncated {
            coverage.status = Status::Partial;
            coverage.reason = Reason::Changed;
        }
    }
    let report = EvidenceMsiRegistryReport {
        coverage,
        nodes,
        relations,
    };
    report
        .validate(msi, Some(&scope.application.scope))
        .map_err(|_| EvidenceScanError::InvalidNativeEvidence)?;
    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustyclear_domain::*;
    use uuid::Uuid;

    #[test]
    fn logical_key_dedup_reuses_existing_context_and_discards_changed_links() {
        let at = TimestampMs::new(1).expect("fixture time");
        let selected = ApplicationId::new();
        let identity = IdentityKey::Msi {
            product_code: Uuid::new_v4(),
            context: MsiContext::Machine,
        };
        let scope = EvidenceScanScope {
            msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
            msi_registry_scope: EvidenceMsiRegistryScope::SelectedSharedKeyContexts,
            msi_scope: EvidenceMsiScope::SelectedProductComponents,
            msi_binding: Some(EvidenceMsiBinding {
                selected: identity.clone(),
                known_clients: vec![],
                known_clients_limited: false,
            }),
            mode: EvidenceScanMode::ExpandedRegistry,
            file_scope: EvidenceFileScope::InstallTreeOnly,
            application: Application {
                id: selected,
                identity: identity.clone(),
                name: "Fixture".into(),
                version: None,
                publisher: None,
                architecture: Architecture::Unknown,
                installation_type: InstallationType::Msi,
                installation_source: InstallationSource::WindowsInstaller,
                scope: ApplicationScope::Machine,
                install_location: None,
                executable: None,
                signature: SignatureStatus::Unknown,
                estimated_size: None,
                installation_date: None,
                observed_at: at,
                protection: Protection::Unknown,
                claims: vec![],
                dependencies: vec![],
            },
            registrations: vec![identity],
            competing_roots: vec![],
            executable_hint: None,
            shortcut_hints: vec![],
            shortcut_hints_limited: false,
        };
        let codes = [Uuid::new_v4(), Uuid::new_v4()];
        let msi = EvidenceMsiReport {
            coverage: EvidenceMsiCoverage {
                context: Some(EvidenceMsiContext::Machine),
                status: Status::Complete,
                reason: Reason::Completed,
                indexed: 2,
                matched: 2,
                emitted: 2,
                api_attempts: 20,
                issues: 0,
                known_clients_limited: false,
            },
            components: codes
                .iter()
                .map(|code| EvidenceMsiComponent {
                    component_code: *code,
                    observed_at: at,
                    clients: vec![],
                    client_coverage: EvidenceMsiContext::ALL
                        .into_iter()
                        .map(|context| {
                            let selected = u32::from(context == EvidenceMsiContext::Machine);
                            EvidenceMsiClientCoverage {
                                context,
                                status: Status::Complete,
                                observed: selected,
                                selected,
                                known: 0,
                                unknown: 0,
                                issues: 0,
                            }
                        })
                        .collect(),
                    key_path_status: EvidenceMsiKeyPathStatus::RegistryReference,
                    file_object: None,
                    file_identity: None,
                })
                .collect(),
        };
        let text = |s: &str| WindowsText::new(s.encode_utf16().collect()).expect("key");
        let path = r"Software\Microsoft\Windows\CurrentVersion\App Paths\Fixture.exe";
        let existing_id = ObjectId::new();
        let existing = EvidenceGraphRow {
            candidate: Candidate {
                id: CandidateId::new(),
                object: ObjectRef {
                    id: existing_id,
                    location: ObjectLocation::RegistryKey {
                        hive: RegistryHive::Machine,
                        view: RegistryView::Shared,
                        key: text(path),
                    },
                    snapshot: ObjectSnapshot {
                        observed_at: at,
                        logical_bytes: None,
                        allocated_bytes: None,
                        content_sha256: None,
                    },
                },
                evidence: vec![],
                confidence: Confidence::new(50).expect("fixture"),
                ownership: Ownership::Unknown,
                protection: Protection::Protected,
                category: DataCategory::Unknown,
                size_bytes: None,
                restore: RestoreCapability::Unknown,
            },
            kind: EvidenceObjectKind::RegistryKey,
            source: EvidenceSourceKind::Registration,
            link_count: None,
            owners: vec![],
            origins: vec![EvidenceOrigin::AppPaths],
            registry_proof: Some(RegistryLinkProof::ExactExecutableReference),
            value_read: None,
            file_origin: None,
            shortcut_proof: None,
        };
        let rows = [existing];
        let native = |second_stamp| EvidenceMsiRegistryNativeSummary {
            coverage: EvidenceMsiRegistryCoverage {
                status: Status::Complete,
                reason: Reason::Completed,
                components: 2,
                registry_locators: 2,
                eligible: 2,
                emitted: 2,
                metadata_attempts: 68,
                issues: 0,
            },
            observations: codes
                .iter()
                .enumerate()
                .map(|(i, code)| EvidenceMsiRegistryObservation {
                    component_code: *code,
                    observed_at: at,
                    outcome: Outcome::ObservedKey,
                    key: Some(EvidenceMsiRegistryKey {
                        origin: EvidenceMsiRegistryOrigin::MachineAppPathsKey,
                        hive: RegistryHive::Machine,
                        view: RegistryView::Shared,
                        key: if i == 0 {
                            text(path)
                        } else {
                            text(&path.to_ascii_uppercase())
                        },
                        last_write: if i == 0 { 1 } else { second_stamp },
                        subkeys: 0,
                        values: 1,
                    }),
                })
                .collect(),
        };
        let dedup = project(&scope, Some(&msi), Some(native(1)), &rows)
            .expect("normalized")
            .expect("report");
        assert_eq!(dedup.nodes.len(), 1);
        assert_eq!(dedup.nodes[0].existing_object, Some(existing_id));
        assert!(
            dedup
                .relations
                .iter()
                .all(|r| r.node_id == Some(existing_id))
        );
        let changed = project(&scope, Some(&msi), Some(native(2)), &rows)
            .expect("changed")
            .expect("report");
        assert!(
            changed.nodes.is_empty()
                && changed
                    .relations
                    .iter()
                    .all(|r| r.node_id.is_none() && r.outcome == Outcome::KeyChanged)
        );
        assert_eq!(changed.coverage.status, Status::Partial);
        assert_eq!(changed.coverage.emitted, 0);
        assert_eq!(changed.coverage.metadata_attempts, 68);
    }
}
