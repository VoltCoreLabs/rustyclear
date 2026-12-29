//! Evaluate exact local rules against existing in-memory observations only.
//! CompareStringOrdinal is used on recorded registry strings, never on a key.
use super::*;
use rustyclear_domain::{RuleMissingEvidence as Missing, RuleReference as Reference};

pub(super) struct Observed<'a> {
    pub rows: &'a [EvidenceGraphRow],
    pub origins: &'a [EvidenceOriginCoverage],
    pub file_origins: &'a [EvidenceFileOriginCoverage],
}
impl Observed<'_> {
    pub fn first_root(&self) -> Option<&EvidenceGraphRow> {
        self.rows
            .iter()
            .find(|row| {
                row.source == EvidenceSourceKind::InstallTree
                    && row.file_origin != Some(EvidenceFileOrigin::DirectShortcut)
            })
            .filter(|row| row.kind == EvidenceObjectKind::Directory && row.file_origin.is_some())
    }
    fn complete(&self, row: &EvidenceGraphRow) -> bool {
        if let Some(origin) = row.file_origin {
            return self.file_origins.iter().any(|entry| {
                entry.origin == origin
                    && entry.status == rustyclear_domain::EvidenceCoverageStatus::Complete
            });
        }
        row.origins.len() == 1
            && self.origins.iter().any(|entry| {
                entry.origin == row.origins[0]
                    && entry.status == rustyclear_domain::EvidenceCoverageStatus::Complete
            })
    }
}
fn relative(root: &WindowsText, path: &WindowsText) -> Option<Vec<WindowsText>> {
    let base = dos_path(root)?;
    let target = dos_path(path)?;
    if target.len() <= base.len() + 1
        || target.get(base.len()) != Some(&92)
        || target.get(..base.len()) != Some(base)
    {
        return None;
    }
    target[base.len() + 1..]
        .split(|unit| *unit == 92)
        .map(|part| WindowsText::new(part.to_vec()).ok())
        .collect()
}
/// Typed reference derived only from a validated existing ordinary evidence row.
pub(super) fn reference(
    row: &EvidenceGraphRow,
    root: Option<&EvidenceGraphRow>,
    scope: &ApplicationScope,
    requirements: RuleRequirements,
) -> Option<Reference> {
    let reference = match &row.candidate.object.location {
        ObjectLocation::File {
            path,
            identity: Some(target_identity),
            ..
        } => {
            let root = root?;
            let origin = row.file_origin?;
            if row.source != EvidenceSourceKind::InstallTree
                || origin == EvidenceFileOrigin::DirectShortcut
                || root.file_origin != Some(origin)
                || root.kind != EvidenceObjectKind::Directory
                || root.candidate.object.id == row.candidate.object.id
            {
                return None;
            }
            let ObjectLocation::File {
                path: root_path,
                identity: Some(root_identity),
                ..
            } = &root.candidate.object.location
            else {
                return None;
            };
            Reference::File {
                origin,
                root_identity: *root_identity,
                relative: relative(root_path, path)?,
                target_identity: *target_identity,
                kind: row.kind,
            }
        }
        ObjectLocation::RegistryKey { hive, view, key } => {
            if row.kind != EvidenceObjectKind::RegistryKey
                || row.origins.len() != 1
                || row.source != EvidenceSourceKind::Registration
            {
                return None;
            }
            Reference::RegistryKey {
                hive: hive.clone(),
                view: *view,
                key: key.clone(),
                origin: row.origins[0],
                proof: row.registry_proof?,
            }
        }
        ObjectLocation::RegistryValue {
            hive,
            view,
            key,
            value,
            value_type,
        } => {
            if row.kind != EvidenceObjectKind::RegistryValue
                || row.origins.len() != 1
                || row.source != EvidenceSourceKind::Registration
            {
                return None;
            }
            Reference::RegistryValue {
                hive: hive.clone(),
                view: *view,
                key: key.clone(),
                value: value.clone(),
                value_type: *value_type,
                byte_count: u32::try_from(row.candidate.object.snapshot.logical_bytes?).ok()?,
                origin: row.origins[0],
                proof: row.registry_proof?,
            }
        }
        _ => return None,
    };
    reference.validate(scope, requirements).ok()?;
    Some(reference)
}
fn same_value(a: &RegistryValueName, b: &RegistryValueName) -> Result<bool, StorageError> {
    match (a, b) {
        (RegistryValueName::Default, RegistryValueName::Default) => Ok(true),
        (RegistryValueName::Named(a), RegistryValueName::Named(b)) => {
            Ok(compare_text(a, b)? == Ordering::Equal)
        }
        _ => Ok(false),
    }
}
pub(super) fn same_reference(a: &Reference, b: &Reference) -> Result<bool, StorageError> {
    match (a, b) {
        (Reference::File { .. }, Reference::File { .. }) => Ok(a == b),
        (
            Reference::RegistryKey {
                hive: h1,
                view: v1,
                key: k1,
                origin: o1,
                proof: p1,
            },
            Reference::RegistryKey {
                hive: h2,
                view: v2,
                key: k2,
                origin: o2,
                proof: p2,
            },
        ) => Ok(h1 == h2
            && v1 == v2
            && o1 == o2
            && p1 == p2
            && compare_text(k1, k2)? == Ordering::Equal),
        (
            Reference::RegistryValue {
                hive: h1,
                view: v1,
                key: k1,
                value: n1,
                value_type: t1,
                byte_count: b1,
                origin: o1,
                proof: p1,
            },
            Reference::RegistryValue {
                hive: h2,
                view: v2,
                key: k2,
                value: n2,
                value_type: t2,
                byte_count: b2,
                origin: o2,
                proof: p2,
            },
        ) => Ok(h1 == h2
            && v1 == v2
            && o1 == o2
            && p1 == p2
            && t1 == t2
            && b1 == b2
            && compare_text(k1, k2)? == Ordering::Equal
            && same_value(n1, n2)?),
        _ => Ok(false),
    }
}
pub(super) fn evaluate(
    rule: &LocalRuleDefinition,
    observed: &Observed<'_>,
) -> Result<RuleEvaluation, StorageError> {
    let mut matched = None;
    let mut status = RuleEvaluationStatus::NotObserved;
    let mut missing = Vec::new();
    let root = observed.first_root();
    for row in observed.rows {
        if let Some(current) = reference(row, root, &rule.scope, rule.requirements)
            && same_reference(&rule.reference, &current)?
        {
            if matched.is_some() {
                matched = None;
                status = RuleEvaluationStatus::Ambiguous;
                missing.clear();
                break;
            }
            matched = Some(row.candidate.object.id);
            let requirements = rule.requirements;
            if requirements.complete_source && !observed.complete(row) {
                missing.push(Missing::CompleteSource);
            }
            if requirements.single_link && row.link_count != Some(1) {
                missing.push(Missing::SingleLink);
            }
            if requirements.no_other_observed_owner
                && row
                    .owners
                    .iter()
                    .any(|edge| edge.application_id != rule.application_id)
            {
                missing.push(Missing::NoOtherObservedOwner);
            }
            status = if missing.is_empty() {
                RuleEvaluationStatus::Matched
            } else {
                RuleEvaluationStatus::MissingEvidence
            };
        }
    }
    Ok(RuleEvaluation {
        version: rule.version,
        effect: rule.effect,
        status,
        object_id: matched,
        missing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_registry_names_and_types_never_infer_default_or_contents() {
        let text = |s: &str| WindowsText::new(s.encode_utf16().collect()).expect("fixture");
        let value = |name, value_type, byte_count| Reference::RegistryValue {
            hive: RegistryHive::Machine,
            view: RegistryView::View64,
            key: text(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Fixture"),
            value: name,
            value_type,
            byte_count,
            origin: EvidenceOrigin::ExactRegistration,
            proof: RegistryLinkProof::SelectedRegistration,
        };
        let observed = value(RegistryValueName::Named(text(r"Value\Literal")), 3, 8);
        assert!(
            same_reference(
                &observed,
                &value(RegistryValueName::Named(text(r"value\literal")), 3, 8)
            )
            .expect("ordinal")
        );
        assert!(
            !same_reference(&observed, &value(RegistryValueName::Default, 3, 8))
                .expect("distinct default")
        );
        assert!(
            !same_reference(
                &observed,
                &value(RegistryValueName::Named(text(r"Value\Literal")), 4, 8)
            )
            .expect("distinct type")
        );
        assert!(
            !same_reference(
                &observed,
                &value(RegistryValueName::Named(text(r"Value\Literal")), 3, 9)
            )
            .expect("distinct metadata size")
        );
    }
}
