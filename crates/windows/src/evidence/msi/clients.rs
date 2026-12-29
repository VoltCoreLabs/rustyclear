//! Exact selected membership and bounded registered-client associations.
//! Unselected component/filter IDs are discarded immediately. Only related
//! client identities of a proven selected component exist in the transient
//! set used for deduplication and final equality; never output unknown IDs.
use super::api::{self, Budget, Context, Failure};
use rustyclear_domain::{
    ApplicationId, EvidenceCoverageStatus as Status, EvidenceMsiBinding, EvidenceMsiClientCoverage,
    EvidenceMsiClientEdge, EvidenceMsiContext as Scope, IdentityKey, MAX_EVIDENCE_MSI_CLIENTS,
    MsiContext, UserSid,
};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

pub(super) type KnownClients = HashMap<(Scope, Uuid), ApplicationId>;
pub(super) fn known_clients(binding: &EvidenceMsiBinding, owner: &UserSid) -> Option<KnownClients> {
    let mut map = HashMap::new();
    let mut owners = HashSet::new();
    for known in &binding.known_clients {
        let IdentityKey::Msi {
            product_code,
            context,
        } = &known.identity
        else {
            return None;
        };
        let scope = match context {
            MsiContext::Machine => Scope::Machine,
            MsiContext::UserManaged(sid) if sid == owner => Scope::CurrentUserManaged,
            MsiContext::UserUnmanaged(sid) if sid == owner => Scope::CurrentUserUnmanaged,
            _ => return None, // reject foreign SID, even when selected is machine
        };
        if product_code.is_nil()
            || !owners.insert((scope, known.application_id))
            || map
                .insert((scope, *product_code), known.application_id)
                .is_some()
        {
            return None;
        }
    }
    Some(map)
}
/// The component index is not product-filtered, so no path/peer lookup is
/// permitted until this exact selected product/context is observed as a client.
pub(super) fn selected(
    context: &Context<'_>,
    component: Uuid,
    product: Uuid,
    budget: &mut Budget,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<bool, Failure> {
    for index in 0..MAX_EVIDENCE_MSI_CLIENTS as u32 {
        match api::client(context, component, index, budget, checkpoint)? {
            Some(candidate) if candidate == product => return Ok(true),
            Some(_) => {} // immediately discard unrelated product ID
            None => return Ok(false),
        }
    }
    Err(Failure::Limit)
}
#[derive(PartialEq, Eq)]
struct ClientScope {
    context: Scope,
    status: Status,
    ids: HashSet<Uuid>,
    issues: u32,
}
#[derive(PartialEq, Eq)]
pub(super) struct ClientSet {
    rows: Vec<ClientScope>,
}
impl ClientSet {
    pub(super) fn selected(&self, context: Scope, product: Uuid) -> bool {
        self.rows
            .iter()
            .any(|row| row.context == context && row.ids.contains(&product))
    }
    pub(super) fn truncated(&self) -> bool {
        self.rows.iter().any(|row| row.status == Status::Truncated)
    }
    pub(super) fn issues(&self) -> u32 {
        self.rows.iter().map(|row| row.issues).sum()
    }
    pub(super) fn complete(&self) -> bool {
        self.rows.iter().all(|row| row.status == Status::Complete)
    }
    /// No peer ProductCode/SID is returned: known exact current catalog AppIds
    /// only; unmatched related instances remain aggregate unknown counts.
    pub(super) fn project(
        &self,
        selected_context: Scope,
        product: Uuid,
        map: &KnownClients,
    ) -> (Vec<EvidenceMsiClientEdge>, Vec<EvidenceMsiClientCoverage>) {
        let mut edges = Vec::new();
        let mut coverage = Vec::new();
        for row in &self.rows {
            let mut selected = 0;
            let mut known = 0;
            let mut unknown = 0;
            for id in &row.ids {
                if row.context == selected_context && *id == product {
                    selected += 1;
                } else if let Some(app) = map.get(&(row.context, *id)) {
                    known += 1;
                    edges.push(EvidenceMsiClientEdge {
                        context: row.context,
                        application_id: *app,
                    });
                } else {
                    unknown += 1;
                }
            }
            coverage.push(EvidenceMsiClientCoverage {
                context: row.context,
                status: row.status,
                observed: selected + known + unknown,
                selected,
                known,
                unknown,
                issues: row.issues,
            });
        }
        edges.sort_by_key(|edge| (edge.context as u8, edge.application_id.as_uuid()));
        (edges, coverage)
    }
}
/// Actual selected component only. Each context enumerated individually; no
/// Everyone/foreign SID, no other client properties/path checks. The selected
/// context is first so even a bounded partial result must include it exactly.
pub(super) fn collect(
    owner: &UserSid,
    selected_context: Scope,
    component: Uuid,
    budget: &mut Budget,
    checkpoint: &mut impl FnMut() -> bool,
) -> Result<ClientSet, Failure> {
    let mut rows = Vec::new();
    let mut consumed = 0usize;
    let order = std::iter::once(selected_context).chain(
        Scope::ALL
            .into_iter()
            .filter(|scope| *scope != selected_context),
    );
    for scope in order {
        let context = Context::new(scope, owner);
        let mut row = ClientScope {
            context: scope,
            status: Status::Complete,
            ids: HashSet::new(),
            issues: 0,
        };
        let mut index = 0u32;
        loop {
            if consumed >= MAX_EVIDENCE_MSI_CLIENTS {
                row.status = Status::Truncated;
                row.issues += 1;
                break;
            }
            match api::client(&context, component, index, budget, checkpoint) {
                Ok(Some(id)) => {
                    consumed += 1;
                    if !row.ids.insert(id) {
                        row.status = Status::Partial;
                        row.issues += 1;
                        break;
                    }
                    index += 1;
                }
                Ok(None) => break,
                Err(Failure::Stopped) => return Err(Failure::Stopped),
                Err(Failure::Limit) if budget.remaining() == 0 => return Err(Failure::Limit),
                Err(failure) => {
                    row.status = if failure == Failure::Limit {
                        Status::Truncated
                    } else if row.ids.is_empty() {
                        Status::Unavailable
                    } else {
                        Status::Partial
                    };
                    row.issues += 1;
                    break;
                }
            }
        }
        rows.push(row);
    }
    rows.sort_by_key(|row| row.context as u8);
    Ok(ClientSet { rows })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn related_clients_project_registered_peers_not_foreign_or_raw_unknown_ids() {
        let owner = UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic owner");
        let foreign = UserSid::new("S-1-5-21-1-2-3-1002".into()).expect("synthetic other");
        let selected = Uuid::from_u128(1);
        let peer = Uuid::from_u128(2);
        let unknown = Uuid::from_u128(3);
        let app = ApplicationId::try_from(Uuid::from_u128(11)).expect("synthetic app");
        let mut binding = EvidenceMsiBinding {
            selected: IdentityKey::Msi {
                product_code: selected,
                context: MsiContext::Machine,
            },
            known_clients: vec![rustyclear_domain::EvidenceMsiKnownClient {
                identity: IdentityKey::Msi {
                    product_code: peer,
                    context: MsiContext::UserManaged(owner.clone()),
                },
                application_id: app,
            }],
            known_clients_limited: false,
        };
        let known = known_clients(&binding, &owner).expect("exact current map");
        let set = ClientSet {
            rows: vec![
                ClientScope {
                    context: Scope::Machine,
                    status: Status::Complete,
                    ids: HashSet::from([selected]),
                    issues: 0,
                },
                ClientScope {
                    context: Scope::CurrentUserManaged,
                    status: Status::Complete,
                    ids: HashSet::from([peer, unknown]),
                    issues: 0,
                },
            ],
        };
        let (edges, coverage) = set.project(Scope::Machine, selected, &known);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].application_id, app);
        assert_eq!(coverage[1].unknown, 1);
        assert_eq!(coverage[1].known, 1);
        binding.known_clients[0].identity = IdentityKey::Msi {
            product_code: peer,
            context: MsiContext::UserManaged(foreign),
        };
        assert!(known_clients(&binding, &owner).is_none());
    }
}
