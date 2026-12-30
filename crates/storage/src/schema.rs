use std::time::Duration;

use rusqlite::{Connection, TransactionBehavior, limits::Limit};

use crate::error::{StorageError, sql};

pub(crate) const APPLICATION_ID: u32 = 0x52535443;
pub(crate) const SCHEMA_VERSION: u32 = 25;
pub(crate) const MAX_DATABASE_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_RECORD_BYTES: usize = 2 * 1024 * 1024;

// Each definition is also used to verify an existing schema. Avoid user SQL,
// triggers and generic query/DDL entry points.
const SCHEMA_V1: &[(&str, &str, &str)] = &[
    (
        "table",
        "applications",
        "CREATE TABLE applications (id TEXT PRIMARY KEY NOT NULL, record BLOB NOT NULL)",
    ),
    (
        "table",
        "identities",
        "CREATE TABLE identities (identity BLOB PRIMARY KEY NOT NULL, application_id TEXT NOT NULL UNIQUE REFERENCES applications(id))",
    ),
    (
        "table",
        "plans",
        "CREATE TABLE plans (id TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision > 0), application_id TEXT NOT NULL REFERENCES applications(id), record BLOB NOT NULL, PRIMARY KEY(id,revision))",
    ),
    (
        "table",
        "operations",
        "CREATE TABLE operations (id TEXT PRIMARY KEY NOT NULL, plan_id TEXT NOT NULL, plan_revision INTEGER NOT NULL, application_id TEXT NOT NULL REFERENCES applications(id), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, record BLOB NOT NULL, FOREIGN KEY(plan_id,plan_revision) REFERENCES plans(id,revision), UNIQUE(plan_id,plan_revision))",
    ),
    (
        "table",
        "steps",
        "CREATE TABLE steps (operation_id TEXT NOT NULL REFERENCES operations(id), step_index INTEGER NOT NULL CHECK(step_index >= 0), intent BLOB NOT NULL, outcome BLOB, reconciliation INTEGER NOT NULL CHECK(reconciliation IN (0,1)), PRIMARY KEY(operation_id,step_index))",
    ),
    (
        "table",
        "audit",
        "CREATE TABLE audit (sequence INTEGER PRIMARY KEY, operation_id TEXT NOT NULL REFERENCES operations(id), step_index INTEGER, event INTEGER NOT NULL CHECK(event BETWEEN 1 AND 4), recorded_at INTEGER NOT NULL, FOREIGN KEY(operation_id,step_index) REFERENCES steps(operation_id,step_index))",
    ),
    (
        "table",
        "settings",
        "CREATE TABLE settings (singleton INTEGER PRIMARY KEY CHECK(singleton=1), theme INTEGER NOT NULL CHECK(theme BETWEEN 0 AND 2))",
    ),
    (
        "index",
        "operation_history",
        "CREATE INDEX operation_history ON operations(updated_at DESC,id)",
    ),
];

const SCHEMA_V2: &[(&str, &str, &str)] = &[
    (
        "table",
        "scans",
        "CREATE TABLE scans (id TEXT PRIMARY KEY NOT NULL, observed_at INTEGER NOT NULL, coverage BLOB NOT NULL, conflicts INTEGER NOT NULL CHECK(conflicts >= 0))",
    ),
    (
        "table",
        "identity_aliases",
        "CREATE TABLE identity_aliases (identity BLOB PRIMARY KEY NOT NULL, application_id TEXT NOT NULL REFERENCES applications(id), proof INTEGER NOT NULL CHECK(proof IN (1,2)), first_scan TEXT NOT NULL REFERENCES scans(id))",
    ),
    (
        "table",
        "sources",
        "CREATE TABLE sources (identity BLOB NOT NULL, source INTEGER NOT NULL CHECK(source BETWEEN 1 AND 7), application_id TEXT NOT NULL REFERENCES applications(id), last_scan TEXT NOT NULL REFERENCES scans(id), observed_at INTEGER NOT NULL, msi_registration INTEGER NOT NULL CHECK(msi_registration IN (0,1)), PRIMARY KEY(identity,source))",
    ),
    (
        "index",
        "alias_application",
        "CREATE INDEX alias_application ON identity_aliases(application_id)",
    ),
    (
        "index",
        "source_application",
        "CREATE INDEX source_application ON sources(application_id)",
    ),
];

const SCHEMA_V3: &[(&str, &str, &str)] = &[(
    "table",
    "dry_run_reviews",
    "CREATE TABLE dry_run_reviews (plan_id TEXT NOT NULL, revision INTEGER NOT NULL, scan_id TEXT NOT NULL REFERENCES scans(id), observed_identity BLOB NOT NULL, observed_at INTEGER NOT NULL, PRIMARY KEY(plan_id,revision), FOREIGN KEY(plan_id,revision) REFERENCES plans(id,revision))",
)];

const SCHEMA_V4: &[(&str, &str, &str)] = &[
    (
        "table",
        "program_table_preferences",
        "CREATE TABLE program_table_preferences (singleton INTEGER PRIMARY KEY CHECK(singleton=1), name_width INTEGER NOT NULL CHECK(name_width BETWEEN 240 AND 640), version_width INTEGER NOT NULL CHECK(version_width BETWEEN 100 AND 640), kind_width INTEGER NOT NULL CHECK(kind_width BETWEEN 100 AND 640), size_width INTEGER NOT NULL CHECK(size_width BETWEEN 100 AND 640), date_width INTEGER NOT NULL CHECK(date_width BETWEEN 120 AND 640), scope_width INTEGER NOT NULL CHECK(scope_width BETWEEN 100 AND 640), visible_mask INTEGER NOT NULL CHECK(visible_mask BETWEEN 1 AND 63 AND (visible_mask & 1)=1), sort_column INTEGER NOT NULL CHECK(sort_column BETWEEN 0 AND 5), descending INTEGER NOT NULL CHECK(descending IN (0,1)), density INTEGER NOT NULL CHECK(density IN (0,1)), inspector_width INTEGER NOT NULL CHECK(inspector_width BETWEEN 300 AND 480), CHECK((visible_mask & (1 << sort_column))<>0))",
    ),
    (
        "table",
        "source_metadata",
        "CREATE TABLE source_metadata (identity BLOB NOT NULL, source INTEGER NOT NULL, last_scan TEXT NOT NULL REFERENCES scans(id), record BLOB NOT NULL, PRIMARY KEY(identity,source), FOREIGN KEY(identity,source) REFERENCES sources(identity,source))",
    ),
];

const SCHEMA_V5: &[(&str, &str, &str)] = &[(
    "table",
    "shell_preferences",
    "CREATE TABLE shell_preferences (singleton INTEGER PRIMARY KEY CHECK(singleton=1), window_x INTEGER, window_y INTEGER, client_width INTEGER, client_height INTEGER, dpi INTEGER, sidebar INTEGER NOT NULL CHECK(typeof(sidebar)='integer' AND sidebar BETWEEN 0 AND 2), group_mask INTEGER NOT NULL CHECK(typeof(group_mask)='integer' AND group_mask BETWEEN 0 AND 7), CHECK((window_x IS NULL AND window_y IS NULL AND client_width IS NULL AND client_height IS NULL AND dpi IS NULL) OR (typeof(window_x)='integer' AND typeof(window_y)='integer' AND typeof(client_width)='integer' AND typeof(client_height)='integer' AND typeof(dpi)='integer' AND window_x BETWEEN -1000000 AND 1000000 AND window_y BETWEEN -1000000 AND 1000000 AND client_width BETWEEN 960 AND 8192 AND client_height BETWEEN 640 AND 8192 AND dpi BETWEEN 48 AND 768)))",
)];

// Preserve v1 audit rows exactly. The migration watermark identifies legacy
// events whose new phase payload did not exist, never reconstructed history.
const SCHEMA_V6: &[(&str, &str, &str)] = &[
    (
        "table",
        "history_version",
        "CREATE TABLE history_version (singleton INTEGER PRIMARY KEY CHECK(singleton=1), legacy_audit_through INTEGER NOT NULL CHECK(typeof(legacy_audit_through)='integer' AND legacy_audit_through>=0))",
    ),
    (
        "table",
        "operation_history_context",
        "CREATE TABLE operation_history_context (operation_id TEXT PRIMARY KEY NOT NULL REFERENCES operations(id), application_name TEXT NOT NULL CHECK(typeof(application_name)='text' AND length(CAST(application_name AS BLOB)) BETWEEN 1 AND 16384))",
    ),
    (
        "table",
        "audit_phase_transitions",
        "CREATE TABLE audit_phase_transitions (audit_sequence INTEGER PRIMARY KEY CHECK(audit_sequence>0) REFERENCES audit(sequence), record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 4096))",
    ),
    (
        "index",
        "audit_operation_sequence",
        "CREATE INDEX audit_operation_sequence ON audit(operation_id,sequence)",
    ),
];

// An explicit per-revision legacy marker survives VACUUM and rowid changes.
// No review is silently classified as legacy because a sidecar is missing.
const SCHEMA_V7: &[(&str, &str, &str)] = &[(
    "table",
    "dry_run_review_seals",
    "CREATE TABLE dry_run_review_seals (plan_id TEXT NOT NULL, revision INTEGER NOT NULL, seal_version INTEGER NOT NULL CHECK(typeof(seal_version)='integer' AND seal_version IN (0,1)), digest BLOB, application_digest BLOB, observation_digest BLOB, PRIMARY KEY(plan_id,revision), FOREIGN KEY(plan_id,revision) REFERENCES dry_run_reviews(plan_id,revision), CHECK((seal_version=0 AND digest IS NULL AND application_digest IS NULL AND observation_digest IS NULL) OR (seal_version=1 AND typeof(digest)='blob' AND length(digest)=32 AND typeof(application_digest)='blob' AND length(application_digest)=32 AND typeof(observation_digest)='blob' AND length(observation_digest)=32)))",
)];

// Observation history is separate from committed installed-catalog scans and
// operation audit. No raw registry/file contents or execution claims.
const SCHEMA_V8: &[(&str, &str, &str)] = &[
    (
        "table",
        "evidence_scans",
        "CREATE TABLE evidence_scans (id TEXT PRIMARY KEY NOT NULL, application_id TEXT NOT NULL REFERENCES applications(id), plan_id TEXT NOT NULL, revision INTEGER NOT NULL, inventory_scan_id TEXT NOT NULL REFERENCES scans(id), started_at INTEGER NOT NULL CHECK(started_at>=0), finished_at INTEGER NOT NULL CHECK(finished_at>=started_at), row_count INTEGER NOT NULL CHECK(row_count BETWEEN 0 AND 5000), coverage BLOB NOT NULL, FOREIGN KEY(plan_id,revision) REFERENCES dry_run_review_seals(plan_id,revision))",
    ),
    (
        "table",
        "evidence_objects",
        "CREATE TABLE evidence_objects (scan_id TEXT NOT NULL REFERENCES evidence_scans(id), ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 0 AND 4999), object_id TEXT NOT NULL, candidate_id TEXT NOT NULL, source INTEGER NOT NULL CHECK(source IN (1,2)), record BLOB NOT NULL, PRIMARY KEY(scan_id,ordinal), UNIQUE(scan_id,object_id), UNIQUE(scan_id,candidate_id))",
    ),
    (
        "table",
        "evidence_facts",
        "CREATE TABLE evidence_facts (scan_id TEXT NOT NULL, ordinal INTEGER NOT NULL, fact_index INTEGER NOT NULL CHECK(fact_index BETWEEN 0 AND 15), record BLOB NOT NULL, PRIMARY KEY(scan_id,ordinal,fact_index), FOREIGN KEY(scan_id,ordinal) REFERENCES evidence_objects(scan_id,ordinal))",
    ),
    (
        "table",
        "evidence_dependencies",
        "CREATE TABLE evidence_dependencies (scan_id TEXT NOT NULL, ordinal INTEGER NOT NULL, application_id TEXT NOT NULL REFERENCES applications(id), relationship INTEGER NOT NULL CHECK(relationship IN (1,2)), PRIMARY KEY(scan_id,ordinal,application_id), FOREIGN KEY(scan_id,ordinal) REFERENCES evidence_objects(scan_id,ordinal))",
    ),
    (
        "index",
        "evidence_scan_history",
        "CREATE INDEX evidence_scan_history ON evidence_scans(application_id,finished_at DESC,id)",
    ),
];

// Explicit broad-only legacy mode markers; no invented v8 source proof.
const SCHEMA_V9: &[(&str, &str, &str)] = &[
    (
        "table",
        "evidence_scan_modes",
        "CREATE TABLE evidence_scan_modes (scan_id TEXT PRIMARY KEY NOT NULL REFERENCES evidence_scans(id), mode INTEGER NOT NULL CHECK(typeof(mode)='integer' AND mode IN (0,1,2)))",
    ),
    (
        "table",
        "evidence_origin_coverage",
        "CREATE TABLE evidence_origin_coverage (scan_id TEXT NOT NULL REFERENCES evidence_scan_modes(scan_id), origin INTEGER NOT NULL CHECK(typeof(origin)='integer' AND origin BETWEEN 1 AND 13), record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 4096), PRIMARY KEY(scan_id,origin))",
    ),
    (
        "table",
        "evidence_object_origins",
        "CREATE TABLE evidence_object_origins (scan_id TEXT NOT NULL, ordinal INTEGER NOT NULL, origin INTEGER NOT NULL, proof INTEGER CHECK(proof IS NULL OR (typeof(proof)='integer' AND proof IN (1,2))), value_read INTEGER CHECK(value_read IS NULL OR (typeof(value_read)='integer' AND value_read IN (1,2))), PRIMARY KEY(scan_id,ordinal,origin), FOREIGN KEY(scan_id,ordinal) REFERENCES evidence_objects(scan_id,ordinal), FOREIGN KEY(scan_id,origin) REFERENCES evidence_origin_coverage(scan_id,origin))",
    ),
];

// Independent file-scope attribution over the unchanged v8 graph/v9 origin
// groups. Earlier graph scans explicitly remain broad file provenance only.
const SCHEMA_V10: &[(&str, &str, &str)] = &[
    (
        "table",
        "evidence_file_scan_modes",
        "CREATE TABLE evidence_file_scan_modes (scan_id TEXT PRIMARY KEY NOT NULL REFERENCES evidence_scans(id), mode INTEGER NOT NULL CHECK(typeof(mode)='integer' AND mode IN (0,1,2)))",
    ),
    (
        "table",
        "evidence_file_origin_coverage",
        "CREATE TABLE evidence_file_origin_coverage (scan_id TEXT NOT NULL REFERENCES evidence_file_scan_modes(scan_id), origin INTEGER NOT NULL CHECK(typeof(origin)='integer' AND origin BETWEEN 1 AND 4), record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 4096), PRIMARY KEY(scan_id,origin))",
    ),
    (
        "table",
        "evidence_file_object_provenance",
        "CREATE TABLE evidence_file_object_provenance (scan_id TEXT NOT NULL, ordinal INTEGER NOT NULL, origin INTEGER NOT NULL, shortcut_proof BLOB, PRIMARY KEY(scan_id,ordinal), FOREIGN KEY(scan_id,ordinal) REFERENCES evidence_objects(scan_id,ordinal), FOREIGN KEY(scan_id,origin) REFERENCES evidence_file_origin_coverage(scan_id,origin), CHECK((origin=4 AND typeof(shortcut_proof)='blob' AND length(shortcut_proof) BETWEEN 1 AND 4096) OR (origin<>4 AND shortcut_proof IS NULL)))",
    ),
];

// Independent selected-component graph. No invented proof for legacy scans.
const SCHEMA_V11: &[(&str, &str, &str)] = &[
    (
        "table",
        "evidence_msi_scan_modes",
        "CREATE TABLE evidence_msi_scan_modes (scan_id TEXT PRIMARY KEY NOT NULL REFERENCES evidence_scans(id), mode INTEGER NOT NULL CHECK(typeof(mode)='integer' AND mode IN (0,1,2)), selected_identity BLOB, coverage BLOB, CHECK((mode IN (0,1) AND selected_identity IS NULL AND coverage IS NULL) OR (mode=2 AND (selected_identity IS NULL OR (typeof(selected_identity)='blob' AND length(selected_identity) BETWEEN 1 AND 4096)) AND typeof(coverage)='blob' AND length(coverage) BETWEEN 1 AND 4096)))",
    ),
    (
        "table",
        "evidence_msi_components",
        "CREATE TABLE evidence_msi_components (scan_id TEXT NOT NULL REFERENCES evidence_msi_scan_modes(scan_id), ordinal INTEGER NOT NULL CHECK(typeof(ordinal)='integer' AND ordinal BETWEEN 0 AND 511), component_id TEXT NOT NULL CHECK(typeof(component_id)='text' AND length(component_id)=36), file_object TEXT, record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 8192), PRIMARY KEY(scan_id,ordinal), UNIQUE(scan_id,component_id), FOREIGN KEY(scan_id,file_object) REFERENCES evidence_objects(scan_id,object_id))",
    ),
    (
        "table",
        "evidence_msi_clients",
        "CREATE TABLE evidence_msi_clients (scan_id TEXT NOT NULL, ordinal INTEGER NOT NULL, application_id TEXT NOT NULL REFERENCES applications(id), context INTEGER NOT NULL CHECK(typeof(context)='integer' AND context BETWEEN 1 AND 3), PRIMARY KEY(scan_id,ordinal,application_id,context), FOREIGN KEY(scan_id,ordinal) REFERENCES evidence_msi_components(scan_id,ordinal))",
    ),
];

// Independent selected-component key context, no value or candidate creation.
const SCHEMA_V12: &[(&str, &str, &str)] = &[
    (
        "table",
        "evidence_msi_registry_scan_modes",
        "CREATE TABLE evidence_msi_registry_scan_modes (scan_id TEXT PRIMARY KEY NOT NULL REFERENCES evidence_msi_scan_modes(scan_id), mode INTEGER NOT NULL CHECK(typeof(mode)='integer' AND mode IN (0,1,2)), coverage BLOB, CHECK((mode IN (0,1) AND coverage IS NULL) OR (mode=2 AND typeof(coverage)='blob' AND length(coverage) BETWEEN 1 AND 4096)))",
    ),
    (
        "table",
        "evidence_msi_registry_nodes",
        "CREATE TABLE evidence_msi_registry_nodes (scan_id TEXT NOT NULL REFERENCES evidence_msi_registry_scan_modes(scan_id), ordinal INTEGER NOT NULL CHECK(typeof(ordinal)='integer' AND ordinal BETWEEN 0 AND 511), node_id TEXT NOT NULL, existing_object TEXT CHECK(existing_object IS NULL OR existing_object=node_id), record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 65536), PRIMARY KEY(scan_id,ordinal), UNIQUE(scan_id,node_id), FOREIGN KEY(scan_id,existing_object) REFERENCES evidence_objects(scan_id,object_id))",
    ),
    (
        "table",
        "evidence_msi_registry_relations",
        "CREATE TABLE evidence_msi_registry_relations (scan_id TEXT NOT NULL REFERENCES evidence_msi_registry_scan_modes(scan_id), component_ordinal INTEGER NOT NULL, node_id TEXT, observed_at INTEGER NOT NULL CHECK(typeof(observed_at)='integer' AND observed_at>=0), outcome BLOB NOT NULL CHECK(typeof(outcome)='blob' AND length(outcome) BETWEEN 1 AND 256), PRIMARY KEY(scan_id,component_ordinal), FOREIGN KEY(scan_id,component_ordinal) REFERENCES evidence_msi_components(scan_id,ordinal), FOREIGN KEY(scan_id,node_id) REFERENCES evidence_msi_registry_nodes(scan_id,node_id))",
    ),
];

// Typed inert local revisions and exact activation/evaluation history.
// Never a source of native paths or operation authority.
const SCHEMA_V13: &[(&str, &str, &str)] = &[
    (
        "table",
        "rule_catalog_state",
        "CREATE TABLE rule_catalog_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation INTEGER NOT NULL CHECK(typeof(generation)='integer' AND generation BETWEEN 0 AND 16384))",
    ),
    (
        "table",
        "rules",
        "CREATE TABLE rules (id TEXT PRIMARY KEY NOT NULL, application_id TEXT NOT NULL REFERENCES applications(id))",
    ),
    (
        "table",
        "rule_revisions",
        "CREATE TABLE rule_revisions (rule_id TEXT NOT NULL REFERENCES rules(id), revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision BETWEEN 1 AND 32), capture_scan TEXT NOT NULL, capture_object TEXT NOT NULL, record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 65536), PRIMARY KEY(rule_id,revision), FOREIGN KEY(capture_scan,capture_object) REFERENCES evidence_objects(scan_id,object_id))",
    ),
    (
        "table",
        "rule_active",
        "CREATE TABLE rule_active (rule_id TEXT PRIMARY KEY NOT NULL REFERENCES rules(id), revision INTEGER NOT NULL, FOREIGN KEY(rule_id,revision) REFERENCES rule_revisions(rule_id,revision))",
    ),
    (
        "table",
        "rule_changes",
        "CREATE TABLE rule_changes (sequence INTEGER PRIMARY KEY CHECK(sequence BETWEEN 1 AND 16384), rule_id TEXT NOT NULL, revision INTEGER NOT NULL, kind INTEGER NOT NULL CHECK(typeof(kind)='integer' AND kind BETWEEN 1 AND 5), at INTEGER NOT NULL CHECK(typeof(at)='integer' AND at>=0), previous_active INTEGER, next_active INTEGER, FOREIGN KEY(rule_id,revision) REFERENCES rule_revisions(rule_id,revision), FOREIGN KEY(rule_id,previous_active) REFERENCES rule_revisions(rule_id,revision), FOREIGN KEY(rule_id,next_active) REFERENCES rule_revisions(rule_id,revision))",
    ),
    (
        "index",
        "rule_change_family_sequence",
        "CREATE INDEX rule_change_family_sequence ON rule_changes(rule_id,sequence)",
    ),
    (
        "table",
        "evidence_rule_scan_modes",
        "CREATE TABLE evidence_rule_scan_modes (scan_id TEXT PRIMARY KEY NOT NULL REFERENCES evidence_scans(id), mode INTEGER NOT NULL CHECK(typeof(mode)='integer' AND mode IN (0,1)), generation INTEGER, CHECK((mode=0 AND generation IS NULL) OR (mode=1 AND typeof(generation)='integer' AND generation BETWEEN 0 AND 16384)))",
    ),
    (
        "table",
        "evidence_rule_evaluations",
        "CREATE TABLE evidence_rule_evaluations (scan_id TEXT NOT NULL REFERENCES evidence_rule_scan_modes(scan_id), rule_id TEXT NOT NULL, revision INTEGER NOT NULL, object_id TEXT, record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 4096), PRIMARY KEY(scan_id,rule_id), FOREIGN KEY(rule_id,revision) REFERENCES rule_revisions(rule_id,revision), FOREIGN KEY(scan_id,object_id) REFERENCES evidence_objects(scan_id,object_id))",
    ),
];

// Selected service metadata sidecar; no SCM commands or target contents.
const SCHEMA_V14: &[(&str, &str, &str)] = &[
    (
        "table",
        "evidence_msi_service_scan_modes",
        "CREATE TABLE evidence_msi_service_scan_modes (scan_id TEXT PRIMARY KEY NOT NULL REFERENCES evidence_msi_scan_modes(scan_id), mode INTEGER NOT NULL CHECK(typeof(mode)='integer' AND mode IN (0,1,2)), coverage BLOB, CHECK((mode IN (0,1) AND coverage IS NULL) OR (mode=2 AND typeof(coverage)='blob' AND length(coverage) BETWEEN 1 AND 4096)))",
    ),
    (
        "table",
        "evidence_msi_service_nodes",
        "CREATE TABLE evidence_msi_service_nodes (scan_id TEXT NOT NULL REFERENCES evidence_msi_service_scan_modes(scan_id), ordinal INTEGER NOT NULL CHECK(typeof(ordinal)='integer' AND ordinal BETWEEN 0 AND 63), file_object TEXT NOT NULL, record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 4096), PRIMARY KEY(scan_id,ordinal), FOREIGN KEY(scan_id,file_object) REFERENCES evidence_objects(scan_id,object_id))",
    ),
    (
        "table",
        "evidence_msi_service_relations",
        "CREATE TABLE evidence_msi_service_relations (scan_id TEXT NOT NULL REFERENCES evidence_msi_service_scan_modes(scan_id), component_ordinal INTEGER NOT NULL, node_ordinal INTEGER, observed_at INTEGER NOT NULL CHECK(typeof(observed_at)='integer' AND observed_at>=0), outcome BLOB NOT NULL CHECK(typeof(outcome)='blob' AND length(outcome) BETWEEN 1 AND 256), PRIMARY KEY(scan_id,component_ordinal), FOREIGN KEY(scan_id,component_ordinal) REFERENCES evidence_msi_components(scan_id,ordinal), FOREIGN KEY(scan_id,node_ordinal) REFERENCES evidence_msi_service_nodes(scan_id,ordinal))",
    ),
];

// Separate manual local observations. No installed Application/Plan FK or
// automatic authority, alias or inventory scan source.
const SCHEMA_V15: &[(&str, &str, &str)] = &[(
    "table",
    "portable_entries",
    "CREATE TABLE portable_entries (id TEXT PRIMARY KEY NOT NULL CHECK(typeof(id)='text' AND length(id)=36), revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision BETWEEN 1 AND 4294967295), path_key BLOB NOT NULL UNIQUE CHECK(typeof(path_key)='blob' AND length(path_key) BETWEEN 8 AND 8192 AND length(path_key)%2=0), identity_key BLOB NOT NULL UNIQUE CHECK(typeof(identity_key)='blob' AND length(identity_key)=24), record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 65536))",
)];

// Durable local quarantine catalogue only. Immutable exact manifest and
// separate optional payload receipt, append-only historical state events.
const SCHEMA_V16: &[(&str, &str, &str)] = &[
    (
        "table",
        "quarantine_preferences",
        "CREATE TABLE quarantine_preferences (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision BETWEEN 1 AND 4294967295), retention INTEGER NOT NULL CHECK(typeof(retention)='integer' AND retention BETWEEN 1 AND 5), quota INTEGER NOT NULL CHECK(typeof(quota)='integer' AND quota BETWEEN 1 AND 5), legacy_audit_through INTEGER NOT NULL CHECK(typeof(legacy_audit_through)='integer' AND legacy_audit_through>=0))",
    ),
    (
        "table",
        "quarantine_manifests",
        "CREATE TABLE quarantine_manifests (id TEXT PRIMARY KEY NOT NULL CHECK(typeof(id)='text' AND length(id)=36), backup_ref TEXT NOT NULL UNIQUE CHECK(typeof(backup_ref)='text' AND length(backup_ref)=36), operation_id TEXT NOT NULL, step_index INTEGER NOT NULL CHECK(typeof(step_index)='integer' AND step_index>=0), plan_id TEXT NOT NULL, plan_revision INTEGER NOT NULL, created_at INTEGER NOT NULL CHECK(typeof(created_at)='integer' AND created_at>=0), expected_bytes INTEGER NOT NULL CHECK(typeof(expected_bytes)='integer' AND expected_bytes BETWEEN 0 AND 536870912), record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 524288), UNIQUE(operation_id,step_index), FOREIGN KEY(operation_id,step_index) REFERENCES steps(operation_id,step_index), FOREIGN KEY(plan_id,plan_revision) REFERENCES plans(id,revision))",
    ),
    (
        "index",
        "quarantine_catalogue_order",
        "CREATE INDEX quarantine_catalogue_order ON quarantine_manifests(created_at DESC,id)",
    ),
    (
        "table",
        "quarantine_receipts",
        "CREATE TABLE quarantine_receipts (item_id TEXT PRIMARY KEY NOT NULL REFERENCES quarantine_manifests(id), stored_bytes INTEGER NOT NULL CHECK(typeof(stored_bytes)='integer' AND stored_bytes BETWEEN 0 AND 536870912), record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 4096))",
    ),
    (
        "table",
        "quarantine_events",
        "CREATE TABLE quarantine_events (item_id TEXT NOT NULL REFERENCES quarantine_manifests(id), revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision BETWEEN 1 AND 3), at INTEGER NOT NULL CHECK(typeof(at)='integer' AND at>=0), kind INTEGER NOT NULL CHECK(typeof(kind)='integer' AND kind BETWEEN 1 AND 3), PRIMARY KEY(item_id,revision))",
    ),
];

// Copy-only controlled fixture history. No production effect writers.
const SCHEMA_V17: &[(&str, &str, &str)] = &[(
    "table",
    "quarantine_file_events",
    "CREATE TABLE quarantine_file_events (item_id TEXT NOT NULL REFERENCES quarantine_manifests(id), sequence INTEGER NOT NULL CHECK(typeof(sequence)='integer' AND sequence BETWEEN 1 AND 3), at INTEGER NOT NULL CHECK(typeof(at)='integer' AND at>=0), record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 4096), PRIMARY KEY(item_id,sequence))",
)];

// Copy-only private registry fixture history; no production effect writer.
const SCHEMA_V18: &[(&str, &str, &str)] = &[(
    "table",
    "quarantine_registry_events",
    "CREATE TABLE quarantine_registry_events (item_id TEXT NOT NULL REFERENCES quarantine_manifests(id), sequence INTEGER NOT NULL CHECK(typeof(sequence)='integer' AND sequence BETWEEN 1 AND 3), at INTEGER NOT NULL CHECK(typeof(at)='integer' AND at>=0), record BLOB NOT NULL CHECK(typeof(record)='blob' AND length(record) BETWEEN 1 AND 16384), PRIMARY KEY(item_id,sequence))",
)];

// Separate own-user registered package catalogue: historical local metadata
// only, no installed Application/Plan/operation token or foreign owner data.
const SCHEMA_V19: &[(&str, &str, &str)] = &[
    (
        "table",
        "package_catalog_state",
        "CREATE TABLE package_catalog_state (singleton INTEGER PRIMARY KEY CHECK(singleton=1), owner_sid TEXT NOT NULL CHECK(typeof(owner_sid)='text' AND length(owner_sid) BETWEEN 1 AND 184), revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision BETWEEN 1 AND 4294967295), scan_id TEXT NOT NULL UNIQUE CHECK(typeof(scan_id)='text' AND length(scan_id)=36), started_at INTEGER NOT NULL CHECK(typeof(started_at)='integer' AND started_at>=0), finished_at INTEGER NOT NULL CHECK(typeof(finished_at)='integer' AND finished_at>=started_at), summary BLOB NOT NULL CHECK(typeof(summary)='blob' AND length(summary) BETWEEN 1 AND 4096))",
    ),
    (
        "table",
        "package_identities",
        "CREATE TABLE package_identities (id TEXT PRIMARY KEY NOT NULL CHECK(typeof(id)='text' AND length(id)=36), owner_sid TEXT NOT NULL CHECK(typeof(owner_sid)='text' AND length(owner_sid) BETWEEN 1 AND 184), logical_full_name TEXT NOT NULL CHECK(typeof(logical_full_name)='text' AND length(logical_full_name) BETWEEN 30 AND 127), UNIQUE(owner_sid,logical_full_name))",
    ),
    (
        "table",
        "package_entries",
        "CREATE TABLE package_entries (id TEXT PRIMARY KEY NOT NULL REFERENCES package_identities(id), scan_id TEXT NOT NULL REFERENCES package_catalog_state(scan_id), metadata BLOB NOT NULL CHECK(typeof(metadata)='blob' AND length(metadata) BETWEEN 1 AND 32768))",
    ),
];

const SCHEMA_V20: &[(&str, &str, &str)] = &[(
    "table",
    "package_dependency_reports",
    "CREATE TABLE package_dependency_reports (selected_id TEXT PRIMARY KEY NOT NULL REFERENCES package_entries(id) ON DELETE CASCADE CHECK(typeof(selected_id)='text' AND length(selected_id)=36), scan_id TEXT NOT NULL REFERENCES package_catalog_state(scan_id) CHECK(typeof(scan_id)='text' AND length(scan_id)=36), catalogue_revision INTEGER NOT NULL CHECK(typeof(catalogue_revision)='integer' AND catalogue_revision BETWEEN 1 AND 4294967295), revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision BETWEEN 1 AND 4294967295), started_at INTEGER NOT NULL CHECK(typeof(started_at)='integer' AND started_at>=0), finished_at INTEGER NOT NULL CHECK(typeof(finished_at)='integer' AND finished_at>=started_at), report BLOB NOT NULL CHECK(typeof(report)='blob' AND length(report) BETWEEN 1 AND 32768))",
)];

// One current owner-bound family observation; a new catalogue snapshot drops
// its old local reports through the exact originating package entry FK.
const SCHEMA_V21: &[(&str, &str, &str)] = &[(
    "table",
    "package_family_data_reports",
    "CREATE TABLE package_family_data_reports (family_key TEXT PRIMARY KEY NOT NULL CHECK(typeof(family_key)='text' AND length(family_key) BETWEEN 17 AND 64), selected_id TEXT NOT NULL REFERENCES package_entries(id) ON DELETE CASCADE CHECK(typeof(selected_id)='text' AND length(selected_id)=36), scan_id TEXT NOT NULL REFERENCES package_catalog_state(scan_id) CHECK(typeof(scan_id)='text' AND length(scan_id)=36), catalogue_revision INTEGER NOT NULL CHECK(typeof(catalogue_revision)='integer' AND catalogue_revision BETWEEN 1 AND 4294967295), revision INTEGER NOT NULL CHECK(typeof(revision)='integer' AND revision BETWEEN 1 AND 4294967295), started_at INTEGER NOT NULL CHECK(typeof(started_at)='integer' AND started_at>=0), finished_at INTEGER NOT NULL CHECK(typeof(finished_at)='integer' AND finished_at>=started_at), report BLOB NOT NULL CHECK(typeof(report)='blob' AND length(report) BETWEEN 1 AND 32768))",
)];

// A dedicated standard-provider attempt is tied to exactly one existing
// journal step. Legacy operations get no inferred provider observations.
const SCHEMA_V22: &[(&str, &str, &str)] = &[(
    "table",
    "standard_uninstall_attempts",
    "CREATE TABLE standard_uninstall_attempts (operation_id TEXT PRIMARY KEY NOT NULL CHECK(typeof(operation_id)='text' AND length(CAST(operation_id AS BLOB))=36), step_index INTEGER NOT NULL CHECK(typeof(step_index)='integer' AND step_index=0), review_plan_id TEXT NOT NULL CHECK(typeof(review_plan_id)='text' AND length(CAST(review_plan_id AS BLOB))=36), review_revision INTEGER NOT NULL CHECK(typeof(review_revision)='integer' AND review_revision BETWEEN 1 AND 4294967295), graph_id TEXT NOT NULL CHECK(typeof(graph_id)='text' AND length(CAST(graph_id AS BLOB))=36), matched_object TEXT NOT NULL CHECK(typeof(matched_object)='text' AND length(CAST(matched_object AS BLOB))=36), origin BLOB NOT NULL CHECK(typeof(origin)='blob' AND length(origin) BETWEEN 1 AND 4096), observation BLOB CHECK(observation IS NULL OR (typeof(observation)='blob' AND length(observation) BETWEEN 1 AND 4096)), FOREIGN KEY(operation_id,step_index) REFERENCES steps(operation_id,step_index), FOREIGN KEY(review_plan_id,review_revision) REFERENCES dry_run_review_seals(plan_id,revision), FOREIGN KEY(graph_id,matched_object) REFERENCES evidence_objects(scan_id,object_id), UNIQUE(review_plan_id,review_revision))",
)];

// Durable package-provider attempts use genuine reserved MSIX identities, not
// a fabricated inventory scan or a transient catalogue foreign key.
const SCHEMA_V23: &[(&str, &str, &str)] = &[
    (
        "table",
        "package_operation_applications",
        "CREATE TABLE package_operation_applications (package_id TEXT PRIMARY KEY NOT NULL REFERENCES package_identities(id) CHECK(typeof(package_id)='text' AND length(CAST(package_id AS BLOB))=36), application_id TEXT NOT NULL UNIQUE REFERENCES applications(id) CHECK(typeof(application_id)='text' AND length(CAST(application_id AS BLOB))=36), UNIQUE(package_id,application_id))",
    ),
    (
        "table",
        "package_removal_attempts",
        "CREATE TABLE package_removal_attempts (operation_id TEXT PRIMARY KEY NOT NULL CHECK(typeof(operation_id)='text' AND length(CAST(operation_id AS BLOB))=36), step_index INTEGER NOT NULL CHECK(typeof(step_index)='integer' AND step_index=0), package_id TEXT NOT NULL CHECK(typeof(package_id)='text' AND length(CAST(package_id AS BLOB))=36), application_id TEXT NOT NULL CHECK(typeof(application_id)='text' AND length(CAST(application_id AS BLOB))=36), scan_id TEXT NOT NULL CHECK(typeof(scan_id)='text' AND length(CAST(scan_id AS BLOB))=36), catalogue_revision INTEGER NOT NULL CHECK(typeof(catalogue_revision)='integer' AND catalogue_revision BETWEEN 1 AND 4294967295), origin BLOB NOT NULL CHECK(typeof(origin)='blob' AND length(origin) BETWEEN 1 AND 4096), observation BLOB CHECK(observation IS NULL OR (typeof(observation)='blob' AND length(observation) BETWEEN 1 AND 4096)), FOREIGN KEY(operation_id,step_index) REFERENCES steps(operation_id,step_index), FOREIGN KEY(package_id,application_id) REFERENCES package_operation_applications(package_id,application_id), UNIQUE(package_id,scan_id,catalogue_revision))",
    ),
];

// Dedicated BackupOnly attempts bind the actual immutable prior graph and
// reserved quarantine manifest to a common journal step.
const SCHEMA_V24: &[(&str, &str, &str)] = &[(
    "table",
    "quarantine_copy_attempts",
    "CREATE TABLE quarantine_copy_attempts (operation_id TEXT PRIMARY KEY NOT NULL CHECK(typeof(operation_id)='text' AND length(CAST(operation_id AS BLOB))=36), step_index INTEGER NOT NULL CHECK(typeof(step_index)='integer' AND step_index=0), manifest_id TEXT NOT NULL UNIQUE REFERENCES quarantine_manifests(id) CHECK(typeof(manifest_id)='text' AND length(CAST(manifest_id AS BLOB))=36), review_plan_id TEXT NOT NULL CHECK(typeof(review_plan_id)='text' AND length(CAST(review_plan_id AS BLOB))=36), review_revision INTEGER NOT NULL CHECK(typeof(review_revision)='integer' AND review_revision BETWEEN 1 AND 4294967295), graph_id TEXT NOT NULL CHECK(typeof(graph_id)='text' AND length(CAST(graph_id AS BLOB))=36), root_object TEXT NOT NULL CHECK(typeof(root_object)='text' AND length(CAST(root_object AS BLOB))=36), selected_object TEXT NOT NULL CHECK(typeof(selected_object)='text' AND length(CAST(selected_object AS BLOB))=36), origin BLOB NOT NULL CHECK(typeof(origin)='blob' AND length(origin) BETWEEN 1 AND 4096), observation BLOB CHECK(observation IS NULL OR (typeof(observation)='blob' AND length(observation) BETWEEN 1 AND 4096)), FOREIGN KEY(operation_id,step_index) REFERENCES steps(operation_id,step_index), FOREIGN KEY(review_plan_id,review_revision) REFERENCES dry_run_review_seals(plan_id,revision), FOREIGN KEY(graph_id,root_object) REFERENCES evidence_objects(scan_id,object_id), FOREIGN KEY(graph_id,selected_object) REFERENCES evidence_objects(scan_id,object_id), UNIQUE(review_plan_id,review_revision,graph_id,selected_object))",
)];

// Actual explicit manual before/after sessions link new own-user F05 graphs
// without altering the earlier provider or quarantine attempt tables.
const SCHEMA_V25: &[(&str, &str, &str)] = &[(
    "table",
    "manual_snapshot_sessions",
    "CREATE TABLE manual_snapshot_sessions (id TEXT PRIMARY KEY NOT NULL CHECK(length(CAST(id AS BLOB))=36), application_id TEXT NOT NULL REFERENCES applications(id) CHECK(length(CAST(application_id AS BLOB))=36), revision INTEGER NOT NULL CHECK(revision IN (1,2)), state INTEGER NOT NULL CHECK(state IN (1,2,3)), started_at INTEGER NOT NULL CHECK(started_at>=0), terminal_at INTEGER CHECK(terminal_at IS NULL OR terminal_at>=started_at), before_id TEXT NOT NULL UNIQUE REFERENCES evidence_scans(id) CHECK(length(CAST(before_id AS BLOB))=36), after_id TEXT UNIQUE REFERENCES evidence_scans(id) CHECK(after_id IS NULL OR (length(CAST(after_id AS BLOB))=36 AND after_id<>before_id)), CHECK((state=1 AND revision=1 AND terminal_at IS NULL AND after_id IS NULL) OR (state=2 AND revision=2 AND terminal_at IS NOT NULL AND after_id IS NOT NULL) OR (state=3 AND revision=2 AND terminal_at IS NOT NULL AND after_id IS NULL))) STRICT",
)];

pub(crate) fn configure(connection: &Connection) -> Result<(), StorageError> {
    sql(
        "busy_timeout",
        connection.busy_timeout(Duration::from_secs(2)),
    )?;
    // These are connection settings, not mutations of a foreign schema.
    sql(
        "foreign_keys",
        connection.pragma_update(None, "foreign_keys", true),
    )?;
    sql(
        "trusted_schema",
        connection.pragma_update(None, "trusted_schema", false),
    )?;
    for (limit, value) in [
        (
            Limit::SQLITE_LIMIT_LENGTH,
            (MAX_RECORD_BYTES as i32) * 2 + 4096,
        ),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 64 * 1024),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
    ] {
        sql("limit", connection.set_limit(limit, value))?;
    }
    Ok(())
}

pub(crate) fn initialize(connection: &mut Connection, created: bool) -> Result<(), StorageError> {
    let own_id: u32 = sql(
        "application_id",
        connection.pragma_query_value(None, "application_id", |row| row.get(0)),
    )?;
    let version: u32 = sql(
        "schema_version",
        connection.pragma_query_value(None, "user_version", |row| row.get(0)),
    )?;
    if created {
        if own_id != 0 || version != 0 {
            return Err(StorageError::ForeignDatabase);
        }
        let count: i64 = sql(
            "new_schema",
            connection.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| row.get(0)),
        )?;
        if count != 0 {
            return Err(StorageError::ForeignDatabase);
        }
    } else {
        if own_id != APPLICATION_ID {
            return Err(StorageError::ForeignDatabase);
        }
        if !(1..=SCHEMA_VERSION).contains(&version) {
            return Err(StorageError::UnsupportedVersion(version));
        }
        validate_schema(connection, version)?;
        let check: String = sql(
            "quick_check",
            connection.query_row("PRAGMA quick_check(1)", [], |row| row.get(0)),
        )?;
        if check != "ok" {
            return Err(StorageError::CorruptDatabase);
        }
        let foreign_key_error: bool = sql(
            "foreign_key_check",
            connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check)",
                [],
                |row| row.get(0),
            ),
        )?;
        if foreign_key_error {
            return Err(StorageError::CorruptDatabase);
        }
    }

    // Rollback journal is enough for the single-owner worker. Never silently
    // change a WAL database or repair unrelated data.
    let journal: String = sql(
        "journal_mode",
        connection.pragma_query_value(None, "journal_mode", |row| row.get(0)),
    )?;
    if !journal.eq_ignore_ascii_case("delete") {
        return Err(StorageError::CorruptDatabase);
    }
    sql(
        "synchronous",
        connection.pragma_update(None, "synchronous", "FULL"),
    )?;
    let synchronous: u32 = sql(
        "synchronous",
        connection.pragma_query_value(None, "synchronous", |row| row.get(0)),
    )?;
    if synchronous != 2 {
        return Err(StorageError::CorruptDatabase);
    }
    let page_size: i64 = sql(
        "page_size",
        connection.pragma_query_value(None, "page_size", |row| row.get(0)),
    )?;
    if ![512, 1024, 2048, 4096, 8192, 16384, 32768, 65536].contains(&page_size) {
        return Err(StorageError::CorruptDatabase);
    }
    let page_limit =
        i64::try_from(MAX_DATABASE_BYTES).map_err(|_| StorageError::Limit("database"))? / page_size;
    let actual_limit: i64 = sql(
        "max_page_count",
        connection.pragma_update_and_check(None, "max_page_count", page_limit, |row| row.get(0)),
    )?;
    if actual_limit <= 0 || actual_limit > page_limit {
        return Err(StorageError::Limit("database"));
    }
    if created || version < SCHEMA_VERSION {
        let txn = sql(
            "migration_begin",
            connection.transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        let locked_brand: u32 = sql(
            "migration_brand_check",
            txn.pragma_query_value(None, "application_id", |row| row.get(0)),
        )?;
        let locked_version: u32 = sql(
            "migration_version_check",
            txn.pragma_query_value(None, "user_version", |row| row.get(0)),
        )?;
        if locked_brand != own_id || locked_version != version {
            return Err(StorageError::Conflict("schema changed"));
        }
        if created {
            let count: i64 = sql(
                "migration_empty",
                txn.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| row.get(0)),
            )?;
            if count != 0 {
                return Err(StorageError::ForeignDatabase);
            }
            create_v1(&txn)?;
        } else {
            validate_schema(&txn, version)?;
        }
        // v1→v2 is additive, preserving all prior identity/history/plan rows.
        if version < 2 {
            for (_, _, definition) in SCHEMA_V2 {
                sql("migration_v2", txn.execute_batch(definition))?;
            }
        }
        if version < 3 {
            for (_, _, definition) in SCHEMA_V3 {
                sql("migration_v3", txn.execute_batch(definition))?;
            }
        }
        if version < 4 {
            for (_, _, definition) in SCHEMA_V4 {
                sql("migration_v4", txn.execute_batch(definition))?;
            }
            crate::preferences::insert_default_preferences(&txn)?;
        }
        if version < 5 {
            for (_, _, definition) in SCHEMA_V5 {
                sql("migration_v5", txn.execute_batch(definition))?;
            }
            crate::shell_preferences::insert_default_shell_preferences(&txn)?;
        }
        if version < 6 {
            for (_, _, definition) in SCHEMA_V6 {
                sql("migration_v6", txn.execute_batch(definition))?;
            }
            let invalid: bool = sql(
                "legacy_audit_sequence",
                txn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM audit WHERE sequence<=0)",
                    [],
                    |row| row.get(0),
                ),
            )?;
            if invalid {
                return Err(StorageError::CorruptDatabase);
            }
            sql("history_watermark",txn.execute("INSERT INTO history_version(singleton,legacy_audit_through) SELECT 1,COALESCE(MAX(sequence),0) FROM audit",[]))?;
        }
        if version < 7 {
            for (_, _, definition) in SCHEMA_V7 {
                sql("migration_v7", txn.execute_batch(definition))?;
            }
            let legacy: i64 = sql(
                "legacy_review_count",
                txn.query_row("SELECT COUNT(*) FROM dry_run_reviews", [], |row| row.get(0)),
            )?;
            let inserted=sql("review_legacy_markers",txn.execute("INSERT INTO dry_run_review_seals(plan_id,revision,seal_version,digest,application_digest,observation_digest) SELECT plan_id,revision,0,NULL,NULL,NULL FROM dry_run_reviews",[]))?;
            if i64::try_from(inserted).ok() != Some(legacy) {
                return Err(StorageError::CorruptDatabase);
            }
        }
        if version < 8 {
            for (_, _, definition) in SCHEMA_V8 {
                sql("migration_v8", txn.execute_batch(definition))?;
            }
        }
        if version < 9 {
            for (_, _, definition) in SCHEMA_V9 {
                sql("migration_v9", txn.execute_batch(definition))?;
            }
            let previous: i64 = sql(
                "evidence_legacy_count",
                txn.query_row("SELECT COUNT(*) FROM evidence_scans", [], |row| row.get(0)),
            )?;
            let inserted = sql(
                "evidence_legacy_modes",
                txn.execute(
                    "INSERT INTO evidence_scan_modes(scan_id,mode) SELECT id,0 FROM evidence_scans",
                    [],
                ),
            )?;
            if i64::try_from(inserted).ok() != Some(previous) {
                return Err(StorageError::CorruptDatabase);
            }
        }
        if version < 10 {
            for (_, _, definition) in SCHEMA_V10 {
                sql("migration_v10", txn.execute_batch(definition))?;
            }
            let previous: i64 = sql(
                "evidence_legacy_file_count",
                txn.query_row("SELECT COUNT(*) FROM evidence_scans", [], |row| row.get(0)),
            )?;
            let inserted=sql("evidence_legacy_file_modes",txn.execute("INSERT INTO evidence_file_scan_modes(scan_id,mode) SELECT id,0 FROM evidence_scans",[]))?;
            if i64::try_from(inserted).ok() != Some(previous) {
                return Err(StorageError::CorruptDatabase);
            }
        }
        if version < 11 {
            for (_, _, definition) in SCHEMA_V11 {
                sql("migration_v11", txn.execute_batch(definition))?;
            }
            let previous: i64 = sql(
                "msi_evidence_legacy_count",
                txn.query_row("SELECT COUNT(*) FROM evidence_scans", [], |row| row.get(0)),
            )?;
            let inserted=sql("msi_evidence_legacy_modes",txn.execute(
                "INSERT INTO evidence_msi_scan_modes(scan_id,mode,selected_identity,coverage) SELECT id,0,NULL,NULL FROM evidence_scans",[]))?;
            if i64::try_from(inserted).ok() != Some(previous) {
                return Err(StorageError::CorruptDatabase);
            }
        }
        if version < 12 {
            for (_, _, definition) in SCHEMA_V12 {
                sql("migration_v12", txn.execute_batch(definition))?;
            }
            let previous: i64 = sql(
                "msi_registry_legacy_count",
                txn.query_row("SELECT COUNT(*) FROM evidence_scans", [], |row| row.get(0)),
            )?;
            let inserted=sql("msi_registry_legacy_modes",txn.execute(
                "INSERT INTO evidence_msi_registry_scan_modes(scan_id,mode,coverage) SELECT id,0,NULL FROM evidence_scans",[]))?;
            if i64::try_from(inserted).ok() != Some(previous) {
                return Err(StorageError::CorruptDatabase);
            }
        }
        if version < 13 {
            for (_, _, definition) in SCHEMA_V13 {
                sql("migration_v13", txn.execute_batch(definition))?;
            }
            sql(
                "rules_initial_generation",
                txn.execute(
                    "INSERT INTO rule_catalog_state(singleton,generation) VALUES(1,0)",
                    [],
                ),
            )?;
            let previous: i64 = sql(
                "rules_legacy_count",
                txn.query_row("SELECT COUNT(*) FROM evidence_scans", [], |row| row.get(0)),
            )?;
            let inserted=sql("rules_legacy_markers",txn.execute("INSERT INTO evidence_rule_scan_modes(scan_id,mode,generation) SELECT id,0,NULL FROM evidence_scans",[]))?;
            if i64::try_from(inserted).ok() != Some(previous) {
                return Err(StorageError::CorruptDatabase);
            }
        }
        if version < 14 {
            for (_, _, definition) in SCHEMA_V14 {
                sql("migration_v14", txn.execute_batch(definition))?;
            }
            let previous: i64 = sql(
                "msi_service_legacy_count",
                txn.query_row("SELECT COUNT(*) FROM evidence_scans", [], |row| row.get(0)),
            )?;
            let inserted=sql("msi_service_legacy_markers",txn.execute("INSERT INTO evidence_msi_service_scan_modes(scan_id,mode,coverage) SELECT id,0,NULL FROM evidence_scans",[]))?;
            if i64::try_from(inserted).ok() != Some(previous) {
                return Err(StorageError::CorruptDatabase);
            }
        }
        if version < 15 {
            for (_, _, definition) in SCHEMA_V15 {
                sql("migration_v15", txn.execute_batch(definition))?;
            }
        }
        if version < 16 {
            for (_, _, definition) in SCHEMA_V16 {
                sql("migration_v16", txn.execute_batch(definition))?;
            }
            sql("quarantine_preferences_initial",txn.execute("INSERT INTO quarantine_preferences(singleton,revision,retention,quota,legacy_audit_through) VALUES(1,1,3,3,(SELECT COALESCE(MAX(sequence),0) FROM audit))",[]))?;
        }
        if version < 17 {
            for (_, _, definition) in SCHEMA_V17 {
                sql("migration_v17", txn.execute_batch(definition))?;
            }
        }
        if version < 18 {
            for (_, _, definition) in SCHEMA_V18 {
                sql("migration_v18", txn.execute_batch(definition))?;
            }
        }
        if version < 19 {
            for (_, _, definition) in SCHEMA_V19 {
                sql("migration_v19", txn.execute_batch(definition))?;
            }
        }
        if version < 20 {
            for (_, _, definition) in SCHEMA_V20 {
                sql("migration_v20", txn.execute_batch(definition))?;
            }
        }
        if version < 21 {
            for (_, _, definition) in SCHEMA_V21 {
                sql("migration_v21", txn.execute_batch(definition))?;
            }
        }
        if version < 22 {
            for (_, _, definition) in SCHEMA_V22 {
                sql("migration_v22", txn.execute_batch(definition))?;
            }
        }
        if version < 23 {
            for (_, _, definition) in SCHEMA_V23 {
                sql("migration_v23", txn.execute_batch(definition))?;
            }
        }
        if version < 24 {
            for (_, _, definition) in SCHEMA_V24 {
                sql("migration_v24", txn.execute_batch(definition))?;
            }
        }
        if version < 25 {
            for (_, _, definition) in SCHEMA_V25 {
                sql("migration_v25", txn.execute_batch(definition))?;
            }
        }
        sql(
            "migration_version",
            txn.pragma_update(None, "user_version", SCHEMA_VERSION),
        )?;
        validate_schema(&txn, SCHEMA_VERSION)?;
        sql("migration_commit", txn.commit())?;
    }
    Ok(())
}

fn create_v1(connection: &Connection) -> Result<(), StorageError> {
    for (_, _, definition) in SCHEMA_V1 {
        sql("migration_v1", connection.execute_batch(definition))?;
    }
    sql(
        "migration_settings",
        connection.execute("INSERT INTO settings(singleton,theme) VALUES(1,0)", []),
    )?;
    sql(
        "migration_brand",
        connection.pragma_update(None, "application_id", APPLICATION_ID),
    )?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn create_v1_fixture(connection: &mut Connection) -> Result<(), StorageError> {
    let txn = sql("fixture_v1", connection.transaction())?;
    create_v1(&txn)?;
    sql(
        "fixture_version",
        txn.pragma_update(None, "user_version", 1),
    )?;
    validate_schema(&txn, 1)?;
    sql("fixture_commit", txn.commit())
}

#[cfg(test)]
pub(crate) fn create_v2_fixture(connection: &mut Connection) -> Result<(), StorageError> {
    let txn = sql("fixture_v2", connection.transaction())?;
    create_v1(&txn)?;
    for (_, _, definition) in SCHEMA_V2 {
        sql("fixture_v2_schema", txn.execute_batch(definition))?;
    }
    sql(
        "fixture_version",
        txn.pragma_update(None, "user_version", 2),
    )?;
    validate_schema(&txn, 2)?;
    sql("fixture_commit", txn.commit())
}

#[cfg(test)]
pub(crate) fn create_v3_fixture(connection: &mut Connection) -> Result<(), StorageError> {
    let txn = sql("fixture_v3", connection.transaction())?;
    create_v1(&txn)?;
    for (_, _, definition) in SCHEMA_V2.iter().chain(SCHEMA_V3) {
        sql("fixture_v3_schema", txn.execute_batch(definition))?;
    }
    sql(
        "fixture_version",
        txn.pragma_update(None, "user_version", 3),
    )?;
    validate_schema(&txn, 3)?;
    sql("fixture_commit", txn.commit())
}
#[cfg(test)]
pub(crate) fn create_v4_fixture(connection: &mut Connection) -> Result<(), StorageError> {
    let txn = sql("fixture_v4", connection.transaction())?;
    create_v1(&txn)?;
    for (_, _, definition) in SCHEMA_V2.iter().chain(SCHEMA_V3).chain(SCHEMA_V4) {
        sql("fixture_v4_schema", txn.execute_batch(definition))?;
    }
    crate::preferences::insert_default_preferences(&txn)?;
    sql(
        "fixture_version",
        txn.pragma_update(None, "user_version", 4),
    )?;
    validate_schema(&txn, 4)?;
    sql("fixture_commit", txn.commit())
}
#[cfg(test)]
pub(crate) fn create_v5_fixture(connection: &mut Connection) -> Result<(), StorageError> {
    let txn = sql("fixture_v5", connection.transaction())?;
    create_v1(&txn)?;
    for (_, _, definition) in SCHEMA_V2
        .iter()
        .chain(SCHEMA_V3)
        .chain(SCHEMA_V4)
        .chain(SCHEMA_V5)
    {
        sql("fixture_v5_schema", txn.execute_batch(definition))?;
    }
    crate::preferences::insert_default_preferences(&txn)?;
    crate::shell_preferences::insert_default_shell_preferences(&txn)?;
    sql(
        "fixture_version",
        txn.pragma_update(None, "user_version", 5),
    )?;
    validate_schema(&txn, 5)?;
    sql("fixture_commit", txn.commit())
}
#[cfg(test)]
pub(crate) fn create_v6_fixture(connection: &mut Connection) -> Result<(), StorageError> {
    let txn = sql("fixture_v6", connection.transaction())?;
    create_v1(&txn)?;
    for (_, _, definition) in SCHEMA_V2
        .iter()
        .chain(SCHEMA_V3)
        .chain(SCHEMA_V4)
        .chain(SCHEMA_V5)
        .chain(SCHEMA_V6)
    {
        sql("fixture_v6_schema", txn.execute_batch(definition))?;
    }
    crate::preferences::insert_default_preferences(&txn)?;
    crate::shell_preferences::insert_default_shell_preferences(&txn)?;
    sql(
        "fixture_watermark",
        txn.execute(
            "INSERT INTO history_version(singleton,legacy_audit_through) VALUES(1,0)",
            [],
        ),
    )?;
    sql(
        "fixture_version",
        txn.pragma_update(None, "user_version", 6),
    )?;
    validate_schema(&txn, 6)?;
    sql("fixture_commit", txn.commit())
}
fn validate_schema(connection: &Connection, version: u32) -> Result<(), StorageError> {
    let additions = if version >= 2 { SCHEMA_V2 } else { &[] };
    let review = if version >= 3 { SCHEMA_V3 } else { &[] };
    let layout = if version >= 4 { SCHEMA_V4 } else { &[] };
    let shell = if version >= 5 { SCHEMA_V5 } else { &[] };
    let history = if version >= 6 { SCHEMA_V6 } else { &[] };
    let seals = if version >= 7 { SCHEMA_V7 } else { &[] };
    let evidence = if version >= 8 { SCHEMA_V8 } else { &[] };
    let origins = if version >= 9 { SCHEMA_V9 } else { &[] };
    let file_origins = if version >= 10 { SCHEMA_V10 } else { &[] };
    let msi = if version >= 11 { SCHEMA_V11 } else { &[] };
    let msi_registry = if version >= 12 { SCHEMA_V12 } else { &[] };
    let rules = if version >= 13 { SCHEMA_V13 } else { &[] };
    let services = if version >= 14 { SCHEMA_V14 } else { &[] };
    let portable = if version >= 15 { SCHEMA_V15 } else { &[] };
    let quarantine = if version >= 16 { SCHEMA_V16 } else { &[] };
    let file_copy = if version >= 17 { SCHEMA_V17 } else { &[] };
    let registry_copy = if version >= 18 { SCHEMA_V18 } else { &[] };
    let package_catalogue = if version >= 19 { SCHEMA_V19 } else { &[] };
    let package_dependencies = if version >= 20 { SCHEMA_V20 } else { &[] };
    let package_family_data = if version >= 21 { SCHEMA_V21 } else { &[] };
    let standard_attempts = if version >= 22 { SCHEMA_V22 } else { &[] };
    let package_attempts = if version >= 23 { SCHEMA_V23 } else { &[] };
    let copy_attempts = if version >= 24 { SCHEMA_V24 } else { &[] };
    let manual_sessions = if version >= 25 { SCHEMA_V25 } else { &[] };
    let mut statement = sql(
        "schema_read",
        connection.prepare(
            "SELECT type,name,sql FROM sqlite_schema WHERE NOT (type='index' AND sql IS NULL AND substr(name,1,17)='sqlite_autoindex_') LIMIT 69",
        ),
    )?;
    let rows = sql(
        "schema_query",
        statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        }),
    )?;
    let mut found = 0usize;
    for row in rows {
        let (kind, name, definition) = sql("schema_row", row)?;
        if !SCHEMA_V1
            .iter()
            .chain(additions.iter())
            .chain(review.iter())
            .chain(layout.iter())
            .chain(shell.iter())
            .chain(history.iter())
            .chain(seals.iter())
            .chain(evidence.iter())
            .chain(origins.iter())
            .chain(file_origins.iter())
            .chain(msi.iter())
            .chain(msi_registry.iter())
            .chain(rules.iter())
            .chain(services.iter())
            .chain(portable.iter())
            .chain(quarantine.iter())
            .chain(file_copy.iter())
            .chain(registry_copy.iter())
            .chain(package_catalogue.iter())
            .chain(package_dependencies.iter())
            .chain(package_family_data.iter())
            .chain(standard_attempts.iter())
            .chain(package_attempts.iter())
            .chain(copy_attempts.iter())
            .chain(manual_sessions.iter())
            .any(|(expected_kind, expected_name, expected_definition)| {
                kind == *expected_kind
                    && name == *expected_name
                    && definition.as_deref() == Some(*expected_definition)
            })
        {
            return Err(StorageError::CorruptDatabase);
        }
        found += 1;
    }
    if found
        != SCHEMA_V1.len()
            + additions.len()
            + review.len()
            + layout.len()
            + shell.len()
            + history.len()
            + seals.len()
            + evidence.len()
            + origins.len()
            + file_origins.len()
            + msi.len()
            + msi_registry.len()
            + rules.len()
            + services.len()
            + portable.len()
            + quarantine.len()
            + file_copy.len()
            + registry_copy.len()
            + package_catalogue.len()
            + package_dependencies.len()
            + package_family_data.len()
            + standard_attempts.len()
            + package_attempts.len()
            + copy_attempts.len()
            + manual_sessions.len()
    {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
