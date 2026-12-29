use std::time::Duration;

use rusqlite::{Connection, TransactionBehavior, limits::Limit};

use crate::error::{StorageError, sql};

pub(crate) const APPLICATION_ID: u32 = 0x52535443;
pub(crate) const SCHEMA_VERSION: u32 = 1;
pub(crate) const MAX_DATABASE_BYTES: u64 = 128 * 1024 * 1024;
pub(crate) const MAX_RECORD_BYTES: usize = 2 * 1024 * 1024;

// Each definition is also used to verify an existing schema. Avoid user SQL,
// triggers and generic query/DDL entry points.
const SCHEMA: &[(&str, &str, &str)] = &[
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
        if version != SCHEMA_VERSION {
            return Err(StorageError::UnsupportedVersion(version));
        }
        validate_schema(connection)?;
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
    if created {
        let txn = sql(
            "migration_begin",
            connection.transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        for (_, _, definition) in SCHEMA {
            sql("migration_schema", txn.execute_batch(definition))?;
        }
        sql(
            "migration_settings",
            txn.execute("INSERT INTO settings(singleton,theme) VALUES(1,0)", []),
        )?;
        sql(
            "migration_brand",
            txn.pragma_update(None, "application_id", APPLICATION_ID),
        )?;
        sql(
            "migration_version",
            txn.pragma_update(None, "user_version", SCHEMA_VERSION),
        )?;
        sql("migration_commit", txn.commit())?;
        validate_schema(connection)?;
    }
    Ok(())
}

fn validate_schema(connection: &Connection) -> Result<(), StorageError> {
    let mut statement = sql(
        "schema_read",
        connection.prepare(
            "SELECT type,name,sql FROM sqlite_schema WHERE NOT (type='index' AND sql IS NULL AND substr(name,1,17)='sqlite_autoindex_') LIMIT 32",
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
        if !SCHEMA
            .iter()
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
    if found != SCHEMA.len() {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
