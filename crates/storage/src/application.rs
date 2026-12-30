use rusqlite::{OptionalExtension, TransactionBehavior, params};
use rustyclear_domain::{Application, ApplicationId, IdentityKey, Plan, PlanId, PlanRevision};

use crate::{
    Store,
    codec::{decode, encode},
    error::{StorageError, sql},
};

impl Store {
    pub fn application_id_for_identity(
        &self,
        identity: &IdentityKey,
    ) -> Result<Option<ApplicationId>, StorageError> {
        identity
            .validate()
            .map_err(|_| StorageError::InvalidRecord("identity"))?;
        let key = encode(identity)?;
        let mut statement=sql("identity_lookup",self.connection.prepare(
            "SELECT application_id FROM identities WHERE identity=?1 UNION ALL SELECT application_id FROM identity_aliases WHERE identity=?1"))?;
        let mut rows = sql("identity_rows", statement.query(params![key]))?;
        let id = sql("identity_row", rows.next())?
            .map(|row| row.get::<_, String>(0))
            .transpose()
            .map_err(|_| StorageError::CorruptDatabase)?;
        if sql("identity_duplicate", rows.next())?.is_some() {
            return Err(StorageError::CorruptDatabase);
        }
        id.map(|id| ApplicationId::parse_str(&id).map_err(|_| StorageError::CorruptDatabase))
            .transpose()
    }

    /// Insert or update metadata for the exact existing identity and ID.
    /// No merge based on display name, path similarity or publisher.
    pub fn put_application(&mut self, application: &Application) -> Result<(), StorageError> {
        application
            .validate()
            .map_err(|_| StorageError::InvalidRecord("application"))?;
        let id = application.id.to_string();
        let key = encode(&application.identity)?;
        let record = encode(application)?;
        let txn = sql(
            "application_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        crate::packages::reject_package_application(&txn, application.id)?;
        let owner: Option<String> = sql(
            "identity_owner",
            txn.query_row(
                "SELECT application_id FROM identities WHERE identity=?1",
                params![&key],
                |row| row.get(0),
            )
            .optional(),
        )?;
        let alias: bool = sql(
            "identity_alias_owner",
            txn.query_row(
                "SELECT EXISTS(SELECT 1 FROM identity_aliases WHERE identity=?1)",
                params![&key],
                |row| row.get(0),
            ),
        )?;
        if alias {
            return Err(StorageError::Conflict("application identity alias"));
        }
        let previous_key: Option<Vec<u8>> = sql(
            "application_identity",
            txn.query_row(
                "SELECT identity FROM identities WHERE application_id=?1",
                params![&id],
                |row| row.get(0),
            )
            .optional(),
        )?;
        if owner.as_ref().is_some_and(|owner| owner != &id)
            || previous_key
                .as_ref()
                .is_some_and(|previous| previous != &key)
        {
            return Err(StorageError::Conflict("application identity"));
        }
        match (owner, previous_key) {
            (Some(_), Some(_)) => {
                sql(
                    "application_update",
                    txn.execute(
                        "UPDATE applications SET record=?2 WHERE id=?1",
                        params![&id, &record],
                    ),
                )?;
            }
            (None, None) => {
                sql(
                    "application_insert",
                    txn.execute(
                        "INSERT INTO applications(id,record) VALUES(?1,?2)",
                        params![&id, &record],
                    ),
                )?;
                sql(
                    "identity_insert",
                    txn.execute(
                        "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
                        params![&key, &id],
                    ),
                )?;
            }
            _ => return Err(StorageError::CorruptDatabase),
        }
        sql("application_commit", txn.commit())
    }

    pub fn load_application(&self, id: ApplicationId) -> Result<Option<Application>, StorageError> {
        read_application(&self.connection, id)
    }

    /// A plan revision is immutable after insertion. A new review must use a
    /// new revision, even if its contents happen to be identical.
    pub fn insert_plan(&mut self, plan: &Plan) -> Result<(), StorageError> {
        plan.validate()
            .map_err(|_| StorageError::InvalidRecord("plan"))?;
        if plan.mode() == rustyclear_domain::PlanMode::BackupOnly {
            return Err(StorageError::Conflict("reserved backup-only plan"));
        }
        let bytes = encode(plan)?;
        let txn = sql(
            "plan_begin",
            self.connection
                .transaction_with_behavior(TransactionBehavior::Immediate),
        )?;
        crate::review::reject_standard_plan(&txn, plan.id())?;
        crate::packages::reject_package_application(&txn, plan.application_id())?;
        if plan.mode() != rustyclear_domain::PlanMode::DryRun {
            crate::review::ensure_no_unresolved_standard(&txn)?;
        }
        let review_family: bool = sql(
            "plan_review_family",
            txn.query_row(
                "SELECT EXISTS(SELECT 1 FROM dry_run_reviews WHERE plan_id=?1)",
                [plan.id().to_string()],
                |row| row.get(0),
            ),
        )?;
        if review_family {
            return Err(StorageError::Conflict(
                "preview family requires review binding",
            ));
        }
        let owner: Option<Vec<u8>> = sql(
            "plan_owner",
            txn.query_row(
                "SELECT record FROM applications WHERE id=?1",
                params![plan.application_id().to_string()],
                |row| row.get(0),
            )
            .optional(),
        )?;
        let owner: Application = decode(&owner.ok_or(StorageError::NotFound("application"))?)?;
        owner
            .validate()
            .map_err(|_| StorageError::CorruptDatabase)?;
        if owner.id != plan.application_id() || &owner.scope != plan.scope() {
            return Err(StorageError::Conflict("plan scope"));
        }
        // Revisions increase monotonically; gaps are allowed, but a PlanId
        // belongs forever to one authoritative application and scope.
        let latest: Option<(u32,String,Vec<u8>)> = sql(
            "plan_revision",
            txn.query_row(
                "SELECT revision,application_id,record FROM plans WHERE id=?1 ORDER BY revision DESC LIMIT 1",
                params![plan.id().to_string()],
                |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?)),
            ).optional(),
        )?;
        if let Some((revision, owner, raw)) = latest {
            let previous: Plan = decode(&raw)?;
            previous
                .validate()
                .map_err(|_| StorageError::CorruptDatabase)?;
            if previous.id() != plan.id()
                || previous.revision().get() != revision
                || previous.application_id().to_string() != owner
            {
                return Err(StorageError::CorruptDatabase);
            }
            if plan.revision().get() <= revision
                || previous.application_id() != plan.application_id()
                || previous.scope() != plan.scope()
            {
                return Err(StorageError::Conflict("plan revision/scope"));
            }
        }
        sql(
            "plan_insert",
            txn.execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,?2,?3,?4)",
                params![
                    plan.id().to_string(),
                    plan.revision().get(),
                    plan.application_id().to_string(),
                    &bytes
                ],
            ),
        )?;
        sql("plan_commit", txn.commit())
    }

    pub fn load_plan(
        &self,
        id: PlanId,
        revision: PlanRevision,
    ) -> Result<Option<Plan>, StorageError> {
        let txn = sql("plan_checked_read", self.connection.unchecked_transaction())?;
        let result = crate::review::checked_plan_read(&txn, crate::PlanVersion { id, revision })?;
        sql("plan_checked_read_end", txn.commit())?;
        Ok(result)
    }
}

pub(crate) fn read_application(
    connection: &rusqlite::Connection,
    id: ApplicationId,
) -> Result<Option<Application>, StorageError> {
    let row: Option<(Vec<u8>, Vec<u8>)> = sql(
            "application_load",
            connection.query_row(
                "SELECT a.record,i.identity FROM applications a JOIN identities i ON i.application_id=a.id WHERE a.id=?1",
                params![id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional(),
        )?;
    row.map(|(bytes, identity)| {
        let application: Application = decode(&bytes)?;
        application
            .validate()
            .map_err(|_| StorageError::CorruptDatabase)?;
        if application.id != id || encode(&application.identity)? != identity {
            return Err(StorageError::CorruptDatabase);
        }
        Ok(application)
    })
    .transpose()
}

pub(crate) fn read_plan(
    connection: &rusqlite::Connection,
    id: PlanId,
    revision: PlanRevision,
) -> Result<Option<Plan>, StorageError> {
    let row: Option<(String, Vec<u8>)> = sql(
        "plan_load",
        connection
            .query_row(
                "SELECT application_id,record FROM plans WHERE id=?1 AND revision=?2",
                params![id.to_string(), revision.get()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional(),
    )?;
    row.map(|(owner, bytes)| {
        let plan: Plan = decode(&bytes)?;
        plan.validate().map_err(|_| StorageError::CorruptDatabase)?;
        if plan.id() != id
            || plan.revision() != revision
            || plan.application_id().to_string() != owner
        {
            return Err(StorageError::CorruptDatabase);
        }
        Ok(plan)
    })
    .transpose()
}
