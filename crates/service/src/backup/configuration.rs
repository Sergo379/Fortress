use fortress_core::DirectoryId;
use fortress_ipc::{
    ClientIdentity, Configuration, ConfigurationCommand, ManagedSettings, Payload, ReplyError,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    Backup, browser,
    database::{self, sql},
    filesystem,
};
use crate::{
    Journal,
    risk::{Risk, repository},
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Overrides {
    backup: bool,
    detection: bool,
}

impl Overrides {
    const BOTH: Self = Self {
        backup: true,
        detection: true,
    };
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Revision {
    configuration: Configuration,
    overrides: Overrides,
}

impl Backup {
    pub fn configuration(
        &self,
        operation: ConfigurationCommand,
        identity: ClientIdentity,
        risk: &Risk,
        journal: &Journal,
    ) -> Result<Payload, ReplyError> {
        let changes = matches!(
            operation,
            ConfigurationCommand::Apply { .. } | ConfigurationCommand::Rollback { .. }
        );
        let result = self.configuration_request(operation, identity);
        if changes {
            let code = if result.is_ok() {
                "CONFIGURATION_COMMITTED"
            } else {
                "CONFIGURATION_REJECTED"
            };
            journal.write(
                if result.is_ok() { "INFO" } else { "WARN" },
                code,
                None,
                None,
            );
            if result.is_ok() {
                self.signals.ready.notify_one();
                risk.signals.refresh();
            }
        }
        result.map(Payload::Admin)
    }

    fn configuration_request(
        &self,
        operation: ConfigurationCommand,
        identity: ClientIdentity,
    ) -> Result<Value, ReplyError> {
        use ConfigurationCommand::*;
        let directory = match &operation {
            Read { directory }
            | History { directory, .. }
            | Preview { directory, .. }
            | Apply { directory, .. }
            | PreviewRollback { directory, .. }
            | Rollback { directory, .. } => *directory,
            Storage => {
                let mut value = self
                    .perform(fortress_ipc::BackupCommand::Status)
                    .map_err(failed)?;
                value["path"] = json!(self.vault_path());
                let db = self.db.lock().expect("backup query lock");
                let (pages, page_size): (u64, u64) = db
                    .query_row(
                        "SELECT page_count, page_size FROM pragma_page_count(), pragma_page_size()",
                        [],
                        |row| Ok((database::natural(row, 0)?, database::natural(row, 1)?)),
                    )
                    .map_err(sql)
                    .map_err(failed)?;
                let pending: i64 = db
                    .query_row(
                        "SELECT count(*) FROM backup_jobs WHERE state IN ('pending','running')",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(sql)
                    .map_err(failed)?;
                value["metadata_bytes"] = json!(pages.saturating_mul(page_size));
                value["active_backup_jobs"] = json!(pending);
                return Ok(value);
            }
        };
        if let Some(id) = directory
            && !self
                .signals
                .work
                .lock()
                .expect("backup schedule lock")
                .directories
                .iter()
                .any(|root| root.id == id)
        {
            return Err(ReplyError::code("DIRECTORY_NOT_FOUND"));
        }
        let scope = directory.map_or_else(|| "global".into(), |id| id.to_string());
        let mut db = self.db.lock().expect("backup query lock");
        let write = matches!(operation, Apply { .. } | Rollback { .. });
        let tx = db
            .transaction_with_behavior(if write {
                TransactionBehavior::Immediate
            } else {
                TransactionBehavior::Deferred
            })
            .map_err(sql)
            .map_err(failed)?;
        let (stamp, revision, original) = read(&tx, directory, &scope).map_err(failed)?;
        let preview = |proposal: &Revision| {
            if !proposal.configuration.valid() {
                return Err(ReplyError::code("INVALID_CONFIGURATION"));
            }
            Ok(
                json!({"revision":revision,"expected":stamp,"before":original.configuration,
                "after":proposal.configuration,"before_overrides":original.overrides,"after_overrides":proposal.overrides,
                "changed":original != *proposal,"restart_required":false}),
            )
        };
        let edit = |configuration: Configuration| Revision {
            overrides: Overrides {
                backup: original.overrides.backup
                    || configuration.settings.backup != original.configuration.settings.backup,
                detection: original.overrides.detection
                    || configuration.settings.detection
                        != original.configuration.settings.detection,
            },
            configuration,
        };

        let (expected, proposal, kind) = match operation {
            Read { .. } => {
                return Ok(json!({
                    "revision":revision,"expected":stamp,"configuration":original.configuration,"overrides":original.overrides,
                    "defaults":Configuration {format:Configuration::FORMAT,settings:ManagedSettings::default()},
                    "restart_required":false
                }));
            }
            History { page, .. } => {
                let limit = page.limit.unwrap_or(12);
                if !(1..=32).contains(&limit) {
                    return Err(ReplyError::code("INVALID_CONFIGURATION_PAGE"));
                }
                return browser::select(&tx,
                    "SELECT revision,utc_ms,principal,operation FROM configuration_revisions WHERE scope=?1 ORDER BY revision DESC LIMIT ?2 OFFSET ?3",
                    params![scope, i64::from(limit)+1, page.offset], &fortress_ipc::Page {limit:Some(limit), ..page},
                    |row| Ok(json!({"revision":row.get::<_,i64>(0)?,"utc_ms":row.get::<_,i64>(1)?,
                        "principal":row.get::<_,String>(2)?,"operation":row.get::<_,String>(3)?}))).map_err(failed);
            }
            Preview { configuration, .. } => return preview(&edit(*configuration)),
            PreviewRollback { revision, .. } => {
                return preview(&historical(&tx, &scope, revision)?);
            }
            Apply {
                expected,
                configuration,
                ..
            } => (expected, edit(*configuration), "apply"),
            Rollback {
                expected, revision, ..
            } => (expected, historical(&tx, &scope, revision)?, "rollback"),
            Storage => unreachable!(),
        };
        if expected != stamp {
            return Err(ReplyError::code("CONFIGURATION_CONFLICT"));
        }
        let checked = preview(&proposal)?;
        if proposal == original {
            return Ok(checked);
        }
        let utc = filesystem::now();
        let desired = &proposal.configuration.settings;
        let previous = &original.configuration.settings;
        if proposal.overrides.backup
            && (!original.overrides.backup || desired.backup != previous.backup)
        {
            database::set_policy(&tx, directory, &desired.backup).map_err(failed)?;
        } else if original.overrides.backup && !proposal.overrides.backup {
            tx.execute("DELETE FROM backup_policies WHERE scope=?1", [&scope])
                .map_err(sql)
                .map_err(failed)?;
        }
        if proposal.overrides.detection
            && (!original.overrides.detection || desired.detection != previous.detection)
        {
            repository::update_in(&tx, directory, &desired.detection, utc).map_err(failed)?;
        } else if original.overrides.detection && !proposal.overrides.detection {
            tx.execute("DELETE FROM risk_policies WHERE scope=?1", [&scope])
                .map_err(sql)
                .map_err(failed)?;
            repository::revoke_reviews_for_policy(&tx, &scope, utc).map_err(failed)?;
        }
        let [a, b, c] = identity.principal;
        tx.execute("INSERT INTO configuration_revisions(scope,utc_ms,principal,operation,previous,current) VALUES(?1,?2,?3,?4,?5,?6)",
            params![scope,utc,format!("{a}:{b}:{c}"),kind, encode(&original)?,encode(&proposal)?])
            .map_err(sql).map_err(failed)?;
        let new_revision = tx.last_insert_rowid();
        tx.commit().map_err(sql).map_err(failed)?;
        Ok(
            json!({"revision":new_revision,"configuration":proposal.configuration,"overrides":proposal.overrides,"changed":true}),
        )
    }
}

fn read(
    db: &Connection,
    directory: Option<DirectoryId>,
    scope: &str,
) -> std::io::Result<(String, i64, Revision)> {
    let revision: i64 = db
        .query_row(
            "SELECT coalesce(max(revision),0) FROM configuration_revisions WHERE scope=?1",
            [scope],
            |row| row.get(0),
        )
        .map_err(sql)?;
    let (risk_revision, detection) = repository::effective(db, directory)?;
    let backup = database::policy(db, directory)?;
    let overrides = if directory.is_some() {
        db.query_row("SELECT EXISTS(SELECT 1 FROM backup_policies WHERE scope=?1), EXISTS(SELECT 1 FROM risk_policies WHERE scope=?1)",
            [scope], |row| Ok(Overrides { backup: row.get(0)?, detection: row.get(1)? })).map_err(sql)?
    } else {
        Overrides::BOTH
    };
    let data = Revision {
        configuration: Configuration {
            format: Configuration::FORMAT,
            settings: ManagedSettings { backup, detection },
        },
        overrides,
    };
    let global_revision: i64 = db
        .query_row(
            "SELECT coalesce(max(revision),0) FROM configuration_revisions WHERE scope='global'",
            [],
            |row| row.get(0),
        )
        .map_err(sql)?;
    let serialized = serde_json::to_vec(&(scope, revision, global_revision, risk_revision, &data))
        .map_err(std::io::Error::other)?;
    Ok((
        blake3::hash(&serialized).to_hex().to_string(),
        revision,
        data,
    ))
}

fn historical(db: &Connection, scope: &str, revision: i64) -> Result<Revision, ReplyError> {
    let (query, key) = if revision == 0 {
        (
            "SELECT previous FROM configuration_revisions WHERE scope=?1 AND revision>?2 ORDER BY revision LIMIT 1",
            0,
        )
    } else {
        (
            "SELECT current FROM configuration_revisions WHERE scope=?1 AND revision=?2",
            revision,
        )
    };
    let body: String = db
        .query_row(query, params![scope, key], |row| row.get(0))
        .optional()
        .map_err(sql)
        .map_err(failed)?
        .ok_or_else(|| ReplyError::code("CONFIGURATION_REVISION_NOT_FOUND"))?;
    let mut entry: Revision = serde_json::from_str(&body)
        .or_else(|_| {
            serde_json::from_str(&body).map(|configuration| Revision {
                configuration,
                overrides: Overrides::BOTH,
            })
        })
        .map_err(|_| ReplyError::code("INVALID_CONFIGURATION"))?;
    if !entry.overrides.backup {
        entry.configuration.settings.backup = database::policy(db, None).map_err(failed)?;
    }
    if !entry.overrides.detection {
        entry.configuration.settings.detection = repository::effective(db, None).map_err(failed)?.1;
    }
    Ok(entry)
}

fn encode(value: &Revision) -> Result<String, ReplyError> {
    serde_json::to_string(value).map_err(|_| ReplyError::code("INVALID_CONFIGURATION"))
}

fn failed(error: std::io::Error) -> ReplyError {
    ReplyError::io("CONFIGURATION_OPERATION_FAILED", &error)
}
