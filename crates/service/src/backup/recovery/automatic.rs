//! A pinned version is published to an absent name, using no-replace rename.
//! For verified damage the destination is a separate sibling copy.
use super::*;
use fortress_core::{DirectoryId, FileVersion};
use fortress_ipc::{ConflictPolicy, DamageCondition, RecoveryMode, RestoreSource};
use std::io::Read;

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SNAPSHOT_ENTRIES: i64 = 4096;
const MAX_DAMAGE_BYTES: u64 = 8192;

struct Publication {
    directory: DirectoryId,
    temporary: PathBuf,
    destination: PathBuf,
    version: FileVersion,
    expires: Instant,
}

static PUBLICATIONS: Mutex<Vec<Publication>> = Mutex::new(Vec::new());

pub(crate) fn own_publication(event: &fortress_core::FileEvent) -> bool {
    let fortress_core::FileChange::Renamed { from, to } = &event.change else {
        return false;
    };
    let Some(version) = event.version else {
        return false;
    };
    PUBLICATIONS
        .lock()
        .expect("automatic publication contexts")
        .iter()
        .any(|item| {
            item.expires > Instant::now()
                && item.directory == event.directory_id
                && item.temporary == from.as_path()
                && item.destination == to.as_path()
                && item.version.file_id == version.file_id
                && item.version.creation_token == version.creation_token
        })
}

fn publish_owned(
    directory: DirectoryId,
    parent: &Directory,
    temporary: &OsStr,
    destination: &OsStr,
    staged: &File,
) -> io::Result<()> {
    let expected = mark(staged)?;
    let version =
        fortress_platform_windows::vault::watch_version(&expected.identity, expected.changed)
            .ok_or_else(|| denied("AUTO_RECOVERY_OBJECT_UNVERIFIED"))?;
    let now = Instant::now();
    {
        let mut contexts = PUBLICATIONS.lock().expect("automatic publication contexts");
        contexts.retain(|item| item.expires > now);
        if contexts.len() >= 16 {
            return Err(denied("AUTO_RECOVERY_BUSY"));
        }
        contexts.push(Publication {
            directory,
            temporary: PathBuf::from(temporary),
            destination: PathBuf::from(destination),
            version,
            expires: now + Duration::from_secs(10),
        });
    }
    let result = parent.publish(temporary, destination, false, staged);
    if result.is_err() {
        PUBLICATIONS
            .lock()
            .expect("automatic publication contexts")
            .retain(|item| item.directory != directory || item.temporary != Path::new(temporary));
    }
    result
}

pub(crate) struct Change {
    pub path: Box<str>,
    pub version: Option<FileVersion>,
    pub utc: i64,
    pub removed: bool,
    pub revision: Option<i64>,
}

pub(super) struct Task {
    directory: DirectoryId,
    revision: i64,
    change: Change,
    signals: Arc<crate::risk::Signals>,
    observation: crate::risk::RecoveryObservation,
}

struct CheckedOriginal {
    file: String,
    handle: File,
    mark: Mark,
}

fn selection(mode: &RecoveryMode) -> Option<(&str, SnapshotId, Option<DamageCondition>)> {
    match mode {
        RecoveryMode::RestoreMissing { file, snapshot } => Some((file, *snapshot, None)),
        RecoveryMode::RecoverDamagedCopy {
            file,
            snapshot,
            condition,
        } => Some((file, *snapshot, Some(*condition))),
        _ => None,
    }
}

fn snapshot_object(
    conn: &Connection,
    snapshot: SnapshotId,
    file: &str,
) -> io::Result<(Object, String, String)> {
    let (object, identity, version): (String, String, String) = conn
        .query_row(
            "SELECT v.object_id,t.identity,v.id FROM snapshots s
        JOIN snapshot_entries e ON e.snapshot_id=s.id JOIN file_versions v ON v.id=e.version_id
        JOIN tracked_files t ON t.id=v.tracked_id WHERE s.id=?1 AND e.path=?2
        AND s.state='completed' AND s.integrity!='damaged' AND s.risk_suspect=0",
            params![snapshot.to_string(), file],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(sql)?
        .ok_or(io::ErrorKind::NotFound)?;
    Ok((available(conn, &object)?, identity, version))
}

fn damage_verified(
    condition: DamageCondition,
    file: &str,
    reference: &[u8],
    current: &[u8],
) -> bool {
    if reference == current || reference.iter().filter(|&&byte| byte != 0).take(16).count() < 16 {
        return false;
    }
    match condition {
        DamageCondition::ZeroFill => {
            current.len() == reference.len() && current.iter().all(|&byte| byte == 0)
        }
        DamageCondition::SevereTruncation => {
            reference.len() >= 64
                && current.len() <= reference.len() / 4
                && reference.starts_with(current)
        }
        DamageCondition::StructureMismatch => {
            let format = crate::risk::content::format(Path::new(file));
            matches!(format, "pdf" | "png" | "jpeg" | "zip")
                && crate::risk::content::analyze(format, current, true, Some(reference)).feature_bp
                    == Some(10_000)
        }
    }
}

struct Policy {
    revision: i64,
    mode: RecoveryMode,
    root: Option<String>,
    object: Option<String>,
    session: Option<String>,
    claimed: bool,
    result: String,
    job: Option<String>,
    armed_utc: i64,
}

fn policy(conn: &Connection, directory: DirectoryId) -> io::Result<Policy> {
    let row = conn
        .query_row(
            "SELECT revision,mode,root_identity,object_identity,session,claimed,result,job,armed_utc
        FROM automatic_recovery_policies WHERE directory=?1",
            [directory.to_string()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get::<_, String>(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                ))
            },
        )
        .optional()
        .map_err(sql)?;
    if let Some((revision, mode, root, object, session, claimed, result, job, armed_utc)) = row {
        Ok(Policy {
            revision,
            mode: serde_json::from_str(&mode).map_err(io::Error::other)?,
            root,
            object,
            session,
            claimed,
            result,
            job,
            armed_utc,
        })
    } else {
        Ok(Policy {
            revision: 0,
            mode: RecoveryMode::Observe,
            root: None,
            object: None,
            session: None,
            claimed: false,
            result: "AUTO_RECOVERY_OBSERVE".into(),
            job: None,
            armed_utc: 0,
        })
    }
}

fn identity(version: FileVersion) -> String {
    format!("{}:{}", version.file_id, version.creation_token)
}

fn removal_identity(version: FileVersion) -> String {
    format!("{}:{}", identity(version), version.change_token)
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 120
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        && !matches!(
            name.split('.')
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase()
                .as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM0"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT0"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}

pub(crate) fn denied(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, Denial(reason))
}

fn stable_source(directory: &Directory, name: &str) -> io::Result<File> {
    directory
        .stable_existing(OsStr::new(name))
        .map_err(|error| {
            if fortress_platform_windows::vault::source_busy(&error) {
                denied("AUTO_RECOVERY_SOURCE_BUSY")
            } else {
                error
            }
        })
}

#[derive(Debug)]
struct Denial(&'static str);

impl std::fmt::Display for Denial {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.0)
    }
}

impl std::error::Error for Denial {}

fn healthy_snapshot(conn: &Connection, id: &str) -> io::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM snapshots WHERE id=?1 AND state='completed'
        AND integrity!='damaged' AND risk_suspect=0 AND NOT EXISTS(
            SELECT 1 FROM snapshot_entries WHERE snapshot_id=?1 LIMIT 1 OFFSET ?2))",
        params![id, MAX_SNAPSHOT_ENTRIES],
        |row| row.get(0),
    )
    .map_err(sql)
}

impl Backup {
    pub(crate) fn automatic_armed(&self) -> bool {
        self.db.lock().expect("backup query lock").query_row(
            "SELECT EXISTS(SELECT 1 FROM automatic_recovery_policies p JOIN directories d ON d.id=p.directory
            WHERE p.claimed=0 AND p.session=?1 AND d.active=1)",
            [self.automatic_session()], |row|row.get(0)).unwrap_or(false)
    }

    fn automatic_session(&self) -> String {
        self.recovery
            .session
            .get_or_init(SnapshotId::new)
            .to_string()
    }

    pub(super) fn automatic_policy(&self, directory: DirectoryId) -> io::Result<Value> {
        let conn = self.db.lock().expect("backup query lock");
        let policy = policy(&conn, directory)?;
        let result = if policy.session.as_deref() != Some(&self.automatic_session()) {
            match policy.result.as_str() {
                "AUTO_RECOVERY_ARMED" | "AUTO_RECOVERY_NO_DAMAGE" => {
                    "AUTO_RECOVERY_SESSION_EXPIRED"
                }
                "AUTO_RECOVERY_PENDING" | "AUTO_RECOVERY_RUNNING" => "AUTO_RECOVERY_INTERRUPTED",
                other => other,
            }
        } else {
            &policy.result
        };
        let job = policy
            .job
            .as_deref()
            .map(|id| status(&conn, id, &Page::default()))
            .transpose()?;
        Ok(
            json!({"directory":directory,"revision":policy.revision,"policy":policy.mode,"result":result,"job":job}),
        )
    }

    pub(super) fn set_automatic_policy(
        &self,
        directory: DirectoryId,
        expected: i64,
        mode: RecoveryMode,
        state: &Path,
    ) -> io::Result<Value> {
        let roots = self
            .signals
            .work
            .lock()
            .expect("backup schedule lock")
            .directories
            .clone();
        let registered = roots
            .iter()
            .find(|root| root.id == directory)
            .ok_or(io::ErrorKind::NotFound)?;
        let mut conn = db::open(&self.store.root, false)?;
        let mut root_identity = None;
        let mut object_identity = None;
        let mut session = None;
        let result = match &mode {
            RecoveryMode::Observe => "AUTO_RECOVERY_OBSERVE",
            RecoveryMode::Confirm => "AUTO_RECOVERY_MANUAL_CONFIRMATION",
            RecoveryMode::RestoreMissing { file, snapshot }
            | RecoveryMode::RecoverDamagedCopy { file, snapshot, .. } => {
                if !safe_name(file)
                    || registered.paused
                    || !registered.options.exclusions.is_empty()
                {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let base = destination(&roots, directory, state, &self.store.root)?;
                fortress_platform_windows::vault::ensure_local(&base)?;
                let root = Directory::open(&base)?;
                let condition = selection(&mode).and_then(|(_, _, condition)| condition);
                let mut live = stable_source(&root, file)?;
                let before = mark(&live)?;
                let version = fortress_platform_windows::vault::watch_version(
                    &before.identity,
                    before.changed,
                )
                .ok_or_else(|| denied("AUTO_RECOVERY_OBJECT_UNVERIFIED"))?;
                let id = snapshot.to_string();
                if !healthy_snapshot(&conn, &id)?
                    || db::read_manifest(&conn, &self.store.keys, &id, |_| Ok(()))? != directory
                {
                    return Err(denied("AUTO_RECOVERY_WRONG_SCOPE"));
                }
                let (object, saved_identity, saved_version) =
                    snapshot_object(&conn, *snapshot, file)?;
                let access = db::windows_access(&conn, &self.store.keys, &saved_version)?;
                if access.as_deref()
                    != Some(fortress_platform_windows::access::capture(&live)?.as_str())
                {
                    return Err(denied("AUTO_RECOVERY_OBJECT_UNVERIFIED"));
                }
                let limit = if condition.is_some() {
                    MAX_DAMAGE_BYTES
                } else {
                    MAX_FILE_BYTES
                };
                if saved_identity != before.identity
                    || object.length > limit
                    || before.length != object.length
                {
                    return Err(denied("AUTO_RECOVERY_OBJECT_UNVERIFIED"));
                }
                let gate = Gate::new(Stop::new()?, 0);
                self.store.verify(&object, &gate)?;
                objects::verify_restored(&mut live, &object, &gate)?;
                if let Some(condition) = condition {
                    live.rewind()?;
                    let mut reference = zeroize::Zeroizing::new(Vec::new());
                    (&mut live)
                        .take(MAX_DAMAGE_BYTES + 1)
                        .read_to_end(&mut reference)?;
                    let format = crate::risk::content::format(Path::new(file));
                    if reference.iter().filter(|&&byte| byte != 0).take(16).count() < 16
                        || (condition == DamageCondition::SevereTruncation && reference.len() < 64)
                        || (condition == DamageCondition::StructureMismatch
                            && (!matches!(format, "pdf" | "png" | "jpeg" | "zip")
                                || crate::risk::content::analyze(format, &reference, true, None)
                                    .feature_bp
                                    != Some(0)))
                    {
                        return Err(denied("AUTO_RECOVERY_REFERENCE_UNSUITABLE"));
                    }
                }
                if mark(&live)? != before {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                root_identity = Some(root.identity()?);
                object_identity = Some(if condition.is_none() {
                    removal_identity(version)
                } else {
                    identity(version)
                });
                session = Some(self.automatic_session());
                "AUTO_RECOVERY_ARMED"
            }
        };
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(sql)?;
        if policy(&tx, directory)?.revision != expected {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let next = expected.checked_add(1).ok_or(io::ErrorKind::InvalidInput)?;
        tx.execute("INSERT INTO automatic_recovery_policies VALUES(?1,?2,?3,?4,?5,?6,0,NULL,?7,?8)
            ON CONFLICT(directory) DO UPDATE SET revision=excluded.revision,mode=excluded.mode,root_identity=excluded.root_identity,
            object_identity=excluded.object_identity,session=excluded.session,claimed=0,job=NULL,result=excluded.result,armed_utc=excluded.armed_utc",
            params![directory.to_string(),next,serde_json::to_string(&mode).map_err(io::Error::other)?,root_identity,object_identity,session,result,now()]).map_err(sql)?;
        tx.commit().map_err(sql)?;
        self.automatic_policy(directory)
    }

    pub(crate) fn submit_automatic(
        &self,
        conn: &Connection,
        directory: DirectoryId,
        change: Change,
        signals: Arc<crate::risk::Signals>,
        observation: crate::risk::RecoveryObservation,
        complete: bool,
    ) -> io::Result<Option<&'static str>> {
        let current = policy(conn, directory)?;
        let Some((file, _, condition)) = selection(&current.mode) else {
            return Ok(None);
        };
        if current.claimed
            || current.session.as_deref() != Some(&self.automatic_session())
            || !file.eq_ignore_ascii_case(&change.path)
            || change.utc <= current.armed_utc
            || change.removed != condition.is_none()
            || (!change.removed && change.revision != Some(current.revision))
        {
            return Ok(None);
        }
        let identity_matches = change.version.is_some_and(|version| {
            let observed = if change.removed {
                removal_identity(version)
            } else {
                identity(version)
            };
            current.object.as_deref() == Some(observed.as_str())
        });
        let mut work = self.recovery.locked.lock().expect("recovery wake lock");
        let reason = if !complete {
            "AUTO_RECOVERY_INCOMPLETE"
        } else if !identity_matches {
            "AUTO_RECOVERY_OBJECT_UNVERIFIED"
        } else if work.running.is_some() || work.draft.is_some() || work.automatic.is_some() {
            "AUTO_RECOVERY_BUSY"
        } else {
            "AUTO_RECOVERY_PENDING"
        };
        let claimed = conn
            .execute(
                "UPDATE automatic_recovery_policies SET claimed=1,result=?3
            WHERE directory=?1 AND revision=?2 AND claimed=0",
                params![directory.to_string(), current.revision, reason],
            )
            .map_err(sql)?
            == 1;
        if claimed && reason == "AUTO_RECOVERY_PENDING" {
            work.automatic = Some(Task {
                directory,
                revision: current.revision,
                change,
                signals,
                observation,
            });
            self.recovery.wake.notify_one();
        }
        Ok(claimed.then_some(reason))
    }

    fn prepare_automatic(
        &self,
        conn: &mut Connection,
        task: &Task,
        state: &Path,
        stop: &Stop,
    ) -> io::Result<(Job, Item, Option<CheckedOriginal>)> {
        let policy = policy(conn, task.directory)?;
        let Some((file, snapshot, condition)) = selection(&policy.mode) else {
            return Err(denied("AUTO_RECOVERY_POLICY_CHANGED"));
        };
        if policy.revision != task.revision
            || !policy.claimed
            || policy.result != "AUTO_RECOVERY_PENDING"
            || policy.session.as_deref() != Some(&self.automatic_session())
            || !file.eq_ignore_ascii_case(&task.change.path)
        {
            return Err(denied("AUTO_RECOVERY_POLICY_CHANGED"));
        }
        task.signals
            .with_recovery_observation(task.directory, task.observation, || Ok(()))?;
        let roots = self
            .signals
            .work
            .lock()
            .expect("backup schedule lock")
            .directories
            .clone();
        if !roots.iter().any(|root| {
            root.id == task.directory && !root.paused && root.options.exclusions.is_empty()
        }) {
            return Err(denied("AUTO_RECOVERY_WRONG_SCOPE"));
        }
        let base = destination(&roots, task.directory, state, &self.store.root)?;
        let root = Directory::open(&base)?;
        if policy.root.as_deref() != Some(&root.identity()?) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if !healthy_snapshot(conn, &snapshot.to_string())? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let original = if let Some(condition) = condition {
            let mut handle = stable_source(&root, file)?;
            let before = mark(&handle)?;
            let observed =
                fortress_platform_windows::vault::watch_version(&before.identity, before.changed);
            if observed.is_none()
                || observed != task.change.version
                || before.length > MAX_DAMAGE_BYTES
            {
                return Err(denied("AUTO_RECOVERY_OBJECT_UNVERIFIED"));
            }
            let (object, saved_identity, saved_version) = snapshot_object(conn, snapshot, file)?;
            let access = db::windows_access(conn, &self.store.keys, &saved_version)?;
            if access.as_deref()
                != Some(fortress_platform_windows::access::capture(&handle)?.as_str())
            {
                return Err(denied("AUTO_RECOVERY_OBJECT_UNVERIFIED"));
            }
            if saved_identity != before.identity || object.length > MAX_DAMAGE_BYTES {
                return Err(denied("AUTO_RECOVERY_OBJECT_UNVERIFIED"));
            }
            let mut reference = zeroize::Zeroizing::new(Vec::new());
            let mut current = zeroize::Zeroizing::new(Vec::new());
            self.store
                .restore(&object, &mut *reference, &Gate::new(stop.clone(), 0))?;
            (&mut handle)
                .take(MAX_DAMAGE_BYTES + 1)
                .read_to_end(&mut current)?;
            if current.len() as u64 != before.length || mark(&handle)? != before {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            if !damage_verified(condition, file, &reference, &current) {
                return Err(denied("AUTO_RECOVERY_NO_DAMAGE"));
            }
            Some(CheckedOriginal {
                file: file.to_owned(),
                handle,
                mark: before,
            })
        } else {
            if existing(&root, OsStr::new(file))?.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            None
        };
        let request = RestoreRequest {
            source: RestoreSource::Snapshot {
                id: snapshot,
                paths: vec![file.to_owned()],
            },
            destination: Some(task.directory),
            subdirectory: None,
            policy: if original.is_some() {
                ConflictPolicy::PreserveBoth
            } else {
                ConflictPolicy::FailOnConflict
            },
            bytes_per_second: None,
        };
        let id = planner::plan(conn, &self.store, &roots, state, request, None)?;
        let job = planner::load_job(conn, &id)?;
        let item = planner::next_item(conn, &id, -1)?.ok_or(io::ErrorKind::NotFound)?;
        if item.state == "unavailable" || item.object.is_none() {
            finish(
                conn,
                &id,
                Some("failed"),
                Some("RECOVERY_DATA_OR_PATH_MISSING"),
            )?;
            return Err(io::ErrorKind::NotFound.into());
        }
        if item.expected.is_some()
            || item.state != "planned"
            || (original.is_some() == item.destination.eq_ignore_ascii_case(file))
            || planner::next_item(conn, &id, item.index)?.is_some()
            || job.base_identity != root.identity()?
        {
            finish(conn, &id, Some("failed"), Some("AUTO_RECOVERY_CONFLICT"))?;
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(sql)?;
        if tx
            .execute(
                "UPDATE recovery_jobs SET state='preparing' WHERE id=?1 AND state='planned'",
                [&id],
            )
            .map_err(sql)?
            != 1
        {
            return Err(denied("AUTO_RECOVERY_POLICY_CHANGED"));
        }
        let changed = tx
            .execute(
                "UPDATE automatic_recovery_policies SET job=?3,result='AUTO_RECOVERY_RUNNING'
            WHERE directory=?1 AND revision=?2 AND result='AUTO_RECOVERY_PENDING'",
                params![task.directory.to_string(), policy.revision, id],
            )
            .map_err(sql)?;
        if changed != 1 {
            return Err(denied("AUTO_RECOVERY_POLICY_CHANGED"));
        }
        tx.commit().map_err(sql)?;
        Ok((job, item, original))
    }

    pub(super) fn run_automatic(
        &self,
        conn: &Connection,
        task: Task,
        state: &Path,
        stop: &Stop,
        journal: &Journal,
    ) {
        let result = (|| {
            let mut planning = db::open(&self.store.root, false)?;
            let (job, item, original) =
                self.prepare_automatic(&mut planning, &task, state, stop)?;
            let gate = Gate::new(stop.clone(), job.rate);
            let applied = execute_with_publication(
                conn,
                &self.store,
                &job,
                &item,
                Execution {
                    gate: &gate,
                    fault: Fault::None,
                    authority: &Authority::Owner,
                },
                |parent, temp, leaf, replace, staged| {
                    let configuration = self.signals.work.lock().expect("backup schedule lock");
                    if replace
                        || !configuration.directories.iter().any(|root| {
                            root.id == task.directory
                                && !root.paused
                                && root.options.exclusions.is_empty()
                                && Path::new(&root.options.path) == job.base
                        })
                    {
                        return Err(denied("AUTO_RECOVERY_WRONG_SCOPE"));
                    }
                    let policy_lock = rusqlite::Transaction::new_unchecked(
                        conn,
                        rusqlite::TransactionBehavior::Immediate,
                    )
                    .map_err(sql)?;
                    let current = policy(&policy_lock, task.directory)?;
                    if current.revision != task.revision
                        || current.result != "AUTO_RECOVERY_RUNNING"
                        || current.job.as_deref() != Some(&job.id)
                    {
                        return Err(denied("AUTO_RECOVERY_POLICY_CHANGED"));
                    }
                    let Some((_, snapshot, _)) = selection(&current.mode) else {
                        return Err(denied("AUTO_RECOVERY_POLICY_CHANGED"));
                    };
                    if !healthy_snapshot(&policy_lock, &snapshot.to_string())? {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    if policy_lock
                        .query_row(
                            "SELECT cancel!=0 FROM recovery_jobs WHERE id=?1",
                            [&job.id],
                            |row| row.get(0),
                        )
                        .map_err(sql)?
                    {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    gate.check()?;
                    task.signals
                        .with_recovery_observation(task.directory, task.observation, || {
                            if let Some(original) = &original {
                                let named = stable_source(parent, &original.file)?;
                                if mark(&named)? != original.mark
                                    || mark(&original.handle)? != original.mark
                                {
                                    return Err(io::ErrorKind::AlreadyExists.into());
                                }
                            }
                            publish_owned(task.directory, parent, temp, leaf, staged)
                        })
                },
            );
            if let Err(error) = &applied {
                if let Some(saved) = planner::next_item(conn, &job.id, -1)? {
                    if let Some(identity) = saved.prepared.as_deref() {
                        let removed = open_base(&job).and_then(|root| {
                            root.discard(OsStr::new(&temporary_name(&job.id, item.index)), identity)
                        });
                        if removed.is_ok() {
                            set_entry(conn, &job, &saved, "failed", Some(error_code(error)))?;
                        }
                    } else if saved.state == "planned" {
                        set_entry(conn, &job, &saved, "failed", Some(error_code(error)))?;
                    }
                }
                finish(conn, &job.id, None, Some(error_code(error)))?;
            } else {
                finish(conn, &job.id, None, None)?;
            }
            applied.map(|()| {
                if original.is_some() {
                    "AUTO_RECOVERY_COPY_READY"
                } else {
                    "AUTO_RECOVERY_COMPLETED"
                }
            })
        })();
        let code = match &result {
            Ok(code) => code,
            Err(error) => error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<Denial>())
                .map(|cause| cause.0)
                .unwrap_or(error_code(error)),
        };
        if let Err(error) = conn.execute(
            "UPDATE automatic_recovery_policies SET result=?2,claimed=CASE WHEN ?2='AUTO_RECOVERY_NO_DAMAGE' THEN 0 ELSE claimed END WHERE directory=?1
            AND revision=?3 AND result IN ('AUTO_RECOVERY_PENDING','AUTO_RECOVERY_RUNNING')",
            params![task.directory.to_string(), code, task.revision],
        ) {
            journal.write(
                "ERROR",
                "AUTO_RECOVERY_RESULT_UNAVAILABLE",
                Some(task.directory),
                db::sql(error).raw_os_error(),
            );
        }
        journal.write(
            if result.is_ok() || code == "AUTO_RECOVERY_NO_DAMAGE" {
                "INFO"
            } else {
                "WARN"
            },
            code,
            Some(task.directory),
            result.err().and_then(|error| error.raw_os_error()),
        );
    }
}
