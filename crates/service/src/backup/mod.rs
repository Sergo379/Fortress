pub(crate) mod browser;
mod configuration;
pub(crate) mod database;
mod engine;
pub(crate) mod filesystem;
pub mod key_recovery;
mod maintenance;
mod objects;
pub(crate) mod recovery;
pub(crate) mod remote;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use fortress_core::{BackupJobId, DirectoryId, FileChange, FileEvent};
use fortress_ipc::{BackupCommand, BackupMode, BackupPolicy, Payload, ReplyError, VerifyTarget};
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::settings::{SavedDirectory, overlaps, verify_components};
use crate::{Journal, Stop};

use database::sql;
use engine::{Changes, Fault};
use filesystem::{Gate, deadline, now};
use objects::Store;

const MAX_JOBS: usize = 32;
const MAX_DIRTY: usize = 512;
const MAX_DIRTY_BYTES: usize = 512 * 1024;

#[derive(Default)]
struct Dirty {
    changes: Changes,
    first: Option<Instant>,
    last: Option<Instant>,
    bytes: usize,
}

impl Dirty {
    fn touch(&mut self) -> bool {
        let time = Instant::now();
        let wake = self.first.is_none();
        self.first.get_or_insert(time);
        self.last = Some(time);
        wake
    }

    fn full(&mut self) {
        self.changes.full = true;
        self.changes.paths.clear();
        self.changes.removed.clear();
        self.bytes = 0;
    }

    fn push(&mut self, path: &Path, removed: bool) {
        if self.changes.full {
            return;
        }
        let Some(path) = path.to_str() else {
            self.full();
            return;
        };
        if self.changes.paths.len() >= MAX_DIRTY || self.bytes + path.len() * 2 > MAX_DIRTY_BYTES {
            self.full();
            return;
        }
        if self.changes.paths.insert(path.to_owned()) {
            self.bytes += path.len() * 2;
        }
        if removed {
            self.changes.removed.insert(path.to_owned());
        }
    }
}

#[derive(Default)]
struct Work {
    directories: Vec<SavedDirectory>,
    dirty: HashMap<DirectoryId, Dirty>,
    commands: VecDeque<Task>,
    refresh: bool,
    closed: bool,
}

#[derive(Default)]
pub struct Signals {
    work: Mutex<Work>,
    ready: Condvar,
}

impl Signals {
    pub fn event(&self, event: &FileEvent) {
        let mut work = self.work.lock().expect("backup schedule lock");
        let Some(directory) = work
            .directories
            .iter()
            .find(|item| item.id == event.directory_id && !item.paused)
        else {
            return;
        };
        let root = Path::new(&directory.options.path);
        #[cfg(windows)]
        if recovery::automatic::own_publication(event) {
            return;
        }
        let temporary = |path: &Path| {
            path.file_name().is_some_and(recovery::is_temporary_name)
                && recovery::is_own_temporary(&root.join(path))
        };
        let (own_from, own_to) = match &event.change {
            FileChange::Renamed { from, to } => {
                (temporary(from.as_path()), temporary(to.as_path()))
            }
            change => {
                let own = temporary(change.path());
                (own, own)
            }
        };
        if own_from && own_to {
            return;
        }
        let dirty = work.dirty.entry(event.directory_id).or_default();
        let wake = dirty.touch();
        if event.object == fortress_core::ObjectKind::Directory
            && !matches!(event.change, FileChange::Modified(_))
        {
            dirty.full();
        } else {
            match &event.change {
                FileChange::Removed(path) => dirty.push(path.as_path(), true),
                FileChange::Renamed { from, to } => {
                    if !own_from {
                        dirty.push(from.as_path(), false);
                    }
                    if !own_to {
                        dirty.push(to.as_path(), false);
                    }
                }
                change => dirty.push(change.path(), false),
            }
        }
        if wake {
            self.ready.notify_one();
        }
    }

    pub fn gap(&self, id: DirectoryId) {
        let mut work = self.work.lock().expect("backup schedule lock");
        if !work
            .directories
            .iter()
            .any(|item| item.id == id && !item.paused)
        {
            return;
        }
        let dirty = work.dirty.entry(id).or_default();
        dirty.touch();
        dirty.full();
        self.ready.notify_one();
    }

    pub fn update(&self, directories: Vec<SavedDirectory>) {
        let mut work = self.work.lock().expect("backup schedule lock");
        work.dirty
            .retain(|id, _| directories.iter().any(|item| &item.id == id));
        for directory in &directories {
            let activate = !directory.paused
                && !work
                    .directories
                    .iter()
                    .any(|old| old.id == directory.id && !old.paused);
            if activate {
                let dirty = work.dirty.entry(directory.id).or_default();
                dirty.touch();
                dirty.full();
            }
        }
        work.directories = directories;
        work.refresh = true;
        self.ready.notify_one();
    }

    pub fn close(&self) {
        self.work.lock().expect("backup schedule lock").closed = true;
        self.ready.notify_one();
    }
}

struct Task {
    id: BackupJobId,
    action: Action,
}

enum Action {
    Capture(DirectoryId, &'static str),
    Verify(VerifyTarget),
    Prune,
}

impl Action {
    fn fields(&self) -> (Option<DirectoryId>, &'static str) {
        match self {
            Self::Capture(id, kind) => (Some(*id), kind),
            Self::Verify(_) => (None, "verify"),
            Self::Prune => (None, "prune"),
        }
    }
}

pub struct Backup {
    db: Mutex<Connection>,
    mutate: Mutex<()>,
    pub signals: Arc<Signals>,
    pub recovery: recovery::Signals,
    store: Store,
    unknown_files: u64,
    _lock: File,
}

pub struct RiskReference {
    pub bytes: zeroize::Zeroizing<Vec<u8>>,
    pub identity: String,
}

impl Backup {
    pub fn vault_path(&self) -> &Path {
        &self.store.root
    }

    pub fn risk_reference(
        &self,
        conn: &Connection,
        directory: DirectoryId,
        path: &str,
        onset: i64,
        limit: u16,
        gate: &Gate,
    ) -> io::Result<Option<RiskReference>> {
        use rusqlite::{OptionalExtension, params};
        gate.check()?;
        // The risk worker owns this connection. Restore the normal timeout
        // before incident registration even if the reference lookup fails.
        conn.busy_timeout(Duration::ZERO).map_err(sql)?;
        let selected = (|| {
            let reference: Option<(String, String)> = conn.query_row("SELECT o.id,t.identity FROM snapshots s JOIN snapshot_entries e ON e.snapshot_id=s.id
            JOIN file_versions v ON v.id=e.version_id JOIN storage_objects o ON o.id=v.object_id
            JOIN tracked_files t ON t.id=v.tracked_id
            WHERE s.directory_id=?1 AND s.created_utc_ms<?2 AND s.state='completed' AND s.risk_suspect=0
            AND s.integrity!='damaged' AND e.path=?3 AND o.state='ready' AND o.length<=?4 AND o.physical<=?5
            ORDER BY s.id DESC LIMIT 1",params![directory.to_string(),onset,path,limit,u32::from(limit)+256],
            |row|Ok((row.get(0)?, row.get(1)?))).optional().map_err(|error| {
                if matches!(error.sqlite_error_code(), Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)) {
                    io::Error::new(io::ErrorKind::WouldBlock, error)
                } else {
                    sql(error)
                }
            })?;
            reference
                .map(|(id, identity)| -> io::Result<_> {
                    Ok((database::object(conn, &id)?, identity))
                })
                .transpose()
        })();
        conn.busy_timeout(database::BUSY_TIMEOUT).map_err(sql)?;
        let Some((object, identity)) = selected? else {
            return Ok(None);
        };
        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(usize::from(limit)));
        gate.check()?;
        self.store.restore(&object, &mut *bytes, gate)?;
        gate.check()?;
        Ok(Some(RiskReference { bytes, identity }))
    }

    pub fn open(path: &Path, directories: &[SavedDirectory], stop: &Stop) -> io::Result<Self> {
        let root = protect_root(path, directories)?;
        let lock = lock_vault(&root)?;
        objects::validate_layout(&root)?;
        let store = Store::open(root)?;
        let mut connection = database::open(&store.root, true)?;
        database::validate_key(&connection, &store.keys)?;
        let gate = Gate::new(stop.clone(), 0);
        let unknown_files = maintenance::recover(&mut connection, &store, &gate)?;
        database::sync_directories(&mut connection, directories.iter().map(|item| item.id))?;
        recovery::directory_names(&connection, directories)?;
        recovery::reconcile(&connection, &store, directories, &gate)?;
        let signals = Arc::new(Signals::default());
        signals.update(directories.to_vec());
        Ok(Self {
            db: Mutex::new(connection),
            mutate: Mutex::new(()),
            signals,
            recovery: recovery::Signals::default(),
            store,
            unknown_files,
            _lock: lock,
        })
    }

    pub fn handle(&self, command: BackupCommand) -> Result<Payload, ReplyError> {
        let reply = self.perform(command).map_err(|error| {
            let code = match error.kind() {
                io::ErrorKind::NotFound => "BACKUP_RECORD_NOT_FOUND",
                io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
                    "INVALID_BACKUP_ARGUMENTS"
                }
                io::ErrorKind::WouldBlock => "BACKUP_BUSY",
                io::ErrorKind::StorageFull => "BACKUP_STORAGE_FULL",
                _ => "BACKUP_OPERATION_FAILED",
            };
            ReplyError::io(code, &error)
        })?;
        Ok(Payload::Backup(reply))
    }

    fn perform(&self, command: BackupCommand) -> io::Result<Value> {
        match command {
            BackupCommand::Status | BackupCommand::Overview => {
                let mut value = {
                    let db = self.db.lock().expect("backup query lock");
                    if matches!(command, BackupCommand::Overview) {
                        database::overview(&db)?
                    } else {
                        let mut value = database::status(&db, self.unknown_files)?;
                        value["last_check"] = json!(maintenance::check_summary(&db)?);
                        value
                    }
                };
                let space = filesystem::native::disk_space(self.vault_path()).ok();
                value["free_disk_bytes"] = json!(space.map(|(available, _)| available));
                value["disk_capacity_bytes"] = json!(space.map(|(_, total)| total));
                Ok(value)
            }
            BackupCommand::DirectorySummary { directory } => {
                let db = self.db.lock().expect("backup query lock");
                let (count, latest): (i64, Option<i64>) = db
                    .query_row(
                        "SELECT count(*), max(CASE WHEN state='completed' THEN created_utc_ms END) \
                     FROM snapshots WHERE directory_id=?1 AND state IN ('completed','partial')",
                        [directory.to_string()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .map_err(sql)?;
                Ok(json!({"snapshots":count,"last_complete_utc_ms":latest}))
            }
            BackupCommand::Create { directory } => {
                self.enqueue(Action::Capture(directory, "manual"))
            }
            BackupCommand::Jobs { after, limit } if (1..=100).contains(&limit) => {
                database::jobs(&self.db.lock().expect("backup query lock"), after, limit)
            }
            BackupCommand::Job { id } => {
                database::job_status(&self.db.lock().expect("backup query lock"), id)
            }
            BackupCommand::Snapshots {
                directory,
                after,
                limit,
            } if (1..=100).contains(&limit) => database::snaps(
                &self.db.lock().expect("backup query lock"),
                directory,
                after,
                limit,
            ),
            BackupCommand::Snapshot { id } => {
                database::snap_status(&self.db.lock().expect("backup query lock"), id)
            }
            BackupCommand::Policy { directory } => {
                let policy =
                    database::policy(&self.db.lock().expect("backup query lock"), directory)?;
                Ok(json!({"directory":directory, "policy":policy}))
            }
            BackupCommand::SetPolicy { directory, policy } => {
                let _mutate = self
                    .mutate
                    .try_lock()
                    .map_err(|_| io::ErrorKind::WouldBlock)?;
                if let Some(id) = directory {
                    let work = self.signals.work.lock().expect("backup schedule lock");
                    if !work.directories.iter().any(|item| item.id == id) {
                        return Err(io::ErrorKind::NotFound.into());
                    }
                }
                database::set_policy(
                    &self.db.lock().expect("backup query lock"),
                    directory,
                    &policy,
                )?;
                self.signals.ready.notify_one();
                Ok(json!({"policy":policy}))
            }
            BackupCommand::Verify { target } => {
                if let VerifyTarget::Object(id) = &target {
                    objects::parse_id(id)?;
                }
                self.enqueue(Action::Verify(target))
            }
            BackupCommand::Prune { dry_run: true } => {
                maintenance::preview(&self.db.lock().expect("backup query lock"))
            }
            BackupCommand::Prune { dry_run: false } => self.enqueue(Action::Prune),
            BackupCommand::Pin { id, pinned } => {
                let _mutate = self
                    .mutate
                    .try_lock()
                    .map_err(|_| io::ErrorKind::WouldBlock)?;
                database::pin(&self.db.lock().expect("backup query lock"), id, pinned)?;
                Ok(json!({"id":id,"pinned":pinned}))
            }
            BackupCommand::Protect { id, protected } => {
                let _mutate = self
                    .mutate
                    .try_lock()
                    .map_err(|_| io::ErrorKind::WouldBlock)?;
                database::protect(&self.db.lock().expect("backup query lock"), id, protected)?;
                Ok(json!({"id":id,"protected":protected}))
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    fn enqueue(&self, action: Action) -> io::Result<Value> {
        let mut work = self.signals.work.lock().expect("backup schedule lock");
        let (directory, kind) = action.fields();
        if work.closed || work.commands.len() >= MAX_JOBS {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if let Some(directory) = directory {
            if !work.directories.iter().any(|item| item.id == directory) {
                return Err(io::ErrorKind::NotFound.into());
            }
            if let Some(task) = work
                .commands
                .iter()
                .find(|task| matches!(task.action, Action::Capture(id, _) if id == directory))
            {
                return Ok(json!({"job":task.id}));
            }
        }
        let id = BackupJobId::new();
        let db = self.db.lock().expect("backup query lock");
        if let Some(directory) = directory {
            db.execute(
                "INSERT OR IGNORE INTO directories(id,active) VALUES(?1,1)",
                [directory.to_string()],
            )
            .map_err(sql)?;
        }
        database::start_job(&db, id, directory, kind)?;
        work.commands.push_back(Task { id, action });
        self.signals.ready.notify_one();
        Ok(json!({"job":id}))
    }

    pub fn run(&self, stop: &Stop, journal: &Journal) -> io::Result<()> {
        let mut db = database::open(&self.store.root, false)?;
        loop {
            let (task, directory, changes) = {
                let mut work = self.signals.work.lock().expect("backup schedule lock");
                loop {
                    if work.closed {
                        return Ok(());
                    }
                    if work.refresh {
                        database::sync_directories(
                            &mut db,
                            work.directories.iter().map(|item| item.id),
                        )?;
                        recovery::directory_names(&db, &work.directories)?;
                        work.refresh = false;
                    }
                    let (due, next) = if let Some(task) = work.commands.pop_front() {
                        (Some((task, false)), None)
                    } else {
                        let (task, next) = schedule(&db, &work)?;
                        (task.map(|task| (task, true)), next)
                    };
                    if let Some((task, automatic)) = due {
                        let (id, kind) = task.action.fields();
                        if automatic {
                            database::start_job(&db, task.id, id, kind)?;
                        }
                        let directory = id.and_then(|id| {
                            work.directories.iter().find(|item| item.id == id).cloned()
                        });
                        let mut changes = id
                            .and_then(|id| work.dirty.remove(&id))
                            .map_or_else(Changes::default, |dirty| dirty.changes);
                        if kind == "manual" && directory.as_ref().is_some_and(|item| item.paused) {
                            changes.full = true;
                        }
                        break (task, directory, changes);
                    }
                    work = match next {
                        Some(when) => {
                            self.signals
                                .ready
                                .wait_timeout(work, when.saturating_duration_since(Instant::now()))
                                .expect("backup schedule lock")
                                .0
                        }
                        None => self.signals.ready.wait(work).expect("backup schedule lock"),
                    };
                }
            };
            let _mutate = self.mutate.lock().expect("backup operation lock");
            db.execute(
                "UPDATE backup_jobs SET state='running' WHERE id=?1",
                [task.id.to_string()],
            )
            .map_err(sql)?;
            let id = task.id;
            let result = self.execute(&mut db, task, directory.as_ref(), changes, stop);
            if let Err(error) = result {
                let (state, code) = match error.kind() {
                    io::ErrorKind::Interrupted => ("interrupted", "SERVICE_INTERRUPTED"),
                    io::ErrorKind::StorageFull => ("failed", "BACKUP_STORAGE_FULL"),
                    io::ErrorKind::FileTooLarge => ("failed", "BACKUP_INVENTORY_LIMIT"),
                    _ => ("failed", "BACKUP_JOB_FAILED"),
                };
                journal.write(
                    "WARN",
                    code,
                    directory.as_ref().map(|item| item.id),
                    error.raw_os_error(),
                );
                db.execute(
                    "UPDATE snapshots SET state='failed' WHERE job_id=?1 AND state='running'",
                    [id.to_string()],
                )
                .map_err(sql)?;
                database::finish_job(&db, id, state, Some(code))?;
                if let Some(directory) = &directory {
                    self.signals
                        .work
                        .lock()
                        .expect("backup schedule lock")
                        .dirty
                        .entry(directory.id)
                        .or_default()
                        .full();
                }
                if state == "interrupted" {
                    return Ok(());
                }
            }
        }
    }

    fn execute(
        &self,
        db: &mut Connection,
        task: Task,
        directory: Option<&SavedDirectory>,
        changes: Changes,
        stop: &Stop,
    ) -> io::Result<()> {
        match task.action {
            Action::Capture(_, kind) => {
                let directory = directory.ok_or(io::ErrorKind::NotFound)?;
                let mut policy = database::policy(db, Some(directory.id))?;
                let global_quota = database::policy(db, None)?.quota_bytes;
                if global_quota != 0
                    && (policy.quota_bytes == 0 || policy.quota_bytes > global_quota)
                {
                    policy.quota_bytes = global_quota;
                }
                let gate = Gate::new(stop.clone(), policy.bytes_per_second);
                engine::capture(
                    db,
                    &self.store,
                    &gate,
                    engine::Request {
                        directory,
                        job: task.id,
                        kind,
                        changes,
                        policy: &policy,
                        fault: Fault::None,
                    },
                )?;
                if policy.auto_prune {
                    // Prune errors are separate from the already committed backup.
                    let _ = maintenance::prune(db, &self.store, &gate, true);
                }
                Ok(())
            }
            Action::Verify(target) => {
                let policy = database::policy(db, None)?;
                let gate = Gate::new(stop.clone(), policy.bytes_per_second);
                maintenance::verify(db, &self.store, task.id, target, &gate)
            }
            Action::Prune => {
                let gate = Gate::new(stop.clone(), 0);
                let summary = maintenance::prune(db, &self.store, &gate, false)?;
                database::finish_job(db, task.id, "completed", Some(&summary.to_string()))
            }
        }
    }
}

fn lock_vault(root: &Path) -> io::Result<File> {
    let path = root.join("vault.lock");
    match filesystem::create_file(&path) {
        Ok(file) => drop(file),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            filesystem::safe_file(&path)?;
        }
        Err(error) => return Err(error),
    }
    let lock = OpenOptions::new().read(true).write(true).open(&path)?;
    lock.try_lock().map_err(io::Error::other)?;
    Ok(lock)
}

fn protect_root(path: &Path, directories: &[SavedDirectory]) -> io::Result<PathBuf> {
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    validate_location(path, directories)?;
    if path.exists() {
        verify_components(path)?;
    }
    filesystem::private_directory(path)?;
    let canonical = fs::canonicalize(path)?;
    filesystem::native::ensure_local(&canonical)?;
    validate_location(&canonical, directories)?;
    Ok(canonical)
}

pub fn validate_location(path: &Path, directories: &[SavedDirectory]) -> io::Result<()> {
    if directories
        .iter()
        .any(|directory| overlaps(path, Path::new(&directory.options.path)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vault and protected roots overlap",
        ));
    }
    Ok(())
}

fn schedule(db: &Connection, work: &Work) -> io::Result<(Option<Task>, Option<Instant>)> {
    let current = now();
    let instant = Instant::now();
    let mut next: Option<Instant> = None;
    for directory in work.directories.iter().filter(|item| !item.paused) {
        let policy = database::policy(db, Some(directory.id))?;
        let last: Option<i64> = db
            .query_row(
                "SELECT max(created_utc_ms) FROM backup_jobs WHERE directory_id=?1",
                [directory.id.to_string()],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if last.is_none() {
            return Ok((
                Some(Task {
                    id: BackupJobId::new(),
                    action: Action::Capture(directory.id, "initial"),
                }),
                None,
            ));
        }
        let last = last.unwrap_or(current);
        if matches!(policy.mode, BackupMode::Event | BackupMode::Combined)
            && let Some(dirty) = work.dirty.get(&directory.id)
            && let (Some(first), Some(latest)) = (dirty.first, dirty.last)
        {
            let when = event_due(first, latest, &policy);
            if when <= instant {
                return Ok((
                    Some(Task {
                        id: BackupJobId::new(),
                        action: Action::Capture(directory.id, "event_driven"),
                    }),
                    None,
                ));
            }
            earliest(&mut next, when);
        }
        if let Some(when) = periodic_due(current, last, &policy) {
            if when <= current {
                return Ok((
                    Some(Task {
                        id: BackupJobId::new(),
                        action: Action::Capture(directory.id, "scheduled"),
                    }),
                    None,
                ));
            }
            earliest(&mut next, deadline(when));
        }
    }
    let policy = database::policy(db, None)?;
    if policy.verify_interval_seconds != 0 {
        let base: Option<i64> = db
            .query_row(
                "SELECT min(created_utc_ms) FROM backup_jobs LIMIT 1",
                [],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if let Some(first) = base {
            let last_attempt: Option<i64> = db
                .query_row(
                    "SELECT max(created_utc_ms) FROM backup_jobs WHERE kind='verify'",
                    [],
                    |row| row.get(0),
                )
                .map_err(sql)?;
            let last = maintenance::last_check(db)?
                .into_iter()
                .chain(last_attempt)
                .max()
                .unwrap_or(first);
            let when = last
                .min(current)
                .saturating_add(i64::from(policy.verify_interval_seconds) * 1000);
            if when <= current {
                return Ok((
                    Some(Task {
                        id: BackupJobId::new(),
                        action: Action::Verify(VerifyTarget::Store),
                    }),
                    None,
                ));
            }
            earliest(&mut next, deadline(when));
        }
    }
    Ok((None, next))
}

fn earliest(target: &mut Option<Instant>, value: Instant) {
    *target = Some(target.map_or(value, |existing| existing.min(value)));
}

pub fn event_due(first: Instant, last: Instant, policy: &BackupPolicy) -> Instant {
    (first + Duration::from_secs(policy.max_delay_seconds.into()))
        .min(last + Duration::from_secs(policy.debounce_seconds.into()))
}

pub fn periodic_due(current: i64, last: i64, policy: &BackupPolicy) -> Option<i64> {
    match policy.mode {
        BackupMode::Interval | BackupMode::Combined => Some(if last > current {
            current
        } else {
            last.saturating_add(i64::from(policy.interval_seconds) * 1000)
        }),
        BackupMode::Scheduled => {
            const DAY: i64 = 86_400_000;
            let offset = i64::from(policy.utc_minute) * 60_000;
            if last > current {
                return Some(current.div_euclid(DAY) * DAY + offset);
            }
            let mut when = last.div_euclid(DAY) * DAY + offset;
            if when <= last {
                when += DAY;
            }
            Some(when)
        }
        _ => None,
    }
}
