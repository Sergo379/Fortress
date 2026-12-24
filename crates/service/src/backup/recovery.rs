#[cfg(windows)]
pub(crate) mod automatic;
mod planner;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs::{File, FileTimes};
use std::io::{self, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant, UNIX_EPOCH};

use fortress_core::SnapshotId;
use fortress_ipc::{Page, Payload, RecoveryCommand, ReplyError, RestoreRequest};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::{
    Backup, browser,
    database::{self as db, sql},
    filesystem::{Gate, Mark, mark, now},
    objects::{self, Object, Store, invalid},
};
use crate::{Journal, Stop, settings::SavedDirectory};
use planner::{Item, Job, destination, relative};

#[cfg(target_os = "linux")]
use fortress_platform_linux::recovery::{Directory, file_identity};
#[cfg(windows)]
use fortress_platform_windows::recovery::{Directory, file_identity};

#[derive(Default)]
pub struct Signals {
    wake: Condvar,
    locked: Mutex<Work>,
    #[cfg(windows)]
    session: OnceLock<SnapshotId>,
}

#[derive(Default)]
struct Work {
    running: Option<Active>,
    draft: Option<Draft>,
    #[cfg(windows)]
    automatic: Option<automatic::Task>,
    #[cfg(windows)]
    approvals: HashMap<String, Authority>,
}

pub(crate) enum Authority {
    Owner,
    Refused,
    #[cfg(windows)]
    Operator(fortress_platform_windows::access::ClientToken),
}

impl From<bool> for Authority {
    fn from(owner: bool) -> Self {
        if owner { Self::Owner } else { Self::Refused }
    }
}

impl Authority {
    fn create(&self, _parent: &Directory, _directory: bool) -> io::Result<()> {
        match self {
            Self::Owner => Ok(()),
            Self::Refused => Err(io::ErrorKind::PermissionDenied.into()),
            #[cfg(windows)]
            Self::Operator(token) => _parent.check_create(token, _directory),
        }
    }
}

struct Active {
    id: String,
    cancelled: Arc<AtomicBool>,
    progress: Option<Arc<PlanningProgress>>,
}

struct Draft {
    id: String,
    request: RestoreRequest,
    progress: Arc<PlanningProgress>,
    authority: Authority,
}

#[derive(Default)]
struct PlanningProgress {
    total: AtomicU64,
    done: AtomicU64,
}

impl PlanningProgress {
    fn begin(&self, entries: u64) {
        self.total
            .store(entries.saturating_mul(2), Ordering::Relaxed);
    }

    fn step(&self) {
        self.done.fetch_add(1, Ordering::Relaxed);
    }

    fn value(&self) -> Value {
        json!({"processed_steps":self.done.load(Ordering::Relaxed),
            "total_steps":self.total.load(Ordering::Relaxed)})
    }
}

impl Signals {
    pub fn notify(&self) {
        let _state = self.locked.lock().expect("recovery wake lock");
        self.wake.notify_one();
    }

    fn cancel(&self, id: &str) {
        let mut state = self.locked.lock().expect("recovery wake lock");
        if let Some(job) = &state.running
            && job.id == id
        {
            job.cancelled.store(true, Ordering::Release);
        }
        if state.draft.as_ref().is_some_and(|job| job.id == id) {
            state.draft = None;
        }
        self.wake.notify_one();
    }

    fn progress(&self, id: &str) -> Value {
        let work = self.locked.lock().expect("recovery wake lock");
        work.running
            .as_ref()
            .filter(|job| job.id == id)
            .and_then(|job| job.progress.as_deref())
            .or_else(|| {
                work.draft
                    .as_ref()
                    .filter(|job| job.id == id)
                    .map(|job| job.progress.as_ref())
            })
            .map_or(Value::Null, PlanningProgress::value)
    }
}

impl Backup {
    pub fn recovery_command(
        &self,
        command: RecoveryCommand,
        authority: impl Into<Authority>,
        state_root: &Path,
    ) -> Result<Payload, ReplyError> {
        self.recovery_request(command, authority.into(), state_root)
            .map(Payload::Backup)
            .map_err(|error| {
                let code = match error.kind() {
                    io::ErrorKind::PermissionDenied => "RECOVERY_ACCESS_DENIED",
                    io::ErrorKind::NotFound => "RECOVERY_RECORD_NOT_FOUND",
                    io::ErrorKind::WouldBlock => "RECOVERY_BUSY",
                    io::ErrorKind::InvalidInput => "INVALID_RECOVERY_REQUEST",
                    io::ErrorKind::InvalidData => "RECOVERY_VALIDATION_FAILED",
                    io::ErrorKind::StorageFull => "RECOVERY_STORAGE_FULL",
                    _ => "RECOVERY_OPERATION_FAILED",
                };
                ReplyError::io(code, &error)
            })
    }

    fn recovery_request(
        &self,
        command: RecoveryCommand,
        authority: Authority,
        state_root: &Path,
    ) -> io::Result<Value> {
        if command.needs_peer() && matches!(&authority, Authority::Refused) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        match command {
            #[cfg(windows)]
            RecoveryCommand::Policy { directory } => self.automatic_policy(directory),
            #[cfg(windows)]
            RecoveryCommand::SetPolicy {
                directory,
                expected_revision,
                mode,
            } => self.set_automatic_policy(directory, expected_revision, mode, state_root),
            RecoveryCommand::Plan(request) => {
                let roots = self
                    .signals
                    .work
                    .lock()
                    .expect("backup schedule lock")
                    .directories
                    .clone();
                let mut conn = db::open(&self.store.root, false)?;
                let job = if planner::needs_worker(&conn, &request.source)? {
                    let mut work = self.recovery.locked.lock().expect("recovery wake lock");
                    if work.draft.is_some() {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    let job = planner::enqueue(
                        &mut conn,
                        &self.store,
                        &roots,
                        state_root,
                        &request,
                        &authority,
                    )?;
                    let progress = Arc::new(PlanningProgress::default());
                    work.draft = Some(Draft {
                        id: job.clone(),
                        request,
                        progress: progress.clone(),
                        authority,
                    });
                    self.recovery.wake.notify_one();
                    let mut response = status(&conn, &job, &Page::default())?;
                    response["job"]["planning"] = progress.value();
                    return Ok(response);
                } else {
                    planner::plan_with_access(
                        &mut conn,
                        &self.store,
                        &roots,
                        state_root,
                        request,
                        None,
                        &authority,
                    )?
                };
                status(&conn, &job, &Page::default())
            }
            RecoveryCommand::Start { plan } | RecoveryCommand::StartForIncident { plan, .. } => {
                let id = plan.to_string();
                let roots = self
                    .signals
                    .work
                    .lock()
                    .expect("backup schedule lock")
                    .directories
                    .clone();
                #[cfg(windows)]
                let mut approvals = self.recovery.locked.lock().expect("recovery wake lock");
                let mut conn = db::open(&self.store.root, false)?;
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(sql)?;
                let started = now();
                if tx.execute("UPDATE recovery_jobs SET state='pending' WHERE id=?1 AND state='planned' AND created>=?2",
                    params![id, started-planner::PLAN_MS]).map_err(sql)? != 1 {
                    return Err(io::ErrorKind::NotFound.into());
                }
                let job = planner::load_job(&tx, &id)?;
                let root = destination(&roots, job.directory, state_root, &self.store.root)?;
                let handle = Directory::open(&root)?;
                if root != job.base || handle.identity()? != job.base_identity {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                authority.create(&handle, false)?;
                if let RecoveryCommand::StartForIncident { incident, .. } = command {
                    crate::risk::repository::approve_recovery(&tx, incident, &id, started)?;
                }
                tx.commit().map_err(sql)?;
                #[cfg(windows)]
                {
                    approvals.approvals.insert(id, authority);
                    drop(approvals);
                }
                self.recovery.notify();
                Ok(json!({"job":plan}))
            }
            RecoveryCommand::Cancel { job } => {
                let id = job.to_string();
                let mut conn = self.db.lock().expect("backup query lock");
                let tx = conn
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .map_err(sql)?;
                // These rows belong to an unconfirmed preview. Clean them in
                // the same transaction that prevents a concurrent Start.
                tx.execute(
                    "DELETE FROM recovery_entries WHERE job=?1 AND EXISTS(
                    SELECT 1 FROM recovery_jobs WHERE id=?1 AND state='planned')",
                    [&id],
                )
                .map_err(sql)?;
                if tx.execute("UPDATE recovery_jobs SET cancel=1,
                    state=CASE WHEN state IN ('planning','planned','pending') THEN 'cancelled' ELSE state END,
                    finished=CASE WHEN state IN ('planning','planned','pending') THEN ?2 ELSE finished END
                    WHERE id=?1 AND state IN ('planning','planned','pending','preparing','in_progress','verifying')",
                    params![id,now()]).map_err(sql)? != 1 {
                    return Err(io::ErrorKind::NotFound.into());
                }
                tx.commit().map_err(sql)?;
                drop(conn);
                #[cfg(windows)]
                self.recovery
                    .locked
                    .lock()
                    .expect("recovery wake lock")
                    .approvals
                    .remove(&id);
                self.recovery.cancel(&id);
                Ok(json!({"job":job,"cancellation_requested":true}))
            }
            RecoveryCommand::Jobs(page) => {
                let conn = self.db.lock().expect("backup query lock");
                browser::select(
                    &conn,
                    &format!("{JOB_SELECT} ORDER BY j.id DESC LIMIT ?1 OFFSET ?2"),
                    params![browser::limit(&page)?, page.offset],
                    &page,
                    job_row,
                )
            }
            RecoveryCommand::Status { job, page } => {
                let id = job.to_string();
                let mut response = status(&self.db.lock().expect("backup query lock"), &id, &page)?;
                if response["job"]["state"] == "planning" {
                    response["job"]["planning"] = self.recovery.progress(&id);
                }
                Ok(response)
            }
            command => browser::query(&self.db.lock().expect("backup query lock"), &command),
        }
    }

    pub fn run_recovery(
        &self,
        state_root: &Path,
        stop: &Stop,
        journal: &Journal,
    ) -> io::Result<()> {
        let conn = db::open(&self.store.root, false)?;
        loop {
            let (job, cancelled, draft, authority) = {
                let mut work = self.recovery.locked.lock().expect("recovery wake lock");
                loop {
                    if stop.wait(Some(Duration::ZERO))? {
                        return Ok(());
                    }
                    let pending: Option<String> = conn.query_row(
                        "SELECT id FROM recovery_jobs WHERE state='pending' ORDER BY id LIMIT 1", [], |row| row.get(0))
                        .optional().map_err(sql)?;
                    if let Some(id) = pending
                        && conn.execute("UPDATE recovery_jobs SET state='preparing' WHERE id=?1 AND state='pending'", [&id]).map_err(sql)? == 1 {
                        let flag = Arc::new(AtomicBool::new(false));
                        work.running = Some(Active { id: id.clone(), cancelled: flag.clone(), progress: None });
                        #[cfg(windows)]
                        let authority = work.approvals.remove(&id).unwrap_or(Authority::Refused);
                        #[cfg(not(windows))]
                        let authority = Authority::Owner;
                        break (id, flag, None, authority);
                    }
                    #[cfg(windows)]
                    if let Some(task) = work.automatic.take() {
                        drop(work);
                        self.run_automatic(&conn, task, state_root, stop, journal);
                        work = self.recovery.locked.lock().expect("recovery wake lock");
                        continue;
                    }
                    if let Some(draft) = work.draft.take() {
                        let flag = Arc::new(AtomicBool::new(false));
                        let id = draft.id.clone();
                        work.running = Some(Active {
                            id: id.clone(),
                            cancelled: flag.clone(),
                            progress: Some(draft.progress.clone()),
                        });
                        break (id, flag, Some(draft), Authority::Owner);
                    }
                    work = self.recovery.wake.wait(work).expect("recovery wake lock");
                }
            };
            if let Some(draft) = draft {
                let roots = self
                    .signals
                    .work
                    .lock()
                    .expect("backup schedule lock")
                    .directories
                    .clone();
                let gate = Gate::new(stop.clone(), 0).cancellable(cancelled);
                let result = db::open(&self.store.root, false).and_then(|mut stage| {
                    planner::plan_with_access(
                        &mut stage,
                        &self.store,
                        &roots,
                        state_root,
                        draft.request,
                        Some(planner::Build {
                            id: &job,
                            gate: &gate,
                            progress: &draft.progress,
                        }),
                        &draft.authority,
                    )
                });
                if let Err(error) = result {
                    conn.execute("UPDATE recovery_jobs SET state=?2,message=?3,finished=?4 WHERE id=?1 AND state='planning'",
                        params![job, if error.kind() == io::ErrorKind::Interrupted { "interrupted" } else { "failed" },
                            error_code(&error), now()]).map_err(sql)?;
                }
                self.recovery
                    .locked
                    .lock()
                    .expect("recovery wake lock")
                    .running = None;
                continue;
            }
            let job = planner::load_job(&conn, &job)?;
            let gate = Gate::new(stop.clone(), job.rate).cancellable(cancelled);
            let result = self.run_recovery_job(&conn, &job, state_root, &gate, &authority);
            if let Err(error) = result {
                journal.write(
                    "WARN",
                    "RECOVERY_JOB_STOPPED",
                    Some(job.directory),
                    error.raw_os_error(),
                );
                finish(
                    &conn,
                    &job.id,
                    (error.kind() == io::ErrorKind::Interrupted).then_some("cancelled"),
                    Some(error_code(&error)),
                )?;
            } else {
                finish(&conn, &job.id, None, None)?;
            }
            self.recovery
                .locked
                .lock()
                .expect("recovery wake lock")
                .running = None;
        }
    }

    fn run_recovery_job(
        &self,
        conn: &Connection,
        job: &Job,
        state_root: &Path,
        gate: &Gate,
        authority: &Authority,
    ) -> io::Result<()> {
        if job.policy == "fail_on_conflict" && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM recovery_entries WHERE job=?1 AND state='conflict')",
            [&job.id], |row| row.get::<_,bool>(0)).map_err(sql)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        conn.execute(
            "UPDATE recovery_jobs SET state='in_progress' WHERE id=?1",
            [&job.id],
        )
        .map_err(sql)?;
        let mut previous = -1_i64;
        while let Some(item) = planner::next_item(conn, &job.id, previous)? {
            previous = item.index;
            let work = self.signals.work.lock().expect("backup schedule lock");
            let root = destination(
                &work.directories,
                job.directory,
                state_root,
                &self.store.root,
            )?;
            if root != job.base {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            drop(work);
            gate.check()?;
            if item.state != "planned" {
                if job.policy == "fail_on_conflict" && item.state == "conflict" {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                continue;
            }
            let result = execute_with_publication(
                conn,
                &self.store,
                job,
                &item,
                Execution {
                    gate,
                    fault: Fault::None,
                    authority,
                },
                Directory::publish,
            );
            match result {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => return Err(error),
                Err(error) => {
                    conn.execute("UPDATE recovery_entries SET
                        state=CASE WHEN state IN ('publishing','verifying','preparing') THEN 'recovery_required' ELSE 'failed' END,
                        message=?3 WHERE job=?1 AND item=?2",
                        params![job.id,item.index,error_code(&error)]).map_err(sql)?;
                    if job.policy == "fail_on_conflict" {
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }
}

const JOB_SELECT: &str = "
    SELECT j.id,j.state,j.source,j.directory_id,j.created,j.finished,j.total_bytes,j.message,j.policy,j.cancel,
        coalesce(t.files,0),coalesce(t.processed,0),coalesce(t.restored,0),coalesce(t.skipped,0),
        coalesce(t.errors,0),coalesce(t.published_bytes,0),coalesce(t.processed_bytes,0),coalesce(t.estimated_bytes,0),
        EXISTS(SELECT 1 FROM automatic_recovery_policies a WHERE a.directory=j.directory_id AND a.job=j.id)
    FROM recovery_jobs j LEFT JOIN recovery_totals t ON t.job=j.id";

fn job_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    let source: String = row.get(2)?;
    let source: Value = serde_json::from_str(&source).map_err(|_| rusqlite::Error::InvalidQuery)?;
    Ok(json!({
        "id":row.get::<_,String>(0)?, "state":row.get::<_,String>(1)?, "source":source, "destination":row.get::<_,String>(3)?,
        "created_utc_ms":row.get::<_,i64>(4)?, "finished_utc_ms":row.get::<_,Option<i64>>(5)?,
        "total_bytes":row.get::<_,i64>(6)?, "estimated_staging_input_bytes":row.get::<_,i64>(17)?,
        "message":row.get::<_,Option<String>>(7)?, "policy":row.get::<_,String>(8)?, "cancel_requested":row.get::<_,bool>(9)?,
        "planned_files":row.get::<_,i64>(10)?, "processed_entries":row.get::<_,i64>(11)?,
        "restored_files":row.get::<_,i64>(12)?, "skipped":row.get::<_,i64>(13)?, "errors":row.get::<_,i64>(14)?,
        "published_bytes":row.get::<_,i64>(15)?, "processed_bytes":row.get::<_,i64>(16)?,
        "automatic":row.get::<_,bool>(18)?
    }))
}

fn status(conn: &Connection, id: &str, page: &Page) -> io::Result<Value> {
    let job = conn
        .query_row(&format!("{JOB_SELECT} WHERE j.id=?1"), [id], job_row)
        .optional()
        .map_err(sql)?
        .ok_or(io::ErrorKind::NotFound)?;
    let items = browser::select(conn, "
        SELECT item,source_path,destination,version_label,length,state,conflict,message,original_id IS NOT NULL
        FROM recovery_entries WHERE job=?1 ORDER BY item LIMIT ?2 OFFSET ?3",
        params![id,browser::limit(page)?,page.offset], page, |row| Ok(json!({
            "item":row.get::<_,i64>(0)?, "source_path":row.get::<_,String>(1)?, "target_path":row.get::<_,String>(2)?,
            "version":row.get::<_,Option<String>>(3)?, "size":row.get::<_,i64>(4)?, "state":row.get::<_,String>(5)?,
            "conflict":row.get::<_,Option<String>>(6)?, "message":row.get::<_,Option<String>>(7)?,
            "original_available":row.get::<_,bool>(8)?
        })))?;
    Ok(json!({"job":job,"entries":items}))
}

fn finish(
    conn: &Connection,
    job: &str,
    stop: Option<&str>,
    message: Option<&str>,
) -> io::Result<()> {
    if stop.is_some() {
        conn.execute(
            "UPDATE recovery_entries SET state='cancelled' WHERE job=?1 AND state='planned'",
            [job],
        )
        .map_err(sql)?;
    }
    conn.execute("UPDATE recovery_jobs SET finished=?2,message=?3,state=CASE
        WHEN EXISTS(SELECT 1 FROM recovery_entries WHERE job=?1 AND state IN ('recovery_required','preparing','prepared','publishing','verifying')) THEN 'recovery_required'
        WHEN ?4 IS NOT NULL THEN ?4
        WHEN EXISTS(SELECT 1 FROM recovery_entries WHERE job=?1 AND state IN ('planned','failed','unavailable','conflict','skipped'))
          THEN CASE WHEN EXISTS(SELECT 1 FROM recovery_entries WHERE job=?1 AND state IN ('completed','skipped')) THEN 'partial' ELSE 'failed' END
        ELSE 'completed' END WHERE id=?1", params![job,now(),message,stop]).map_err(sql)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    #[cfg(test)]
    Temporary,
    #[cfg(test)]
    Original,
    #[cfg(test)]
    BeforePublish,
    #[cfg(test)]
    AfterPublish,
}

impl Fault {
    fn at(self, _stage: &str) -> io::Result<()> {
        #[cfg(test)]
        if matches!(
            (self, _stage),
            (Self::Temporary, "temporary")
                | (Self::Original, "original")
                | (Self::BeforePublish, "before")
                | (Self::AfterPublish, "after")
        ) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let _ = self;
        Ok(())
    }
}

#[cfg(test)]
fn execute_item(
    conn: &Connection,
    store: &Store,
    job: &Job,
    item: &Item,
    gate: &Gate,
    fault: Fault,
) -> io::Result<()> {
    execute_with_publication(
        conn,
        store,
        job,
        item,
        Execution {
            gate,
            fault,
            authority: &Authority::Owner,
        },
        Directory::publish,
    )
}

struct Execution<'a> {
    gate: &'a Gate,
    fault: Fault,
    authority: &'a Authority,
}

fn execute_with_publication(
    conn: &Connection,
    store: &Store,
    job: &Job,
    item: &Item,
    execution: Execution<'_>,
    publish: impl FnOnce(&Directory, &OsStr, &OsStr, bool, &File) -> io::Result<()>,
) -> io::Result<()> {
    let Execution {
        gate,
        fault,
        authority,
    } = execution;
    let destination = relative(&item.destination)?;
    let base = open_base(job)?;
    authority.create(&base, false)?;
    let anchor = descend(&base, &relative(&item.anchor)?, false)?;
    if anchor.identity()? != item.anchor_identity {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let Some(object_id) = &item.object else {
        create_path(&base, &destination, authority)?;
        return set_entry(conn, job, item, "completed", None);
    };
    let object = available(conn, object_id)?;
    let (leaf, names) = destination
        .split_last()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let leaf = OsStr::new(leaf);
    #[cfg(windows)]
    let access = item
        .version
        .as_ref()
        .map(|version| db::windows_access(conn, &store.keys, version))
        .transpose()?
        .flatten();
    #[cfg(windows)]
    if let Authority::Operator(token) = authority {
        token.read_saved(access.as_deref().ok_or(io::ErrorKind::PermissionDenied)?)?;
    }
    let parent = create_path(&base, names, authority)?;
    authority.create(&parent, false)?;
    let mut target = existing(&parent, leaf)?;
    if target.as_ref().map(mark).transpose()? != item.expected {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    if item.expected.is_some() && job.policy != "overwrite" {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(windows)]
    if let Some(target) = target.as_ref() {
        if let Authority::Operator(token) = authority {
            Directory::check_replace(target, token)?;
        }
        if let Some(access) = access.as_deref()
            && fortress_platform_windows::access::capture(target)? != access
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    #[cfg(target_os = "linux")]
    if item.expected.is_some() && !parent.private_owner()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    conn.prepare_cached(
        "UPDATE recovery_jobs SET state='in_progress' WHERE id=?1 AND state='planned'",
    )
    .map_err(sql)?
    .execute([&job.id])
    .map_err(sql)?;
    set_entry(conn, job, item, "preparing", None)?;
    let temp = temporary_name(&job.id, item.index);
    let temp = OsStr::new(&temp);
    let _context = TemporaryContext::new(job.base.join(&item.destination).with_file_name(temp));
    let mut staged = match parent.temporary(temp) {
        Ok(file) => file,
        Err(error) => {
            set_entry(conn, job, item, "failed", Some(error_code(&error)))?;
            return Err(error);
        }
    };
    let staged_id = file_identity(&staged)?;
    conn.execute(
        "UPDATE recovery_entries SET prepared=?3 WHERE job=?1 AND item=?2",
        params![job.id, item.index, staged_id],
    )
    .map_err(sql)?;
    fault.at("temporary")?;
    let preparation = (|| {
        let mut writer = ProgressWriter {
            file: &mut staged,
            conn,
            job: &job.id,
            item: item.index,
            bytes: 0,
            checkpoint: 0,
        };
        store.restore(&object, &mut writer, gate)?;
        let offset = Duration::from_nanos(item.modified.unsigned_abs());
        let time = if item.modified < 0 {
            UNIX_EPOCH.checked_sub(offset)
        } else {
            UNIX_EPOCH.checked_add(offset)
        };
        if let Some(time) = time {
            staged.set_times(FileTimes::new().set_modified(time))?;
        }
        staged.sync_all()?;
        if let (Some(target), Some(expected)) = (target.as_mut(), &item.expected) {
            set_entry(conn, job, item, "prepared", None)?;
            preserve(conn, store, job, item, target, expected, gate)?;
            fault.at("original")?;
        }
        gate.check()?;
        let current = open_base(job)?;
        let (checked, leaf) = super::recovery::parent(&current, &destination, false)?;
        let current_file = existing(&checked, leaf)?;
        if checked.identity()? != parent.identity()?
            || current_file.as_ref().map(mark).transpose()? != item.expected
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        authority.create(&checked, false)?;
        #[cfg(windows)]
        if let (Authority::Operator(token), Some(target)) = (authority, current_file.as_ref()) {
            Directory::check_replace(target, token)?;
        }
        Ok(())
    })();
    if let Err(error) = preparation {
        if fault != Fault::None {
            return Err(error);
        }
        drop(staged);
        parent.discard(temp, &staged_id)?;
        set_entry(
            conn,
            job,
            item,
            if error.kind() == io::ErrorKind::Interrupted {
                "cancelled"
            } else {
                "failed"
            },
            Some(error_code(&error)),
        )?;
        return Err(error);
    }
    conn.prepare_cached(
        "UPDATE recovery_entries SET state='publishing',processed_bytes=?3
        WHERE job=?1 AND item=?2",
    )
    .map_err(sql)?
    .execute(params![job.id, item.index, db::integer(object.length)?])
    .map_err(sql)?;
    fault.at("before")?;
    // The journal is durable before the rename. Errors here can still mean the file
    // was published and a subsequent directory sync failed, so recovery inspects it.
    publish(&parent, temp, leaf, item.expected.is_some(), &staged)?;
    drop(target);
    #[cfg(windows)]
    if let Some(access) = access.as_deref() {
        fortress_platform_windows::access::apply(&staged, access)?;
        if !fortress_platform_windows::access::matches(&staged, access)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    fault.at("after")?;
    if item.readonly {
        let mut permissions = staged.metadata()?.permissions();
        permissions.set_readonly(true);
        staged.set_permissions(permissions)?;
    }
    staged.sync_all()?;
    drop(staged);
    let mut actual = parent.existing(leaf)?;
    verify_published(&mut actual, &object, &staged_id, &gate.finish_file())?;
    set_entry(conn, job, item, "completed", None)
}

struct ProgressWriter<'a> {
    file: &'a mut File,
    conn: &'a Connection,
    job: &'a str,
    item: i64,
    bytes: u64,
    checkpoint: u64,
}

impl ProgressWriter<'_> {
    fn snapshot(&mut self) -> io::Result<()> {
        self.conn
            .execute(
                "UPDATE recovery_entries SET processed_bytes=?3 WHERE job=?1 AND item=?2",
                params![self.job, self.item, db::integer(self.bytes)?],
            )
            .map_err(sql)?;
        self.checkpoint = self.bytes;
        Ok(())
    }
}

impl Write for ProgressWriter<'_> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        let count = self.file.write(input)?;
        self.bytes += count as u64;
        if self.bytes - self.checkpoint >= (1 << 20) {
            self.snapshot()?;
        }
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn verify_published(
    file: &mut File,
    object: &Object,
    identity: &str,
    gate: &Gate,
) -> io::Result<()> {
    let before = mark(file)?;
    if file_identity(file)? != identity {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    objects::verify_restored(file, object, gate)?;
    if mark(file)? != before {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn preserve(
    conn: &Connection,
    store: &Store,
    job: &Job,
    item: &Item,
    file: &mut File,
    expected: &Mark,
    gate: &Gate,
) -> io::Result<()> {
    if mark(file)? != *expected {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    file.rewind()?;
    let mut original = store.inventory(file, expected, 1, gate)?;
    original.token = format!("recovery:{}", original.id);
    let quota = db::policy(conn, None)?.quota_bytes;
    let limit = if quota == 0 {
        None
    } else {
        Some(quota.saturating_sub(db::used(conn)?))
    };
    store.stage(file, expected, &mut original, gate, limit)?;
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)
        .map_err(sql)?;
    if let Err(error) = db::reserve_object(&tx, &original, None, quota) {
        if let Ok(path) = store.staged(&original.id) {
            let _ = std::fs::remove_file(path);
        }
        return Err(error);
    }
    tx.execute(
        "UPDATE recovery_entries SET original_id=?3 WHERE job=?1 AND item=?2",
        params![job.id, item.index, original.id],
    )
    .map_err(sql)?;
    tx.commit().map_err(sql)?;
    store.publish(&original.id)?;
    store.verify(&original, gate)?;
    let tx = conn.unchecked_transaction().map_err(sql)?;
    tx.execute(
        "UPDATE storage_objects SET state='ready' WHERE id=?1",
        [&original.id],
    )
    .map_err(sql)?;
    tx.execute(
        "DELETE FROM pending_operations WHERE object_id=?1",
        [&original.id],
    )
    .map_err(sql)?;
    tx.commit().map_err(sql)
}

fn error_code(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::Interrupted => "RECOVERY_INTERRUPTED",
        io::ErrorKind::AlreadyExists => "RECOVERY_CONFLICT_CHANGED",
        io::ErrorKind::PermissionDenied => "RECOVERY_ACCESS_DENIED",
        io::ErrorKind::NotFound => "RECOVERY_DATA_OR_PATH_MISSING",
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => "RECOVERY_INTEGRITY_FAILED",
        io::ErrorKind::StorageFull => "RECOVERY_STORAGE_FULL",
        _ => "RECOVERY_IO_FAILED",
    }
}

fn set_entry(
    conn: &Connection,
    job: &Job,
    item: &Item,
    state: &str,
    message: Option<&str>,
) -> io::Result<()> {
    conn.prepare_cached("UPDATE recovery_entries SET state=?3,message=?4 WHERE job=?1 AND item=?2")
        .map_err(sql)?
        .execute(params![job.id, item.index, state, message])
        .map_err(sql)?;
    Ok(())
}

fn available(conn: &Connection, id: &str) -> io::Result<Object> {
    let ready = conn
        .query_row(
            "SELECT state='ready' FROM storage_objects WHERE id=?1",
            [id],
            |row| row.get::<_, bool>(0),
        )
        .optional()
        .map_err(sql)?;
    if ready != Some(true) {
        return Err(io::ErrorKind::NotFound.into());
    }
    db::object(conn, id)
}

fn temporary_name(job: &str, index: i64) -> String {
    format!(".fortress-recover-{job}-{index}.part")
}

fn open_base(job: &Job) -> io::Result<Directory> {
    let base = Directory::open(&job.base)?;
    if base.identity()? != job.base_identity {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(base)
}

fn descend(base: &Directory, names: &[&str], create: bool) -> io::Result<Directory> {
    let mut opened = base.try_clone()?;
    for name in names {
        opened = opened.child(OsStr::new(name), create)?;
    }
    Ok(opened)
}

fn create_path(base: &Directory, names: &[&str], authority: &Authority) -> io::Result<Directory> {
    let mut directory = base.try_clone()?;
    for name in names {
        let name = OsStr::new(name);
        directory = match directory.child(name, false) {
            Ok(next) => next,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                authority.create(&directory, true)?;
                directory.child(name, true)?
            }
            Err(error) => return Err(error),
        };
    }
    Ok(directory)
}

fn parent<'a>(
    base: &Directory,
    path: &'a [&'a str],
    create: bool,
) -> io::Result<(Directory, &'a OsStr)> {
    let (leaf, names) = path.split_last().ok_or(io::ErrorKind::InvalidInput)?;
    Ok((descend(base, names, create)?, OsStr::new(leaf)))
}

fn existing(directory: &Directory, name: &OsStr) -> io::Result<Option<File>> {
    match directory.existing(name) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn directory_names(conn: &Connection, directories: &[SavedDirectory]) -> io::Result<()> {
    for item in directories {
        conn.execute(
            "UPDATE directories SET name=?2 WHERE id=?1",
            params![item.id.to_string(), item.options.name],
        )
        .map_err(sql)?;
    }
    Ok(())
}

pub fn is_temporary_name(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(".fortress-recover-"))
        .and_then(|name| name.strip_suffix(".part"))
        .and_then(|name| name.rsplit_once('-'))
        .is_some_and(|(job, item)| job.parse::<SnapshotId>().is_ok() && item.parse::<u32>().is_ok())
}

// The watcher may deliver a cleanup or rename after the filesystem call returns.
// Keep a small, expiring list scoped to exactly the paths used by the service.
static TEMPORARY_PATHS: OnceLock<Mutex<HashMap<PathBuf, Option<Instant>>>> = OnceLock::new();

struct TemporaryContext(PathBuf);

impl TemporaryContext {
    fn new(path: PathBuf) -> Self {
        let mut paths = TEMPORARY_PATHS
            .get_or_init(Mutex::default)
            .lock()
            .expect("recovery temporary paths");
        let now = Instant::now();
        paths.retain(|_, expiry| expiry.is_none_or(|expiry| expiry > now));
        if paths.len() >= 256
            && let Some(oldest) = paths
                .iter()
                .filter_map(|(path, expiry)| Some((path.clone(), (*expiry)?)))
                .min_by_key(|(_, expiry)| *expiry)
                .map(|(path, _)| path)
        {
            paths.remove(&oldest);
        }
        paths.insert(path.clone(), None);
        Self(path)
    }
}

impl Drop for TemporaryContext {
    fn drop(&mut self) {
        if let Some(paths) = TEMPORARY_PATHS.get() {
            paths.lock().expect("recovery temporary paths").insert(
                self.0.clone(),
                Some(Instant::now() + Duration::from_secs(10)),
            );
        }
    }
}

pub fn is_own_temporary(path: &Path) -> bool {
    path.file_name().is_some_and(is_temporary_name)
        && TEMPORARY_PATHS.get().is_some_and(|paths| {
            paths
                .lock()
                .expect("recovery temporary paths")
                .get(path)
                .is_some_and(|expiry| expiry.is_none_or(|expiry| expiry > Instant::now()))
        })
}

pub fn reconcile(
    conn: &Connection,
    store: &Store,
    roots: &[SavedDirectory],
    gate: &Gate,
) -> io::Result<()> {
    planner::expire(conn)?;
    conn.execute("UPDATE recovery_jobs SET state='interrupted',message='SERVICE_INTERRUPTED',finished=?1 WHERE state='planning'",
        [now()]).map_err(sql)?;
    let mut jobs = conn.prepare("SELECT id FROM recovery_jobs WHERE state IN ('pending','preparing','in_progress','verifying','recovery_required') ORDER BY id").map_err(sql)?;
    let mut rows = jobs.query([]).map_err(sql)?;
    while let Some(row) = rows.next().map_err(sql)? {
        let id: String = row.get(0).map_err(sql)?;
        let job = planner::load_job(conn, &id)?;
        let location = roots
            .iter()
            .any(|root| root.id == job.directory && Path::new(&root.options.path) == job.base);
        conn.execute(
            "UPDATE recovery_entries SET state='cancelled',message='SERVICE_INTERRUPTED'
            WHERE job=?1 AND state='planned'",
            [&id],
        )
        .map_err(sql)?;
        let mut previous = -1;
        while let Some(item) = planner::next_item(conn, &id, previous)? {
            previous = item.index;
            if matches!(
                item.state.as_str(),
                "preparing" | "prepared" | "publishing" | "verifying" | "recovery_required"
            ) {
                if location && reconcile_item(conn, store, &job, &item, gate).is_ok() {
                    continue;
                }
                set_entry(
                    conn,
                    &job,
                    &item,
                    "recovery_required",
                    Some("RECOVERY_MANUAL_CHECK_REQUIRED"),
                )?;
            }
        }
        let completed: bool = conn
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM recovery_entries
            WHERE job=?1 AND state NOT IN ('completed','skipped'))",
                [&id],
                |row| row.get(0),
            )
            .map_err(sql)?;
        finish(
            conn,
            &id,
            (!completed).then_some("cancelled"),
            Some("SERVICE_INTERRUPTED"),
        )?;
    }
    Ok(())
}

fn reconcile_item(
    conn: &Connection,
    _store: &Store,
    job: &Job,
    item: &Item,
    gate: &Gate,
) -> io::Result<()> {
    let base = open_base(job)?;
    let path = relative(&item.destination)?;
    let (parent, leaf) = parent(&base, &path, false)?;
    let identity = item
        .prepared
        .as_deref()
        .ok_or_else(|| invalid("unknown temporary identity"))?;
    if let Some(mut file) = existing(&parent, leaf)?
        && file_identity(&file)? == identity
    {
        let object = available(
            conn,
            item.object
                .as_deref()
                .ok_or_else(|| invalid("missing source object"))?,
        )?;
        verify_published(&mut file, &object, identity, gate)?;
        #[cfg(windows)]
        if let Some(version) = &item.version
            && let Some(access) = db::windows_access(conn, &_store.keys, version)?
            && !fortress_platform_windows::access::matches(&file, &access)?
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        return set_entry(conn, job, item, "completed", None);
    }
    let temp = temporary_name(&job.id, item.index);
    if existing(&parent, leaf)?.as_ref().map(mark).transpose()? != item.expected {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    parent.discard(OsStr::new(&temp), identity)?;
    set_entry(conn, job, item, "cancelled", Some("SERVICE_INTERRUPTED"))
}
