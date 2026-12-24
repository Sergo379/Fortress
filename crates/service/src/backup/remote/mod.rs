mod replica;
mod sftp;
#[cfg(test)]
mod tests;

use std::io;
use std::path::Path;
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload as AeadPayload},
};
use fortress_core::SnapshotId;
use fortress_ipc::{Page, Payload, RemoteCommand, ReplyError, SftpProfile};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{
    Backup, browser,
    database::sql,
    filesystem::{self, Gate},
    objects::Keys,
};
use crate::{Journal, Stop};

const STATE: &str = "remote.db";

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Task {
    Test,
    Sync,
    Points(Page),
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Schedule {
    revision: i64,
    profile: Option<SftpProfile>,
    next: i64,
    failures: u32,
    paused: bool,
    pending: Option<Task>,
    last_success: Option<i64>,
    transferred: u64,
    objects_sent: u64,
    last_point: Option<replica::Point>,
    last_error: Option<String>,
    last_result: Option<String>,
}

struct State {
    db: Connection,
    schedule: Schedule,
    active: Option<Arc<AtomicBool>>,
    total: u64,
    processed: u64,
    sent: u64,
    started: Option<Instant>,
    remote_points: Value,
    closed: bool,
}

pub struct Remote {
    state: Mutex<State>,
    wake: Condvar,
}

impl Remote {
    pub fn open(root: &Path) -> io::Result<Self> {
        let path = root.join("remote-storage");
        filesystem::private_directory(&path)?;
        for name in [STATE, "remote.db-journal"] {
            match std::fs::symlink_metadata(path.join(name)) {
                Ok(meta) if !meta.is_file() || crate::is_link(&meta) => {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let path = path.join(STATE);
        if !path.exists() {
            drop(filesystem::create_file(&path)?);
        }
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(sql)?;
        db.execute_batch(
            "PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;
             CREATE TABLE IF NOT EXISTS schedule(id INTEGER PRIMARY KEY CHECK(id=1), config TEXT NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS credentials(id INTEGER PRIMARY KEY CHECK(id=1), envelope BLOB NOT NULL) STRICT;
             CREATE TABLE IF NOT EXISTS transfers(id INTEGER PRIMARY KEY, utc INTEGER NOT NULL, kind TEXT NOT NULL,
              result TEXT NOT NULL, point TEXT, bytes INTEGER NOT NULL, objects INTEGER NOT NULL) STRICT;"
        ).map_err(sql)?;
        let body: Option<String> = db
            .query_row("SELECT config FROM schedule WHERE id=1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(sql)?;
        let schedule = body
            .map(|body| serde_json::from_str(&body))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            state: Mutex::new(State {
                db,
                schedule,
                active: None,
                total: 0,
                processed: 0,
                sent: 0,
                started: None,
                remote_points: Value::Null,
                closed: false,
            }),
            wake: Condvar::new(),
        })
    }

    pub fn handle(
        &self,
        cmd: RemoteCommand,
        backup: Option<&Backup>,
        journal: &Journal,
    ) -> Result<Payload, ReplyError> {
        let mut state = self.state.lock().expect("remote state");
        let result = match cmd {
            RemoteCommand::Status | RemoteCommand::Details => {
                let schedule = &state.schedule;
                let status = if schedule.profile.is_none() {
                    "not_configured"
                } else if schedule.paused {
                    "paused"
                } else if state.active.is_some() {
                    match schedule.pending {
                        Some(Task::Test) => "testing",
                        Some(Task::Points(_)) => "listing",
                        _ => "transferring",
                    }
                } else if schedule.last_error.is_some() {
                    if schedule.pending.is_some()
                        || schedule
                            .profile
                            .as_ref()
                            .is_some_and(|profile| profile.interval_seconds != 0)
                    {
                        "retry_wait"
                    } else {
                        "unavailable"
                    }
                } else if schedule.pending.is_some() {
                    match schedule.pending {
                        Some(Task::Test) => "test_queued",
                        Some(Task::Points(_)) => "list_queued",
                        _ => "queued",
                    }
                } else if schedule.last_point.is_some() {
                    "completed"
                } else {
                    "not_synced"
                };
                let mut reply = json!({"state":status,"last_success":schedule.last_success,"last_error":schedule.last_error,
                    "last_point":schedule.last_point,"bytes":schedule.transferred,"errors":schedule.failures});
                if matches!(cmd, RemoteCommand::Details) {
                    let elapsed = state
                        .started
                        .map(|start| start.elapsed().as_secs_f64())
                        .filter(|value| *value > 0.0);
                    reply["profile"] = json!(schedule.profile);
                    reply["revision"] = json!(schedule.revision);
                    reply["last_result"] = json!(schedule.last_result);
                    reply["next_attempt_utc_ms"] = json!(schedule.next);
                    reply["objects_sent"] = json!(schedule.objects_sent);
                    reply["total_objects"] = json!(state.total);
                    reply["remaining_objects"] = json!(state.total.saturating_sub(state.processed));
                    reply["active_bytes"] = json!(state.sent);
                    reply["active_bytes_per_second"] =
                        json!(elapsed.map(|seconds| (state.sent as f64 / seconds) as u64));
                    reply["remote_points"] = state.remote_points.clone();
                }
                return Ok(Payload::Admin(reply));
            }
            RemoteCommand::Configure {
                expected,
                profile,
                password,
            } => {
                if state.active.is_some() {
                    return Err(ReplyError::code("REMOTE_BUSY"));
                }
                if expected != state.schedule.revision {
                    return Err(ReplyError::code("REMOTE_CONFIGURATION_CONFLICT"));
                }
                sftp::validate(&profile).map_err(ReplyError::code)?;
                let key = &backup
                    .ok_or_else(|| ReplyError::code("BACKUP_UNAVAILABLE"))?
                    .store
                    .keys;
                let id = state
                    .schedule
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| ReplyError::code("REMOTE_CONFIGURATION_CONFLICT"))?;
                let secret = if let Some(password) = password {
                    Zeroizing::new(password.bytes().to_vec())
                } else {
                    if !state.schedule.profile.as_ref().is_some_and(|old| {
                        old.host == profile.host
                            && old.port == profile.port
                            && old.username == profile.username
                            && old
                                .host_key_sha256
                                .eq_ignore_ascii_case(&profile.host_key_sha256)
                    }) {
                        return Err(ReplyError::code("REMOTE_NEW_CREDENTIAL_REQUIRED"));
                    }
                    open_credential(&state.db, &state.schedule, key).map_err(storage)?
                };
                if secret.is_empty() || secret.len() > 1024 || secret.contains(&0) {
                    return Err(ReplyError::code("REMOTE_CREDENTIAL_INVALID"));
                }
                let fence = Schedule {
                    revision: id,
                    profile: Some(*profile),
                    next: filesystem::now(),
                    ..Schedule::default()
                };
                let encrypted = seal(key, &fence, &secret).map_err(storage)?;
                let tx = state.db.transaction().map_err(sql).map_err(storage)?;
                save(&tx, &fence).map_err(storage)?;
                tx.execute("INSERT INTO credentials VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET envelope=excluded.envelope",[encrypted])
                    .map_err(sql).map_err(storage)?;
                tx.commit().map_err(sql).map_err(storage)?;
                state.schedule = fence;
                state.remote_points = Value::Null;
                journal.write("INFO", "REMOTE_CONFIGURED", None, None);
                json!({"revision":id})
            }
            RemoteCommand::Remove { expected } => {
                if state.active.is_some() {
                    return Err(ReplyError::code("REMOTE_BUSY"));
                }
                if expected != state.schedule.revision {
                    return Err(ReplyError::code("REMOTE_CONFIGURATION_CONFLICT"));
                }
                let id = expected
                    .checked_add(1)
                    .ok_or_else(|| ReplyError::code("REMOTE_CONFIGURATION_CONFLICT"))?;
                let removed = Schedule {
                    revision: id,
                    ..Schedule::default()
                };
                let tx = state.db.transaction().map_err(sql).map_err(storage)?;
                save(&tx, &removed).map_err(storage)?;
                tx.execute("DELETE FROM credentials", [])
                    .map_err(sql)
                    .map_err(storage)?;
                tx.commit().map_err(sql).map_err(storage)?;
                state.schedule = removed;
                state.remote_points = Value::Null;
                journal.write("INFO", "REMOTE_CREDENTIAL_REMOVED", None, None);
                json!({"revision":id})
            }
            RemoteCommand::Test | RemoteCommand::Sync | RemoteCommand::ListRemote(_) => {
                if state.schedule.profile.is_none() {
                    return Err(ReplyError::code("REMOTE_NOT_CONFIGURED"));
                }
                if state.active.is_some() {
                    return Err(ReplyError::code("REMOTE_BUSY"));
                }
                if state.schedule.paused {
                    return Err(ReplyError::code("REMOTE_PAUSED"));
                }
                if let Some(pending) = &state.schedule.pending {
                    if matches!((pending, &cmd), (Task::Sync, RemoteCommand::Sync)) {
                        return Ok(Payload::Admin(json!({"queued":true})));
                    }
                    return Err(ReplyError::code("REMOTE_BUSY"));
                }
                let mut requested = state.schedule.clone();
                requested.pending = Some(match cmd {
                    RemoteCommand::Test => Task::Test,
                    RemoteCommand::ListRemote(page) => Task::Points(page),
                    _ => Task::Sync,
                });
                requested.next = filesystem::now();
                save(&state.db, &requested).map_err(storage)?;
                state.schedule = requested;
                json!({"queued":true})
            }
            RemoteCommand::Pause | RemoteCommand::Resume => {
                let pause = matches!(cmd, RemoteCommand::Pause);
                if state.schedule.profile.is_none() {
                    return Err(ReplyError::code("REMOTE_NOT_CONFIGURED"));
                }
                let mut requested = state.schedule.clone();
                requested.paused = pause;
                if !pause {
                    requested.next = filesystem::now();
                }
                save(&state.db, &requested).map_err(storage)?;
                state.schedule = requested;
                if pause && let Some(flag) = &state.active {
                    flag.store(true, Ordering::Release);
                }
                json!({"paused":pause})
            }
            RemoteCommand::History(ref page) | RemoteCommand::Points(ref page) => {
                let predicate = if matches!(cmd, RemoteCommand::Points(_)) {
                    "WHERE point IS NOT NULL"
                } else {
                    ""
                };
                return browser::select(&state.db,&format!("SELECT utc,kind,result,point,bytes,objects FROM transfers {predicate} ORDER BY id DESC LIMIT ?1 OFFSET ?2"),
                    params![browser::limit(page).map_err(storage)?,page.offset],page,
                    |row|Ok(json!({"utc_ms":row.get::<_,i64>(0)?,"kind":row.get::<_,String>(1)?,"result":row.get::<_,String>(2)?,
                        "point":row.get::<_,Option<String>>(3)?,"bytes":row.get::<_,i64>(4)?,"objects":row.get::<_,i64>(5)?})))
                    .map(Payload::Admin).map_err(storage);
            }
        };
        self.wake.notify_one();
        Ok(Payload::Admin(result))
    }

    pub fn close(&self) {
        let mut state = self.state.lock().expect("remote state");
        state.closed = true;
        if let Some(flag) = &state.active {
            flag.store(true, Ordering::Release);
        }
        self.wake.notify_one();
    }

    pub fn run(&self, backup: &Backup, stop: &Stop, journal: &Journal) -> io::Result<()> {
        loop {
            let (task, profile, secret, flag) = {
                let mut state = self.state.lock().expect("remote state");
                loop {
                    if state.closed {
                        return Ok(());
                    }
                    if let Some(profile) = state.schedule.profile.clone()
                        && !state.schedule.paused
                        && (state.schedule.pending.is_some() || profile.interval_seconds != 0)
                    {
                        let remaining = state.schedule.next.saturating_sub(filesystem::now());
                        if remaining > 0 {
                            state = self
                                .wake
                                .wait_timeout(state, Duration::from_millis(remaining as u64))
                                .expect("remote state")
                                .0;
                            continue;
                        }
                        let secret =
                            open_credential(&state.db, &state.schedule, &backup.store.keys)
                                .map_err(|_| "REMOTE_CREDENTIAL_UNAVAILABLE");
                        let task = state.schedule.pending.clone().unwrap_or(Task::Sync);
                        state.schedule.pending = Some(task.clone());
                        save(&state.db, &state.schedule)?;
                        let flag = Arc::new(AtomicBool::new(false));
                        state.active = Some(flag.clone());
                        state.total = 0;
                        state.processed = 0;
                        state.sent = 0;
                        state.started = Some(Instant::now());
                        break (task, profile, secret, flag);
                    }
                    state = self.wake.wait(state).expect("remote state");
                }
            };
            let gate = Gate::new(stop.clone(), profile.bytes_per_second).cancellable(flag);
            let outcome = secret.and_then(|secret| match &task {
                Task::Sync => {
                    replica::sync(backup, &profile, &secret, &gate, |done, total, bytes| {
                        let mut live = self.state.lock().expect("remote state");
                        live.processed = done;
                        live.total = total;
                        live.sent = bytes;
                    })
                    .map(Outcome::Published)
                }
                Task::Test => sftp::Connection::open(&profile, &secret).map(|_| Outcome::Tested),
                Task::Points(page) => {
                    replica::list(backup, &profile, &secret, page, &gate).map(Outcome::Listed)
                }
            });
            self.finish(task, &profile, outcome, journal)?;
        }
    }

    fn finish(
        &self,
        task: Task,
        profile: &SftpProfile,
        outcome: sftp::Result<Outcome>,
        journal: &Journal,
    ) -> io::Result<()> {
        let mut state = self.state.lock().expect("remote state");
        state.active = None;
        state.started = None;
        let now = filesystem::now();
        let mut schedule = state.schedule.clone();
        let operation = match task {
            Task::Sync => "sync",
            Task::Test => "test",
            Task::Points(_) => "points",
        };
        let mut point_id = None;
        let mut objects = 0;
        let mut bytes = 0;
        let mut listed = None;
        let result = match outcome {
            Ok(outcome) => {
                schedule.pending = None;
                schedule.failures = 0;
                schedule.last_error = None;
                schedule.next = now + i64::from(profile.interval_seconds) * 1000;
                match outcome {
                    Outcome::Published((point, sent, count)) => {
                        bytes = sent;
                        objects = count;
                        point_id = Some(point.point.to_string());
                        schedule.last_point = Some(point);
                        schedule.last_success = Some(now);
                        schedule.transferred = sent;
                        schedule.objects_sent = count;
                        "REMOTE_SYNC_COMPLETED"
                    }
                    Outcome::Tested => "REMOTE_TEST_COMPLETE",
                    Outcome::Listed(points) => {
                        listed = Some(points);
                        "REMOTE_LIST_COMPLETE"
                    }
                }
            }
            Err(code) => {
                schedule.last_error = Some(code.into());
                schedule.failures = schedule.failures.saturating_add(1);
                let retry = u64::from(profile.retry_seconds)
                    .saturating_mul(1_u64 << schedule.failures.saturating_sub(1).min(20))
                    .min(u64::from(profile.maximum_retry_seconds));
                schedule.next = now + (retry * 1000) as i64;
                if !matches!(task, Task::Sync) {
                    schedule.pending = None;
                }
                code
            }
        };
        schedule.last_result = Some(result.into());
        let state = &mut *state;
        let tx = state.db.transaction().map_err(sql)?;
        save(&tx, &schedule)?;
        tx.execute(
            "INSERT INTO transfers(utc,kind,result,point,bytes,objects) VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                now,
                operation,
                result,
                point_id,
                bytes.min(i64::MAX as u64) as i64,
                objects.min(i64::MAX as u64) as i64
            ],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        state.schedule = schedule;
        if let Some(list) = listed {
            state.remote_points = list;
        }
        journal.write(
            if matches!(
                result,
                "REMOTE_SYNC_COMPLETED" | "REMOTE_TEST_COMPLETE" | "REMOTE_LIST_COMPLETE"
            ) {
                "INFO"
            } else {
                "WARN"
            },
            result,
            None,
            None,
        );
        Ok(())
    }
}

enum Outcome {
    Tested,
    Listed(Value),
    Published((replica::Point, u64, u64)),
}

fn save(db: &Connection, schedule: &Schedule) -> io::Result<()> {
    db.execute(
        "INSERT INTO schedule VALUES(1,?1) ON CONFLICT(id) DO UPDATE SET config=excluded.config",
        [serde_json::to_string(schedule)?],
    )
    .map_err(sql)?;
    Ok(())
}

fn credential_aad(state: &Schedule) -> io::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(state.revision, &state.profile))?)
}

fn seal(keys: &Keys, state: &Schedule, password: &[u8]) -> io::Result<Vec<u8>> {
    let key = keys.remote_key(b"SFTP credentials");
    let cipher = Aes256Gcm::new((&*key).into());
    let mut out = vec![0; 12];
    getrandom::fill(&mut out).map_err(io::Error::other)?;
    let aad = credential_aad(state)?;
    let nonce = out
        .as_slice()
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let bytes = cipher
        .encrypt(
            nonce,
            AeadPayload {
                msg: password,
                aad: &aad,
            },
        )
        .map_err(|_| io::ErrorKind::InvalidData)?;
    out.extend(bytes);
    Ok(out)
}

fn open_credential(
    db: &Connection,
    state: &Schedule,
    keys: &Keys,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let encrypted: Vec<u8> = db
        .query_row("SELECT envelope FROM credentials WHERE id=1", [], |row| {
            row.get(0)
        })
        .map_err(sql)?;
    if !(28..=1052).contains(&encrypted.len()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let key = keys.remote_key(b"SFTP credentials");
    let cipher = Aes256Gcm::new((&*key).into());
    let aad = credential_aad(state)?;
    let nonce = (&encrypted[..12])
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let data = cipher
        .decrypt(
            nonce,
            AeadPayload {
                msg: &encrypted[12..],
                aad: &aad,
            },
        )
        .map_err(|_| io::ErrorKind::PermissionDenied)?;
    Ok(Zeroizing::new(data))
}

fn storage(error: io::Error) -> ReplyError {
    ReplyError::io("REMOTE_STATE_ERROR", &error)
}

pub fn console(
    profile: &Path,
    point: SnapshotId,
    envelope: &Path,
    destination: &Path,
    state: &Path,
    stop: &Stop,
) -> io::Result<()> {
    use std::io::Read;
    let guard = crate::admin::authenticate_offline(state)?;
    let mut config = Vec::new();
    filesystem::safe_file(profile)?
        .take(8193)
        .read_to_end(&mut config)?;
    if config.len() > 8192 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let profile = serde_json::from_slice::<SftpProfile>(&config)?;
    let password = Zeroizing::new(rpassword::prompt_password("SFTP password: ")?);
    let recovery = Zeroizing::new(rpassword::prompt_password("Recovery passphrase: ")?);
    let folders = guard.load().map_err(io::Error::other)?.directories;
    let mut last_update = std::time::Instant::now();
    replica::retrieve(
        &profile,
        password.as_bytes(),
        replica::Retrieval {
            point,
            envelope,
            passphrase: recovery.as_bytes(),
            destination,
            directories: &folders,
        },
        stop,
        |progress| match progress {
            replica::RetrieveProgress::Catalog => eprintln!("REMOTE_RETRIEVE_VERIFYING_CATALOG"),
            replica::RetrieveProgress::Objects { verified, total }
                if verified == 0 || verified == total || last_update.elapsed().as_secs() >= 1 =>
            {
                eprintln!("REMOTE_RETRIEVE_OBJECTS_VERIFIED {verified}/{total}");
                last_update = std::time::Instant::now();
            }
            replica::RetrieveProgress::Publishing => eprintln!("REMOTE_RETRIEVE_PUBLISHING"),
            _ => {}
        },
    )?;
    Journal::open(guard.root())?.write("INFO", "REMOTE_VAULT_RETRIEVED", None, None);
    println!("REMOTE_VAULT_RETRIEVED");
    Ok(())
}

pub fn relocate(source: &Path, destination: &Path, state: &Path, stop: &Stop) -> io::Result<()> {
    let guard = crate::admin::authenticate_offline(state)?;
    let folders = guard.load().map_err(io::Error::other)?.directories;
    let journal = Journal::open(guard.root())?;
    journal.write("INFO", "STORAGE_RELOCATION_STARTED", None, None);
    let result = replica::relocate(source, destination, &folders, stop);
    journal.write(
        if result.is_ok() { "INFO" } else { "WARN" },
        if result.is_ok() {
            "STORAGE_RELOCATION_VERIFIED"
        } else {
            "STORAGE_RELOCATION_FAILED"
        },
        None,
        result.as_ref().err().and_then(io::Error::raw_os_error),
    );
    result
}
