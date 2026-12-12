use std::cell::Cell;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant, UNIX_EPOCH};

use fortress_core::RelativePath;
use rusqlite::{Connection, OptionalExtension, params};

use super::database::sql;
use crate::{
    Stop,
    inventory::Budget,
    is_link,
    settings::{SavedDirectory, verify_components},
};

#[cfg(target_os = "linux")]
pub use fortress_platform_linux::vault as native;
#[cfg(windows)]
pub use fortress_platform_windows::vault as native;

pub struct Gate {
    stop: Stop,
    rate: u64,
    cancellation: Option<Arc<AtomicBool>>,
    paced_until: Cell<Option<Instant>>,
    deadline: Option<Instant>,
}

impl Gate {
    pub fn new(stop: Stop, rate: u64) -> Self {
        Self {
            stop,
            rate,
            cancellation: None,
            paced_until: Cell::new(None),
            deadline: None,
        }
    }

    pub fn cancellable(mut self, cancellation: Arc<AtomicBool>) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    pub fn finish_file(&self) -> Self {
        Self::new(self.stop.clone(), self.rate)
    }

    pub fn until(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    pub fn unpaced(&self) -> Self {
        Self {
            stop: self.stop.clone(),
            rate: 0,
            cancellation: self.cancellation.clone(),
            paced_until: Cell::new(None),
            deadline: self.deadline,
        }
    }

    pub fn check(&self) -> io::Result<()> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if self
            .cancellation
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
            || self.stop.wait(Some(Duration::ZERO))?
        {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    pub fn pace(&self, bytes: usize) -> io::Result<()> {
        if self.rate != 0 {
            const INTERVAL: Duration = Duration::from_millis(25);
            let delay = Duration::from_secs_f64(bytes as f64 / self.rate as f64);
            let now = Instant::now();
            // Wait for batches of small reads rather than one Windows scheduler
            // tick per chunk. Retain a bounded amount of credit after oversleep.
            let floor = now.checked_sub(INTERVAL).unwrap_or(now);
            let end = self.paced_until.get().unwrap_or(now).max(floor) + delay;
            self.paced_until.set(Some(end));
            if end.saturating_duration_since(now) < INTERVAL {
                return self.check();
            }
            loop {
                self.check()?;
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let next = if self.cancellation.is_some() {
                    remaining.min(Duration::from_millis(100))
                } else {
                    remaining
                };
                if self.stop.wait(Some(next))? {
                    return Err(io::ErrorKind::Interrupted.into());
                }
            }
        }
        Ok(())
    }
}

pub fn private_directory(path: &Path) -> io::Result<()> {
    if !path.exists() {
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        verify_components(parent)?;
        native::create_private_directory(path)?;
    }
    verify_components(path)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path)?;
        if meta.mode() & 0o077 != 0 || meta.uid() != fortress_platform_linux::socket::current_uid()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vault directory must be private to service account",
            ));
        }
    }
    #[cfg(windows)]
    native::verify_private_directory(path)?;
    Ok(())
}

pub fn create_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

pub fn safe_file(path: &Path) -> io::Result<File> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file() || is_link(&metadata) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0
            || metadata.uid() != fortress_platform_linux::socket::current_uid()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    File::open(path)
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct Mark {
    pub identity: String,
    pub changed: i64,
    pub modified: i64,
    pub readonly: bool,
    pub length: u64,
}

pub fn mark(file: &File) -> io::Result<Mark> {
    let metadata = file.metadata()?;
    let (identity, changed) = native::identity(file)?;
    let modified = metadata.modified()?.duration_since(UNIX_EPOCH).map_or_else(
        |error| -(error.duration().as_nanos().min(i64::MAX as u128) as i64),
        |time| time.as_nanos().min(i64::MAX as u128) as i64,
    );
    Ok(Mark {
        identity,
        changed,
        modified,
        readonly: metadata.permissions().readonly(),
        length: metadata.len(),
    })
}

pub struct Scan {
    pub root: PathBuf,
    pub count: usize,
    pub skipped: u64,
}

pub fn scan(
    db: &Connection,
    saved: &SavedDirectory,
    vault: &Path,
    gate: &Gate,
) -> io::Result<Scan> {
    let configured = Path::new(&saved.options.path);
    verify_components(configured)?;
    let root = fs::canonicalize(configured)?;
    let tx = db.unchecked_transaction().map_err(sql)?;
    tx.execute_batch(
        "CREATE TEMP TABLE inventory(path TEXT PRIMARY KEY, directory INTEGER NOT NULL,
        pending INTEGER NOT NULL) WITHOUT ROWID;
        CREATE INDEX inventory_pending ON inventory(path) WHERE pending=1;",
    )
    .map_err(sql)?;
    #[cfg(windows)]
    let _ = vault;
    #[cfg(target_os = "linux")]
    let mut visit = {
        use std::os::unix::fs::MetadataExt;
        tx.execute_batch(
            "CREATE TEMP TABLE visited(device INTEGER, inode INTEGER,
            PRIMARY KEY(device,inode)) WITHOUT ROWID;",
        )
        .map_err(sql)?;
        let mut insert = tx
            .prepare_cached("INSERT OR IGNORE INTO visited VALUES (?1,?2)")
            .map_err(sql)?;
        let mut visit = move |metadata: &fs::Metadata| {
            insert
                .execute(params![metadata.dev() as i64, metadata.ino() as i64])
                .map(|count| count != 0)
                .map_err(sql)
        };
        let vault = fs::metadata(vault)?;
        let root_meta = fs::metadata(&root)?;
        visit(&vault)?;
        if !visit(&root_meta)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source points to vault",
            ));
        }
        visit
    };
    let mut budget = Budget::default();
    let mut skipped = 0;
    let mut relative = String::new();
    let mut next = tx
        .prepare_cached("SELECT path FROM inventory WHERE pending=1 ORDER BY path LIMIT 1")
        .map_err(sql)?;
    let mut pop = tx
        .prepare_cached("UPDATE inventory SET pending=0 WHERE path=?1")
        .map_err(sql)?;
    let mut insert = tx
        .prepare_cached("INSERT INTO inventory VALUES (?1,?2,?3)")
        .map_err(sql)?;
    loop {
        gate.check()?;
        let path = root.join(&relative);
        #[cfg(windows)]
        let entries = verify_components(&path).and_then(|()| fs::read_dir(&path));
        #[cfg(target_os = "linux")]
        let entries = fortress_platform_linux::read_directory(&path);
        match entries {
            Ok(entries) => {
                #[cfg(target_os = "linux")]
                let (_directory, entries) = entries;
                for entry in entries {
                    gate.check()?;
                    let Ok(entry) = entry else {
                        skipped += 1;
                        continue;
                    };
                    let relative = Path::new(&relative).join(entry.file_name());
                    if saved.ignores(&relative)
                        || relative
                            .file_name()
                            .is_some_and(super::recovery::is_temporary_name)
                    {
                        continue;
                    }
                    let Ok(metadata) = entry.metadata() else {
                        skipped += 1;
                        continue;
                    };
                    if is_link(&metadata) || (!metadata.is_dir() && !metadata.is_file()) {
                        skipped += 1;
                        continue;
                    }
                    #[cfg(target_os = "linux")]
                    if metadata.is_dir() && !visit(&metadata)? {
                        skipped += 1;
                        continue;
                    }
                    let Some(path) = relative.to_str() else {
                        skipped += 1;
                        continue;
                    };
                    if RelativePath::new(relative.clone()).is_err() {
                        skipped += 1;
                        continue;
                    }
                    budget.add(path.len())?;
                    insert
                        .execute(params![
                            path,
                            metadata.is_dir(),
                            metadata.is_dir() && saved.options.recursive
                        ])
                        .map_err(sql)?;
                }
            }
            Err(error) if relative.is_empty() => return Err(error),
            Err(_) => skipped += 1,
        }
        let Some(path) = next
            .query_row([], |row| row.get(0))
            .optional()
            .map_err(sql)?
        else {
            break;
        };
        relative = path;
        pop.execute([&relative]).map_err(sql)?;
    }
    drop((next, pop, insert));
    #[cfg(target_os = "linux")]
    drop(visit);
    tx.commit().map_err(sql)?;
    Ok(Scan {
        root,
        count: budget.entries,
        skipped,
    })
}

pub fn restate(root: &Path, relative: &Path, file: &File, original: &Mark) -> io::Result<()> {
    let reopened = native::read_source(root, relative)?;
    if mark(file)? != *original || mark(&reopened)? != *original {
        return Err(super::objects::unstable());
    }
    Ok(())
}

pub fn now() -> i64 {
    UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

pub fn deadline(time: i64) -> Instant {
    // Re-evaluate civil time at most every 30 seconds so host clock corrections
    // can move scheduled work without causing busy waiting.
    let wait = time.saturating_sub(now()).clamp(0, 30_000) as u64;
    Instant::now() + Duration::from_millis(wait)
}
