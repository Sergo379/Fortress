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

use crate::{
    Stop, is_link,
    settings::{MAX_TRACKED_ENTRIES, SavedDirectory, verify_components},
};

#[cfg(target_os = "linux")]
pub use fortress_platform_linux::vault as native;
#[cfg(windows)]
pub use fortress_platform_windows::vault as native;

pub(super) const MAX_PATH_BYTES: usize = 4 * 1024 * 1024;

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
    pub paths: Vec<(String, PathBuf, bool)>,
    pub skipped: u64,
}

pub fn scan(saved: &SavedDirectory, vault: &Path, gate: &Gate) -> io::Result<Scan> {
    let configured = Path::new(&saved.options.path);
    verify_components(configured)?;
    let root = fs::canonicalize(configured)?;
    #[cfg(windows)]
    let _ = vault;
    #[cfg(target_os = "linux")]
    let mut visited = {
        use std::collections::HashSet;
        use std::os::unix::fs::MetadataExt;
        let vault = fs::metadata(vault)?;
        let root_meta = fs::metadata(&root)?;
        let mut visited = HashSet::from([(vault.dev(), vault.ino())]);
        if !visited.insert((root_meta.dev(), root_meta.ino())) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source points to vault",
            ));
        }
        visited
    };
    let mut visited_bytes = 0;
    let mut tree = Scan {
        root,
        paths: Vec::new(),
        skipped: 0,
    };
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        gate.check()?;
        let path = tree.root.join(&relative);
        #[cfg(windows)]
        let entries = verify_components(&path).and_then(|()| fs::read_dir(&path));
        #[cfg(target_os = "linux")]
        let entries = fortress_platform_linux::read_directory(&path);
        let entries = match entries {
            Ok(entries) => entries,
            Err(error) if relative.as_os_str().is_empty() => return Err(error),
            Err(_) => {
                tree.skipped += 1;
                continue;
            }
        };
        #[cfg(target_os = "linux")]
        let (_directory, entries) = entries;
        for entry in entries {
            gate.check()?;
            let Ok(entry) = entry else {
                tree.skipped += 1;
                continue;
            };
            let relative = relative.join(entry.file_name());
            if saved.ignores(&relative)
                || relative
                    .file_name()
                    .is_some_and(super::recovery::is_temporary_name)
            {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                tree.skipped += 1;
                continue;
            };
            if is_link(&metadata) || (!metadata.is_dir() && !metadata.is_file()) {
                tree.skipped += 1;
                continue;
            }
            #[cfg(target_os = "linux")]
            if metadata.is_dir() {
                use std::os::unix::fs::MetadataExt;
                if !visited.insert((metadata.dev(), metadata.ino())) {
                    tree.skipped += 1;
                    continue;
                }
            }
            let Some(path) = relative.to_str() else {
                tree.skipped += 1;
                continue;
            };
            if RelativePath::new(relative.clone()).is_err() {
                tree.skipped += 1;
                continue;
            }
            visited_bytes += path.len() * 2;
            if visited_bytes > MAX_PATH_BYTES || tree.paths.len() >= MAX_TRACKED_ENTRIES {
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "backup inventory budget exceeded",
                ));
            }
            tree.paths
                .push((path.to_owned(), relative.clone(), metadata.is_dir()));
            if metadata.is_dir() && saved.options.recursive {
                pending.push(relative);
            }
        }
    }
    tree.paths.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok(tree)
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
