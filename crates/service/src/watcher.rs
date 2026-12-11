use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fortress_core::{
    DirectoryMonitor, FileChange, FileEvent, FileOperation, MonitorUpdate, MonitoringState,
    ObjectKind,
};
use fortress_ipc::{Counters, ReplyError};

use crate::queue::{Queue, Work};
use crate::settings::{MAX_TRACKED_ENTRIES, SavedDirectory, verify_components};
use crate::{Journal, NativeAdapter, Stop, is_link, path_starts_with};

const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);
const MAX_PATH_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    File,
    Directory,
    Link,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    kind: Kind,
    size: Option<u64>,
    modified: Option<SystemTime>,
}

impl Entry {
    fn bare(kind: Kind) -> Self {
        Self {
            kind,
            size: None,
            modified: None,
        }
    }

    fn metadata(metadata: &fs::Metadata) -> Self {
        if is_link(metadata) {
            Self::bare(Kind::Link)
        } else if metadata.is_dir() {
            Self::bare(Kind::Directory)
        } else if metadata.is_file() {
            Self {
                kind: Kind::File,
                size: Some(metadata.len()),
                modified: metadata.modified().ok(),
            }
        } else {
            Self::bare(Kind::Unknown)
        }
    }
}

struct Snapshot {
    paths: HashMap<PathBuf, Entry>,
    bytes: usize,
    files: usize,
}

impl Snapshot {
    fn new() -> Self {
        Self {
            paths: HashMap::new(),
            bytes: 0,
            files: 0,
        }
    }

    fn insert(&mut self, path: PathBuf, entry: Entry) -> io::Result<()> {
        let size = path.as_os_str().len();
        if !self.paths.contains_key(&path) {
            if self.paths.len() >= MAX_TRACKED_ENTRIES || self.bytes + size > MAX_PATH_BYTES {
                return Err(io::Error::other("directory inventory budget exceeded"));
            }
            self.bytes += size;
        }
        let previous = self.paths.insert(path, entry);
        self.files += usize::from(entry.kind == Kind::File);
        self.files -= usize::from(previous.is_some_and(|old| old.kind == Kind::File));
        Ok(())
    }

    fn remove(&mut self, path: &Path) {
        if let Some(old) = self.paths.remove(path) {
            self.bytes -= path.as_os_str().len();
            self.files -= usize::from(old.kind == Kind::File);
        }
    }

    fn remove_subtree(&mut self, path: &Path, subtree: bool) {
        self.remove(path);
        if subtree {
            let bytes = &mut self.bytes;
            let files = &mut self.files;
            self.paths.retain(|entry, metadata| {
                let removed = path_starts_with(entry, path);
                if removed {
                    *bytes -= entry.as_os_str().len();
                    *files -= usize::from(metadata.kind == Kind::File);
                }
                !removed
            });
        }
    }

    fn rename(&mut self, from: &Path, to: &Path, entry: Entry, include_to: bool) -> io::Result<()> {
        let inside: Vec<_> = if entry.kind == Kind::Directory && include_to {
            self.paths
                .iter()
                .filter_map(|(path, kind)| {
                    let suffix = path.strip_prefix(from).ok()?;
                    (!suffix.as_os_str().is_empty()).then(|| (to.join(suffix), *kind))
                })
                .collect()
        } else {
            Vec::new()
        };
        self.remove_subtree(from, entry.kind == Kind::Directory);
        if include_to {
            self.insert(to.to_owned(), entry)?;
            for (path, kind) in inside {
                self.insert(path, kind)?;
            }
        }
        Ok(())
    }

    fn scan(directory: &SavedDirectory, stop: &Stop) -> io::Result<Self> {
        let root = Path::new(&directory.options.path);
        let mut snapshot = Self::new();
        let mut remaining = vec![PathBuf::new()];
        while let Some(relative) = remaining.pop() {
            if stop.wait(Some(Duration::ZERO))? {
                return Err(io::Error::other("scan cancelled"));
            }
            let path = root.join(&relative);
            // Reject links again at the directory being enumerated and at its
            // ancestors. File contents are never read during reconciliation.
            verify_components(&path)?;
            #[cfg(windows)]
            let entries = fs::read_dir(&path)?;
            #[cfg(target_os = "linux")]
            let (_directory, entries) = fortress_platform_linux::read_directory(&path)?;
            for entry in entries {
                if stop.wait(Some(Duration::ZERO))? {
                    return Err(io::Error::other("scan cancelled"));
                }
                let entry = entry?;
                let relative = relative.join(entry.file_name());
                if directory.ignores(&relative) {
                    continue;
                }
                let entry = match entry.metadata() {
                    Ok(metadata) => Entry::metadata(&metadata),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                };
                if entry.kind == Kind::Directory && directory.options.recursive {
                    remaining.push(relative.clone());
                }
                snapshot.insert(relative, entry)?;
            }
        }
        Ok(snapshot)
    }

    fn differences(&self, new: &Self) -> u64 {
        let removed = self
            .paths
            .iter()
            .filter(|(path, kind)| new.paths.get(*path) != Some(*kind))
            .count();
        let added = new
            .paths
            .keys()
            .filter(|path| !self.paths.contains_key(*path))
            .count();
        (removed + added) as u64
    }

    fn in_scope(&self, saved: &SavedDirectory, path: &Path) -> bool {
        !saved.ignores(path)
            && path.ancestors().skip(1).all(|parent| {
                self.paths
                    .get(parent)
                    .is_none_or(|entry| entry.kind != Kind::Link)
            })
    }

    fn apply(&mut self, saved: &SavedDirectory, event: &mut FileEvent) -> io::Result<bool> {
        let to = event.change.path();
        let include_to = self.in_scope(saved, to);
        let from = match &event.change {
            FileChange::Renamed { from, .. } => Some(from.as_path()),
            _ => None,
        };
        let include_from = from.is_some_and(|from| self.in_scope(saved, from));
        if !include_to && !include_from {
            return Ok(false);
        }

        let known = self.paths.get(from.unwrap_or(to)).copied();
        let entry = if event.is_link {
            Entry::bare(Kind::Link)
        } else {
            match event.object {
                ObjectKind::Directory => Entry::bare(Kind::Directory),
                ObjectKind::File => Entry {
                    kind: Kind::File,
                    size: event.file_size,
                    modified: event.modified_at,
                },
                ObjectKind::Unknown => {
                    if matches!(event.change, FileChange::Removed(_)) {
                        known.unwrap_or(Entry::bare(Kind::Unknown))
                    } else {
                        include_to
                            .then(|| {
                                fs::symlink_metadata(Path::new(&saved.options.path).join(to)).ok()
                            })
                            .flatten()
                            .map(|metadata| Entry::metadata(&metadata))
                            .or(known)
                            .unwrap_or(Entry::bare(Kind::Unknown))
                    }
                }
            }
        };
        event.object = match entry.kind {
            Kind::Directory => ObjectKind::Directory,
            Kind::File => ObjectKind::File,
            _ => ObjectKind::Unknown,
        };
        event.is_link = entry.kind == Kind::Link;
        event.file_size = entry.size;
        event.previous_file_size = self.paths.get(to).and_then(|previous| previous.size);
        event.modified_at = entry.modified;
        match &event.change {
            FileChange::Created(path) | FileChange::Modified(path) => {
                self.insert(path.as_path().to_owned(), entry)?
            }
            FileChange::Removed(path) => {
                self.remove_subtree(path.as_path(), entry.kind == Kind::Directory)
            }
            FileChange::Renamed { from, to } => {
                if include_from {
                    self.rename(from.as_path(), to.as_path(), entry, include_to)?;
                } else {
                    self.insert(to.as_path().to_owned(), entry)?;
                }
                // Do not expose excluded path components to later consumers.
                if include_from && !include_to {
                    event.change = FileChange::Removed(from.clone());
                } else if !include_from {
                    event.change = FileChange::Created(to.clone());
                }
            }
        }
        Ok(true)
    }
}

pub struct Health {
    pub state: MonitoringState,
    pub started: Option<u64>,
    pub last_error: Option<ReplyError>,
    pub counters: Counters,
    pub indexed_entries: usize,
}

impl Health {
    pub fn new(paused: bool) -> Self {
        Self {
            state: if paused {
                MonitoringState::Paused
            } else {
                MonitoringState::Starting
            },
            started: None,
            last_error: None,
            counters: Counters::default(),
            indexed_entries: 0,
        }
    }
}

pub struct Worker {
    stop: Stop,
    task: JoinHandle<()>,
}

impl Worker {
    pub fn spawn(
        saved: SavedDirectory,
        health: Arc<Mutex<Health>>,
        queue: Arc<Queue>,
        journal: Journal,
    ) -> io::Result<Self> {
        let stop = Stop::new()?;
        let signal = stop.clone();
        let task = thread::Builder::new()
            .name("fortress-watch".into())
            .spawn(move || {
                watch(&saved, &health, &queue, &signal, &journal);
            })?;
        Ok(Self { stop, task })
    }

    pub fn signal(&self) {
        self.stop.signal();
    }

    pub fn join(self) -> bool {
        self.task.join().is_ok()
    }
}

fn watch(
    saved: &SavedDirectory,
    health: &Arc<Mutex<Health>>,
    queue: &Queue,
    stop: &Stop,
    journal: &Journal,
) {
    let native = saved.native();
    let mut previous = Snapshot::new();
    let mut established = false;
    let mut retry = FIRST_RETRY;
    loop {
        if stopped(stop, Duration::ZERO) {
            return;
        }
        let result = verify_components(&native.root)
            .map_err(|error| ReplyError::io("MONITOR_OPEN_FAILED", &error))
            .and_then(|()| {
                NativeAdapter
                    .watch_interruptible(&native, stop.clone())
                    .map_err(|error| ReplyError::monitor(&error))
            });
        let mut monitor = match result {
            Ok(monitor) => monitor,
            Err(error) => {
                set_fault(health, MonitoringState::Unavailable, error, saved, journal);
                queue.gap(saved.id);
                if stopped(stop, retry) {
                    return;
                }
                retry = (retry * 2).min(MAX_RETRY);
                continue;
            }
        };
        let mut current = match Snapshot::scan(saved, stop) {
            Ok(current) => current,
            Err(error) => {
                if stopped(stop, Duration::ZERO) {
                    return;
                }
                set_fault(
                    health,
                    MonitoringState::RescanRequired,
                    ReplyError::io("MONITOR_RESCAN_FAILED", &error),
                    saved,
                    journal,
                );
                drop(monitor);
                if stopped(stop, retry) {
                    return;
                }
                retry = (retry * 2).min(MAX_RETRY);
                continue;
            }
        };
        if let Some((state, error)) = receive(
            &mut *monitor,
            saved,
            health,
            queue,
            stop,
            &mut current,
            true,
        ) {
            set_fault(health, state, error, saved, journal);
            queue.gap(saved.id);
            drop(monitor);
            if stopped(stop, retry) {
                return;
            }
            retry = (retry * 2).min(MAX_RETRY);
            continue;
        }
        if stopped(stop, Duration::ZERO) {
            return;
        }
        {
            let mut health = health.lock().expect("directory health lock");
            if established {
                health.counters.rescans += 1;
                health.counters.recovered_changes += previous.differences(&current);
            }
            health.indexed_entries = current.paths.len();
            health.started = Some(unix_ms());
            health.state = MonitoringState::Watching;
        }
        previous = current;
        queue.known(saved.id, previous.files, true);
        established = true;
        retry = FIRST_RETRY;
        let fault = receive(
            &mut *monitor,
            saved,
            health,
            queue,
            stop,
            &mut previous,
            false,
        );
        drop(monitor);
        let Some((state, error)) = fault else {
            return;
        };
        set_fault(health, state, error, saved, journal);
        queue.gap(saved.id);
        if stopped(stop, retry) {
            return;
        }
    }
}

fn receive(
    monitor: &mut dyn DirectoryMonitor,
    saved: &SavedDirectory,
    health: &Arc<Mutex<Health>>,
    queue: &Queue,
    stop: &Stop,
    snapshot: &mut Snapshot,
    drain: bool,
) -> Option<(MonitoringState, ReplyError)> {
    let mut remaining = MAX_TRACKED_ENTRIES;
    loop {
        if stopped(stop, Duration::ZERO) {
            return None;
        }
        if drain && remaining == 0 {
            return Some((
                MonitoringState::RescanRequired,
                ReplyError::code("MONITOR_DRAIN_LIMIT"),
            ));
        }
        remaining = remaining.saturating_sub(1);
        match monitor.next(drain.then_some(Duration::ZERO)) {
            Ok(Some(MonitorUpdate::File(mut event))) => {
                queue.raw(saved.id);
                let recorded_operation = event.change.operation();
                match snapshot.apply(saved, &mut event) {
                    Ok(false) => continue,
                    Ok(true) => {}
                    Err(error) => {
                        health
                            .lock()
                            .expect("directory health lock")
                            .counters
                            .native_gaps += 1;
                        return Some((
                            MonitoringState::RescanRequired,
                            ReplyError::io("MONITOR_INDEX_LIMIT", &error),
                        ));
                    }
                }
                queue.known(saved.id, snapshot.files, false);
                if !submit(
                    queue,
                    health,
                    event,
                    recorded_operation,
                    snapshot.paths.len(),
                    saved.options.debounce_ms,
                ) {
                    return Some((
                        MonitoringState::RescanRequired,
                        ReplyError::code("QUEUE_OVERFLOW"),
                    ));
                }
            }
            Ok(Some(MonitorUpdate::RescanRequired(_))) => {
                health
                    .lock()
                    .expect("directory health lock")
                    .counters
                    .native_gaps += 1;
                return Some((
                    MonitoringState::RescanRequired,
                    ReplyError::code("MONITOR_RESCAN_REQUIRED"),
                ));
            }
            Ok(None) => return None,
            Err(error) => {
                health
                    .lock()
                    .expect("directory health lock")
                    .counters
                    .native_gaps += 1;
                return Some((MonitoringState::Unavailable, ReplyError::monitor(&error)));
            }
        }
    }
}

fn submit(
    queue: &Queue,
    health: &Arc<Mutex<Health>>,
    event: FileEvent,
    operation: FileOperation,
    indexed_entries: usize,
    debounce_ms: u16,
) -> bool {
    {
        let mut health = health.lock().expect("directory health lock");
        health.indexed_entries = indexed_entries;
        let counters = &mut health.counters;
        match operation {
            FileOperation::Create => counters.created += 1,
            FileOperation::Modify => counters.modified += 1,
            FileOperation::Remove => counters.removed += 1,
            FileOperation::Rename => counters.renamed += 1,
        }
    }
    if queue.push(Work {
        event,
        health: health.clone(),
        debounce: Duration::from_millis(debounce_ms.into()),
    }) {
        return true;
    }
    let mut health = health.lock().expect("directory health lock");
    health.counters.dropped += 1;
    health.state = MonitoringState::RescanRequired;
    false
}

fn stopped(stop: &Stop, duration: Duration) -> bool {
    stop.wait(Some(duration)).unwrap_or(true)
}

fn set_fault(
    health: &Mutex<Health>,
    state: MonitoringState,
    error: ReplyError,
    saved: &SavedDirectory,
    journal: &Journal,
) {
    let mut health = health.lock().expect("directory health lock");
    if health.last_error.as_ref() != Some(&error)
        || state == MonitoringState::RescanRequired
        || health.state != state
    {
        journal.write("WARN", &error.code, Some(saved.id), error.os_error);
    }
    health.state = state;
    health.last_error = Some(error);
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use fortress_core::{DirectoryId, RelativePath};

    #[test]
    fn a_saturated_queue_marks_rescan_and_preserves_raw_counts() {
        let queue = Queue::new(1);
        let health = Arc::new(Mutex::new(Health::new(false)));
        let id = DirectoryId::new();
        let make_event = || {
            FileEvent::observed(
                id,
                FileChange::Removed(RelativePath::new("temporary".into()).unwrap()),
            )
        };
        assert!(submit(
            &queue,
            &health,
            make_event(),
            FileOperation::Remove,
            0,
            0
        ));
        assert!(!submit(
            &queue,
            &health,
            make_event(),
            FileOperation::Remove,
            0,
            0
        ));
        let health = health.lock().unwrap();
        assert_eq!(health.state, MonitoringState::RescanRequired);
        assert_eq!(health.counters.removed, 2);
        assert_eq!(health.counters.dropped, 1);
    }
}
