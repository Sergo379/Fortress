mod index;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fortress_core::{
    DirectoryMonitor, FileChange, FileEvent, FileOperation, MonitorGap, MonitorUpdate,
    MonitoringState, ObjectKind,
};
use fortress_ipc::{Counters, ReplyError};

use crate::queue::{Queue, Work};
use crate::settings::{SavedDirectory, verify_components};
use crate::{Journal, NativeAdapter, Stop, is_link};

use index::Snapshot;

const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(30);
const MAX_DRAIN_EVENTS: usize = 16_384;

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

impl Snapshot {
    fn in_scope(&self, saved: &SavedDirectory, path: &Path) -> io::Result<bool> {
        if saved.ignores(path) {
            return Ok(false);
        }
        for parent in path
            .ancestors()
            .skip(1)
            .filter(|p| !p.as_os_str().is_empty())
        {
            if self
                .get(parent)?
                .is_some_and(|entry| entry.kind == Kind::Link)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn apply(&mut self, saved: &SavedDirectory, event: &mut FileEvent) -> io::Result<(bool, bool)> {
        let to = event.change.path();
        let include_to = self.in_scope(saved, to)?;
        let from = match &event.change {
            FileChange::Renamed { from, .. } => Some(from.as_path()),
            _ => None,
        };
        let include_from = match from {
            Some(path) => self.in_scope(saved, path)?,
            None => false,
        };
        if !include_to && !include_from {
            return Ok((false, false));
        }

        let known = self.get(from.unwrap_or(to))?;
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
        let at_destination = if from.is_none() { known } else { self.get(to)? };
        event.previous_file_size = at_destination.and_then(|previous| previous.size);
        event.modified_at = entry.modified;
        // An incoming directory can carry children that generated no event
        // in this root. A move out of an excluded ancestor has the same issue.
        let subtree_needs_scan = saved.options.recursive
            && entry.kind == Kind::Directory
            && include_to
            && match &event.change {
                FileChange::Created(_) => {
                    at_destination.is_none()
                        && subtree_may_have_children(&Path::new(&saved.options.path).join(to))
                }
                FileChange::Renamed { from, to } => {
                    !include_from
                        || saved.options.exclusions.iter().any(|path| {
                            crate::path_starts_with(Path::new(path), from.as_path())
                                || crate::path_starts_with(Path::new(path), to.as_path())
                        })
                }
                _ => false,
            };
        match &event.change {
            FileChange::Created(path) | FileChange::Modified(path) => {
                self.insert(path.as_path(), entry)?
            }
            FileChange::Removed(path) => {
                self.remove_subtree(path.as_path(), entry.kind == Kind::Directory)?
            }
            FileChange::Renamed { from, to } => {
                if include_from {
                    self.rename(from.as_path(), to.as_path(), entry, include_to)?;
                } else {
                    self.insert(to.as_path(), entry)?;
                }
                // Do not expose excluded path components to later consumers.
                if include_from && !include_to {
                    event.change = FileChange::Removed(from.clone());
                } else if !include_from {
                    event.change = FileChange::Created(to.clone());
                }
            }
        }
        Ok((true, subtree_needs_scan))
    }
}

fn subtree_may_have_children(path: &Path) -> bool {
    #[cfg(windows)]
    let entries = verify_components(path).and_then(|()| fs::read_dir(path));
    #[cfg(target_os = "linux")]
    let entries = fortress_platform_linux::read_directory(path);
    match entries {
        Ok(entries) => {
            #[cfg(target_os = "linux")]
            let (_handle, entries) = entries;
            let mut entries = entries;
            entries.next().is_some()
        }
        Err(error) => error.kind() != io::ErrorKind::NotFound,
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
        #[cfg(windows)] reconcile: Option<fortress_platform_windows::Reconcile>,
    ) -> io::Result<Self> {
        let stop = Stop::new()?;
        let signal = stop.clone();
        let task = thread::Builder::new()
            .name("fortress-watch".into())
            .spawn(move || {
                watch(
                    &saved,
                    &health,
                    &queue,
                    &signal,
                    &journal,
                    #[cfg(windows)]
                    reconcile,
                );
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
    #[cfg(windows)] reconciliation: Option<fortress_platform_windows::Reconcile>,
) {
    let native = saved.native();
    let mut previous: Option<Snapshot> = None;
    let mut retry = FIRST_RETRY;
    loop {
        if stopped(stop, Duration::ZERO) {
            return;
        }
        let result = verify_components(&native.root)
            .map_err(|error| ReplyError::io("MONITOR_OPEN_FAILED", &error))
            .and_then(|()| {
                #[cfg(windows)]
                let result = NativeAdapter.watch_with_reconciliation(
                    &native,
                    stop.clone(),
                    reconciliation.clone(),
                );
                #[cfg(target_os = "linux")]
                let result = NativeAdapter.watch_interruptible(&native, stop.clone());
                result.map_err(|error| ReplyError::monitor(&error))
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
        let (mut current, recovered) =
            match reconcile(&mut *monitor, saved, health, queue, stop, previous.as_ref()) {
                Ok(candidate) => candidate,
                Err((state, error)) => {
                    if stopped(stop, Duration::ZERO) {
                        return;
                    }
                    if error.code == "MONITOR_COMPARISON_FAILED" {
                        previous = None;
                    }
                    set_fault(health, state, error, saved, journal);
                    queue.gap(saved.id);
                    drop(monitor);
                    if stopped(stop, retry) {
                        return;
                    }
                    retry = (retry * 2).min(MAX_RETRY);
                    continue;
                }
            };
        if stopped(stop, Duration::ZERO) {
            return;
        }
        let after_gap = previous.is_some()
            || health
                .lock()
                .expect("directory health lock")
                .last_error
                .is_some();
        queue.reconciled(saved.id, current.files, after_gap);
        {
            let mut health = health.lock().expect("directory health lock");
            if after_gap {
                health.counters.rescans += 1;
                health.counters.recovered_changes += recovered;
                journal.write("INFO", "MONITOR_RECONCILED", Some(saved.id), None);
            }
            health.indexed_entries = current.len();
            health.started = Some(unix_ms());
            health.state = MonitoringState::Watching;
        }
        retry = FIRST_RETRY;
        let fault = receive(
            &mut *monitor,
            saved,
            health,
            queue,
            stop,
            &mut current,
            false,
        );
        drop(monitor);
        let Some((state, error)) = fault else {
            return;
        };
        previous = Some(current);
        set_fault(health, state, error, saved, journal);
        queue.gap(saved.id);
        if stopped(stop, retry) {
            return;
        }
    }
}

type MonitorFault = (MonitoringState, ReplyError);

fn reconcile(
    monitor: &mut dyn DirectoryMonitor,
    saved: &SavedDirectory,
    health: &Arc<Mutex<Health>>,
    queue: &Queue,
    stop: &Stop,
    previous: Option<&Snapshot>,
) -> Result<(Snapshot, u64), MonitorFault> {
    let failed = |error: io::Error| {
        (
            MonitoringState::RescanRequired,
            ReplyError::io("MONITOR_RESCAN_FAILED", &error),
        )
    };
    let mut current = Snapshot::scan(saved, stop).map_err(failed)?;
    if let Some(fault) = receive(monitor, saved, health, queue, stop, &mut current, true) {
        return Err(fault);
    }
    let recovered = match previous {
        Some(previous) => previous.differences(&current, stop).map_err(|error| {
            (
                MonitoringState::RescanRequired,
                ReplyError::io("MONITOR_COMPARISON_FAILED", &error),
            )
        })?,
        None => 0,
    };
    // Keep the candidate private until notifications buffered during the
    // comparison have also been consumed without a gap.
    if let Some(fault) = receive(monitor, saved, health, queue, stop, &mut current, true) {
        return Err(fault);
    }
    Ok((current, recovered))
}

fn receive(
    monitor: &mut dyn DirectoryMonitor,
    saved: &SavedDirectory,
    health: &Arc<Mutex<Health>>,
    queue: &Queue,
    stop: &Stop,
    snapshot: &mut Snapshot,
    drain: bool,
) -> Option<MonitorFault> {
    let mut remaining = MAX_DRAIN_EVENTS;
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
                let subtree_needs_scan = match snapshot.apply(saved, &mut event) {
                    Ok((false, _)) => continue,
                    Ok((true, needs_scan)) => needs_scan,
                    Err(error) => {
                        health
                            .lock()
                            .expect("directory health lock")
                            .counters
                            .native_gaps += 1;
                        return Some((
                            MonitoringState::RescanRequired,
                            ReplyError::io(
                                if error.kind() == io::ErrorKind::FileTooLarge {
                                    "MONITOR_INDEX_LIMIT"
                                } else {
                                    "MONITOR_RESCAN_FAILED"
                                },
                                &error,
                            ),
                        ));
                    }
                };
                if !drain {
                    queue.known(saved.id, snapshot.files, false);
                }
                if !submit(
                    queue,
                    health,
                    event,
                    recorded_operation,
                    (!drain).then_some(snapshot.len()),
                    saved.options.debounce_ms,
                ) {
                    return Some((
                        MonitoringState::RescanRequired,
                        ReplyError::code("QUEUE_OVERFLOW"),
                    ));
                }
                if subtree_needs_scan {
                    return Some((
                        MonitoringState::RescanRequired,
                        ReplyError::code(MonitorGap::WatchTreeChanged.code()),
                    ));
                }
            }
            Ok(Some(MonitorUpdate::RescanRequired(_, MonitorGap::AuditTelemetryLost))) if drain => {
                // The inventory already covers the audit hint. The independent
                // native notification stream below must still drain without a gap.
            }
            Ok(Some(MonitorUpdate::RescanRequired(_, cause))) => {
                health
                    .lock()
                    .expect("directory health lock")
                    .counters
                    .native_gaps += 1;
                return Some((
                    MonitoringState::RescanRequired,
                    ReplyError::code(cause.code()),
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
    indexed_entries: Option<usize>,
    debounce_ms: u16,
) -> bool {
    {
        let mut health = health.lock().expect("directory health lock");
        if let Some(count) = indexed_entries {
            health.indexed_entries = count;
        }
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
    use fortress_core::{DirectoryId, MonitorGap, RelativePath};

    struct Temp(std::path::PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn directory() -> (Temp, SavedDirectory) {
        let id = DirectoryId::new();
        let root = Temp(std::env::temp_dir().join(format!("fortress-watch-{id}")));
        fs::create_dir(&root.0).unwrap();
        let saved = SavedDirectory {
            id,
            paused: false,
            options: fortress_ipc::DirectoryOptions {
                path: root.0.to_str().unwrap().into(),
                name: "watch fixture".into(),
                recursive: true,
                exclusions: vec!["after/excluded".into()],
                profile: fortress_core::ProtectionProfile::Observe,
                debounce_ms: 25,
            },
        };
        (root, saved)
    }

    struct Script(std::collections::VecDeque<Option<MonitorUpdate>>);

    impl DirectoryMonitor for Script {
        fn next(
            &mut self,
            timeout: Option<Duration>,
        ) -> Result<Option<MonitorUpdate>, fortress_core::Error> {
            assert_eq!(timeout, Some(Duration::ZERO));
            Ok(self.0.pop_front().flatten())
        }
    }

    #[test]
    fn another_gap_while_reconciling_keeps_the_last_established_index() {
        let (root, saved) = directory();
        let stop = Stop::new().unwrap();
        let health = Arc::new(Mutex::new(Health::new(false)));
        let queue = Queue::new(4);
        fs::write(root.0.join("prior"), b"earlier fixture").unwrap();
        let previous = Snapshot::scan(&saved, &stop).unwrap();
        health.lock().unwrap().state = MonitoringState::RescanRequired;
        fs::remove_file(root.0.join("prior")).unwrap();
        fs::write(root.0.join("new"), b"current fixture").unwrap();
        let overflow = MonitorUpdate::RescanRequired(saved.id, MonitorGap::KernelOverflow);
        for updates in [
            [Some(overflow.clone()), None],
            [None, Some(overflow.clone())],
        ] {
            let mut scripted = Script(updates.into());
            let Err((state, error)) = reconcile(
                &mut scripted,
                &saved,
                &health,
                &queue,
                &stop,
                Some(&previous),
            ) else {
                panic!("a second loss must discard the candidate");
            };
            assert_eq!(state, MonitoringState::RescanRequired);
            assert_eq!(error.code, "MONITOR_KERNEL_OVERFLOW");
            assert!(previous.get(Path::new("prior")).unwrap().is_some());
            assert!(previous.get(Path::new("new")).unwrap().is_none());
        }
        assert_eq!(
            health.lock().unwrap().state,
            MonitoringState::RescanRequired
        );
        assert_eq!(health.lock().unwrap().counters.native_gaps, 2);
        let (current, changes) = reconcile(
            &mut Script([None, None].into()),
            &saved,
            &health,
            &queue,
            &stop,
            Some(&previous),
        )
        .unwrap();
        assert_eq!(changes, 2);
        assert!(current.get(Path::new("new")).unwrap().is_some());
    }

    #[test]
    fn a_subtree_move_updates_native_keys_and_drops_excluded_descendants() {
        let (root, saved) = directory();
        fs::create_dir_all(root.0.join("before/excluded")).unwrap();
        fs::write(root.0.join("before/excluded/hidden"), b"x").unwrap();
        fs::write(root.0.join("before/данные"), b"y").unwrap();
        let stop = Stop::new().unwrap();
        let mut index = Snapshot::scan(&saved, &stop).unwrap();
        assert_eq!(index.files, 2);
        fs::rename(root.0.join("before"), root.0.join("after")).unwrap();
        index
            .rename(
                Path::new("before"),
                Path::new("after"),
                Entry::bare(Kind::Directory),
                true,
            )
            .unwrap();
        assert_eq!(index.files, 1);
        assert!(index.get(Path::new("after/данные")).unwrap().is_some());
        assert!(
            index
                .get(Path::new("after/excluded/hidden"))
                .unwrap()
                .is_none()
        );
        let current = Snapshot::scan(&saved, &stop).unwrap();
        assert_eq!(index.differences(&current, &stop).unwrap(), 0);
        index.remove_subtree(Path::new("after"), true).unwrap();
        assert_eq!(index.files, 0);
        assert_eq!(index.len(), 0);
    }

    #[test]
    fn an_unreadable_old_index_cannot_certify_a_candidate_or_prevent_a_fresh_scan() {
        let (root, saved) = directory();
        let stop = Stop::new().unwrap();
        let queue = Queue::new(4);
        let health = Arc::new(Mutex::new(Health::new(false)));
        let previous = Snapshot::scan(&saved, &stop).unwrap();
        previous.invalidate_for_test();
        fs::write(root.0.join("preserve"), b"current fixture").unwrap();
        let Err((state, error)) = reconcile(
            &mut Script([None, None].into()),
            &saved,
            &health,
            &queue,
            &stop,
            Some(&previous),
        ) else {
            panic!("old index failure must delay a successful reconciliation");
        };
        assert_eq!(state, MonitoringState::RescanRequired);
        assert_eq!(error.code, "MONITOR_COMPARISON_FAILED");
        let (fresh, _) = reconcile(
            &mut Script([None, None].into()),
            &saved,
            &health,
            &queue,
            &stop,
            None,
        )
        .unwrap();
        assert_eq!(fresh.files, 1);
    }

    #[test]
    #[ignore = "measures native disk-backed watcher index size on a 100,000-file fixture"]
    fn stage92_large_watcher_workspace() {
        let (root, saved) = directory();
        for count in [1_000, 10_000, 100_000] {
            let beginning = match count {
                1_000 => 0,
                10_000 => 1_000,
                _ => 10_000,
            };
            for i in beginning..count {
                fs::write(root.0.join(format!("g{i:06}.txt")), []).unwrap();
            }
            let stop = Stop::new().unwrap();
            let start = std::time::Instant::now();
            let snapshot = Snapshot::scan(&saved, &stop).unwrap();
            assert_eq!(snapshot.files, count);
            assert_eq!(snapshot.len(), count);
            println!(
                "STAGE92_WATCH_SCAN count={count} elapsed_ms={}",
                start.elapsed().as_millis()
            );
        }
    }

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
            Some(0),
            0
        ));
        assert!(!submit(
            &queue,
            &health,
            make_event(),
            FileOperation::Remove,
            Some(0),
            0
        ));
        let health = health.lock().unwrap();
        assert_eq!(health.state, MonitoringState::RescanRequired);
        assert_eq!(health.counters.removed, 2);
        assert_eq!(health.counters.dropped, 1);
    }
}
