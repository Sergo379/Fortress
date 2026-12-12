use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use fortress_core::{DirectoryId, FileEvent, FileOperation};

use crate::watcher::Health;

pub const CAPACITY: usize = 256;
const MAX_PENDING: usize = 256;

pub struct Work {
    pub event: FileEvent,
    pub health: Arc<Mutex<Health>>,
    pub debounce: Duration,
}

struct Buffer {
    items: VecDeque<Work>,
    high_water: usize,
    closed: bool,
}

pub struct Queue {
    capacity: usize,
    buffer: Mutex<Buffer>,
    ready: Condvar,
    backup: Option<Arc<crate::backup::Signals>>,
    risk: Option<Arc<crate::risk::Signals>>,
}

impl Queue {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            buffer: Mutex::new(Buffer {
                items: VecDeque::new(),
                high_water: 0,
                closed: false,
            }),
            ready: Condvar::new(),
            backup: None,
            risk: None,
        }
    }

    pub fn with_backup(mut self, backup: Option<Arc<crate::backup::Signals>>) -> Self {
        self.backup = backup;
        self
    }

    pub fn with_risk(mut self, risk: Arc<crate::risk::Signals>) -> Self {
        self.risk = Some(risk);
        self
    }

    pub fn raw(&self, directory: DirectoryId) {
        if let Some(risk) = &self.risk {
            risk.raw(directory);
        }
    }

    pub fn known(&self, directory: DirectoryId, files: usize, reconciled: bool) {
        if let Some(risk) = &self.risk {
            risk.known(directory, files, reconciled);
        }
    }

    pub fn reconciled(&self, directory: DirectoryId, files: usize, after_gap: bool) {
        if after_gap && let Some(backup) = &self.backup {
            // Recheck source contents after the monitor has a trustworthy
            // index. An earlier capture may have run while a gap was open.
            backup.gap(directory);
        }
        self.known(directory, files, true);
    }

    pub fn gap(&self, directory: DirectoryId) {
        if let Some(backup) = &self.backup {
            backup.gap(directory);
        }
        if let Some(risk) = &self.risk {
            risk.gap(directory);
        }
    }

    pub fn push(&self, work: Work) -> bool {
        if let Some(backup) = &self.backup {
            backup.event(&work.event);
        }
        if self
            .risk
            .as_ref()
            .is_some_and(|risk| !risk.event(&work.event))
        {
            return false;
        }
        let mut buffer = self.buffer.lock().expect("event queue lock");
        if buffer.closed || buffer.items.len() >= self.capacity {
            return false;
        }
        buffer.items.push_back(work);
        buffer.high_water = buffer.high_water.max(buffer.items.len());
        self.ready.notify_one();
        true
    }

    fn take(&self, until: Option<Instant>) -> Result<Option<Work>, Closed> {
        let mut buffer = self.buffer.lock().expect("event queue lock");
        while buffer.items.is_empty() && !buffer.closed {
            match until {
                Some(until) => {
                    let remaining = until.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Ok(None);
                    }
                    buffer = self
                        .ready
                        .wait_timeout(buffer, remaining)
                        .expect("event queue lock")
                        .0;
                }
                None => buffer = self.ready.wait(buffer).expect("event queue lock"),
            }
        }
        buffer.items.pop_front().map(Some).ok_or(Closed)
    }

    pub fn snapshot(&self) -> (usize, usize, usize) {
        let buffer = self.buffer.lock().expect("event queue lock");
        (self.capacity, buffer.items.len(), buffer.high_water)
    }

    pub fn close(&self) {
        self.buffer.lock().expect("event queue lock").closed = true;
        self.ready.notify_one();
    }
}

struct Closed;

struct Pending {
    item: Work,
    expires: Instant,
}

type Key = (DirectoryId, PathBuf);

fn account(work: Work) {
    work.health
        .lock()
        .expect("directory health lock")
        .counters
        .processed += 1;
}

pub fn process(queue: &Queue) {
    let mut pending = HashMap::<Key, Pending>::new();
    loop {
        let now = Instant::now();
        let expired: Vec<_> = pending
            .iter()
            .filter(|(_, item)| item.expires <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            if let Some(item) = pending.remove(&key) {
                account(item.item);
            }
        }
        let deadline = pending.values().map(|item| item.expires).min();
        match queue.take(deadline) {
            Ok(Some(item)) => process_one(&mut pending, item, queue.risk.as_deref()),
            Ok(None) => {}
            Err(Closed) => break,
        }
    }
    for (_, item) in pending {
        account(item.item);
    }
}

fn process_one(
    pending: &mut HashMap<Key, Pending>,
    item: Work,
    risk: Option<&crate::risk::Signals>,
) {
    let id = item.event.directory_id;
    if item.event.change.operation() != FileOperation::Modify {
        // Structural operations are barriers. Earlier modifications on this
        // directory reach the consumer before a create, remove or rename.
        let keys: Vec<_> = pending.keys().filter(|key| key.0 == id).cloned().collect();
        for key in keys {
            if let Some(previous) = pending.remove(&key) {
                account(previous.item);
            }
        }
        account(item);
        return;
    }
    let key = (id, item.event.change.path().to_owned());
    if let Some(previous) = pending.get_mut(&key) {
        if let Some(risk) = risk {
            risk.coalesced(id);
        }
        item.health
            .lock()
            .expect("directory health lock")
            .counters
            .coalesced += 1;
        previous.item = item;
    } else if item.debounce.is_zero() || pending.len() >= MAX_PENDING {
        account(item);
    } else {
        let expires = Instant::now() + item.debounce;
        pending.insert(key, Pending { item, expires });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fortress_core::{FileChange, RelativePath};

    #[test]
    fn debounce_counts_modifications_and_keeps_structural_barriers() {
        let queue = Queue::new(8);
        let health = Arc::new(Mutex::new(Health::new(false)));
        let directory = DirectoryId::new();
        let path = RelativePath::new("target.txt".into()).unwrap();
        for change in [
            FileChange::Created(path.clone()),
            FileChange::Modified(path.clone()),
            FileChange::Modified(path.clone()),
            FileChange::Removed(path.clone()),
            FileChange::Created(path),
        ] {
            assert!(queue.push(Work {
                event: FileEvent::observed(directory, change),
                health: health.clone(),
                debounce: Duration::from_secs(5),
            }));
        }
        queue.close();
        process(&queue);
        let counters = health.lock().unwrap().counters;
        assert_eq!(counters.coalesced, 1);
        assert_eq!(counters.processed, 4);
        assert_eq!(queue.snapshot(), (8, 0, 5));
    }
}
