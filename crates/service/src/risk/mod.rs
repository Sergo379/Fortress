mod analysis;
pub(crate) mod content;
mod model;
mod policy;
pub(crate) mod repository;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant, UNIX_EPOCH},
};

use fortress_core::{DirectoryId, FileChange, FileEvent, FileOperation, ObjectKind};
use fortress_ipc::{DetectionPolicy, Payload, ReplyError, RiskCommand};
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    Journal, Stop,
    backup::{Backup, database, filesystem::now, recovery},
    settings::SavedDirectory,
};
use analysis::{Analysis, Candidate};
use model::{AssessmentInput, Level, Model, Observation};

const CAPACITY: usize = 512;
const TICK_MS: u64 = 125;
const DATABASE_UPDATE_INTERVAL: u64 = 1_000;

#[derive(Clone, Default, Serialize)]
struct Feed {
    raw: u64,
    normalized: u64,
    coalesced: u64,
    accepted: u64,
    own: u64,
    lost: u64,
    gaps: u64,
    reconciled: u64,
    population: Option<u64>,
    #[cfg(windows)]
    generation: u64,
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecoveryObservation {
    generation: u64,
    gaps: u64,
    lost: u64,
    accepted: u64,
}

#[cfg(windows)]
impl Feed {
    fn recovery_observation(&self) -> RecoveryObservation {
        RecoveryObservation {
            generation: self.generation,
            gaps: self.gaps,
            lost: self.lost,
            accepted: self.accepted,
        }
    }
}

struct Input {
    #[cfg(windows)]
    damage_targets: HashMap<DirectoryId, (i64, Option<String>)>,
    directories: Vec<SavedDirectory>,
    stats: HashMap<DirectoryId, Feed>,
    events: VecDeque<(DirectoryId, InputEvent)>,
    closed: bool,
    refresh: bool,
    changed: bool,
    high_water: usize,
}

struct InputEvent {
    observation: Observation,
    candidate: Option<Candidate>,
    invalidates: Option<u64>,
    missing_path: bool,
    #[cfg(windows)]
    recovery_change: Option<crate::backup::recovery::automatic::Change>,
}

pub struct Signals {
    epoch: Instant,
    hashing: RandomState,
    input: Mutex<Input>,
    wake: Condvar,
}

impl Signals {
    fn new(directories: &[SavedDirectory]) -> Self {
        Self {
            epoch: Instant::now(),
            hashing: RandomState::new(),
            input: Mutex::new(Input {
                #[cfg(windows)]
                damage_targets: HashMap::new(),
                directories: directories.to_vec(),
                stats: directories
                    .iter()
                    .map(|item| (item.id, Feed::default()))
                    .collect(),
                events: VecDeque::with_capacity(CAPACITY),
                closed: false,
                refresh: true,
                changed: true,
                high_water: 0,
            }),
            wake: Condvar::new(),
        }
    }

    fn tick(&self) -> u64 {
        self.epoch.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }

    pub fn configure(&self, directories: &[SavedDirectory]) {
        let mut input = self.input.lock().expect("risk input");
        #[cfg(windows)]
        input
            .damage_targets
            .retain(|id, _| directories.iter().any(|root| root.id == *id));
        input
            .stats
            .retain(|id, _| directories.iter().any(|item| item.id == *id));
        for item in directories {
            input.stats.entry(item.id).or_default();
        }
        #[cfg(windows)]
        for feed in input.stats.values_mut() {
            feed.generation = feed.generation.wrapping_add(1);
        }
        input.directories = directories.to_vec();
        input.refresh = true;
        input.changed = true;
        self.wake.notify_one();
    }

    #[cfg(windows)]
    pub(crate) fn recovery_policy(
        &self,
        directory: DirectoryId,
        revision: i64,
        file: Option<String>,
    ) {
        let mut input = self.input.lock().expect("risk input");
        if input.stats.contains_key(&directory)
            && input
                .damage_targets
                .get(&directory)
                .is_none_or(|target| target.0 < revision)
        {
            input.damage_targets.insert(directory, (revision, file));
        }
    }

    pub(crate) fn refresh(&self) {
        let mut input = self.input.lock().expect("risk input");
        input.refresh = true;
        input.changed = true;
        self.wake.notify_one();
    }

    pub fn close(&self) {
        self.input.lock().expect("risk input").closed = true;
        self.wake.notify_one();
    }

    pub fn raw(&self, id: DirectoryId) {
        if let Some(feed) = self.input.lock().expect("risk input").stats.get_mut(&id) {
            feed.raw += 1;
        }
    }

    pub fn coalesced(&self, id: DirectoryId) {
        if let Some(feed) = self.input.lock().expect("risk input").stats.get_mut(&id) {
            feed.coalesced += 1;
        }
    }

    pub fn known(&self, id: DirectoryId, population: usize, full: bool) {
        let mut input = self.input.lock().expect("risk input");
        let Some(feed) = input.stats.get_mut(&id) else {
            return;
        };
        feed.population = Some(population as u64);
        if full {
            feed.reconciled = feed.gaps;
            input.changed = true;
            self.wake.notify_one();
        }
    }

    pub fn gap(&self, id: DirectoryId) {
        let mut input = self.input.lock().expect("risk input");
        if let Some(feed) = input.stats.get_mut(&id) {
            feed.gaps = feed.gaps.saturating_add(1);
            input.changed = true;
            self.wake.notify_one();
        }
    }

    #[cfg(windows)]
    pub(crate) fn with_recovery_observation<T>(
        &self,
        directory: DirectoryId,
        expected: RecoveryObservation,
        action: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let input = self.input.lock().expect("risk input");
        if input.closed
            || !input.stats.get(&directory).is_some_and(|feed| {
                feed.population.is_some()
                    && feed.gaps == feed.reconciled
                    && feed.recovery_observation() == expected
            })
        {
            return Err(crate::backup::recovery::automatic::denied(
                "AUTO_RECOVERY_OBSERVATION_CHANGED",
            ));
        }
        action()
    }

    pub fn event(&self, event: &FileEvent) -> bool {
        let path = event.change.path();
        let mut input = self.input.lock().expect("risk input");
        let Some(root) = input
            .directories
            .iter()
            .find(|item| item.id == event.directory_id && !item.paused)
        else {
            return true;
        };
        let within_context = |relative: &Path| {
            relative
                .file_name()
                .is_some_and(recovery::is_temporary_name)
                && recovery::is_own_temporary(&Path::new(&root.options.path).join(relative))
        };
        let own = within_context(path);
        #[cfg(windows)]
        let own = own || recovery::automatic::own_publication(event);
        let publishing = if let FileChange::Renamed { from, .. } = &event.change {
            within_context(from.as_path()) && !own
        } else {
            false
        };
        let full = input.events.len() >= CAPACITY;
        let feed = input
            .stats
            .get_mut(&event.directory_id)
            .expect("registered risk directory");
        feed.normalized += 1;
        if own || event.is_link {
            feed.own += u64::from(own);
            return true;
        }
        if full {
            feed.lost = feed.lost.saturating_add(1);
            return false;
        }
        feed.accepted += 1;
        let (moved, extension_changed) = if let FileChange::Renamed { from, to } = &event.change {
            let (from, to) = (from.as_path(), to.as_path());
            (
                from.parent() != to.parent(),
                from.extension() != to.extension(),
            )
        } else {
            (false, false)
        };
        let operation = if publishing && event.previous_file_size.is_none() {
            FileOperation::Create
        } else if publishing {
            FileOperation::Modify
        } else {
            event.change.operation()
        };
        #[cfg(windows)]
        let damage_revision =
            input
                .damage_targets
                .get(&event.directory_id)
                .and_then(|(revision, file)| {
                    (operation == FileOperation::Modify
                        && file
                            .as_deref()
                            .zip(path.to_str())
                            .is_some_and(|(file, path)| file.eq_ignore_ascii_case(path)))
                    .then_some(*revision)
                });
        let sample = event.object == ObjectKind::File
            && matches!(operation, FileOperation::Modify | FileOperation::Rename);
        let tick = self.tick();
        let utc = event
            .observed_at
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        let fingerprint = self.hashing.hash_one(path);
        let size_changed = event
            .file_size
            .zip(event.previous_file_size)
            .map(|(size, before)| size != before);
        let sample = sample
            .then(|| {
                path.to_str()
                    .filter(|path| path.len() <= analysis::PATH_BYTES)
                    .map(|path| {
                        Candidate::new(
                            path,
                            fingerprint,
                            event.version.zip(event.file_size),
                            tick,
                            utc,
                            extension_changed || size_changed == Some(true),
                        )
                    })
            })
            .flatten();
        let missing_path = sample.is_none()
            && event.object == ObjectKind::File
            && matches!(operation, FileOperation::Modify | FileOperation::Rename);
        let invalidates = match &event.change {
            FileChange::Renamed { from, .. } => Some(self.hashing.hash_one(from.as_path())),
            _ => None,
        };
        input.events.push_back((
            event.directory_id,
            InputEvent {
                #[cfg(windows)]
                recovery_change: (event.source
                    == fortress_core::EventSource::WindowsDirectoryChanges
                    && (operation == FileOperation::Remove || damage_revision.is_some())
                    && event.object == ObjectKind::File
                    && event.previous_file_size.is_some()
                    && !publishing)
                    .then(|| {
                        path.to_str().filter(|name| name.len() <= 120).map(|name| {
                            crate::backup::recovery::automatic::Change {
                                path: name.into(),
                                version: event.version,
                                utc,
                                removed: operation == FileOperation::Remove,
                                revision: damage_revision,
                            }
                        })
                    })
                    .flatten(),
                candidate: sample,
                invalidates,
                missing_path,
                observation: Observation {
                    tick,
                    utc,
                    fingerprint,
                    operation,
                    object: event.object,
                    extension_changed: extension_changed && !publishing,
                    moved: moved && !publishing,
                    size_changed,
                    truncated: event.file_size == Some(0)
                        && event.previous_file_size.is_some_and(|size| size != 0),
                    nonempty: event.file_size.is_some_and(|size| size != 0),
                    attributed: event.process_id.is_some(),
                    known_before: event.previous_file_size.is_some(),
                },
            },
        ));
        input.high_water = input.high_water.max(input.events.len());
        self.wake.notify_one();
        true
    }
}

#[derive(Default)]
struct Live {
    entries: HashMap<DirectoryId, Value>,
    database_ok: bool,
    inspections: u64,
    content_bytes: u64,
    content_budget_limited: u64,
    evaluations: u64,
    maximum_queue_ms: u64,
    maximum_evaluation_us: u64,
    maximum_registration_us: u64,
    persistence_errors: u64,
    ring_bytes: usize,
    analysis_restart_gap: bool,
}

pub struct Risk {
    pub signals: Arc<Signals>,
    root: Option<PathBuf>,
    live: Mutex<Live>,
}

struct View {
    saved: SavedDirectory,
    model: Model,
    revision: i64,
    policy: DetectionPolicy,
    latest: Option<u64>,
    gaps: u64,
    reconciled: u64,
    recorded: Option<String>,
    next_write: u64,
    analysis: Analysis,
    next_analysis_warning: u64,
    next_name_warning: u64,
    contextual: bool,
    current: Level,
    incomplete_until: u64,
    reviewed_event: Option<u64>,
    #[cfg(windows)]
    recovery_change: Option<PendingRecoveryChange>,
}

#[cfg(windows)]
struct PendingRecoveryChange {
    observed: u64,
    change: crate::backup::recovery::automatic::Change,
    conflicted: bool,
}

impl View {
    fn new(saved: SavedDirectory, revision: i64, policy: DetectionPolicy) -> Self {
        Self {
            saved,
            model: Model::new(&policy),
            revision,
            policy,
            latest: None,
            gaps: 0,
            reconciled: 0,
            recorded: None,
            next_write: 0,
            analysis: Analysis::default(),
            next_analysis_warning: 0,
            next_name_warning: 0,
            contextual: false,
            current: Level::Normal,
            incomplete_until: 0,
            reviewed_event: None,
            #[cfg(windows)]
            recovery_change: None,
        }
    }

    fn observe(&mut self, input: InputEvent) {
        let event = input.observation;
        self.latest = Some(event.tick);
        #[cfg(windows)]
        {
            if let Some(pending) = &mut self.recovery_change {
                if let Some(change) = input.recovery_change
                    && !change.removed
                    && !pending.change.removed
                    && pending.change.path.eq_ignore_ascii_case(&change.path)
                {
                    pending.observed = event.tick;
                    pending.change = change;
                } else {
                    pending.conflicted = true;
                }
            } else if let Some(change) = input.recovery_change {
                self.recovery_change = Some(PendingRecoveryChange {
                    observed: event.tick,
                    change,
                    conflicted: false,
                });
            }
        }
        self.model.record(&event);
        if self.policy.analysis == fortress_ipc::AnalysisDepth::Full {
            if let Some(previous) = input.invalidates {
                self.analysis.invalidate(previous, None, event.tick);
            }
            self.analysis
                .invalidate(event.fingerprint, input.candidate, event.tick);
            if input.missing_path {
                self.analysis
                    .note("CONTENT_OBSERVED_PATH_UNAVAILABLE", event.tick);
            }
        }
    }
}

impl Risk {
    pub fn new(backup: Option<&Backup>, directories: &[SavedDirectory]) -> Self {
        Self {
            signals: Arc::new(Signals::new(directories)),
            root: backup.map(|backup| backup.vault_path().to_owned()),
            live: Mutex::new(Live::default()),
        }
    }

    fn database(&self) -> io::Result<Connection> {
        database::open(
            self.root.as_deref().ok_or(io::ErrorKind::NotConnected)?,
            false,
        )
    }

    pub fn handle(&self, command: RiskCommand) -> Result<Payload, ReplyError> {
        self.request(command).map(Payload::Risk).map_err(|error| {
            ReplyError::io(
                match error.kind() {
                    io::ErrorKind::NotFound => "RISK_RECORD_NOT_FOUND",
                    io::ErrorKind::NotConnected => "RISK_DATABASE_UNAVAILABLE",
                    io::ErrorKind::InvalidInput => "INVALID_RISK_REQUEST",
                    io::ErrorKind::WouldBlock => "RISK_RECONCILIATION_PENDING",
                    _ => "RISK_OPERATION_FAILED",
                },
                &error,
            )
        })
    }

    fn request(&self, command: RiskCommand) -> io::Result<Value> {
        match command {
            RiskCommand::Status | RiskCommand::Diagnostics => {
                let input = self.signals.input.lock().expect("risk input");
                let live = self.live.lock().expect("risk status");
                let mut entries = live.entries.values().map(|entry| json!({
                    "directory":entry["directory"],"name":entry["name"],"incident":entry["incident"],
                    "level":entry["assessment"]["level"],"score":entry["assessment"]["score"],
                    "coverage":entry["assessment"]["coverage"],"incomplete":entry["assessment"]["incomplete"],
                    "paused":entry["paused"],
                })).collect::<Vec<_>>();
                entries
                    .sort_unstable_by(|a, b| a["directory"].as_str().cmp(&b["directory"].as_str()));
                let level = entries
                    .iter()
                    .filter_map(|entry| entry["level"].as_str())
                    .max_by_key(|value| match *value {
                        "critical" => 3,
                        "high" => 2,
                        "suspicious" => 1,
                        _ => 0,
                    });
                Ok(json!({
                    "level":level,"directories":entries,"open_incidents":live.entries.values()
                        .filter_map(|entry|entry["incident"].as_str()).collect::<std::collections::HashSet<_>>().len(),
                    "database_available":live.database_ok,"prevention_available":false,
                    "queue_capacity":CAPACITY,"queue_depth":input.events.len(),"queue_high_water":input.high_water,
                    "ring_bytes":live.ring_bytes,
                    "inspections":live.inspections,"content_bytes":live.content_bytes,"analysis_limits":live.content_budget_limited,
                    "evaluations":live.evaluations,"maximum_queue_ms":live.maximum_queue_ms,
                    "maximum_evaluation_us":live.maximum_evaluation_us,"maximum_registration_us":live.maximum_registration_us,
                    "analysis_restart_gap":live.analysis_restart_gap,
                    "analysis_queue_memory_bound_bytes":Analysis::memory_bound()*input.directories.len(),
                    "content_analysis":live.entries.iter().map(|(id, entry)| json!({"directory":id,"analysis":entry["analysis"]})).collect::<Vec<_>>(),
                    "persistence_errors":live.persistence_errors,
                    "raw":input.stats.values().map(|feed|feed.raw).sum::<u64>(),
                    "normalized":input.stats.values().map(|feed|feed.normalized).sum::<u64>(),
                    "coalesced":input.stats.values().map(|feed|feed.coalesced).sum::<u64>(),
                    "accepted":input.stats.values().map(|feed|feed.accepted).sum::<u64>(),
                    "risk_queue_lost":input.stats.values().map(|feed|feed.lost).sum::<u64>(),
                    "gap_signals":input.stats.values().map(|feed|feed.gaps).sum::<u64>(),
                    "own_temporary_events":input.stats.values().map(|feed|feed.own).sum::<u64>(),
                }))
            }
            RiskCommand::Directory { id } => {
                let input = self.signals.input.lock().expect("risk input");
                let live = self.live.lock().expect("risk status");
                let mut entry = live
                    .entries
                    .get(&id)
                    .cloned()
                    .ok_or(io::ErrorKind::NotFound)?;
                entry["telemetry"] = json!(input.stats.get(&id));
                Ok(entry)
            }
            RiskCommand::Validate(policy) => {
                Ok(json!({"valid":policy.valid(),"prevention_available":false}))
            }
            command => {
                let conn = self.database()?;
                match command {
                    RiskCommand::Incidents { active, page } => {
                        repository::list(&conn, active, &page)
                    }
                    RiskCommand::SearchIncidents(filter) => repository::filtered(&conn, &filter),
                    RiskCommand::Incident { id } => repository::info(&conn, id),
                    RiskCommand::History { id, page } => repository::actions(&conn, id, &page),
                    RiskCommand::Versions { id, page } => repository::versions(&conn, id, &page),
                    RiskCommand::Resolve { id, outcome } => {
                        repository::resolve(&conn, id, outcome, now())?;
                        self.signals.refresh();
                        Ok(json!({"id":id,"state":"resolved"}))
                    }
                    RiskCommand::RefuseRecovery { id } => {
                        repository::refuse_recovery(&conn, id, now())?;
                        Ok(json!({"id":id,"recovery_decision":"refused"}))
                    }
                    RiskCommand::Policies(page) => repository::policies(&conn, &page),
                    RiskCommand::Policy { directory } => {
                        let (revision, policy) = repository::effective(&conn, directory)?;
                        Ok(
                            json!({"version":revision,"policy":policy,"directory":directory,"prevention_available":false}),
                        )
                    }
                    RiskCommand::Update { directory, policy } => {
                        if let Some(id) = directory
                            && !self
                                .signals
                                .input
                                .lock()
                                .expect("risk input")
                                .stats
                                .contains_key(&id)
                        {
                            return Err(io::ErrorKind::NotFound.into());
                        }
                        let revision = repository::update(&conn, directory, &policy, now())?;
                        self.signals.refresh();
                        Ok(json!({"version":revision,"policy":policy,"directory":directory}))
                    }
                    _ => Err(io::ErrorKind::InvalidInput.into()),
                }
            }
        }
    }

    pub fn run(&self, backup: Option<&Backup>, stop: &Stop, journal: &Journal) -> io::Result<()> {
        let database = self.database().ok();
        self.live.lock().expect("risk status").database_ok = database.is_some();
        let conn = database.as_ref();
        let restart_gap = match conn.map(repository::begin_analysis_session) {
            Some(Ok(previous)) => previous,
            Some(Err(error)) => {
                journal.write(
                    "WARN",
                    "RISK_ANALYSIS_SESSION_UNAVAILABLE",
                    None,
                    error.raw_os_error(),
                );
                true
            }
            None => true,
        };
        self.live.lock().expect("risk status").analysis_restart_gap = restart_gap;
        if restart_gap {
            journal.write("WARN", "RISK_ANALYSIS_RESTART_GAP", None, None);
        }
        let mut roots = HashMap::<DirectoryId, View>::new();
        let mut startup_gap = restart_gap;
        let mut pending = VecDeque::with_capacity(CAPACITY);
        let mut next_tick = 0_u64;
        let mut next_rotation = 0;
        loop {
            let (directories, stats, refresh) = {
                let mut input = self.signals.input.lock().expect("risk input");
                while input.events.is_empty() && !input.changed && !input.closed {
                    let tick = self.signals.tick();
                    let active = roots.values().any(|root| {
                        root.analysis.active()
                            || root.latest.is_some_and(|last| {
                                tick.saturating_sub(last)
                                    < u64::from(root.policy.windows_seconds[2]) * 1000 + 2_500
                            })
                    });
                    if active {
                        let delta = next_tick.saturating_sub(tick);
                        if delta == 0 {
                            break;
                        }
                        input = self
                            .signals
                            .wake
                            .wait_timeout(input, Duration::from_millis(delta))
                            .expect("risk input")
                            .0;
                    } else {
                        input = self.signals.wake.wait(input).expect("risk input");
                    }
                }
                if input.closed {
                    let unfinished = !input.events.is_empty()
                        || roots.values().any(|root| root.analysis.has_pending());
                    drop(input);
                    if unfinished {
                        journal.write("WARN", "RISK_ANALYSIS_SHUTDOWN_PENDING", None, None);
                    } else if let Some(conn) = conn
                        && let Err(error) = repository::finish_analysis_session(conn)
                    {
                        journal.write(
                            "WARN",
                            "RISK_ANALYSIS_SESSION_UNAVAILABLE",
                            None,
                            error.raw_os_error(),
                        );
                    }
                    return Ok(());
                }
                std::mem::swap(&mut pending, &mut input.events);
                let refresh = input.refresh.then(|| input.directories.clone());
                input.refresh = false;
                let changed = std::mem::take(&mut input.changed);
                (refresh, input.stats.clone(), changed)
            };
            if let Some(configured) = directories {
                roots.retain(|id, _| configured.iter().any(|item| item.id == *id));
                for saved in configured {
                    let (revision, policy) = conn
                        .and_then(|db| repository::effective(db, Some(saved.id)).ok())
                        .unwrap_or_else(|| (1, DetectionPolicy::default()));
                    let root = roots.entry(saved.id).or_insert_with(|| {
                        let mut view = View::new(saved.clone(), revision, policy.clone());
                        if startup_gap {
                            view.analysis
                                .note("RISK_ANALYSIS_RESTART_GAP", self.signals.tick());
                        }
                        view
                    });
                    if root.policy.windows_seconds != policy.windows_seconds
                        || root.saved.paused != saved.paused
                    {
                        root.model = Model::new(&policy);
                        root.latest = None;
                        root.analysis.invalidate_all(self.signals.tick());
                    } else if root.revision != revision || root.saved.options != saved.options {
                        root.analysis.invalidate_all(self.signals.tick());
                    }
                    root.revision = revision;
                    root.policy = policy;
                    let recorded = conn
                        .and_then(|db| repository::active(db, saved.id).ok())
                        .flatten();
                    if root.recorded.is_some() && recorded.is_none() {
                        root.reviewed_event = root.latest;
                    }
                    root.recorded = recorded;
                    root.saved = saved;
                }
                startup_gap = false;
            }
            let tick = self.signals.tick();
            let mut queue_max = 0;
            for (id, event) in pending.drain(..) {
                queue_max = queue_max.max(tick.saturating_sub(event.observation.tick));
                if let Some(root) = roots.get_mut(&id)
                    && !root.saved.paused
                {
                    root.observe(event);
                }
            }
            if queue_max != 0 {
                let mut live = self.live.lock().expect("risk status");
                live.maximum_queue_ms = live.maximum_queue_ms.max(queue_max);
            }
            if tick < next_tick && !refresh {
                continue;
            }
            next_tick = tick.saturating_add(TICK_MS);
            let utc = now();
            let active = roots
                .values()
                .filter(|root| {
                    !root.saved.paused
                        && root.contextual
                        && root
                            .latest
                            .is_some_and(|last| tick.saturating_sub(last) <= 10_000)
                })
                .count();
            let mut latest = HashMap::with_capacity(roots.len());
            let mut content_due = None;
            for (id, root) in &mut roots {
                let Some(stats) = stats.get(id) else {
                    continue;
                };
                let recent = stats.gaps != root.gaps;
                let reconciled = stats.reconciled != root.reconciled;
                let gap = stats.gaps != stats.reconciled;
                if recent {
                    root.analysis.invalidate_all(tick);
                    root.incomplete_until =
                        tick.saturating_add(u64::from(root.policy.windows_seconds[2]) * 1000);
                }
                let incomplete = gap || recent || tick < root.incomplete_until;
                root.analysis.advance(tick);
                let peak_content = root.analysis.signal();
                let reports = root.analysis.reports();
                let start = Instant::now();
                let mut score = root.model.assess(AssessmentInput {
                    directory: *id,
                    now: tick,
                    utc,
                    population: stats.population,
                    incomplete,
                    other_roots: active.saturating_sub(usize::from(root.contextual)),
                    content: peak_content,
                    policy: &root.policy,
                    version: root.revision,
                    incident: root.recorded.is_some(),
                });
                let evaluation = start.elapsed().as_micros() as u64;
                root.contextual = score.contextual;
                if root.analysis.request(score.next_analysis, tick) && !root.saved.paused {
                    let due = (root.analysis.next_pass, *id, score.onset_utc);
                    if content_due.is_none_or(|current: (u64, DirectoryId, i64)| due.0 < current.0)
                    {
                        content_due = Some(due);
                    }
                }
                let analysis = root.analysis.status(tick);
                let decision = policy::decide(
                    &mut score,
                    gap || recent,
                    Some(&analysis),
                    root.saved.options.profile,
                    &root.policy,
                );
                #[cfg(windows)]
                if let Some(pending) = &root.recovery_change
                    && tick.saturating_sub(pending.observed) >= 1_500
                    && (pending.change.removed
                        || !decision.content_analysis_pending
                        || tick.saturating_sub(pending.observed) >= 5_000)
                    && let Some(pending) = root.recovery_change.take()
                    && let Some((backup, conn)) = backup.zip(conn)
                {
                    let complete = !root.saved.paused
                        && !score.incomplete
                        && !decision.content_analysis_pending
                        && !pending.conflicted
                        && stats.population.is_some()
                        && score.windows[1].removes == u64::from(pending.change.removed);
                    match backup.submit_automatic(
                        conn,
                        *id,
                        pending.change,
                        self.signals.clone(),
                        stats.recovery_observation(),
                        complete,
                    ) {
                        Ok(Some(code)) => journal.write(
                            if code == "AUTO_RECOVERY_PENDING" {
                                "INFO"
                            } else {
                                "WARN"
                            },
                            code,
                            Some(*id),
                            None,
                        ),
                        Ok(None) => (),
                        Err(error) => journal.write(
                            "WARN",
                            "AUTO_RECOVERY_SCHEDULING_FAILED",
                            Some(*id),
                            error.raw_os_error(),
                        ),
                    }
                }
                if score.names_only
                    && !score.incomplete
                    && !root.saved.paused
                    && score.score >= root.policy.decision_thresholds.incident
                    && tick >= root.next_name_warning
                {
                    journal.write("WARN", "RISK_REVIEW_NAME_CHANGES", Some(*id), None);
                    root.next_name_warning = tick.saturating_add(score.windows[1].interval_ms);
                }
                if analysis.incomplete && tick >= root.next_analysis_warning && !root.saved.paused {
                    if let Some(reason) = analysis.last_reason
                        && reason != "RISK_ANALYSIS_RESTART_GAP"
                    {
                        journal.write("WARN", reason, Some(*id), None);
                    }
                    root.next_analysis_warning = tick.saturating_add(analysis::LIFETIME);
                }
                let upgrade = score.level > root.current;
                root.current = score.level;
                let mut write_us = 0;
                let mut failed = false;
                if !root.saved.paused
                    && (recent
                        || root.reviewed_event.is_none()
                        || root.latest > root.reviewed_event)
                    && (decision.register_incident
                        || (root.recorded.is_some()
                            && (reconciled
                                || score.incomplete
                                || decision.content_analysis_pending)))
                    && (upgrade || recent || reconciled || tick >= root.next_write)
                    && let Some(conn) = conn
                {
                    let start = Instant::now();
                    match repository::register(
                        conn,
                        repository::Registration {
                            score: &score,
                            policy: &root.policy,
                            decision: &decision,
                            gap: gap || recent,
                            reconciled,
                            content: &reports,
                        },
                    ) {
                        Ok(record) => {
                            if record.changed && decision.notify {
                                journal.write("WARN", "RISK_INCIDENT_UPDATED", Some(*id), None);
                            }
                            if record.changed && decision.protect_previous && !record.leased {
                                journal.write(
                                    "WARN",
                                    "RISK_PREVIOUS_BACKUP_UNAVAILABLE",
                                    Some(*id),
                                    None,
                                );
                            }
                            root.recorded = Some(record.id);
                        }
                        Err(error) => {
                            failed = true;
                            journal.write(
                                "WARN",
                                "RISK_PERSISTENCE_FAILED",
                                Some(*id),
                                error.raw_os_error(),
                            );
                        }
                    }
                    root.next_write = tick.saturating_add(DATABASE_UPDATE_INTERVAL);
                    write_us = start.elapsed().as_micros() as u64;
                }
                if !failed {
                    root.gaps = stats.gaps;
                    root.reconciled = stats.reconciled;
                }
                let window_age = root.latest.map(|last| tick.saturating_sub(last));
                latest.insert(
                    *id,
                    json!({"directory":id,"name":root.saved.options.name,"assessment":score,
                    "incident":root.recorded,"telemetry":stats,"last_event_age_ms":window_age,
                    "decision":decision,"content":reports,"analysis":analysis,"paused":root.saved.paused,
                    "content_candidates_discarded":root.analysis.counters.overflow}),
                );
                let mut live = self.live.lock().expect("risk status");
                live.evaluations += 1;
                live.maximum_evaluation_us = live.maximum_evaluation_us.max(evaluation);
                live.maximum_registration_us = live.maximum_registration_us.max(write_us);
                live.persistence_errors += u64::from(failed);
            }
            {
                let mut live = self.live.lock().expect("risk status");
                live.ring_bytes = roots
                    .values()
                    .map(|root| Model::memory_bytes(root.policy.model))
                    .sum();
                live.entries = latest;
            }
            if let Some((_, id, onset)) = content_due
                && let Some(view) = roots.get_mut(&id)
            {
                self.sample(view, backup.zip(conn), onset, tick, stop);
            }
            if tick >= next_rotation {
                if let Some(conn) = conn {
                    let days = repository::effective(conn, None)
                        .map_or(90, |(_, policy)| policy.history_days);
                    if let Err(error) = repository::rotate(conn, utc, days) {
                        journal.write("WARN", "RISK_ROTATION_FAILED", None, error.raw_os_error());
                    }
                }
                next_rotation = tick.saturating_add(3_600_000);
            }
        }
    }

    fn sample(
        &self,
        root: &mut View,
        backup: Option<(&Backup, &Connection)>,
        onset: i64,
        tick: u64,
        stop: &Stop,
    ) {
        root.analysis.next_pass = tick.saturating_add(analysis::INTERVAL);
        let deadline =
            Instant::now() + Duration::from_millis(u64::from(root.policy.content_budget_ms));
        let mut total = 0;
        let mut limited = 0;
        let mut inspected = 0;
        let mut reference_bytes = 0;
        root.analysis.advance(self.signals.tick());
        for _ in 0..root.policy.content_files {
            if Instant::now() >= deadline || stop.wait(Some(Duration::ZERO)).unwrap_or(true) {
                limited += 1;
                break;
            }
            let Some(candidate) = root.analysis.take(self.signals.tick(), onset) else {
                break;
            };
            let (report, reference) = inspect_candidate(root, &candidate, backup, deadline, stop);
            reference_bytes += reference;
            total += report.bytes;
            limited += u64::from(report.code == content::BUDGET_LIMIT);
            root.analysis.finish(candidate, report, self.signals.tick());
            inspected += 1;
        }
        let mut live = self.live.lock().expect("risk status");
        live.inspections += inspected;
        live.content_bytes += (total + reference_bytes) as u64;
        live.content_budget_limited += limited;
    }
}

fn inspect_candidate(
    root: &View,
    candidate: &Candidate,
    backup: Option<(&Backup, &Connection)>,
    deadline: Instant,
    stop: &Stop,
) -> (content::Report, usize) {
    let relative = Path::new(candidate.path.as_ref());
    if candidate.version.is_none() {
        return (Analysis::missing_version(candidate), 0);
    }
    let gate = crate::backup::filesystem::Gate::new(stop.clone(), 0).until(deadline);
    let previous = match backup
        .map(|(backup, db)| {
            backup.risk_reference(
                db,
                root.saved.id,
                &candidate.path,
                candidate.onset,
                root.policy.content_bytes,
                &gate,
            )
        })
        .transpose()
    {
        Ok(value) => value.flatten(),
        Err(error) => {
            let code = match error.kind() {
                io::ErrorKind::Interrupted | io::ErrorKind::TimedOut => content::BUDGET_LIMIT,
                io::ErrorKind::WouldBlock => "CONTENT_REFERENCE_BUSY",
                _ => "CONTENT_REFERENCE_UNAVAILABLE",
            };
            return (content::Report::missing(code, relative), 0);
        }
    };
    let bytes = previous.as_ref().map_or(0, |sample| sample.bytes.len());
    let report = content::inspect(content::Sample {
        root: Path::new(&root.saved.options.path),
        relative,
        limit: root.policy.content_bytes.into(),
        until: deadline,
        stop,
        previous: previous.as_ref(),
        expected: candidate.version,
    });
    (report, bytes)
}
