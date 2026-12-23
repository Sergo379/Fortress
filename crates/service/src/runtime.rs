use std::io;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use fortress_core::{DirectoryId, MonitoringState, PlatformAdapter, ServiceState};
use fortress_ipc::{
    AdminCommand, Command, Counters, Diagnostics, DirectoryStatus, DirectorySummary, Listener,
    PRODUCT_VERSION, Payload, ProtectionCapabilities, ReplyError, ServiceStatus,
};

use crate::admin::Admin;
use crate::backup::remote::Remote;
use crate::backup::{self, Backup};
use crate::kernel_audit::KernelAudit;
use crate::queue::{self, Queue};
use crate::risk::Risk;
use crate::settings::{MAX_DIRECTORIES, SavedDirectory, Settings, Store, normalize};
use crate::watcher::{Health, Worker};
use crate::{Journal, NativeAdapter, Options, Stop};

pub fn run(options: Options, stop: Stop, report: &mut dyn FnMut(ServiceState)) -> io::Result<()> {
    let started = Instant::now();
    let store = Store::open(&options.state, &options.endpoint)?;
    let state_root = store.root().to_path_buf();
    #[cfg(windows)]
    crate::inventory::configure_workspace(&state_root)?;
    let journal = Journal::open(store.root())?;
    journal.write("INFO", "SERVICE_STARTING", None, None);
    let settings = store.load().map_err(|error| {
        journal.write("ERROR", &error.code, None, error.os_error);
        io::Error::other(error)
    })?;
    let admin = match Admin::open(store.root()) {
        Ok(admin) => Some(admin),
        Err(error) => {
            journal.write(
                "ERROR",
                "ADMIN_STORAGE_UNAVAILABLE",
                None,
                error.raw_os_error(),
            );
            None
        }
    };
    let admin_available = admin.is_some();
    let integrity = match crate::integrity::check(store.root()) {
        Ok(true) => "verified",
        Ok(false) => "unprovisioned",
        Err(error) => {
            journal.write(
                "ERROR",
                "SERVICE_INTEGRITY_CHECK_FAILED",
                None,
                error.raw_os_error(),
            );
            eprintln!("SERVICE_INTEGRITY_CHECK_FAILED: {error}");
            "failed"
        }
    };
    let management_available = admin_available && integrity != "failed";
    let admin = Mutex::new(admin);
    backup::validate_location(&options.storage, &settings.directories)?;
    let backup = match Backup::open(&options.storage, &settings.directories, &stop) {
        Ok(backup) => Some(Arc::new(backup)),
        Err(error) => {
            journal.write("ERROR", "BACKUP_OPEN_FAILED", None, error.raw_os_error());
            eprintln!("BACKUP_OPEN_FAILED: {error}");
            None
        }
    };
    let risk = Arc::new(Risk::new(backup.as_deref(), &settings.directories));
    let remote = match Remote::open(store.root()) {
        Ok(value) => Some(value),
        Err(error) => {
            journal.write(
                "WARN",
                "REMOTE_STATE_UNAVAILABLE",
                None,
                error.raw_os_error(),
            );
            None
        }
    };
    let kernel = Arc::new(KernelAudit::new(options.kernel_audit, &settings)?);
    let listeners = Listener::bind(&options.endpoint, options.owner_control, stop.clone())
        .inspect_err(|error| {
            journal.write("ERROR", "IPC_BIND_FAILED", None, error.raw_os_error());
        })?;
    let queue = Arc::new(
        Queue::new(queue::CAPACITY)
            .with_backup(backup.as_ref().map(|backup| backup.signals.clone()))
            .with_risk(risk.signals.clone()),
    );
    let manager = Mutex::new(Manager {
        started,
        phase: ServiceState::Starting,
        last_error: if !admin_available {
            Some(ReplyError::code("ADMIN_STORAGE_UNAVAILABLE"))
        } else if !management_available {
            Some(ReplyError::code("SERVICE_INTEGRITY_CHECK_FAILED"))
        } else {
            None
        },
        admin_available: management_available,
        integrity,
        settings,
        store,
        queue: queue.clone(),
        entries: Vec::new(),
        journal: journal.clone(),
        backup: backup.clone(),
        risk: risk.clone(),
        kernel: kernel.clone(),
        storage: options.storage,
    });
    thread::scope(|scope| {
        let remote_worker = remote
            .as_ref()
            .zip(backup.as_deref())
            .map(|(remote, backup)| {
                let stop = &stop;
                let journal = &journal;
                scope.spawn(move || {
                    let _wake = WakeOnPanic(stop);
                    if let Err(error) = remote.run(backup, stop, journal) {
                        journal.write("WARN", "REMOTE_WORKER_FAILED", None, error.raw_os_error());
                    }
                })
            });
        let risk_worker = scope.spawn(|| {
            let _wake_on_panic = WakeOnPanic(&stop);
            if let Err(error) = risk.run(backup.as_deref(), &stop, &journal) {
                journal.write("WARN", "RISK_WORKER_FAILED", None, error.raw_os_error());
                return false;
            }
            true
        });
        let backup_worker = backup.as_ref().map(|backup| {
            scope.spawn(|| {
                let _wake_on_panic = WakeOnPanic(&stop);
                if let Err(error) = backup.run(&stop, &journal) {
                    journal.write("ERROR", "BACKUP_WORKER_FAILED", None, error.raw_os_error());
                }
                backup.signals.close();
            })
        });
        let recovery_worker = backup.as_ref().map(|backup| {
            scope.spawn(|| {
                let _wake_on_panic = WakeOnPanic(&stop);
                if let Err(error) = backup.run_recovery(&state_root, &stop, &journal) {
                    journal.write(
                        "ERROR",
                        "RECOVERY_WORKER_FAILED",
                        None,
                        error.raw_os_error(),
                    );
                    return false;
                }
                true
            })
        });
        let consumer = scope.spawn(|| {
            let _wake_on_panic = WakeOnPanic(&stop);
            queue::process(&queue);
        });
        let audit_worker = kernel.requested().then(|| {
            scope.spawn(|| {
                let _wake_on_panic = WakeOnPanic(&stop);
                kernel.run(&journal);
            })
        });
        {
            let mut manager = manager.lock().expect("service state lock");
            for saved in manager.settings.directories.clone() {
                let entry = manager.attach(saved);
                manager.entries.push(entry);
            }
            manager.phase = ServiceState::Running;
        }
        let mut servers = Vec::new();
        for listener in listeners {
            let state = &manager;
            let stop = &stop;
            let stage = &backup;
            let root = &state_root;
            let risk = &risk;
            let remote = &remote;
            let admin = &admin;
            let journal = &journal;
            servers.push(scope.spawn(move || {
                let _wake_on_panic = WakeOnPanic(stop);
                let result = listener.run(|command, session, peer| {
                    if !management_available && command.requires_admin() {
                        journal.write("WARN", "MANAGEMENT_UNAVAILABLE", None, None);
                        return Err(ReplyError::code("MANAGEMENT_UNAVAILABLE"));
                    }
                    if command.requires_admin() || matches!(command, Command::Admin(_)) {
                        let mut auth = admin.lock().expect("administrative state");
                        let auth = auth
                            .as_mut()
                            .ok_or_else(|| ReplyError::code("ADMIN_STORAGE_UNAVAILABLE"))?;
                        if command.requires_admin() {
                            auth.check_session(
                                peer.identity,
                                session.as_ref(),
                                std::time::Instant::now(),
                                command.refreshes_admin_session(),
                            )
                            .inspect_err(|error| {
                                journal.write("WARN", &error.code, None, None);
                            })?;
                        }
                        if let Command::Admin(command) = command {
                            if let AdminCommand::Maintenance { directory, .. }
                            | AdminCommand::MaintenanceScoped { directory, .. }
                            | AdminCommand::Trust { directory, .. } = &command
                            {
                                state
                                    .lock()
                                    .expect("service state lock")
                                    .index(*directory)?;
                            }
                            return auth.handle(command, peer, session.as_ref(), journal);
                        }
                    }
                    match command {
                        Command::Recovery(command) => {
                            let authority = backup::recovery::Authority::from(peer.service_account);
                            #[cfg(windows)]
                            let authority = if options.system && !peer.service_account {
                                peer.recovery_token
                                    .map_or(authority, backup::recovery::Authority::Operator)
                            } else {
                                authority
                            };
                            #[cfg(windows)]
                            let capture = match &command {
                                fortress_ipc::RecoveryCommand::SetPolicy {
                                    directory,
                                    expected_revision,
                                    mode,
                                } => {
                                    let file = match mode {
                                        fortress_ipc::RecoveryMode::RecoverDamagedCopy {
                                            file,
                                            ..
                                        } => Some(file.clone()),
                                        _ => None,
                                    };
                                    expected_revision
                                        .checked_add(1)
                                        .map(|revision| (*directory, revision, file))
                                }
                                _ => None,
                            };
                            let scope = match &command {
                                fortress_ipc::RecoveryCommand::SetPolicy { directory, .. } => {
                                    Some(*directory)
                                }
                                _ => None,
                            };
                            let result = stage
                                .as_ref()
                                .ok_or_else(|| ReplyError::code("BACKUP_UNAVAILABLE"))?
                                .recovery_command(command, authority, root);
                            #[cfg(windows)]
                            if result.is_ok()
                                && let Some((directory, revision, file)) = capture
                            {
                                risk.signals.recovery_policy(directory, revision, file);
                            }
                            if let Some(id) = scope {
                                journal.write(
                                    if result.is_ok() { "INFO" } else { "WARN" },
                                    if result.is_ok() {
                                        "AUTO_RECOVERY_POLICY_UPDATED"
                                    } else {
                                        "AUTO_RECOVERY_POLICY_REJECTED"
                                    },
                                    Some(id),
                                    None,
                                );
                            }
                            result
                        }
                        Command::Risk(command) => risk.handle(command),
                        Command::Remote(command) => remote
                            .as_ref()
                            .ok_or_else(|| ReplyError::code("REMOTE_STATE_UNAVAILABLE"))?
                            .handle(command, stage.as_deref(), journal),
                        Command::Configuration(command) => stage
                            .as_ref()
                            .ok_or_else(|| ReplyError::code("BACKUP_UNAVAILABLE"))?
                            .configuration(
                                command,
                                peer.identity
                                    .ok_or_else(|| ReplyError::code("ADMIN_PEER_UNVERIFIED"))?,
                                risk,
                                journal,
                            ),
                        Command::Journal(filter) => journal
                            .read(&filter)
                            .map(Payload::Journal)
                            .map_err(|error| ReplyError::io("JOURNAL_READ_FAILED", &error)),
                        other => state.lock().expect("service state lock").handle(other),
                    }
                });
                if let Err(error) = &result {
                    let mut manager = state.lock().expect("service state lock");
                    manager.phase = ServiceState::Failed;
                    manager.last_error = Some(ReplyError::io("IPC_LISTENER_FAILED", error));
                    manager.journal.write(
                        "ERROR",
                        "IPC_LISTENER_FAILED",
                        None,
                        error.raw_os_error(),
                    );
                    stop.signal();
                }
                result
            }));
        }
        report(ServiceState::Running);
        journal.write("INFO", "SERVICE_RUNNING", None, None);
        let wait = stop.wait(None);
        report(ServiceState::Stopping);
        journal.write("INFO", "SERVICE_STOPPING", None, None);
        stop.signal();
        if let Some(remote) = &remote {
            remote.close();
        }
        kernel.stop();
        if let Some(backup) = &backup {
            backup.signals.close();
            backup.recovery.notify();
        }
        let workers_ok = {
            let mut manager = manager.lock().expect("service state lock");
            if manager.phase != ServiceState::Failed {
                manager.phase = ServiceState::Stopping;
            }
            manager.stop_workers()
        };
        queue.close();
        risk.signals.close();
        let mut stopped_cleanly = consumer.join().is_ok() && workers_ok;
        if let Some(worker) = audit_worker {
            stopped_cleanly &= worker.join().is_ok();
        }
        stopped_cleanly &= risk_worker.join().unwrap_or(false);
        if let Some(worker) = backup_worker {
            stopped_cleanly &= worker.join().is_ok();
        }
        if let Some(worker) = recovery_worker {
            stopped_cleanly &= worker.join().unwrap_or(false);
        }
        if let Some(worker) = remote_worker {
            stopped_cleanly &= worker.join().is_ok();
        }
        for server in servers {
            stopped_cleanly &= server.join().is_ok_and(|result| result.is_ok());
        }
        let final_state = if stopped_cleanly && wait.is_ok() {
            ServiceState::Stopped
        } else {
            ServiceState::Failed
        };
        manager.lock().expect("service state lock").phase = final_state;
        report(final_state);
        if final_state == ServiceState::Failed {
            journal.write("ERROR", "SERVICE_FAILED", None, None);
            return Err(io::Error::other("a Fortress worker failed"));
        }
        journal.write("INFO", "SERVICE_STOPPED", None, None);
        Ok(())
    })
}

struct WakeOnPanic<'a>(&'a Stop);

impl Drop for WakeOnPanic<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.signal();
        }
    }
}

struct Entry {
    saved: SavedDirectory,
    health: Arc<Mutex<Health>>,
    worker: Option<Worker>,
}

impl Entry {
    fn details(&self) -> DirectoryStatus {
        let health = self.health.lock().expect("directory health lock");
        DirectoryStatus {
            summary: DirectorySummary {
                id: self.saved.id,
                name: self.saved.options.name.clone(),
                state: health.state,
            },
            options: self.saved.options.clone(),
            started_unix_ms: health.started,
            last_error: health.last_error.clone(),
            counters: health.counters,
            indexed_entries: health.indexed_entries,
        }
    }

    fn start(
        &mut self,
        queue: &Arc<Queue>,
        journal: &Journal,
        #[cfg(windows)] kernel: &KernelAudit,
    ) {
        match Worker::spawn(
            self.saved.clone(),
            self.health.clone(),
            queue.clone(),
            journal.clone(),
            #[cfg(windows)]
            kernel.reconciliation(self.saved.id),
        ) {
            Ok(worker) => self.worker = Some(worker),
            Err(error) => {
                let mut health = self.health.lock().expect("directory health lock");
                health.state = MonitoringState::Unavailable;
                health.last_error = Some(ReplyError::io("WORKER_START_FAILED", &error));
                journal.write(
                    "ERROR",
                    "WORKER_START_FAILED",
                    Some(self.saved.id),
                    error.raw_os_error(),
                );
            }
        }
    }

    fn stop(&mut self) -> bool {
        if let Some(worker) = self.worker.take() {
            worker.signal();
            return worker.join();
        }
        true
    }
}

struct Manager {
    started: Instant,
    phase: ServiceState,
    last_error: Option<ReplyError>,
    admin_available: bool,
    integrity: &'static str,
    settings: Settings,
    store: Store,
    queue: Arc<Queue>,
    entries: Vec<Entry>,
    journal: Journal,
    backup: Option<Arc<Backup>>,
    risk: Arc<Risk>,
    kernel: Arc<KernelAudit>,
    storage: std::path::PathBuf,
}

impl Manager {
    fn status(&self) -> ServiceStatus {
        let mut degraded = !self.admin_available
            || self.backup.is_none()
            || matches!(
                self.kernel.status().state.as_str(),
                "invalid_scope" | "unavailable"
            );
        let mut active_count = 0;
        for entry in &self.entries {
            match entry.health.lock().expect("directory health lock").state {
                MonitoringState::Watching => active_count += 1,
                MonitoringState::RescanRequired | MonitoringState::Unavailable => degraded = true,
                _ => {}
            }
        }
        ServiceStatus {
            state: if self.phase == ServiceState::Running && degraded {
                ServiceState::Degraded
            } else {
                self.phase
            },
            capabilities: NativeAdapter.capabilities(),
            directory_count: self.entries.len(),
            active_count,
            last_error: self.last_error.clone(),
        }
    }

    fn attach(&self, saved: SavedDirectory) -> Entry {
        let mut entry = Entry {
            health: Arc::new(Mutex::new(Health::new(saved.paused))),
            saved,
            worker: None,
        };
        if !entry.saved.paused {
            entry.start(
                &self.queue,
                &self.journal,
                #[cfg(windows)]
                &self.kernel,
            );
        }
        entry
    }

    fn stop_workers(&mut self) -> bool {
        for entry in &self.entries {
            if let Some(worker) = &entry.worker {
                worker.signal();
            }
        }
        let mut healthy = true;
        for entry in &mut self.entries {
            healthy &= entry.stop();
            entry.health.lock().expect("directory health lock").state = MonitoringState::Inactive;
        }
        healthy
    }

    fn diagnostics(&self) -> Diagnostics {
        let counters = self
            .entries
            .iter()
            .fold(Counters::default(), |mut total, entry| {
                let counters = entry.health.lock().expect("directory health lock").counters;
                total.created += counters.created;
                total.modified += counters.modified;
                total.removed += counters.removed;
                total.renamed += counters.renamed;
                total.processed += counters.processed;
                total.coalesced += counters.coalesced;
                total.dropped += counters.dropped;
                total.native_gaps += counters.native_gaps;
                total.rescans += counters.rescans;
                total.recovered_changes += counters.recovered_changes;
                total
            });
        let (queue_capacity, queue_depth, queue_high_water) = self.queue.snapshot();
        Diagnostics {
            service: self.status(),
            uptime_seconds: self.started.elapsed().as_secs(),
            counters,
            queue_capacity,
            queue_depth,
            queue_high_water,
            max_directories: MAX_DIRECTORIES,
        }
    }

    fn index(&self, id: DirectoryId) -> Result<usize, ReplyError> {
        self.entries
            .iter()
            .position(|entry| entry.saved.id == id)
            .ok_or_else(|| ReplyError::code("DIRECTORY_NOT_FOUND"))
    }

    fn persist(&mut self, settings: Settings) -> Result<(), ReplyError> {
        backup::validate_location(&self.storage, &settings.directories)
            .map_err(|_| ReplyError::code("BACKUP_STORAGE_OVERLAP"))?;
        self.store.save(&settings).inspect_err(|error| {
            self.last_error = Some(error.clone());
            self.journal
                .write("WARN", &error.code, None, error.os_error);
        })?;
        self.settings = settings;
        if let Some(backup) = &self.backup {
            backup.signals.update(self.settings.directories.clone());
        }
        self.risk.signals.configure(&self.settings.directories);
        Ok(())
    }

    fn handle(&mut self, command: Command) -> Result<Payload, ReplyError> {
        if command.changes_settings() && self.phase != ServiceState::Running {
            return Err(ReplyError::code("SERVICE_NOT_READY"));
        }
        match command {
            Command::Configuration(_) | Command::Remote(_) => {
                Err(ReplyError::code("MANAGEMENT_UNAVAILABLE"))
            }
            Command::Status => Ok(Payload::Status(self.status())),
            Command::Version => Ok(Payload::Version(PRODUCT_VERSION.to_owned())),
            Command::List => Ok(Payload::Directories(
                self.entries
                    .iter()
                    .map(|entry| entry.details().summary)
                    .collect(),
            )),
            Command::Directory { id } => Ok(Payload::Directory(Box::new(
                self.entries[self.index(id)?].details(),
            ))),
            Command::DirectoryDashboard => Ok(Payload::DirectoryDashboard(
                self.entries.iter().map(Entry::details).collect(),
            )),
            Command::Diagnostics => Ok(Payload::Diagnostics(self.diagnostics())),
            Command::ProtectionCapabilities => {
                let kernel_audit = self.kernel.status();
                #[cfg(windows)]
                let automatic_recovery = self.admin_available
                    && self
                        .backup
                        .as_ref()
                        .is_some_and(|backup| backup.automatic_armed());
                #[cfg(not(windows))]
                let automatic_recovery = false;
                Ok(Payload::ProtectionCapabilities(ProtectionCapabilities {
                    platform: std::env::consts::OS.to_owned(),
                    monitoring: NativeAdapter.capabilities().file_notifications,
                    process_attribution: NativeAdapter.capabilities().process_attribution,
                    preventive_operations: Vec::new(),
                    audit_backend: if cfg!(windows) {
                        "read_directory_changes"
                    } else {
                        "inotify"
                    }
                    .into(),
                    audit_backend_active: self.status().active_count > 0,
                    kernel_backend: if cfg!(windows) {
                        "windows_minifilter"
                    } else {
                        "fanotify"
                    }
                    .into(),
                    kernel_backend_connected: kernel_audit.state == "observing",
                    kernel_audit,
                    vault_available: self.backup.is_some(),
                    recovery_available: self.backup.is_some(),
                    administrative_auth_available: self.admin_available,
                    executable_integrity: self.integrity.into(),
                    response_mode: "audit".into(),
                    automatic_recovery,
                }))
            }
            Command::Backup(command) => self
                .backup
                .as_ref()
                .ok_or_else(|| ReplyError::code("BACKUP_UNAVAILABLE"))?
                .handle(command),
            Command::Recovery(_) | Command::Risk(_) | Command::Admin(_) | Command::Journal(_) => {
                Err(ReplyError::code("INVALID_REQUEST"))
            }
            Command::Add(mut options) => {
                if self.entries.len() >= MAX_DIRECTORIES {
                    return Err(ReplyError::code("DIRECTORY_LIMIT"));
                }
                normalize(&mut options)?;
                let id = DirectoryId::new();
                let saved = SavedDirectory {
                    id,
                    options,
                    paused: false,
                };
                let mut settings = self.settings.clone();
                settings.directories.push(saved.clone());
                self.persist(settings)?;
                self.entries.push(self.attach(saved));
                self.journal
                    .write("INFO", "DIRECTORY_ADDED", Some(id), None);
                Ok(Payload::Added { id })
            }
            Command::RenameDirectory { id, name } => {
                let index = self.index(id)?;
                let name = name.trim();
                if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
                    return Err(ReplyError::code("CONFIG_INVALID_OPTIONS"));
                }
                let mut settings = self.settings.clone();
                settings.directories[index].options.name = name.to_owned();
                self.persist(settings)?;
                self.entries[index].saved.options.name = name.to_owned();
                self.journal
                    .write("INFO", "DIRECTORY_RENAMED", Some(id), None);
                Ok(Payload::Done)
            }
            Command::Remove { id } => {
                let index = self.index(id)?;
                let mut settings = self.settings.clone();
                settings.directories.remove(index);
                self.persist(settings)?;
                self.kernel.cancel_scope(id);
                let mut entry = self.entries.remove(index);
                if !entry.stop() {
                    self.last_error = Some(ReplyError::code("WORKER_STOP_FAILED"));
                    self.journal
                        .write("ERROR", "WORKER_STOP_FAILED", Some(id), None);
                }
                self.journal
                    .write("INFO", "DIRECTORY_REMOVED", Some(id), None);
                Ok(Payload::Done)
            }
            Command::Pause { id } => self.set_paused(id, true),
            Command::Resume { id } => self.set_paused(id, false),
        }
    }

    fn set_paused(&mut self, id: DirectoryId, paused: bool) -> Result<Payload, ReplyError> {
        let index = self.index(id)?;
        if self.entries[index].saved.paused == paused {
            return Ok(Payload::Done);
        }
        let mut settings = self.settings.clone();
        settings.directories[index].paused = paused;
        self.persist(settings)?;
        let entry = &mut self.entries[index];
        entry.saved.paused = paused;
        if paused {
            self.kernel.cancel_scope(id);
            if !entry.stop() {
                self.last_error = Some(ReplyError::code("WORKER_STOP_FAILED"));
                self.journal
                    .write("ERROR", "WORKER_STOP_FAILED", Some(id), None);
            }
            entry.health.lock().expect("directory health lock").state = MonitoringState::Paused;
        } else {
            #[cfg(windows)]
            self.kernel.resume_scope(id);
            entry.health.lock().expect("directory health lock").state = MonitoringState::Starting;
            entry.start(
                &self.queue,
                &self.journal,
                #[cfg(windows)]
                &self.kernel,
            );
        }
        self.journal.write(
            "INFO",
            if paused {
                "DIRECTORY_PAUSED"
            } else {
                "DIRECTORY_RESUMED"
            },
            Some(id),
            None,
        );
        Ok(Payload::Done)
    }
}
