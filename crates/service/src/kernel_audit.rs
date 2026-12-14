use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(windows)]
use std::time::{Duration, Instant};

use fortress_core::DirectoryId;
use fortress_ipc::KernelAuditStatus;
#[cfg(windows)]
use fortress_ipc::{MinifilterRootSample, MinifilterSample, MinifilterScopeSet};
#[cfg(windows)]
use fortress_platform_windows::{Reconcile, minifilter};

use crate::settings::Settings;
use crate::{Journal, Stop};

pub struct KernelAudit {
    root: Option<PathBuf>,
    #[cfg(windows)]
    scopes: Vec<WindowsScope>,
    #[cfg(windows)]
    scope_revision: AtomicU64,
    stop: Stop,
    live: Mutex<KernelAuditStatus>,
}

#[cfg(windows)]
struct WindowsScope {
    directory: DirectoryId,
    root: PathBuf,
    recursive: bool,
    active: AtomicBool,
    reconcile: Reconcile,
}

impl KernelAudit {
    pub fn new(directories: Vec<DirectoryId>, settings: &Settings) -> io::Result<Self> {
        let directory = (directories.len() == 1).then(|| directories[0]);
        #[cfg(target_os = "linux")]
        let root = directory.and_then(|id| {
            settings
                .directories
                .iter()
                .find(|saved| saved.id == id && !saved.paused)
                .map(|saved| PathBuf::from(&saved.options.path))
        });
        #[cfg(windows)]
        let scopes = directories
            .iter()
            .filter_map(|id| settings.directories.iter().find(|saved| saved.id == *id))
            .filter(|saved| saved.options.exclusions.is_empty())
            .map(|saved| {
                Ok(WindowsScope {
                    directory: saved.id,
                    root: PathBuf::from(&saved.options.path),
                    recursive: saved.options.recursive,
                    active: AtomicBool::new(!saved.paused),
                    reconcile: Reconcile::new()?,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        #[cfg(windows)]
        let root = scopes.first().map(|scope| scope.root.clone());
        #[cfg(windows)]
        let skipped: Vec<_> = directories
            .iter()
            .copied()
            .filter(|id| !scopes.iter().any(|scope| scope.directory == *id))
            .collect();
        #[cfg(windows)]
        let minifilter_scope_set = (directories.len() > 1
            || !skipped.is_empty()
            || scopes.iter().any(|scope| !scope.recursive))
        .then(|| {
            Box::new(MinifilterScopeSet {
                roots: Vec::new(),
                skipped,
            })
        });
        let state = if directories.is_empty() {
            "disabled"
        } else if root.is_some() {
            "pending"
        } else {
            "invalid_scope"
        };
        #[cfg(windows)]
        let state = if state == "pending"
            && !scopes
                .iter()
                .any(|scope| scope.active.load(Ordering::SeqCst))
        {
            "stopped"
        } else {
            state
        };
        Ok(Self {
            #[cfg(windows)]
            scopes,
            #[cfg(windows)]
            scope_revision: AtomicU64::new(0),
            root,
            stop: Stop::new()?,
            live: Mutex::new(KernelAuditStatus {
                directory,
                state: state.to_owned(),
                #[cfg(windows)]
                minifilter_scope_set,
                ..KernelAuditStatus::default()
            }),
        })
    }

    pub fn status(&self) -> KernelAuditStatus {
        self.live.lock().expect("kernel audit state").clone()
    }

    #[cfg(target_os = "linux")]
    pub fn cancel_scope(&self, directory: DirectoryId) {
        let mut state = self.live.lock().expect("kernel audit state");
        if state.directory == Some(directory) {
            state.state = "stopped".to_owned();
            state.minifilter_counts = None;
            state.minifilter_sample = None;
            drop(state);
            self.stop.signal();
        }
    }

    #[cfg(windows)]
    pub fn cancel_scope(&self, directory: DirectoryId) {
        self.set_scope_active(directory, false);
    }

    #[cfg(windows)]
    pub fn resume_scope(&self, directory: DirectoryId) {
        self.set_scope_active(directory, true);
    }

    #[cfg(windows)]
    fn set_scope_active(&self, directory: DirectoryId, active: bool) {
        let mut state = self.live.lock().expect("kernel audit state");
        if let Some(scope) = self
            .scopes
            .iter()
            .find(|scope| scope.directory == directory)
            && scope.active.swap(active, Ordering::SeqCst) != active
        {
            self.scope_revision.fetch_add(1, Ordering::SeqCst);
            state.state = if self
                .scopes
                .iter()
                .any(|scope| scope.active.load(Ordering::SeqCst))
            {
                "pending"
            } else {
                "stopped"
            }
            .to_owned();
            state.opened = 0;
            state.overflow = 0;
            state.native_error = None;
            state.minifilter_counts = None;
            state.minifilter_sample = None;
            if let Some(set) = &mut state.minifilter_scope_set {
                set.roots.clear();
            }
        }
    }

    pub fn stop(&self) {
        self.stop.signal();
    }

    pub fn requested(&self) -> bool {
        self.root.is_some()
    }

    #[cfg(windows)]
    pub fn reconciliation(&self, directory: DirectoryId) -> Option<Reconcile> {
        self.scopes
            .iter()
            .find(|scope| scope.directory == directory && scope.active.load(Ordering::SeqCst))
            .map(|scope| scope.reconcile.clone())
    }

    pub fn run(&self, journal: &Journal) {
        if let Some(root) = &self.root
            && let Err(error) = self.observe(root, journal)
        {
            self.unavailable(&error, journal);
        }
    }

    fn unavailable(&self, error: &io::Error, journal: &Journal) {
        let mut state = self.live.lock().expect("kernel audit state");
        if state.state == "stopped" {
            return;
        }
        let native = error.raw_os_error();
        if state.state != "unavailable" || state.native_error != native {
            journal.write("WARN", "KERNEL_AUDIT_UNAVAILABLE", state.directory, native);
        }
        state.state = "unavailable".to_owned();
        state.native_error = native;
        #[cfg(windows)]
        {
            state.opened = 0;
            state.overflow = 0;
            state.minifilter_counts = None;
            state.minifilter_sample = None;
            if let Some(set) = &mut state.minifilter_scope_set {
                set.roots.clear();
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn observe(&self, root: &Path, journal: &Journal) -> io::Result<()> {
        let audit = fortress_platform_linux::fanotify::Audit::open_notifications(root)?;
        {
            let mut state = self.live.lock().expect("kernel audit state");
            if state.state == "stopped" {
                return Ok(());
            }
            state.state = "observing".to_owned();
            journal.write("INFO", "KERNEL_AUDIT_OBSERVING", state.directory, None);
        }
        audit.run_observed(&self.stop, |stats| {
            let mut state = self.live.lock().expect("kernel audit state");
            if stats.overflows != state.overflow {
                journal.write("WARN", "KERNEL_AUDIT_OVERFLOW", state.directory, None);
            }
            state.opened = stats.notifications;
            state.overflow = stats.overflows;
        })?;
        Ok(())
    }

    #[cfg(windows)]
    fn observe(&self, _root: &Path, journal: &Journal) -> io::Result<()> {
        let mut reconciliation = AuditReconciliation::default();
        while !self.stop.wait(Some(Duration::ZERO))? {
            let revision = self.scope_revision.load(Ordering::SeqCst);
            let scopes = self
                .scopes
                .iter()
                .filter(|scope| scope.active.load(Ordering::SeqCst))
                .collect::<Vec<_>>();
            if scopes.is_empty() {
                self.stop.wait(Some(Duration::from_secs(5)))?;
                continue;
            }
            let delivery = match self.sample(&scopes, revision) {
                Ok(Some(sample)) => {
                    let mut state = self.live.lock().expect("kernel audit state");
                    if self.scope_revision.load(Ordering::SeqCst) != revision {
                        continue;
                    }
                    if state.state != "sampled" {
                        journal.write("INFO", "KERNEL_AUDIT_SAMPLED", state.directory, None);
                    }
                    state.state = "sampled".to_owned();
                    state.native_error = None;
                    state.opened = sample.counts[0];
                    state.overflow = sample
                        .details
                        .dropped
                        .saturating_add(sample.details.evicted)
                        .saturating_add(sample.details.reader_missed);
                    if state.overflow > 0 {
                        journal.write("WARN", "KERNEL_AUDIT_SAMPLE_GAP", state.directory, None);
                    }
                    state.minifilter_counts = Some(sample.counts);
                    state.minifilter_sample = Some(sample.details);
                    if let Some(set) = &mut state.minifilter_scope_set {
                        set.roots = scopes
                            .iter()
                            .zip(sample.roots)
                            .map(|(scope, root)| MinifilterRootSample {
                                directory: scope.directory,
                                observed_operations: root.observed_operations,
                                records_with_requestor: root.records_with_requestor,
                                records_with_file_id: root.records_with_file_id,
                            })
                            .collect();
                    }
                    Some(state.overflow > 0)
                }
                Ok(None) => continue,
                Err(error) => {
                    if self.scope_revision.load(Ordering::SeqCst) != revision {
                        continue;
                    }
                    self.unavailable(&error, journal);
                    None
                }
            };
            if reconciliation.should_request(delivery, Instant::now()) {
                for scope in &scopes {
                    if scope.active.load(Ordering::SeqCst)
                        && let Err(error) = scope.reconcile.request()
                    {
                        journal.write(
                            "WARN",
                            "KERNEL_AUDIT_RECONCILE_FAILED",
                            Some(scope.directory),
                            error.raw_os_error(),
                        );
                    }
                }
            }
            if self.stop.wait(Some(Duration::from_secs(5)))? {
                break;
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    fn sample(&self, scopes: &[&WindowsScope], revision: u64) -> io::Result<Option<ProbeSample>> {
        use std::io::Read;
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let mut command = Command::new(std::env::current_exe()?);
        let legacy = scopes.len() == 1
            && scopes[0].recursive
            && self
                .live
                .lock()
                .expect("kernel audit state")
                .minifilter_scope_set
                .is_none();
        if legacy {
            command.arg("--minifilter-audit-child").arg(&scopes[0].root);
        } else {
            command.arg("--minifilter-audit-scopes-child");
            for scope in scopes {
                command
                    .arg(if scope.recursive {
                        "recursive"
                    } else {
                        "direct"
                    })
                    .arg(&scope.root);
            }
        }
        let mut child = command
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(4);
        let exited: io::Result<_> = (|| loop {
            if let Some(status) = child.try_wait()? {
                return Ok(Some(status));
            }
            if self.stop.wait(Some(Duration::from_millis(50)))?
                || self.scope_revision.load(Ordering::SeqCst) != revision
            {
                return Ok(None);
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
        })();
        if !exited.as_ref().is_ok_and(Option::is_some) {
            let _ = child.kill();
            let _ = child.wait();
        }
        let Some(status) = exited? else {
            return Ok(None);
        };
        if !status.success() {
            return Err(io::Error::other("audit probe failed"));
        }
        let mut reply = Vec::new();
        child
            .stdout
            .take()
            .ok_or(io::ErrorKind::BrokenPipe)?
            .take(4097)
            .read_to_end(&mut reply)?;
        if reply.len() > 4096 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let result: ProbeResponse = serde_json::from_slice(&reply)?;
        match result {
            ProbeResponse::Sample(sample)
                if sample.roots.len() == if legacy { 0 } else { scopes.len() } =>
            {
                Ok(Some(sample))
            }
            ProbeResponse::Sample(_) => Err(io::ErrorKind::InvalidData.into()),
            ProbeResponse::Unavailable(Some(code)) => Err(io::Error::from_raw_os_error(code)),
            ProbeResponse::Unavailable(None) => {
                Err(io::Error::other("minifilter protocol unavailable"))
            }
        }
    }
}

#[cfg(windows)]
#[derive(Default)]
struct AuditReconciliation {
    sampled: bool,
    previous: Option<bool>,
    pending: bool,
    next_allowed: Option<Instant>,
}

#[cfg(windows)]
impl AuditReconciliation {
    fn should_request(&mut self, overflow: Option<bool>, now: Instant) -> bool {
        let new_gap = match (self.previous, overflow) {
            (Some(previous), Some(current)) => current && !previous,
            (Some(_), None) => true,
            (None, Some(current)) => current || self.sampled,
            (None, None) => false,
        };
        self.sampled |= overflow.is_some();
        self.previous = overflow;
        self.pending |= new_gap;
        if self.pending && self.next_allowed.is_none_or(|earliest| now >= earliest) {
            self.pending = false;
            self.next_allowed = Some(now + Duration::from_secs(30));
            return true;
        }
        false
    }
}

#[cfg(all(windows, test))]
#[test]
fn audit_reconciliation_coalesces_overflow_and_reconnect() {
    let now = Instant::now();
    let mut reconciliation = AuditReconciliation::default();
    assert!(!reconciliation.should_request(None, now));
    assert!(!reconciliation.should_request(Some(false), now));
    assert!(reconciliation.should_request(Some(true), now));
    assert!(!reconciliation.should_request(Some(true), now + Duration::from_secs(2)));
    assert!(!reconciliation.should_request(None, now + Duration::from_secs(4)));
    assert!(!reconciliation.should_request(Some(false), now + Duration::from_secs(8)));
    assert!(reconciliation.should_request(Some(false), now + Duration::from_secs(30)));
    assert!(!reconciliation.should_request(Some(false), now + Duration::from_secs(60)));
}

#[cfg(windows)]
#[derive(serde::Serialize, serde::Deserialize)]
enum ProbeResponse {
    Sample(ProbeSample),
    Unavailable(Option<i32>),
}

#[cfg(windows)]
#[derive(serde::Serialize, serde::Deserialize)]
struct ProbeSample {
    counts: [u64; 6],
    details: MinifilterSample,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    roots: Vec<RootProbeSample>,
}

#[cfg(windows)]
#[derive(serde::Serialize, serde::Deserialize)]
struct RootProbeSample {
    observed_operations: [u64; 6],
    records_with_requestor: u64,
    records_with_file_id: u64,
}

#[cfg(windows)]
pub fn child_sample(root: &Path) -> io::Result<()> {
    write_probe_result(minifilter::sample(root).map(|sample| (sample, Vec::new())))
}

#[cfg(windows)]
pub fn child_sample_scopes(args: &[std::ffi::OsString]) -> io::Result<()> {
    let (pairs, remainder) = args.as_chunks::<2>();
    if pairs.is_empty() || pairs.len() > minifilter::MAX_SCOPES || !remainder.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let scopes = pairs
        .iter()
        .map(|[policy, path]| {
            let recursive = match policy.to_str() {
                Some("recursive") => true,
                Some("direct") => false,
                _ => return Err(io::Error::from(io::ErrorKind::InvalidInput)),
            };
            Ok(minifilter::AuditScope {
                path: Path::new(path),
                recursive,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    write_probe_result(minifilter::sample_scopes(&scopes))
}

#[cfg(windows)]
fn write_probe_result(
    result: io::Result<(minifilter::AuditSample, Vec<minifilter::ScopeSample>)>,
) -> io::Result<()> {
    let response = match result {
        Ok((sample, scopes)) => ProbeResponse::Sample(ProbeSample {
            counts: sample.completed,
            details: MinifilterSample {
                observed_records: sample.observed_records,
                records_with_requestor: sample.records_with_requestor,
                records_with_file_id: Some(sample.records_with_file_id),
                dropped: sample.dropped,
                evicted: sample.evicted,
                reader_missed: sample.reader_missed,
            },
            roots: scopes
                .into_iter()
                .map(|scope| RootProbeSample {
                    observed_operations: scope.observed_operations,
                    records_with_requestor: scope.records_with_requestor,
                    records_with_file_id: scope.records_with_file_id,
                })
                .collect(),
        }),
        Err(error) => ProbeResponse::Unavailable(error.raw_os_error()),
    };
    serde_json::to_writer(io::stdout().lock(), &response)?;
    Ok(())
}
