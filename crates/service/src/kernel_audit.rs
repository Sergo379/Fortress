use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
#[cfg(windows)]
use std::time::{Duration, Instant};

use fortress_core::DirectoryId;
use fortress_ipc::KernelAuditStatus;
#[cfg(windows)]
use fortress_ipc::MinifilterSample;
#[cfg(windows)]
use fortress_platform_windows::Reconcile;

use crate::settings::Settings;
use crate::{Journal, Stop};

pub struct KernelAudit {
    root: Option<PathBuf>,
    #[cfg(windows)]
    reconcile: Option<Reconcile>,
    stop: Stop,
    live: Mutex<KernelAuditStatus>,
}

impl KernelAudit {
    pub fn new(directory: Option<DirectoryId>, settings: &Settings) -> io::Result<Self> {
        let root = directory.and_then(|id| {
            settings
                .directories
                .iter()
                .find(|saved| saved.id == id && !saved.paused)
                .map(|saved| PathBuf::from(&saved.options.path))
        });
        let state = if directory.is_none() {
            "disabled"
        } else if root.is_some() {
            "pending"
        } else {
            "invalid_scope"
        };
        Ok(Self {
            #[cfg(windows)]
            reconcile: root.as_ref().map(|_| Reconcile::new()).transpose()?,
            root,
            stop: Stop::new()?,
            live: Mutex::new(KernelAuditStatus {
                directory,
                state: state.to_owned(),
                ..KernelAuditStatus::default()
            }),
        })
    }

    pub fn status(&self) -> KernelAuditStatus {
        self.live.lock().expect("kernel audit state").clone()
    }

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

    pub fn stop(&self) {
        self.stop.signal();
    }

    pub fn requested(&self) -> bool {
        self.root.is_some()
    }

    #[cfg(windows)]
    pub fn reconciliation(&self, directory: DirectoryId) -> Option<Reconcile> {
        let state = self.live.lock().expect("kernel audit state");
        if state.directory == Some(directory) && state.state != "stopped" {
            return self.reconcile.clone();
        }
        None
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
    fn observe(&self, root: &Path, journal: &Journal) -> io::Result<()> {
        let mut reconciliation = AuditReconciliation::default();
        while !self.stop.wait(Some(Duration::ZERO))? {
            let delivery = match self.sample(root) {
                Ok(Some((counts, sample))) => {
                    let mut state = self.live.lock().expect("kernel audit state");
                    if state.state == "stopped" {
                        return Ok(());
                    }
                    if state.state != "sampled" {
                        journal.write("INFO", "KERNEL_AUDIT_SAMPLED", state.directory, None);
                    }
                    state.state = "sampled".to_owned();
                    state.native_error = None;
                    state.opened = counts[0];
                    state.overflow = sample
                        .dropped
                        .saturating_add(sample.evicted)
                        .saturating_add(sample.reader_missed);
                    if state.overflow > 0 {
                        journal.write("WARN", "KERNEL_AUDIT_SAMPLE_GAP", state.directory, None);
                    }
                    state.minifilter_counts = Some(counts);
                    state.minifilter_sample = Some(sample);
                    Some(state.overflow > 0)
                }
                Ok(None) => return Ok(()),
                Err(error) => {
                    self.unavailable(&error, journal);
                    None
                }
            };
            if reconciliation.should_request(delivery, Instant::now())
                && let Some(event) = &self.reconcile
                && let Err(error) = event.request()
            {
                journal.write(
                    "WARN",
                    "KERNEL_AUDIT_RECONCILE_FAILED",
                    self.status().directory,
                    error.raw_os_error(),
                );
            }
            if self.stop.wait(Some(Duration::from_secs(5)))? {
                break;
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    fn sample(&self, root: &Path) -> io::Result<Option<([u64; 6], MinifilterSample)>> {
        use std::io::Read;
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let mut child = Command::new(std::env::current_exe()?)
            .arg("--minifilter-audit-child")
            .arg(root)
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
            if self.stop.wait(Some(Duration::from_millis(50)))? {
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
            .take(1025)
            .read_to_end(&mut reply)?;
        if reply.len() > 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let result: ProbeResponse = serde_json::from_slice(&reply)?;
        match result {
            ProbeResponse::Sample { counts, details } => Ok(Some((counts, details))),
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
    Sample {
        counts: [u64; 6],
        details: MinifilterSample,
    },
    Unavailable(Option<i32>),
}

#[cfg(windows)]
pub fn child_sample(root: &Path) -> io::Result<()> {
    let response = match fortress_platform_windows::minifilter::sample(root) {
        Ok(sample) => ProbeResponse::Sample {
            counts: sample.completed,
            details: MinifilterSample {
                observed_records: sample.observed_records,
                records_with_requestor: sample.records_with_requestor,
                records_with_file_id: Some(sample.records_with_file_id),
                dropped: sample.dropped,
                evicted: sample.evicted,
                reader_missed: sample.reader_missed,
            },
        },
        Err(error) => ProbeResponse::Unavailable(error.raw_os_error()),
    };
    serde_json::to_writer(io::stdout().lock(), &response)?;
    Ok(())
}
