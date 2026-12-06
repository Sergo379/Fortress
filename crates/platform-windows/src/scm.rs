use std::ffi::OsString;
use std::io;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fortress_core::ServiceState as Lifecycle;
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;

use crate::Stop;

pub const NAME: &str = "Fortress";
pub(crate) const SID: &str = "S-1-5-80-3318791657-1262190564-4234053146-1978626958-1704359907";

pub(crate) fn running_pid() -> Option<u32> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let manager =
        ServiceManager::local_computer(None::<&std::ffi::OsStr>, ServiceManagerAccess::CONNECT)
            .ok()?;
    let service = manager
        .open_service(NAME, ServiceAccess::QUERY_STATUS)
        .ok()?;
    let status = service.query_status().ok()?;
    status
        .process_id
        .filter(|_| status.current_state == ServiceState::Running)
}

type Run = Box<dyn FnOnce(Stop, &mut dyn FnMut(Lifecycle)) -> io::Result<()> + Send>;
static RUN: OnceLock<RunSlot> = OnceLock::new();
static FAILED: AtomicBool = AtomicBool::new(false);
type RunSlot = std::sync::Mutex<Option<Run>>;

define_windows_service!(service_entry, service_main);

pub fn dispatch(
    run: impl FnOnce(Stop, &mut dyn FnMut(Lifecycle)) -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    RUN.set(std::sync::Mutex::new(Some(Box::new(run))))
        .map_err(|_| io::Error::other("SCM dispatch was already configured"))?;
    service_dispatcher::start(NAME, service_entry).map_err(io::Error::other)?;
    if FAILED.load(Ordering::Acquire) {
        return Err(io::Error::other("Fortress service failed"));
    }
    Ok(())
}

fn service_main(_: Vec<OsString>) {
    if run_service().is_err() {
        FAILED.store(true, Ordering::Release);
    }
}

fn run_service() -> io::Result<()> {
    let stop = Stop::new()?;
    let handler_stop = stop.clone();
    let handle = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            handler_stop.signal();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(io::Error::other)?;
    report(&handle, Lifecycle::Starting)?;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let run = RUN
            .get()
            .and_then(|slot| slot.lock().ok()?.take())
            .ok_or_else(|| io::Error::other("missing SCM service callback"))?;
        let mut report_state = |state| {
            if !matches!(state, Lifecycle::Stopped | Lifecycle::Failed)
                && report(&handle, state).is_err()
            {
                stop.signal();
            }
        };
        run(stop.clone(), &mut report_state)
    }))
    .unwrap_or_else(|_| Err(io::Error::other("SCM service callback panicked")));
    report(
        &handle,
        if result.is_ok() {
            Lifecycle::Stopped
        } else {
            Lifecycle::Failed
        },
    )?;
    result
}

fn report(handle: &ServiceStatusHandle, state: Lifecycle) -> io::Result<()> {
    let current_state = match state {
        Lifecycle::Starting => ServiceState::StartPending,
        Lifecycle::Running | Lifecycle::Degraded => ServiceState::Running,
        Lifecycle::Stopping => ServiceState::StopPending,
        Lifecycle::Stopped | Lifecycle::Failed => ServiceState::Stopped,
    };
    let pending = matches!(state, Lifecycle::Starting | Lifecycle::Stopping);
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted: if current_state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: if state == Lifecycle::Failed {
                ServiceExitCode::ServiceSpecific(1)
            } else {
                ServiceExitCode::Win32(0)
            },
            checkpoint: u32::from(pending),
            wait_hint: if pending {
                Duration::from_secs(20)
            } else {
                Duration::ZERO
            },
            process_id: None,
        })
        .map_err(io::Error::other)
}
