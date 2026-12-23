#![forbid(unsafe_code)]

mod admin;
mod backup;
mod integrity;
mod inventory;
mod journal;
mod kernel_audit;
mod queue;
mod risk;
mod runtime;
mod settings;
mod watcher;

use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fortress_core::{
    AppConfig, DirectoryConfig, DirectoryId, LogLevel, LogRecord, MessageCode, MonitorUpdate,
    PlatformAdapter, ProtectionPolicy, ServiceState,
};
use fortress_ipc::{PRODUCT_VERSION, PROTOCOL_VERSION};

use journal::Journal;

#[cfg(target_os = "linux")]
use fortress_platform_linux::{LinuxAdapter as NativeAdapter, Stop, is_link, path_starts_with};
#[cfg(windows)]
use fortress_platform_windows::{Stop, WindowsAdapter as NativeAdapter, is_link, path_starts_with};

struct Options {
    state: PathBuf,
    storage: PathBuf,
    endpoint: String,
    #[cfg(windows)]
    system: bool,
    owner_control: bool,
    stop_on_eof: bool,
    kernel_audit: Vec<DirectoryId>,
}

fn main() -> ExitCode {
    if let Err(error) = main_result() {
        eprintln!("fortress-service: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn main_result() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => show_status(),
        [flag] if flag == "--status" => show_status(),
        [flag] if flag == "--version" => {
            println!("fortress-service {PRODUCT_VERSION} protocol={PROTOCOL_VERSION}");
            Ok(())
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!(
                "Usage: fortress-service run [--state-dir ABSOLUTE_PATH] [--storage-dir ABSOLUTE_PATH] [--endpoint NAME] [--owner-control] [--stop-on-eof]"
            );
            println!("       fortress-service --status | --version | --watch ABSOLUTE_PATH");
            println!("       Optional run/SCM flag: --kernel-audit DIRECTORY_UUID");
            #[cfg(windows)]
            println!("       Repeat --kernel-audit to select multiple configured Windows roots");
            println!("       fortress-service admin reset ABSOLUTE_STATE_PATH");
            println!("       fortress-service integrity pin ABSOLUTE_STATE_PATH EXPECTED_SHA256");
            println!(
                "       fortress-service keys export|import VAULT_PATH CONTAINER_PATH STATE_DIR"
            );
            #[cfg(windows)]
            println!(
                "       fortress-service --service [--state-dir ABSOLUTE_PATH] [--storage-dir ABSOLUTE_PATH]"
            );
            Ok(())
        }
        [flag, root] if flag == "--watch" => legacy_watch(root.into()),
        #[cfg(windows)]
        [flag, root] if flag == "--minifilter-audit-child" => {
            kernel_audit::child_sample(Path::new(root))
        }
        #[cfg(windows)]
        [flag, scopes @ ..] if flag == "--minifilter-audit-scopes-child" => {
            kernel_audit::child_sample_scopes(scopes)
        }
        [command, operation, state] if command == "admin" && operation == "reset" => {
            admin::reset(Path::new(state))
        }
        [command, action, state, digest] if command == "integrity" && action == "pin" => {
            integrity::pin(
                Path::new(state),
                digest.to_str().ok_or_else(invalid_arguments)?,
            )
        }
        #[cfg(target_os = "linux")]
        [command, root, arguments @ ..] if command == "fanotify-lab" => {
            let test_file = match arguments {
                [] => None,
                [flag, name] if flag == "--deny-open-for-30s" => Some((
                    name.to_str().ok_or_else(invalid_arguments)?,
                    std::time::Duration::from_secs(30),
                )),
                _ => return Err(invalid_arguments()),
            };
            let stop = Stop::new()?;
            let signal = stop.clone();
            ctrlc::set_handler(move || signal.signal()).map_err(io::Error::other)?;
            let audit = fortress_platform_linux::fanotify::Audit::open(Path::new(root), test_file)?;
            println!("FANOTIFY_LAB_READY");
            println!("{:?}", audit.run(&stop)?);
            Ok(())
        }
        [command, operation, vault, envelope, state] if command == "keys" => {
            let export = match operation.to_str() {
                Some("export") => true,
                Some("import") => false,
                _ => return Err(invalid_arguments()),
            };
            let _guard = admin::authenticate_offline(Path::new(state))?;
            backup::key_recovery::console(export, Path::new(vault), Path::new(envelope))
        }
        [
            command,
            operation,
            profile,
            point,
            envelope,
            destination,
            state,
        ] if command == "remote" && operation == "retrieve" => {
            let point = point
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or_else(invalid_arguments)?;
            let stop = Stop::new()?;
            let signal = stop.clone();
            ctrlc::set_handler(move || signal.signal()).map_err(io::Error::other)?;
            backup::remote::console(
                Path::new(profile),
                point,
                Path::new(envelope),
                Path::new(destination),
                Path::new(state),
                &stop,
            )
        }
        [command, operation, source, destination, state]
            if command == "storage" && operation == "relocate" =>
        {
            let stop = Stop::new()?;
            let signal = stop.clone();
            ctrlc::set_handler(move || signal.signal()).map_err(io::Error::other)?;
            backup::remote::relocate(
                Path::new(source),
                Path::new(destination),
                Path::new(state),
                &stop,
            )
        }
        [command, args @ ..] if command == "run" => {
            let options = options(args, false)?;
            let stop = Stop::new()?;
            let signal = stop.clone();
            if options.stop_on_eof {
                std::thread::Builder::new()
                    .name("fortress-stdin".into())
                    .spawn(move || {
                        let mut stdin = io::stdin().lock();
                        let mut bytes = [0; 256];
                        while stdin.read(&mut bytes).is_ok_and(|count| count != 0) {}
                        signal.signal();
                    })?;
            } else {
                ctrlc::set_handler(move || signal.signal()).map_err(io::Error::other)?;
            }
            runtime::run(options, stop, &mut console_state)
        }
        #[cfg(windows)]
        [command, args @ ..] if command == "--service" => {
            let options = options(args, true)?;
            fortress_platform_windows::scm::dispatch(move |stop, report| {
                runtime::run(options, stop, report)
            })
        }
        _ => Err(invalid_arguments()),
    }
}

fn console_state(state: ServiceState) {
    let state = match state {
        ServiceState::Starting => "starting",
        ServiceState::Running => "running",
        ServiceState::Stopping => "stopping",
        ServiceState::Stopped => "stopped",
        ServiceState::Failed => "failed",
        ServiceState::Degraded => "degraded",
    };
    println!("service_state={state}");
}

fn options(args: &[OsString], system: bool) -> io::Result<Options> {
    let mut state = None;
    let mut storage = None;
    let mut endpoint = fortress_ipc::default_endpoint();
    let mut owner_control = false;
    let mut stop_on_eof = false;
    let mut kernel_audit = Vec::new();
    #[cfg(windows)]
    let audit_limit = fortress_platform_windows::minifilter::MAX_SCOPES;
    #[cfg(target_os = "linux")]
    let audit_limit = 1;
    let mut args = args.iter();
    while let Some(option) = args.next() {
        match option.to_str() {
            Some("--storage-dir") => {
                storage = Some(PathBuf::from(args.next().ok_or_else(invalid_arguments)?))
            }
            Some("--state-dir") => {
                state = Some(PathBuf::from(args.next().ok_or_else(invalid_arguments)?))
            }
            Some("--endpoint") if !system => {
                endpoint = args
                    .next()
                    .and_then(|value| value.to_str())
                    .ok_or_else(invalid_arguments)?
                    .to_owned();
            }
            Some("--owner-control") if !system => owner_control = true,
            Some("--stop-on-eof") if !system => stop_on_eof = true,
            Some("--kernel-audit") if kernel_audit.len() < audit_limit => {
                let directory = args
                    .next()
                    .and_then(|value| value.to_str())
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(invalid_arguments)?;
                if kernel_audit.contains(&directory) {
                    return Err(invalid_arguments());
                }
                kernel_audit.push(directory);
            }
            _ => return Err(invalid_arguments()),
        }
    }
    let state = match state {
        Some(state) => state,
        None => default_state(system)?,
    };
    let storage = storage.unwrap_or_else(|| state.join("storage"));
    if !storage.is_absolute() {
        return Err(invalid_arguments());
    }
    Ok(Options {
        storage,
        state,
        endpoint,
        #[cfg(windows)]
        system,
        owner_control,
        stop_on_eof,
        kernel_audit,
    })
}

#[cfg(windows)]
fn default_state(system: bool) -> io::Result<PathBuf> {
    let variable = if system {
        "ProgramData"
    } else {
        "LOCALAPPDATA"
    };
    let folder = std::env::var_os(variable).ok_or(io::ErrorKind::NotFound)?;
    let base = PathBuf::from(folder);
    Ok(if system {
        base.join("Fortress").join("state")
    } else {
        base.join("Fortress")
    })
}

#[cfg(target_os = "linux")]
fn default_state(_: bool) -> io::Result<PathBuf> {
    Ok(PathBuf::from("/var/lib/fortress"))
}

fn invalid_arguments() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid arguments; see fortress-service --help",
    )
}

fn show_status() -> io::Result<()> {
    AppConfig::default().validate().map_err(io::Error::other)?;
    let capabilities = NativeAdapter.capabilities();
    println!(
        "{} monitoring=inactive file_notifications={} process_attribution={} preventive_blocking={}",
        LogRecord::new(LogLevel::Info, MessageCode::ServiceReady),
        capabilities.file_notifications,
        capabilities.process_attribution,
        capabilities.preventive_blocking,
    );
    Ok(())
}

fn legacy_watch(root: PathBuf) -> io::Result<()> {
    let directory = DirectoryConfig {
        id: DirectoryId::new(),
        root,
        recursive: false,
        policy: ProtectionPolicy::default(),
    };
    let config = AppConfig {
        directories: vec![directory],
        ..AppConfig::default()
    }
    .validate()
    .map_err(io::Error::other)?;
    let directory = &config.get().directories[0];
    let stop = Stop::new()?;
    let signal = stop.clone();
    ctrlc::set_handler(move || signal.signal()).map_err(io::Error::other)?;
    let mut monitor = NativeAdapter
        .watch_interruptible(directory, stop)
        .map_err(io::Error::other)?;
    let mut ready = LogRecord::new(LogLevel::Info, MessageCode::MonitorWatching);
    ready.directory_id = Some(directory.id);
    println!("{ready}");

    while let Some(update) = monitor.next(None).map_err(io::Error::other)? {
        let record = match update {
            MonitorUpdate::File(event) => {
                let mut record = LogRecord::new(LogLevel::Info, event.change.operation().code());
                record.directory_id = Some(event.directory_id);
                record.event_id = Some(event.id);
                record
            }
            MonitorUpdate::RescanRequired(id, _) => {
                let mut record = LogRecord::new(LogLevel::Warn, MessageCode::MonitorRescanRequired);
                record.directory_id = Some(id);
                record
            }
        };
        println!("{record}");
    }
    Ok(())
}
