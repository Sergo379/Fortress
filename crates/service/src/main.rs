#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use fortress_core::{
    AppConfig, Capabilities, DirectoryConfig, DirectoryId, Error, LogLevel, LogRecord, MessageCode,
    MonitorUpdate, MonitoringState, ProtectionPolicy,
};
use fortress_ipc::{PRODUCT_VERSION, PROTOCOL_VERSION, Request, ServiceStatus};

#[cfg(any(windows, target_os = "linux"))]
use fortress_core::PlatformAdapter;
#[cfg(target_os = "linux")]
use fortress_platform_linux::LinuxAdapter as NativeAdapter;
#[cfg(windows)]
use fortress_platform_windows::WindowsAdapter as NativeAdapter;

fn run() -> Result<(), Error> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => status(),
        [flag] if flag == "--status" => status(),
        [flag] if flag == "--version" => {
            println!("fortress-service {PRODUCT_VERSION} protocol={PROTOCOL_VERSION}");
            Ok(())
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!(
                "Usage: fortress-service [--status | --version | --watch <absolute-directory>]"
            );
            Ok(())
        }
        [flag, root] if flag == "--watch" => watch(root.into()),
        _ => Err(Error::new(MessageCode::InvalidArguments)),
    }
}

fn status() -> Result<(), Error> {
    AppConfig::default().validate()?;
    #[cfg(any(windows, target_os = "linux"))]
    let capabilities = NativeAdapter.capabilities();
    #[cfg(not(any(windows, target_os = "linux")))]
    let capabilities = Capabilities::default();

    let status = ServiceStatus {
        monitoring: MonitoringState::Inactive,
        capabilities,
    }
    .handle(Request::Status {
        protocol_version: PROTOCOL_VERSION,
    })?;
    let Capabilities {
        file_notifications,
        process_attribution,
        preventive_blocking,
    } = status.capabilities;
    println!(
        "{} monitoring=inactive file_notifications={file_notifications} process_attribution={process_attribution} preventive_blocking={preventive_blocking}",
        LogRecord::new(LogLevel::Info, MessageCode::ServiceReady)
    );
    Ok(())
}

#[cfg(any(windows, target_os = "linux"))]
fn watch(root: PathBuf) -> Result<(), Error> {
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
    .validate()?;
    let directory = &config.get().directories[0];
    let mut monitor = NativeAdapter.watch(directory)?;
    let mut ready = LogRecord::new(LogLevel::Info, MessageCode::MonitorWatching);
    ready.directory_id = Some(directory.id);
    println!("{ready}");

    loop {
        if let Some(update) = monitor.next(None)? {
            let record = match update {
                MonitorUpdate::File(event) => {
                    let mut record =
                        LogRecord::new(LogLevel::Info, event.change.operation().code());
                    record.directory_id = Some(event.directory_id);
                    record.event_id = Some(event.id);
                    record
                }
                MonitorUpdate::RescanRequired(directory_id) => {
                    let mut record =
                        LogRecord::new(LogLevel::Warn, MessageCode::MonitorRescanRequired);
                    record.directory_id = Some(directory_id);
                    record
                }
            };
            println!("{record}");
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn watch(_: PathBuf) -> Result<(), Error> {
    Err(Error::new(MessageCode::PlatformUnavailable))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut record = LogRecord::new(LogLevel::Error, error.code);
            record.os_error = error.raw_os_error();
            eprintln!("{record}");
            ExitCode::FAILURE
        }
    }
}
