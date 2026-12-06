#![forbid(unsafe_code)]

mod backup;
mod recovery;
mod risk;

use std::path::{Path, absolute};
use std::process::ExitCode;

use fortress_core::{DirectoryId, ProtectionProfile};
use fortress_ipc::{Client, Command, DirectoryOptions, PRODUCT_VERSION, PROTOCOL_VERSION, Payload};

const HELP: &str = "\
Usage: fortress-cli [--endpoint NAME] [--json] <command>
  status                             Service state and capabilities
  version                            Version of the running service
  --version                          Version of this CLI
  diagnostics                        Event and queue counters
  directories list                   List protected directories
  directories show ID                State, settings and counters of a directory
  directories add PATH [--name NAME] [--recursive] [--exclude RELATIVE_PATH]...
                       [--debounce-ms 0..5000] [--profile observe|standard|active|strict]
  directories remove|pause|resume ID
  backup status | create DIRECTORY | jobs [--before ID] [--limit N] | job ID
  backup policy [DIRECTORY|global] | set-policy DIRECTORY|global --file JSON
  snapshots list [--directory ID] [--before ID] [--limit N] | info ID | pin ID | unpin ID
  snapshots protect-version ID | unprotect-version ID
  snapshots list [--id ID] [--directory ID] [--from UTC_MS] [--to UTC_MS] [--kind TYPE] [--state STATE] [--asc]
  snapshots browse SNAPSHOT [--parent RELATIVE_PATH] [--offset N] [--limit N]
  files search [--name NAME | --contains TEXT | --path PATH] [--directory ID] [--file ID] [--from UTC_MS] [--to UTC_MS]
  files versions FILE | references VERSION [--offset N] [--limit N]
  restore plan|file|directory --snapshot ID [--path RELATIVE_PATH]...
       [--to-directory ID] [--into RELATIVE_DIRECTORY] [--conflict skip|rename|overwrite|preserve-both|fail-on-conflict]
       --version ID or --original JOB --item N may replace --snapshot ID
  restore start PLAN | jobs | status JOB | cancel JOB
  storage status | verify [--snapshot ID | --object ID] | prune --dry-run|--apply
  storage keys export|import VAULT_PATH CONTAINER_PATH
  risk status | diagnostics | directory ID | explain ID
  incidents list [--active] [--limit N] [--offset N] | info ID
  incidents history ID | versions ID [--limit N] [--offset N]
  incidents resolve ID --outcome benign|reviewed
  policies list [--limit N] [--offset N] | show [global|DIRECTORY]
  policies validate --file JSON | update global|DIRECTORY --file JSON
Use FORTRESS_ENDPOINT to select the local IPC endpoint.";

fn main() -> ExitCode {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>();
    let Ok(args) = args else {
        eprintln!("INVALID_ARGUMENTS: expected Unicode command arguments");
        return ExitCode::from(2);
    };
    let mut remaining = args.as_slice();
    let mut client = Client::from_env();
    let mut json = false;
    loop {
        match remaining {
            [flag, value, next @ ..] if flag == "--endpoint" => {
                client = Client::new(value.to_owned());
                remaining = next;
            }
            [flag, next @ ..] if flag == "--json" => {
                json = true;
                remaining = next;
            }
            _ => break,
        }
    }
    match remaining {
        [] => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        [flag] if flag == "--version" => {
            println!("fortress-cli {PRODUCT_VERSION} protocol={PROTOCOL_VERSION}");
            return ExitCode::SUCCESS;
        }
        _ => {}
    }
    if let [group, keys, operation, vault, envelope] = remaining
        && group == "storage"
        && keys == "keys"
        && matches!(operation.as_str(), "export" | "import")
    {
        return recovery::keys(operation, vault, envelope);
    }
    let command = match parse(remaining) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("INVALID_ARGUMENTS: {error}\nUse fortress-cli --help.");
            return ExitCode::from(2);
        }
    };
    match client.request(command) {
        Ok(payload) => {
            if let Err(error) = display(payload, json) {
                eprintln!("RESPONSE_FORMAT_FAILED: {error}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            let hint = match error.code.as_str() {
                "ACCESS_DENIED" => " Management requires an authorized OS account.",
                "TRANSPORT_UNAVAILABLE" => {
                    " Check that the service is running and the endpoint is correct."
                }
                "DIRECTORY_NOT_FOUND" => " Check the directory ID with directories list.",
                _ => "",
            };
            eprintln!("{error}.{hint}");
            ExitCode::FAILURE
        }
    }
}

fn parse(args: &[String]) -> Result<Command, &'static str> {
    match args {
        [group, command, rest @ ..]
            if matches!(group.as_str(), "risk" | "incidents" | "policies") =>
        {
            risk::parse(group, command, rest).map(Command::Risk)
        }
        [group, command, rest @ ..]
            if (group == "snapshots" && command == "browse")
                || (group == "snapshots"
                    && command == "list"
                    && !rest.iter().any(|arg| arg == "--before"))
                || matches!(group.as_str(), "files" | "restore") =>
        {
            recovery::parse(group, command, rest).map(Command::Recovery)
        }
        [group, args @ ..] if matches!(group.as_str(), "backup" | "snapshots" | "storage") => {
            backup::parse(group, args).map(Command::Backup)
        }
        [command] if command == "status" => Ok(Command::Status),
        [command] if command == "version" => Ok(Command::Version),
        [command] if command == "diagnostics" => Ok(Command::Diagnostics),
        [group, operation, rest @ ..] if group == "directories" => match (operation.as_str(), rest)
        {
            ("list", []) => Ok(Command::List),
            ("show" | "remove" | "pause" | "resume", [id]) => {
                let id: DirectoryId = id.parse().map_err(|_| "expected a directory UUID")?;
                Ok(match operation.as_str() {
                    "show" => Command::Directory { id },
                    "remove" => Command::Remove { id },
                    "pause" => Command::Pause { id },
                    _ => Command::Resume { id },
                })
            }
            ("add", [path, flags @ ..]) => add(path, flags).map(Command::Add),
            _ => Err("invalid directories command"),
        },
        _ => Err("unknown or incomplete command"),
    }
}

fn add(path: &str, flags: &[String]) -> Result<DirectoryOptions, &'static str> {
    let absolute = absolute(path).map_err(|_| "cannot resolve directory path")?;
    let path = absolute
        .into_os_string()
        .into_string()
        .map_err(|_| "expected a Unicode directory path")?;
    let name = Path::new(&path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("Protected directory")
        .to_owned();
    let mut options = DirectoryOptions {
        path,
        name,
        recursive: false,
        exclusions: Vec::new(),
        profile: ProtectionProfile::Observe,
        debounce_ms: 200,
    };
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        match flag.as_str() {
            "--recursive" => options.recursive = true,
            "--name" => options.name = flags.next().ok_or("missing directory name")?.clone(),
            "--exclude" => options
                .exclusions
                .push(flags.next().ok_or("missing exclusion path")?.clone()),
            "--debounce-ms" => {
                options.debounce_ms = flags
                    .next()
                    .ok_or("missing debounce time")?
                    .parse()
                    .map_err(|_| "invalid debounce time")?;
            }
            "--profile" => {
                options.profile = match flags.next().map(String::as_str) {
                    Some("observe") => ProtectionProfile::Observe,
                    Some("standard") => ProtectionProfile::Standard,
                    Some("active") => ProtectionProfile::Active,
                    Some("strict") => ProtectionProfile::Strict,
                    _ => return Err("invalid protection profile"),
                };
            }
            _ => return Err("unknown directory option"),
        }
    }
    Ok(options)
}

fn display(payload: Payload, json: bool) -> serde_json::Result<()> {
    if json {
        println!("{}", serde_json::to_string(&payload)?);
    } else {
        match payload {
            Payload::Version(version) => {
                println!("fortress-service {version} protocol={PROTOCOL_VERSION}")
            }
            Payload::Added { id } => println!("{id}"),
            Payload::Done => println!("OK"),
            Payload::Status(status) => {
                println!(
                    "{:?} — {} active of {} directories",
                    status.state, status.active_count, status.directory_count
                );
                if let Some(error) = status.last_error {
                    println!("Last error: {error}");
                }
            }
            Payload::Directories(directories) => {
                for directory in directories {
                    println!(
                        "{}\t{:?}\t{}",
                        directory.id, directory.state, directory.name
                    );
                }
            }
            Payload::Directory(details) => println!("{}", serde_json::to_string_pretty(&details)?),
            Payload::Diagnostics(diagnostics) => {
                println!("{}", serde_json::to_string_pretty(&diagnostics)?)
            }
            Payload::Backup(value) | Payload::Risk(value) => {
                println!("{}", serde_json::to_string_pretty(&value)?)
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_commands_preserve_the_uuid_and_reject_invalid_arguments() {
        let id = DirectoryId::new();
        let args = vec!["directories".into(), "pause".into(), id.to_string()];
        assert_eq!(parse(&args), Ok(Command::Pause { id }));
        assert!(parse(&["directories".into(), "remove".into(), "missing".into()]).is_err());
    }
}
