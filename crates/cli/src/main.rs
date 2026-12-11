#![forbid(unsafe_code)]

mod backup;
mod management;
mod recovery;
mod risk;

use std::path::{Path, absolute};
use std::process::ExitCode;

use fortress_core::{DirectoryId, ProtectionProfile};
use fortress_ipc::{
    AdminCommand, Client, Command, DirectoryOptions, PRODUCT_VERSION, PROTOCOL_VERSION, Password,
    Payload, RemoteCommand, ReplyError, TrustedOperation,
};

const HELP: &str = "\
Usage: fortress-cli [--endpoint NAME] [--json] <command>
  status                             Service state and capabilities
  version                            Version of the running service
  --version                          Version of this CLI
  diagnostics                        Event and queue counters
  capabilities                       Available protection and recovery features
  admin status | enroll | change | idle SECONDS
  admin run <command>                Authenticate, run one command and log out
  admin run maintenance DIRECTORY SECONDS | end-maintenance DIRECTORY
  admin run scoped-maintenance DIRECTORY SECONDS OPERATION REASON | maintenance-rules
  admin run trust DIRECTORY EXE create|modify|rename|remove SECONDS
  admin run verify-trust ID | revoke-trust ID
  admin run trusted-rules
  admin run config show|export|history SCOPE
  admin run config preview SCOPE JSON
  admin run config apply SCOPE EXPECTED JSON
  admin run config preview-rollback SCOPE REVISION
  admin run config rollback SCOPE EXPECTED REVISION
  admin run config storage
  remote status
  admin run remote details|test|sync|pause|resume|history|points|list-remote
  admin run remote configure REVISION PROFILE_JSON [--keep-secret]
  admin run remote remove REVISION
  directories list                   List protected directories
  directories show ID                State, settings and counters of a directory
  directories add PATH [--name NAME] [--recursive] [--exclude RELATIVE_PATH]...
                       [--debounce-ms 0..5000] [--profile observe|standard|active|strict]
  directories remove|pause|resume ID
  backup status | overview | create DIRECTORY | jobs [--before ID] [--limit N] | job ID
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
  restore start PLAN [--incident INCIDENT] | jobs | status JOB | cancel JOB
  storage status | verify [--snapshot ID | --object ID] | prune --dry-run|--apply
  storage keys export|import VAULT_PATH CONTAINER_PATH STATE_DIR
  risk status | diagnostics | directory ID | explain ID
  incidents list [--active] [--limit N] [--offset N] | info ID
  incidents history ID | versions ID [--limit N] [--offset N]
  incidents resolve ID --outcome benign|reviewed
  admin run incidents refuse-recovery ID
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
    if let [group, keys, operation, vault, envelope, state] = remaining
        && group == "storage"
        && keys == "keys"
        && matches!(operation.as_str(), "export" | "import")
    {
        return recovery::keys(operation, vault, envelope, state);
    }
    if let [group, action, args @ ..] = remaining
        && group == "admin"
    {
        return render(admin(&mut client, action, args), json);
    }
    let command = match parse(remaining) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("INVALID_ARGUMENTS: {error}\nUse fortress-cli --help.");
            return ExitCode::from(2);
        }
    };
    render(client.request(command), json)
}

fn render(result: Result<Payload, ReplyError>, json: bool) -> ExitCode {
    match result {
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
                "ADMIN_SESSION_REQUIRED" => {
                    " Use admin enroll on first use and admin run for privileged commands."
                }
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

fn prompt(label: &str) -> Result<Password, ReplyError> {
    rpassword::prompt_password(label)
        .map(Password::new)
        .map_err(|error| ReplyError::io("ADMIN_TERMINAL_UNAVAILABLE", &error))
}

fn new_password() -> Result<Password, ReplyError> {
    let secret = prompt("New Fortress passphrase: ")?;
    if secret != prompt("Repeat Fortress passphrase: ")? {
        return Err(ReplyError::code("ADMIN_PASSWORDS_DIFFER"));
    }
    Ok(secret)
}

fn admin(client: &mut Client, action: &str, args: &[String]) -> Result<Payload, ReplyError> {
    let invalid = || ReplyError::code("INVALID_ADMIN_ARGUMENTS");
    let operation = match (action, args) {
        ("status", []) => return client.request(Command::Admin(AdminCommand::Status)),
        ("enroll", []) => {
            return client.request(Command::Admin(AdminCommand::Enroll(new_password()?)));
        }
        ("change", []) => Command::Admin(AdminCommand::Change(new_password()?)),
        ("idle", [seconds]) => Command::Admin(AdminCommand::SetIdle {
            seconds: seconds.parse().map_err(|_| invalid())?,
        }),
        ("run", [name, directory, seconds]) if name == "maintenance" => {
            Command::Admin(AdminCommand::Maintenance {
                directory: directory.parse().map_err(|_| invalid())?,
                seconds: seconds.parse().map_err(|_| invalid())?,
            })
        }
        ("run", [name, directory, seconds, operation, reason]) if name == "scoped-maintenance" => {
            Command::Admin(AdminCommand::MaintenanceScoped {
                directory: directory.parse().map_err(|_| invalid())?,
                seconds: seconds.parse().map_err(|_| invalid())?,
                operation: trusted_operation(operation).ok_or_else(invalid)?,
                reason: reason.clone(),
            })
        }
        ("run", [name, directory]) if name == "end-maintenance" => {
            Command::Admin(AdminCommand::EndMaintenance {
                directory: directory.parse().map_err(|_| invalid())?,
            })
        }
        ("run", [name, directory, executable, operation, seconds]) if name == "trust" => {
            Command::Admin(AdminCommand::Trust {
                directory: directory.parse().map_err(|_| invalid())?,
                executable: absolute(executable)
                    .map_err(|_| invalid())?
                    .into_os_string()
                    .into_string()
                    .map_err(|_| invalid())?,
                operation: trusted_operation(operation).ok_or_else(invalid)?,
                seconds: seconds.parse().map_err(|_| invalid())?,
            })
        }
        ("run", [name, id]) if matches!(name.as_str(), "verify-trust" | "revoke-trust") => {
            let id = id.parse().map_err(|_| invalid())?;
            Command::Admin(if name == "verify-trust" {
                AdminCommand::VerifyTrust { id }
            } else {
                AdminCommand::RevokeTrust { id }
            })
        }
        ("run", [group, operation, revision, file, flags @ ..])
            if group == "remote" && operation == "configure" =>
        {
            let profile = Box::new(management::document(file).map_err(|_| invalid())?);
            let expected = revision.parse().map_err(|_| invalid())?;
            let password = match flags {
                [] => Some(prompt("SFTP password: ")?),
                [flag] if flag == "--keep-secret" => None,
                _ => return Err(invalid()),
            };
            Command::Remote(RemoteCommand::Configure {
                expected,
                profile,
                password,
            })
        }
        ("run", [name]) if name == "trusted-rules" => Command::Admin(AdminCommand::TrustedRules),
        ("run", [name]) if name == "maintenance-rules" => {
            Command::Admin(AdminCommand::MaintenanceRules)
        }
        ("run", [_, ..]) => parse(args).map_err(|_| invalid())?,
        _ => return Err(invalid()),
    };
    let secret = prompt("Fortress passphrase: ")?;
    let Payload::Session(token) = client.request(Command::Admin(AdminCommand::Login(secret)))?
    else {
        return Err(ReplyError::code("INVALID_ADMIN_REPLY"));
    };
    client.set_session(token);
    let revokes_sessions = matches!(
        operation,
        Command::Admin(AdminCommand::Change(_) | AdminCommand::SetIdle { .. })
    );
    let result = client.request(operation);
    if result.is_err() || !revokes_sessions {
        let _ = client.request(Command::Admin(AdminCommand::Logout));
    }
    if matches!(args,[group,op,_] if group=="config" && op=="export") {
        result.and_then(|payload| match payload {
            Payload::Admin(data) => data
                .get("configuration")
                .cloned()
                .map(Payload::Admin)
                .ok_or_else(|| ReplyError::code("INVALID_CONFIGURATION_REPLY")),
            _ => Err(ReplyError::code("INVALID_CONFIGURATION_REPLY")),
        })
    } else {
        result
    }
}

fn trusted_operation(value: &str) -> Option<TrustedOperation> {
    Some(match value {
        "create" => TrustedOperation::Create,
        "modify" => TrustedOperation::Modify,
        "rename" => TrustedOperation::Rename,
        "remove" => TrustedOperation::Remove,
        _ => return None,
    })
}

fn parse(args: &[String]) -> Result<Command, &'static str> {
    match args {
        [group, rest @ ..] if group == "config" => management::configuration(rest),
        [group, rest @ ..] if group == "remote" => management::remote(rest),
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
        [command] if command == "capabilities" => Ok(Command::ProtectionCapabilities),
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
    if matches!(payload, Payload::Session(_)) {
        return Ok(());
    }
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
            Payload::DirectoryDashboard(details) => {
                println!("{}", serde_json::to_string_pretty(&details)?)
            }
            Payload::Diagnostics(diagnostics) => {
                println!("{}", serde_json::to_string_pretty(&diagnostics)?)
            }
            Payload::Backup(value)
            | Payload::Risk(value)
            | Payload::Admin(value)
            | Payload::Journal(value) => {
                println!("{}", serde_json::to_string_pretty(&value)?)
            }
            Payload::ProtectionCapabilities(value) => {
                println!("{}", serde_json::to_string_pretty(&value)?)
            }
            Payload::Session(_) => unreachable!(),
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
