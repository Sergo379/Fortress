use std::path::absolute;
use std::process::ExitCode;
use std::str::FromStr;

use fortress_ipc::{
    ConflictPolicy, FileFilter, Page, RecoveryCommand, RestoreRequest, RestoreSource,
    SnapshotFilter,
};

type Parse<T> = Result<T, &'static str>;

pub fn parse(group: &str, command: &str, args: &[String]) -> Parse<RecoveryCommand> {
    match (group, command) {
        ("snapshots", "list") => {
            let mut filter = SnapshotFilter::default();
            let mut iter = args.iter();
            while let Some(flag) = iter.next() {
                if flag == "--asc" {
                    filter.ascending = true;
                    continue;
                }
                let value = iter.next().ok_or("missing option value")?;
                match flag.as_str() {
                    "--id" => filter.id = Some(parsed(value)?),
                    "--directory" => filter.directory = Some(parsed(value)?),
                    "--from" => filter.earliest = Some(parsed(value)?),
                    "--to" => filter.latest = Some(parsed(value)?),
                    "--kind" => filter.kind = Some(value.clone()),
                    "--state" => filter.state = Some(value.clone()),
                    _ => page_flag(&mut filter.page, flag, value)?,
                }
            }
            Ok(RecoveryCommand::Snapshots(filter))
        }
        ("snapshots", "browse") => {
            let (id, args) = identify(args)?;
            let mut page = Page::default();
            let mut parent = String::new();
            for (flag, value) in options(args)? {
                if flag == "--parent" {
                    parent = value.clone();
                } else {
                    page_flag(&mut page, flag, value)?;
                }
            }
            Ok(RecoveryCommand::Browse { id, parent, page })
        }
        ("files", "search") => {
            let mut filter = FileFilter::default();
            for (flag, value) in options(args)? {
                match flag.as_str() {
                    "--name" => filter.name = Some(value.clone()),
                    "--contains" => filter.contains = Some(value.clone()),
                    "--path" => filter.path = Some(value.clone()),
                    "--directory" => filter.directory = Some(parsed(value)?),
                    "--file" => filter.file = Some(parsed(value)?),
                    "--from" => filter.earliest = Some(parsed(value)?),
                    "--to" => filter.latest = Some(parsed(value)?),
                    _ => page_flag(&mut filter.page, flag, value)?,
                }
            }
            Ok(RecoveryCommand::Search(filter))
        }
        ("files", "versions") => {
            let (id, args) = identify(args)?;
            Ok(RecoveryCommand::Versions {
                id,
                page: page(args)?,
            })
        }
        ("files", "references") => {
            let (id, args) = identify(args)?;
            Ok(RecoveryCommand::References {
                id,
                page: page(args)?,
            })
        }
        ("restore", "plan" | "file" | "directory") => {
            plan(command, args).map(RecoveryCommand::Plan)
        }
        ("restore", "jobs") => Ok(RecoveryCommand::Jobs(page(args)?)),
        ("restore", "start") => match args {
            [id] => Ok(RecoveryCommand::Start { plan: parsed(id)? }),
            [id, flag, incident] if flag == "--incident" => Ok(RecoveryCommand::StartForIncident {
                plan: parsed(id)?,
                incident: parsed(incident)?,
            }),
            _ => Err("expected a plan UUID and optional --incident UUID"),
        },
        ("restore", "status") => {
            let (job, rest) = identify(args)?;
            Ok(RecoveryCommand::Status {
                job,
                page: page(rest)?,
            })
        }
        ("restore", "cancel") => match args {
            [id] => Ok(RecoveryCommand::Cancel { job: parsed(id)? }),
            _ => Err("expected a job UUID"),
        },
        _ => Err("unknown recovery command"),
    }
}

fn plan(command: &str, args: &[String]) -> Parse<RestoreRequest> {
    let mut snapshot = None;
    let mut version = None;
    let mut original = None;
    let mut item = None;
    let mut destination = None;
    let mut subdirectory = None;
    let mut bytes_per_second = None;
    let mut paths = Vec::new();
    let mut policy = None;
    let args = args.strip_prefix(&["--dry-run".to_owned()]).unwrap_or(args);
    for (flag, value) in options(args)? {
        match flag.as_str() {
            "--snapshot" if snapshot.is_none() => snapshot = Some(parsed(value)?),
            "--version" if version.is_none() => version = Some(parsed(value)?),
            "--original" if original.is_none() => original = Some(parsed(value)?),
            "--item" if item.is_none() => item = Some(parsed(value)?),
            "--path" => paths.push(value.clone()),
            "--to-directory" if destination.is_none() => destination = Some(parsed(value)?),
            "--into" if subdirectory.is_none() => subdirectory = Some(value.clone()),
            "--bytes-per-second" if bytes_per_second.is_none() => {
                bytes_per_second = Some(parsed(value)?)
            }
            "--conflict" if policy.is_none() => {
                policy = Some(match value.as_str() {
                    "skip" => ConflictPolicy::Skip,
                    "rename" => ConflictPolicy::Rename,
                    "overwrite" => ConflictPolicy::Overwrite,
                    "preserve-both" => ConflictPolicy::PreserveBoth,
                    "fail-on-conflict" => ConflictPolicy::FailOnConflict,
                    _ => return Err("invalid conflict policy"),
                });
            }
            _ => return Err("unknown or duplicate recovery option"),
        }
    }
    let source = match (snapshot, version, original, item) {
        (Some(id), None, None, None) if command != "file" || !paths.is_empty() => {
            RestoreSource::Snapshot { id, paths }
        }
        (None, Some(id), None, None) if paths.is_empty() && command != "directory" => {
            RestoreSource::Version { id }
        }
        (None, None, Some(job), Some(item)) if paths.is_empty() && command != "directory" => {
            RestoreSource::Original { job, item }
        }
        _ => {
            return Err(
                "select one snapshot (and paths for restore file), version, or saved original",
            );
        }
    };
    Ok(RestoreRequest {
        source,
        destination,
        subdirectory,
        policy: policy.unwrap_or_default(),
        bytes_per_second,
    })
}

fn options(args: &[String]) -> Parse<impl Iterator<Item = (&String, &String)>> {
    let (pairs, remainder) = args.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("missing option value");
    }
    Ok(pairs.iter().map(|[flag, value]| (flag, value)))
}

fn identify<T: FromStr>(args: &[String]) -> Parse<(T, &[String])> {
    let (id, rest) = args.split_first().ok_or("expected a UUID")?;
    Ok((parsed(id)?, rest))
}

fn parsed<T: FromStr>(value: &str) -> Parse<T> {
    value.parse().map_err(|_| "invalid UUID or number")
}

fn page(args: &[String]) -> Parse<Page> {
    let mut page = Page::default();
    for (flag, value) in options(args)? {
        page_flag(&mut page, flag, value)?;
    }
    Ok(page)
}

fn page_flag(page: &mut Page, flag: &str, value: &str) -> Parse<()> {
    match flag {
        "--offset" => page.offset = parsed(value)?,
        "--limit" => page.limit = Some(parsed(value)?),
        _ => return Err("unknown list or page option"),
    }
    Ok(())
}

pub fn keys(operation: &str, vault: &str, envelope: &str, state: &str) -> ExitCode {
    let run = || -> std::io::Result<_> {
        let service = std::env::current_exe()?.with_file_name(if cfg!(windows) {
            "fortress-service.exe"
        } else {
            "fortress-service"
        });
        std::process::Command::new(service)
            .arg("keys")
            .arg(operation)
            .arg(absolute(vault)?)
            .arg(absolute(envelope)?)
            .arg(absolute(state)?)
            .status()
    };
    match run() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("KEY_RECOVERY_SERVICE_LAUNCH_FAILED: {error}");
            ExitCode::FAILURE
        }
    }
}
