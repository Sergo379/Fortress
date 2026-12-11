use std::io::Read;
use std::str::FromStr;

use fortress_core::{BackupJobId, DirectoryId, SnapshotId};
use fortress_ipc::{BackupCommand, BackupPolicy, VerifyTarget};

pub fn parse(group: &str, args: &[String]) -> Result<BackupCommand, &'static str> {
    match (group, args) {
        ("backup" | "storage", [verb]) if verb == "status" => Ok(BackupCommand::Status),
        ("backup", [verb]) if verb == "overview" => Ok(BackupCommand::Overview),
        ("backup", [verb, directory]) if verb == "create" => Ok(BackupCommand::Create {
            directory: id(directory)?,
        }),
        ("backup", [verb, flags @ ..]) if verb == "jobs" => {
            let (after, limit, _) = page::<BackupJobId>(flags, false)?;
            Ok(BackupCommand::Jobs { after, limit })
        }
        ("backup", [verb, job]) if verb == "job" => Ok(BackupCommand::Job { id: id(job)? }),
        ("backup", [verb, scope]) if verb == "policy" => Ok(BackupCommand::Policy {
            directory: directory(scope)?,
        }),
        ("backup", [verb]) if verb == "policy" => Ok(BackupCommand::Policy { directory: None }),
        ("backup", [verb, scope, option, path]) if verb == "set-policy" && option == "--file" => {
            let file = std::fs::File::open(path).map_err(|_| "cannot open policy file")?;
            let mut bytes = Vec::new();
            file.take(16_385)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read policy file")?;
            if bytes.len() > 16_384 {
                return Err("policy file is larger than 16 KiB");
            }
            let policy: BackupPolicy =
                serde_json::from_slice(&bytes).map_err(|_| "invalid policy JSON")?;
            if !policy.valid() {
                return Err("policy values are outside supported limits");
            }
            Ok(BackupCommand::SetPolicy {
                directory: directory(scope)?,
                policy,
            })
        }
        ("snapshots", [verb, flags @ ..]) if verb == "list" => {
            let (after, limit, directory) = page::<SnapshotId>(flags, true)?;
            Ok(BackupCommand::Snapshots {
                directory,
                after,
                limit,
            })
        }
        ("snapshots", [verb, snapshot]) if verb == "info" => {
            Ok(BackupCommand::Snapshot { id: id(snapshot)? })
        }
        ("snapshots", [verb, snapshot]) if verb == "pin" || verb == "unpin" => {
            Ok(BackupCommand::Pin {
                id: id(snapshot)?,
                pinned: verb == "pin",
            })
        }
        ("snapshots", [verb, version])
            if verb == "protect-version" || verb == "unprotect-version" =>
        {
            Ok(BackupCommand::Protect {
                id: id(version)?,
                protected: verb == "protect-version",
            })
        }
        ("storage", [verb]) if verb == "verify" => Ok(BackupCommand::Verify {
            target: VerifyTarget::Store,
        }),
        ("storage", [verb, flag, value]) if verb == "verify" && flag == "--snapshot" => {
            Ok(BackupCommand::Verify {
                target: VerifyTarget::Snapshot(id(value)?),
            })
        }
        ("storage", [verb, flag, value]) if verb == "verify" && flag == "--object" => {
            Ok(BackupCommand::Verify {
                target: VerifyTarget::Object(value.to_owned()),
            })
        }
        ("storage", [verb, flag])
            if verb == "prune" && (flag == "--dry-run" || flag == "--apply") =>
        {
            Ok(BackupCommand::Prune {
                dry_run: flag == "--dry-run",
            })
        }
        _ => Err("unknown backup command or incomplete arguments"),
    }
}

fn directory(scope: &str) -> Result<Option<DirectoryId>, &'static str> {
    if scope == "global" {
        Ok(None)
    } else {
        id(scope).map(Some)
    }
}

fn id<T: FromStr>(value: &str) -> Result<T, &'static str> {
    value.parse().map_err(|_| "expected a UUID")
}

fn page<T: FromStr>(
    flags: &[String],
    with_directory: bool,
) -> Result<(Option<T>, u16, Option<DirectoryId>), &'static str> {
    let mut before = None;
    let mut limit = 25;
    let mut directory = None;
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        let value = flags.next().ok_or("missing page option value")?;
        match flag.as_str() {
            "--before" => before = Some(id(value)?),
            "--limit" => limit = value.parse().map_err(|_| "invalid page limit")?,
            "--directory" if with_directory => directory = Some(id(value)?),
            _ => return Err("unknown page option"),
        }
    }
    if !(1..=100).contains(&limit) {
        return Err("page limit must be between 1 and 100");
    }
    Ok((before, limit, directory))
}
