use std::fs::File;
use std::io::Read;

use fortress_core::DirectoryId;
use fortress_ipc::{Command, ConfigurationCommand as Config, Page, RemoteCommand as Remote};
use serde::de::DeserializeOwned;

pub fn configuration(args: &[String]) -> Result<Command, &'static str> {
    match args {
        [operation] if operation == "storage" => Ok(Command::Configuration(Config::Storage)),
        [operation, target, rest @ ..] => {
            let directory = scope(target)?;
            let command = match (operation.as_str(), rest) {
                ("show" | "export", []) => Config::Read { directory },
                ("history", args) => Config::History {
                    directory,
                    page: page(args)?,
                },
                ("preview", [file]) => Config::Preview {
                    directory,
                    configuration: Box::new(document(file)?),
                },
                ("apply", [expected, file]) => Config::Apply {
                    directory,
                    expected: expected.clone(),
                    configuration: Box::new(document(file)?),
                },
                ("preview-rollback", [revision]) => Config::PreviewRollback {
                    directory,
                    revision: revision.parse().map_err(|_| "invalid revision")?,
                },
                ("rollback", [expected, revision]) => Config::Rollback {
                    directory,
                    expected: expected.clone(),
                    revision: revision.parse().map_err(|_| "invalid revision")?,
                },
                _ => return Err("invalid configuration command"),
            };
            Ok(Command::Configuration(command))
        }
        _ => Err("expected a configuration operation and scope"),
    }
}

pub fn remote(args: &[String]) -> Result<Command, &'static str> {
    let command = match args {
        [op, rest @ ..] => match (op.as_str(), rest) {
            ("status", []) => Remote::Status,
            ("details", []) => Remote::Details,
            ("test", []) => Remote::Test,
            ("sync", []) => Remote::Sync,
            ("pause", []) => Remote::Pause,
            ("resume", []) => Remote::Resume,
            ("remove", [revision]) => Remote::Remove {
                expected: revision.parse().map_err(|_| "invalid revision")?,
            },
            ("history", args) => Remote::History(page(args)?),
            ("points", args) => Remote::Points(page(args)?),
            ("list-remote", args) => Remote::ListRemote(page(args)?),
            _ => return Err("invalid remote command"),
        },
        _ => return Err("expected a remote operation"),
    };
    Ok(Command::Remote(command))
}

pub fn document<T: DeserializeOwned>(filename: &str) -> Result<T, &'static str> {
    let file = File::open(filename).map_err(|_| "could not read JSON file")?;
    let mut bytes = Vec::new();
    file.take(16385)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read JSON file")?;
    if bytes.len() > 16384 {
        return Err("JSON file exceeds 16 KiB");
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid JSON configuration")
}

fn scope(value: &str) -> Result<Option<DirectoryId>, &'static str> {
    if value == "global" {
        Ok(None)
    } else {
        value
            .parse()
            .map(Some)
            .map_err(|_| "expected global or a directory UUID")
    }
}

fn page(args: &[String]) -> Result<Page, &'static str> {
    match args {
        [] => Ok(Page::default()),
        [offset] => Ok(Page {
            offset: offset.parse().map_err(|_| "invalid offset")?,
            limit: Some(24),
        }),
        _ => Err("expected optional page offset"),
    }
}
