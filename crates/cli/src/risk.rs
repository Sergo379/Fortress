use fortress_core::DirectoryId;
use fortress_ipc::{DetectionPolicy, Page, ReviewOutcome, RiskCommand};
use std::{io::Read, str::FromStr};

type Parse<T> = Result<T, &'static str>;

pub fn parse(group: &str, command: &str, args: &[String]) -> Parse<RiskCommand> {
    match (group, command, args) {
        ("risk", "status", []) => Ok(RiskCommand::Status),
        ("risk", "diagnostics", []) => Ok(RiskCommand::Diagnostics),
        ("risk", "directory" | "explain", [id]) => Ok(RiskCommand::Directory { id: typed(id)? }),
        ("incidents", "list", _) => {
            let active = args.first().is_some_and(|arg| arg == "--active");
            Ok(RiskCommand::Incidents {
                active,
                page: page(&args[usize::from(active)..])?,
            })
        }
        ("incidents", "info", [id]) => Ok(RiskCommand::Incident { id: typed(id)? }),
        ("incidents", "refuse-recovery", [id]) => {
            Ok(RiskCommand::RefuseRecovery { id: typed(id)? })
        }
        ("incidents", "history", [id, rest @ ..]) => Ok(RiskCommand::History {
            id: typed(id)?,
            page: page(rest)?,
        }),
        ("incidents", "versions", [id, rest @ ..]) => Ok(RiskCommand::Versions {
            id: typed(id)?,
            page: page(rest)?,
        }),
        ("incidents", "resolve", [id, flag, outcome]) if flag == "--outcome" => {
            Ok(RiskCommand::Resolve {
                id: typed(id)?,
                outcome: match outcome.as_str() {
                    "benign" => ReviewOutcome::Benign,
                    "reviewed" => ReviewOutcome::Reviewed,
                    _ => return Err("invalid review outcome"),
                },
            })
        }
        ("policies", "list", _) => Ok(RiskCommand::Policies(page(args)?)),
        ("policies", "show", []) => Ok(RiskCommand::Policy { directory: None }),
        ("policies", "show", [id]) => Ok(RiskCommand::Policy {
            directory: scope(id)?,
        }),
        ("policies", "validate", [flag, path]) if flag == "--file" => {
            Ok(RiskCommand::Validate(policy(path)?))
        }
        ("policies", "update", [id, flag, path]) if flag == "--file" => Ok(RiskCommand::Update {
            directory: scope(id)?,
            policy: policy(path)?,
        }),
        _ => Err("unknown or incomplete risk/policy/incident command"),
    }
}
fn scope(value: &str) -> Parse<Option<DirectoryId>> {
    if value == "global" {
        Ok(None)
    } else {
        typed(value).map(Some)
    }
}
fn typed<T: FromStr>(value: &str) -> Parse<T> {
    value.parse().map_err(|_| "invalid UUID or number")
}
fn page(args: &[String]) -> Parse<Page> {
    let (pairs, remainder) = args.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err("missing page option value");
    }
    let mut page = Page::default();
    for [option, value] in pairs {
        match option.as_str() {
            "--limit" => page.limit = Some(typed(value)?),
            "--offset" => page.offset = typed(value)?,
            _ => return Err("invalid page option"),
        }
    }
    Ok(page)
}
fn policy(path: &str) -> Parse<DetectionPolicy> {
    let file = std::fs::File::open(path).map_err(|_| "cannot open policy file")?;
    let mut bytes = Vec::new();
    file.take(8193)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read policy file")?;
    if bytes.len() > 8192 {
        return Err("policy file exceeds 8192 bytes");
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&bytes);
    serde_json::from_slice(bytes).map_err(|_| "invalid detection policy JSON")
}
