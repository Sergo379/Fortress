use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use fortress_core::DirectoryId;
use fortress_ipc::JournalFilter;
use serde::Serialize;
use serde_json::{Value, json};

use crate::is_link;
use crate::settings::verify_components;
use crate::watcher::unix_ms;

const LOG_LIMIT: u64 = 1024 * 1024;

#[derive(Clone)]
pub struct Journal(Arc<Mutex<Output>>);

struct Output {
    file: File,
    written: u64,
}

impl Journal {
    pub fn open(state: &Path) -> io::Result<Self> {
        let directory = state.join("logs");
        match fs::create_dir(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        verify_components(&directory)?;
        let path = directory.join("service.log");
        match fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.is_file() || is_link(&metadata) => {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut written = file.metadata()?.len();
        if written >= LOG_LIMIT {
            file.flush()?;
            file.set_len(0)?;
            written = 0;
        }
        file.seek(SeekFrom::End(0))?;
        Ok(Self(Arc::new(Mutex::new(Output { file, written }))))
    }

    pub fn write(&self, level: &str, code: &str, id: Option<DirectoryId>, os_error: Option<i32>) {
        let mut output = self.0.lock().expect("service journal lock");
        let mut line = format!("unix_ms={} level={level} code={code}", unix_ms());
        if let Some(id) = id {
            line.push_str(&format!(" directory_id={id}"));
        }
        if let Some(error) = os_error {
            line.push_str(&format!(" os_error={error}"));
        }
        line.push('\n');
        if output.written + line.len() as u64 > LOG_LIMIT {
            if output
                .file
                .set_len(0)
                .and_then(|()| output.file.seek(SeekFrom::Start(0)))
                .is_err()
            {
                return;
            }
            output.written = 0;
        }
        if output.file.write_all(line.as_bytes()).is_ok() {
            output.written += line.len() as u64;
        }
    }

    pub fn read(&self, filter: &JournalFilter) -> io::Result<Value> {
        let limit = usize::from(filter.page.limit.unwrap_or(30));
        if !(1..=100).contains(&limit)
            || filter.search.as_ref().is_some_and(|q| q.len() > 256)
            || matches!((filter.earliest, filter.latest), (Some(a), Some(b)) if a > b)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut output = self.0.lock().expect("service journal lock");
        let result = (|| {
            let mut total = 0usize;
            scan(&mut output.file, filter, |_| {
                total += 1;
            })?;
            let end = total.saturating_sub(filter.page.offset as usize);
            let start = end.saturating_sub(limit);
            let mut items = Vec::with_capacity(limit);
            let mut index = 0;
            scan(&mut output.file, filter, |entry| {
                if (start..end).contains(&index) {
                    items.push(entry);
                }
                index += 1;
            })?;
            items.reverse();
            Ok(
                json!({"items":items,"next_offset": (start > 0).then_some(filter.page.offset.saturating_add(limit as u32))}),
            )
        })();
        output.file.seek(SeekFrom::End(0))?;
        result
    }
}

#[derive(Serialize)]
struct Entry {
    utc_ms: u64,
    level: String,
    category: &'static str,
    code: String,
    directory: Option<DirectoryId>,
    os_error: Option<i32>,
}

fn scan(file: &mut File, filter: &JournalFilter, mut visit: impl FnMut(Entry)) -> io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let search = filter
        .search
        .as_ref()
        .map(|value| value.to_ascii_lowercase());
    for line in BufReader::new(file.take(LOG_LIMIT)).lines() {
        let line = line?;
        let mut fields = line.split_ascii_whitespace();
        let Some(timestamp) = fields
            .next()
            .and_then(|value| value.strip_prefix("unix_ms="))
            .and_then(|value| value.parse::<u64>().ok())
        else {
            continue;
        };
        let Some(level) = fields.next().and_then(|value| value.strip_prefix("level=")) else {
            continue;
        };
        let Some(code) = fields.next().and_then(|value| value.strip_prefix("code=")) else {
            continue;
        };
        let mut directory = None;
        let mut os_error = None;
        for field in fields {
            if let Some(value) = field.strip_prefix("directory_id=") {
                directory = value.parse().ok();
            }
            if let Some(value) = field.strip_prefix("os_error=") {
                os_error = value.parse().ok();
            }
        }
        let category = match code.split('_').next() {
            Some("RISK" | "INCIDENT" | "KERNEL") => "protection",
            Some("ADMIN" | "IPC" | "MANAGEMENT") => "access",
            Some("BACKUP" | "STORAGE") => "backup",
            Some("RECOVERY" | "RESTORE") => "recovery",
            Some("DIRECTORY" | "MONITOR") => "monitoring",
            _ => "service",
        };
        if filter.level.as_ref().is_some_and(|value| value != level)
            || filter
                .category
                .as_ref()
                .is_some_and(|value| value != category)
            || filter.directory.is_some_and(|id| Some(id) != directory)
            || filter.earliest.is_some_and(|value| timestamp < value)
            || filter.latest.is_some_and(|value| timestamp > value)
            || search
                .as_ref()
                .is_some_and(|value| !line.to_ascii_lowercase().contains(value))
        {
            continue;
        }
        visit(Entry {
            utc_ms: timestamp,
            level: level.to_owned(),
            code: code.to_owned(),
            category,
            directory,
            os_error,
        });
    }
    Ok(())
}
