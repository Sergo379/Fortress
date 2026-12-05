use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use fortress_core::DirectoryId;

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
}
