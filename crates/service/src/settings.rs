use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use fortress_core::{AppConfig, DirectoryConfig, DirectoryId, ProtectionPolicy, RelativePath};
use fortress_ipc::{DirectoryOptions, ReplyError};
use serde::{Deserialize, Serialize};

use crate::{is_link, path_starts_with};

pub const MAX_DIRECTORIES: usize = 16;
pub const MAX_TRACKED_ENTRIES: usize = 16_384;
const FORMAT: u16 = 1;
const MAX_CONFIG: u64 = 1024 * 1024;
const MAX_FIELD: usize = 8192;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SavedDirectory {
    pub id: DirectoryId,
    pub options: DirectoryOptions,
    pub paused: bool,
}

impl SavedDirectory {
    pub fn native(&self) -> DirectoryConfig {
        DirectoryConfig {
            id: self.id,
            root: PathBuf::from(&self.options.path),
            recursive: self.options.recursive,
            policy: ProtectionPolicy {
                profile: self.options.profile,
            },
        }
    }

    pub fn ignores(&self, relative: &Path) -> bool {
        self.options
            .exclusions
            .iter()
            .any(|prefix| path_starts_with(relative, Path::new(prefix)))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    format: u16,
    pub directories: Vec<SavedDirectory>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            format: FORMAT,
            directories: Vec::new(),
        }
    }
}

pub struct Store {
    root: PathBuf,
    #[cfg(target_os = "linux")]
    socket: PathBuf,
    _lock: File,
}

impl Store {
    pub fn open(root: &Path, endpoint: &str) -> io::Result<Self> {
        #[cfg(windows)]
        let _ = endpoint;
        validate_absolute(root).map_err(io::Error::other)?;
        if !root.exists() {
            verify_components(root.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(root)?;
            }
            #[cfg(windows)]
            fs::create_dir(root)?;
        }
        verify_components(root)?;
        let root = fs::canonicalize(root)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::metadata(&root)?;
            if metadata.uid() != fortress_platform_linux::socket::current_uid()
                || metadata.mode() & 0o077 != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "state directory must be private to service account",
                ));
            }
        }
        let lock = root.join("instance.lock");
        reject_link(&lock)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock)?;
        lock.try_lock().map_err(io::Error::other)?;
        Ok(Self {
            root,
            #[cfg(target_os = "linux")]
            socket: PathBuf::from(endpoint),
            _lock: lock,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn load(&self) -> Result<Settings, ReplyError> {
        let path = self.root.join("directories.json");
        reject_link(&path).map_err(|error| ReplyError::io("CONFIG_READ_FAILED", &error))?;
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Settings::default()),
            Err(error) => return Err(ReplyError::io("CONFIG_READ_FAILED", &error)),
        };
        let mut bytes = Vec::new();
        file.take(MAX_CONFIG + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| ReplyError::io("CONFIG_READ_FAILED", &error))?;
        if bytes.len() as u64 > MAX_CONFIG {
            return Err(ReplyError::code("CONFIG_CORRUPT"));
        }
        let settings: Settings =
            serde_json::from_slice(&bytes).map_err(|_| ReplyError::code("CONFIG_CORRUPT"))?;
        self.validate(&settings)?;
        Ok(settings)
    }

    pub fn save(&self, settings: &Settings) -> Result<(), ReplyError> {
        self.validate(settings)?;
        let temporary = self.root.join("directories.json.pending");
        let target = self.root.join("directories.json");
        let write = || -> io::Result<()> {
            // A previous crash can leave a sibling pending file. The process lock
            // and protected state directory make removal of this exact name safe.
            reject_link(&temporary)?;
            match fs::remove_file(&temporary) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            serde_json::to_writer_pretty(&mut file, settings).map_err(io::Error::other)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            reject_link(&target)?;
            fs::rename(&temporary, &target)?;
            #[cfg(target_os = "linux")]
            if let Err(error) = File::open(&self.root).and_then(|directory| directory.sync_all()) {
                eprintln!(
                    "level=WARN code=CONFIG_DIRECTORY_SYNC_FAILED os_error={:?}",
                    error.raw_os_error()
                );
            }
            Ok(())
        };
        write().map_err(|error| ReplyError::io("CONFIG_WRITE_FAILED", &error))
    }

    fn validate(&self, settings: &Settings) -> Result<(), ReplyError> {
        validate(settings, &self.root)?;
        #[cfg(target_os = "linux")]
        if settings
            .directories
            .iter()
            .any(|directory| self.socket.starts_with(Path::new(&directory.options.path)))
        {
            return Err(ReplyError::code("CONFIG_OVERLAPPING_ROOTS"));
        }
        Ok(())
    }
}

fn reject_link(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || is_link(&metadata) => {
            Err(io::ErrorKind::PermissionDenied.into())
        }
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

pub fn normalize(options: &mut DirectoryOptions) -> Result<(), ReplyError> {
    validate_options(options)?;
    let path = Path::new(&options.path);
    match verify_components(path) {
        Ok(()) => {
            options.path = fs::canonicalize(path)
                .map_err(|error| ReplyError::io("CONFIG_INVALID_ROOT", &error))?
                .into_os_string()
                .into_string()
                .map_err(|_| ReplyError::code("CONFIG_INVALID_ROOT"))?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Unavailable roots can be configured and attached when they appear.
            options.path = path
                .components()
                .collect::<PathBuf>()
                .into_os_string()
                .into_string()
                .map_err(|_| ReplyError::code("CONFIG_INVALID_ROOT"))?;
        }
        Err(error) => return Err(ReplyError::io("CONFIG_INVALID_ROOT", &error)),
    }
    validate_options(options)
}

pub fn verify_components(path: &Path) -> io::Result<()> {
    let ancestors: Vec<_> = path.ancestors().collect();
    for entry in ancestors.into_iter().rev() {
        let metadata = fs::symlink_metadata(entry)?;
        if !metadata.is_dir() || is_link(&metadata) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "directory path contains a link or reparse point",
            ));
        }
    }
    Ok(())
}

fn validate(settings: &Settings, state_root: &Path) -> Result<(), ReplyError> {
    if settings.format != FORMAT {
        return Err(ReplyError::code("CONFIG_VERSION_MISMATCH"));
    }
    if settings.directories.len() > MAX_DIRECTORIES {
        return Err(ReplyError::code("DIRECTORY_LIMIT"));
    }
    let mut ids = HashSet::new();
    for (index, directory) in settings.directories.iter().enumerate() {
        validate_options(&directory.options)?;
        if !ids.insert(directory.id) {
            return Err(ReplyError::code("CONFIG_DUPLICATE_ID"));
        }
        let root = Path::new(&directory.options.path);
        if overlaps(root, state_root)
            || settings.directories[..index]
                .iter()
                .any(|other| overlaps(root, Path::new(&other.options.path)))
        {
            return Err(ReplyError::code("CONFIG_OVERLAPPING_ROOTS"));
        }
    }
    AppConfig {
        directories: settings
            .directories
            .iter()
            .map(SavedDirectory::native)
            .collect(),
        ..AppConfig::default()
    }
    .validate()
    .map_err(|error| ReplyError::code(error.code().as_str()))?;
    Ok(())
}

pub(crate) fn overlaps(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    let (left, right) = (windows_comparable(left), windows_comparable(right));
    #[cfg(windows)]
    let (left, right) = (left.as_path(), right.as_path());
    path_starts_with(left, right) || path_starts_with(right, left)
}

#[cfg(windows)]
fn windows_comparable(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    text.strip_prefix(r"\\?\")
        .map_or_else(|| path.to_owned(), PathBuf::from)
}

fn validate_options(options: &DirectoryOptions) -> Result<(), ReplyError> {
    validate_absolute(Path::new(&options.path))?;
    if options.path.len() > MAX_FIELD
        || options.path.chars().any(char::is_control)
        || options.name.trim().is_empty()
        || options.name.len() > 256
        || options.name.chars().any(char::is_control)
        || options.debounce_ms > 5000
        || options.exclusions.len() > 32
    {
        return Err(ReplyError::code("CONFIG_INVALID_OPTIONS"));
    }
    for path in &options.exclusions {
        if path.len() > 512
            || path.chars().any(char::is_control)
            || RelativePath::new(PathBuf::from(path)).is_err()
        {
            return Err(ReplyError::code("INVALID_EXCLUSION"));
        }
    }
    Ok(())
}

fn validate_absolute(path: &Path) -> Result<(), ReplyError> {
    if !path.is_absolute()
        || path.as_os_str().as_encoded_bytes().contains(&0)
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(ReplyError::code("CONFIG_INVALID_ROOT"));
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        if !matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
            || path.components().any(|part| matches!(part, Component::Normal(name) if name.to_string_lossy().contains(':')))
        {
            return Err(ReplyError::code("CONFIG_INVALID_ROOT"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_state_and_nested_roots_overlap() {
        let root = std::env::temp_dir();
        assert!(overlaps(&root.join("one"), &root.join("one/nested")));
        assert!(!overlaps(&root.join("one"), &root.join("two")));
    }

    #[cfg(windows)]
    #[test]
    fn windows_alias_and_case_compare_without_touching_the_disk() {
        assert!(overlaps(
            Path::new(r"C:\Files"),
            Path::new(r"\\?\c:\fILES\Sub")
        ));
        assert!(!overlaps(Path::new(r"C:\Files"), Path::new(r"C:\Files2")));
    }
}
