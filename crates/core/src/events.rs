use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Error, MessageCode};

macro_rules! identifier {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(formatter)
            }
        }

        impl std::str::FromStr for $name {
            type Err = uuid::Error;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                value.parse().map(Self)
            }
        }
    };
}

identifier!(DirectoryId);
identifier!(EventId);
identifier!(IncidentId);
identifier!(FileId);
identifier!(VersionId);
identifier!(SnapshotId);
identifier!(BackupJobId);
identifier!(IntegrityCheckId);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelativePath(PathBuf);

impl RelativePath {
    pub fn new(path: PathBuf) -> Result<Self, Error> {
        if path.as_os_str().is_empty()
            || path.as_os_str().len() > 32_768
            || !path
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
        {
            return Err(Error::new(MessageCode::InvalidRelativePath));
        }
        Ok(Self(path))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOperation {
    Create,
    Modify,
    Remove,
    Rename,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ObjectKind {
    File,
    Directory,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EventSource {
    #[default]
    Unknown,
    WindowsDirectoryChanges,
    LinuxInotify,
}

impl FileOperation {
    pub const fn code(self) -> MessageCode {
        match self {
            Self::Create => MessageCode::FileCreated,
            Self::Modify => MessageCode::FileModified,
            Self::Remove => MessageCode::FileRemoved,
            Self::Rename => MessageCode::FileRenamed,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FileChange {
    Created(RelativePath),
    Modified(RelativePath),
    Removed(RelativePath),
    Renamed {
        from: RelativePath,
        to: RelativePath,
    },
}

impl FileChange {
    pub const fn operation(&self) -> FileOperation {
        match self {
            Self::Created(_) => FileOperation::Create,
            Self::Modified(_) => FileOperation::Modify,
            Self::Removed(_) => FileOperation::Remove,
            Self::Renamed { .. } => FileOperation::Rename,
        }
    }

    pub fn path(&self) -> &Path {
        match self {
            Self::Created(path) | Self::Modified(path) | Self::Removed(path) => path.as_path(),
            Self::Renamed { to, .. } => to.as_path(),
        }
    }
}

/// Opaque version evidence in the filesystem namespace of the watched root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileVersion {
    pub file_id: u64,
    pub creation_token: i64,
    pub change_token: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileEvent {
    pub id: EventId,
    pub directory_id: DirectoryId,
    pub observed_at: SystemTime,
    pub change: FileChange,
    pub process_id: Option<u32>,
    pub object: ObjectKind,
    pub source: EventSource,
    pub file_size: Option<u64>,
    pub previous_file_size: Option<u64>,
    pub modified_at: Option<SystemTime>,
    pub version: Option<FileVersion>,
    pub is_link: bool,
}

impl FileEvent {
    pub fn observed(directory_id: DirectoryId, change: FileChange) -> Self {
        Self {
            id: EventId::new(),
            directory_id,
            observed_at: SystemTime::now(),
            change,
            process_id: None,
            object: ObjectKind::Unknown,
            source: EventSource::Unknown,
            file_size: None,
            previous_file_size: None,
            modified_at: None,
            version: None,
            is_link: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_paths_reject_traversal() {
        assert!(RelativePath::new(PathBuf::from("sub/file")).is_ok());
        for invalid in ["", ".", "..", "/absolute", "sub/../file"] {
            assert!(RelativePath::new(PathBuf::from(invalid)).is_err());
        }
    }

    #[test]
    fn identifiers_are_distinct_uuid_v7_values() {
        let first = DirectoryId::new();
        assert_ne!(first, DirectoryId::new());
        assert_eq!(first.0.get_version_num(), 7);
        assert_eq!(EventId::new().0.get_version_num(), 7);
        assert_eq!(IncidentId::new().0.get_version_num(), 7);
    }

    #[test]
    fn events_have_stable_operation_codes() {
        let path = RelativePath::new("file".into()).unwrap();
        let event = FileEvent::observed(DirectoryId::new(), FileChange::Created(path));
        assert_eq!(event.change.operation().code().as_str(), "FILE_CREATED");
        assert_eq!(event.process_id, None);
    }
}
