use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use uuid::Uuid;

use crate::{Error, MessageCode};

macro_rules! identifier {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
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
    };
}

identifier!(DirectoryId);
identifier!(EventId);
identifier!(IncidentId);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelativePath(PathBuf);

impl RelativePath {
    pub fn new(path: PathBuf) -> Result<Self, Error> {
        if path.as_os_str().is_empty()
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileOperation {
    Create,
    Modify,
    Remove,
    Rename,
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
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileEvent {
    pub id: EventId,
    pub directory_id: DirectoryId,
    pub observed_at: SystemTime,
    pub change: FileChange,
    pub process_id: Option<u32>,
}

impl FileEvent {
    pub fn observed(directory_id: DirectoryId, change: FileChange) -> Self {
        Self {
            id: EventId::new(),
            directory_id,
            observed_at: SystemTime::now(),
            change,
            process_id: None,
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
