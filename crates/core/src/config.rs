use std::collections::HashSet;
use std::path::{Component, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{DirectoryId, MessageCode};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Locale {
    #[default]
    En,
    Ru,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionProfile {
    #[default]
    Observe,
    Standard,
    Active,
    Strict,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProtectionPolicy {
    pub profile: ProtectionProfile,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryConfig {
    pub id: DirectoryId,
    pub root: PathBuf,
    pub recursive: bool,
    pub policy: ProtectionPolicy,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AppConfig {
    pub locale: Locale,
    pub directories: Vec<DirectoryConfig>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedConfig(AppConfig);

impl ValidatedConfig {
    pub fn get(&self) -> &AppConfig {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    InvalidRoot(DirectoryId),
    DuplicateId(DirectoryId),
    OverlappingRoots(DirectoryId, DirectoryId),
}

impl ConfigError {
    pub const fn code(self) -> MessageCode {
        match self {
            Self::InvalidRoot(_) => MessageCode::ConfigInvalidRoot,
            Self::DuplicateId(_) => MessageCode::ConfigDuplicateId,
            Self::OverlappingRoots(..) => MessageCode::ConfigOverlappingRoots,
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.code())?;
        match self {
            Self::InvalidRoot(id) | Self::DuplicateId(id) => {
                write!(formatter, " directory_id={id}")
            }
            Self::OverlappingRoots(first, second) => {
                write!(
                    formatter,
                    " directory_id={first} other_directory_id={second}"
                )
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl AppConfig {
    /// Checks structural invariants without opening the filesystem.
    pub fn validate(self) -> Result<ValidatedConfig, ConfigError> {
        let mut ids = HashSet::new();
        for (index, directory) in self.directories.iter().enumerate() {
            if !directory.root.is_absolute()
                || directory
                    .root
                    .components()
                    .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
            {
                return Err(ConfigError::InvalidRoot(directory.id));
            }
            if !ids.insert(directory.id) {
                return Err(ConfigError::DuplicateId(directory.id));
            }
            for previous in &self.directories[..index] {
                if directory.root == previous.root
                    || (directory.recursive && previous.root.starts_with(&directory.root))
                    || (previous.recursive && directory.root.starts_with(&previous.root))
                {
                    return Err(ConfigError::OverlappingRoots(previous.id, directory.id));
                }
            }
        }
        Ok(ValidatedConfig(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn directory(root: impl AsRef<Path>, recursive: bool) -> DirectoryConfig {
        DirectoryConfig {
            id: DirectoryId::new(),
            root: root.as_ref().into(),
            recursive,
            policy: ProtectionPolicy::default(),
        }
    }

    fn config(directories: Vec<DirectoryConfig>) -> AppConfig {
        AppConfig {
            directories,
            ..AppConfig::default()
        }
    }

    #[test]
    fn accepts_empty_and_disjoint_configurations() {
        assert!(AppConfig::default().validate().is_ok());
        let root = std::env::temp_dir().join("fortress");
        assert!(
            config(vec![
                directory(&root, false),
                directory(root.join("nested"), true)
            ])
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn rejects_relative_and_parent_paths() {
        let invalid = directory("relative", false);
        let traversal = directory(std::env::temp_dir().join("other/../fortress"), false);
        for item in [invalid, traversal] {
            let id = item.id;
            assert_eq!(
                config(vec![item]).validate(),
                Err(ConfigError::InvalidRoot(id))
            );
        }
    }

    #[test]
    fn rejects_duplicate_ids_and_covered_directories() {
        let parent = directory(std::env::temp_dir().join("fortress"), true);
        let nested = directory(parent.root.join("nested"), false);
        let same_root = directory(&parent.root, false);
        for item in [nested, same_root] {
            let id = item.id;
            assert_eq!(
                config(vec![parent.clone(), item]).validate(),
                Err(ConfigError::OverlappingRoots(parent.id, id))
            );
        }
        assert_eq!(
            config(vec![parent.clone(), parent.clone()]).validate(),
            Err(ConfigError::DuplicateId(parent.id))
        );
    }
}
