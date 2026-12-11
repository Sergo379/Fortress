use std::collections::BTreeSet;

use fortress_core::{DirectoryId, IncidentId, SnapshotId, VersionId};
use fortress_ipc::{ConflictPolicy, RecoveryCommand, RestoreRequest, RestoreSource};

#[derive(Clone)]
pub struct Draft {
    pub source: RestoreSource,
    pub target: Option<DirectoryId>,
    pub incident: Option<IncidentId>,
    pub subdirectory: Option<String>,
    pub policy: ConflictPolicy,
    pub bytes_per_second: Option<u64>,
}

impl Draft {
    pub fn snapshot(snapshot: SnapshotId, paths: BTreeSet<String>) -> Self {
        Self {
            source: RestoreSource::Snapshot {
                id: snapshot,
                paths: paths.into_iter().collect(),
            },
            target: None,
            incident: None,
            subdirectory: None,
            policy: ConflictPolicy::Skip,
            bytes_per_second: None,
        }
    }

    pub fn version(version: VersionId) -> Self {
        Self {
            source: RestoreSource::Version { id: version },
            target: None,
            incident: None,
            subdirectory: None,
            policy: ConflictPolicy::Skip,
            bytes_per_second: None,
        }
    }

    pub fn plan(&self) -> RecoveryCommand {
        RecoveryCommand::Plan(RestoreRequest {
            source: self.source.clone(),
            destination: self.target,
            subdirectory: self.subdirectory.clone(),
            policy: self.policy,
            bytes_per_second: self.bytes_per_second,
        })
    }

    pub fn start(&self, plan: SnapshotId) -> RecoveryCommand {
        self.incident
            .map_or(RecoveryCommand::Start { plan }, |incident| {
                RecoveryCommand::StartForIncident { plan, incident }
            })
    }
}

pub fn conflict(index: i32) -> ConflictPolicy {
    match index {
        1 => ConflictPolicy::Rename,
        2 => ConflictPolicy::PreserveBoth,
        3 => ConflictPolicy::FailOnConflict,
        4 => ConflictPolicy::Overwrite,
        _ => ConflictPolicy::Skip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_file_plan_preserves_scope_and_starts_only_by_plan_id() {
        let mut draft = Draft::snapshot(
            SnapshotId::new(),
            ["a.txt".into(), "folder/b.txt".into()].into(),
        );
        draft.target = Some(DirectoryId::new());
        let RecoveryCommand::Plan(request) = draft.plan() else {
            panic!("not a plan")
        };
        assert_eq!(request.destination, draft.target);
        let RestoreSource::Snapshot { paths, .. } = request.source else {
            panic!("not a snapshot")
        };
        assert_eq!(paths, ["a.txt", "folder/b.txt"]);
        assert_eq!(request.policy, ConflictPolicy::Skip);
        let plan = SnapshotId::new();
        assert_eq!(draft.start(plan), RecoveryCommand::Start { plan });
    }
}
