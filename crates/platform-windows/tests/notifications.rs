#![cfg(windows)]
#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fortress_core::{
    DirectoryConfig, DirectoryId, DirectoryMonitor, FileChange, FileOperation, MonitorGap,
    MonitorUpdate, PlatformAdapter, ProtectionPolicy,
};
use fortress_platform_windows::WindowsAdapter;

const ORIGINAL: &str = "fortress-а.txt";
const RENAMED: &str = "fortress-б.txt";

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn create(id: DirectoryId) -> Self {
        let path = std::env::temp_dir().join(format!("fortress-stage1-{id}"));
        fs::create_dir(&path).expect("create isolated test directory");
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        for name in [ORIGINAL, RENAMED] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn native_queue_overflow_is_reported() {
    let id = DirectoryId::new();
    let temp = TestDirectory::create(id);
    let config = DirectoryConfig {
        id,
        root: temp.0.clone(),
        recursive: false,
        policy: ProtectionPolicy::default(),
    };
    let mut monitor = WindowsAdapter.watch(&config).expect("start native monitor");
    for index in 0..350 {
        let path = temp.0.join(format!("{index:04}-{}.txt", "x".repeat(80)));
        fs::File::create_new(&path).expect("create burst test file");
        fs::remove_file(path).expect("remove burst test file");
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "expected overflow indication");
        match monitor.next(Some(remaining)).unwrap() {
            Some(MonitorUpdate::RescanRequired(directory_id, gap)) => {
                assert_eq!(directory_id, id);
                assert_eq!(gap, MonitorGap::KernelOverflow);
                break;
            }
            Some(MonitorUpdate::File(_)) => {}
            None => panic!("expected overflow indication"),
        }
    }
}

fn expect_event(
    monitor: &mut dyn DirectoryMonitor,
    id: DirectoryId,
    operation: FileOperation,
    expected: &Path,
) {
    let started = Instant::now();
    let limit = Duration::from_secs(5);
    loop {
        let time_left = limit
            .checked_sub(started.elapsed())
            .expect("notification deadline");
        match monitor
            .next(Some(time_left))
            .expect("read directory notifications")
        {
            Some(MonitorUpdate::File(event)) => {
                assert_eq!(event.directory_id, id);
                assert_eq!(event.process_id, None);
                if event.change.operation() != operation {
                    continue;
                }
                let path = match &event.change {
                    FileChange::Created(path)
                    | FileChange::Modified(path)
                    | FileChange::Removed(path) => path,
                    FileChange::Renamed { from, to } => {
                        assert_eq!(from.as_path(), Path::new(ORIGINAL));
                        to
                    }
                };
                if path.as_path() == expected {
                    return;
                }
            }
            update => panic!("missing {operation:?} for {expected:?}: {update:?}"),
        }
    }
}

#[test]
fn observes_create_modify_rename_and_delete_through_win32() {
    let id = DirectoryId::new();
    let temp = TestDirectory::create(id);
    let config = DirectoryConfig {
        id,
        root: temp.0.clone(),
        recursive: false,
        policy: ProtectionPolicy::default(),
    };
    let mut monitor = WindowsAdapter.watch(&config).expect("start native monitor");
    assert_eq!(monitor.next(Some(Duration::from_millis(25))).unwrap(), None);

    let original = temp.0.join(ORIGINAL);
    let renamed = temp.0.join(RENAMED);
    fs::File::create_new(&original).expect("create test file");
    expect_event(
        &mut *monitor,
        id,
        FileOperation::Create,
        Path::new(ORIGINAL),
    );

    let mut file = fs::OpenOptions::new().append(true).open(&original).unwrap();
    file.write_all(b"fortress stage 1").unwrap();
    file.sync_all().unwrap();
    drop(file);
    expect_event(
        &mut *monitor,
        id,
        FileOperation::Modify,
        Path::new(ORIGINAL),
    );

    fs::rename(&original, &renamed).unwrap();
    expect_event(&mut *monitor, id, FileOperation::Rename, Path::new(RENAMED));

    fs::remove_file(&renamed).unwrap();
    expect_event(&mut *monitor, id, FileOperation::Remove, Path::new(RENAMED));
}
