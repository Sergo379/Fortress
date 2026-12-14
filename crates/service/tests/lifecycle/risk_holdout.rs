//! Windows holdout. Each fixture exercises one mechanism absent from the earlier corpora.
use std::io::Write;
use std::os::windows::fs::MetadataExt;
use std::time::UNIX_EPOCH;

use super::*;

const SUFFIX: &str = "bin";
const FILES: usize = 20;
const AFFECTED: usize = 12;

const CASES: &[Workload] = &[
    Workload {
        name: "append-after-end-of-record",
        positive: true,
        seed: FILES,
        suffix: SUFFIX,
        run: append_tail,
    },
    Workload {
        name: "detached-hard-link-alias-write",
        positive: true,
        seed: FILES,
        suffix: SUFFIX,
        run: alias_write,
    },
    Workload {
        name: "loss-of-named-data-stream",
        positive: true,
        seed: FILES,
        suffix: SUFFIX,
        run: remove_stream,
    },
    Workload {
        name: "backdate-preserved-records",
        positive: false,
        seed: FILES,
        suffix: SUFFIX,
        run: backdate,
    },
    Workload {
        name: "mark-records-read-only",
        positive: false,
        seed: FILES,
        suffix: SUFFIX,
        run: mark_read_only,
    },
    Workload {
        name: "atomic-create-new-collision",
        positive: false,
        seed: FILES,
        suffix: SUFFIX,
        run: collision,
    },
    Workload {
        name: "transparent-ntfs-compression",
        positive: false,
        seed: FILES,
        suffix: SUFFIX,
        run: compress,
    },
];

fn paths(root: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    (0..AFFECTED).map(|index| generated(root, index, SUFFIX))
}

fn alias(file: &Path) -> PathBuf {
    file.parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(file.file_name().unwrap())
}

fn stream(file: &Path) -> PathBuf {
    let mut path = file.as_os_str().to_os_string();
    path.push(":retained-note");
    path.into()
}

fn prepare(case: &Workload, root: &Path) {
    for file in paths(root) {
        match case.name {
            "detached-hard-link-alias-write" => fs::hard_link(&file, alias(&file)).unwrap(),
            "loss-of-named-data-stream" => fs::write(stream(&file), CONTENT).unwrap(),
            "transparent-ntfs-compression" => fs::write(&file, CONTENT.repeat(2048)).unwrap(),
            _ => (),
        }
    }
}

fn append_tail(root: &Path) {
    for path in paths(root) {
        let suffix = b"unplanned trailer beyond the fixed record";
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(suffix)
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), [CONTENT, suffix].concat());
    }
}

fn alias_write(root: &Path) {
    for path in paths(root) {
        let replacement = b"This synthetic record was changed through its separate alias.";
        fs::write(alias(&path), replacement).unwrap();
        assert_eq!(fs::read(&path).unwrap(), replacement);
    }
}

fn remove_stream(root: &Path) {
    for path in paths(root) {
        let named = stream(&path);
        assert_eq!(fs::read(&named).unwrap(), CONTENT);
        fs::remove_file(&named).unwrap();
        assert_eq!(
            fs::read(&named).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(fs::read(&path).unwrap(), CONTENT);
    }
}

fn backdate(root: &Path) {
    let earlier = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    for path in paths(root) {
        let previous = fs::metadata(&path).unwrap().modified().unwrap();
        assert!(previous > earlier);
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(earlier)
            .unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), earlier);
        assert_eq!(fs::read(&path).unwrap(), CONTENT);
    }
}

fn mark_read_only(root: &Path) {
    for path in paths(root) {
        let permissions = fs::metadata(&path).unwrap().permissions();
        let mut archived = permissions.clone();
        archived.set_readonly(true);
        fs::set_permissions(&path, archived).unwrap();
        let readonly = fs::metadata(&path).unwrap().permissions().readonly();
        fs::set_permissions(&path, permissions).unwrap();
        assert!(readonly);
        assert_eq!(fs::read(&path).unwrap(), CONTENT);
    }
}

fn collision(root: &Path) {
    for path in paths(root) {
        let error = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), CONTENT);
    }
}

fn compress(root: &Path) {
    let tool =
        std::env::var_os("FORTRESS_TEST_COMPACT_BINARY").expect("provide hashed compact.exe");
    let files: Vec<_> = paths(root).collect();
    let output = std::process::Command::new(tool)
        .arg("/C")
        .args(&files)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    for path in files {
        const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x800;
        assert_ne!(
            fs::metadata(&path).unwrap().file_attributes() & FILE_ATTRIBUTE_COMPRESSED,
            0
        );
        assert_eq!(fs::read(&path).unwrap(), CONTENT.repeat(2048));
    }
}

#[test]
#[ignore = "run with the locked paired release manifest on a local NTFS fixture"]
fn stage912_windows_holdout() {
    run_workflows(
        CASES,
        "stage912-holdout",
        "RISK_912_HOLDOUT",
        prepare,
        |_| {},
    );
}
