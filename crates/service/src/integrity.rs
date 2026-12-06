use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::backup::filesystem;

const BASELINE: &str = "service.sha256";

pub fn executable_digest(path: &Path, limit: u64) -> io::Result<(filesystem::Mark, String)> {
    let parent = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let name = Path::new(path.file_name().ok_or(io::ErrorKind::InvalidInput)?);
    crate::settings::verify_components(parent)?;
    filesystem::native::ensure_local(parent)?;
    let mut file = filesystem::native::read_source(parent, name)?;
    let mark = filesystem::mark(&file)?;
    if !file.metadata()?.is_file() || mark.length > limit {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut hash = Sha256::new();
    let mut read = (&mut file).take(limit + 1);
    let mut buffer = [0; 64 * 1024];
    loop {
        let bytes = read.read(&mut buffer)?;
        if bytes == 0 {
            break;
        }
        hash.update(&buffer[..bytes]);
    }
    if read.limit() == 0 {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    filesystem::restate(parent, name, &file, &mark)?;
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in hash.finalize() {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok((mark, hex))
}

fn running_digest() -> io::Result<String> {
    let path = std::env::current_exe()?;
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    crate::settings::verify_components(parent)?;
    if crate::is_link(&fs::symlink_metadata(&path)?) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let path = fs::canonicalize(path)?;
    executable_digest(&path, 128 * 1024 * 1024).map(|(_, digest)| digest)
}

pub fn check(state: &Path) -> io::Result<bool> {
    let root = state.join("admin");
    filesystem::private_directory(&root)?;
    let file = match filesystem::safe_file(&root.join(BASELINE)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let mut baseline = String::new();
    file.take(65).read_to_string(&mut baseline)?;
    if baseline.len() != 64 || running_digest()? != baseline {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "service executable integrity mismatch",
        ));
    }
    Ok(true)
}

pub fn pin(state: &Path, expected: &str) -> io::Result<()> {
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let store = crate::admin::authenticate_offline(state)?;
    let digest = running_digest()?;
    if !digest.eq_ignore_ascii_case(expected) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "service executable differs from the supplied SHA-256",
        ));
    }
    let root = store.root().join("admin");
    let pending = root.join("service.sha256.pending");
    match fs::remove_file(&pending) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = filesystem::create_file(&pending)?;
    file.write_all(digest.as_bytes())?;
    file.sync_all()?;
    drop(file);
    fs::rename(pending, root.join(BASELINE))?;
    #[cfg(target_os = "linux")]
    fs::File::open(&root)?.sync_all()?;
    crate::Journal::open(store.root())?.write("INFO", "SERVICE_INTEGRITY_PINNED", None, None);
    Ok(())
}
