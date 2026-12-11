use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

use fortress_ipc::SftpProfile;
use sha2::{Digest, Sha256};
use ssh2::{ErrorCode, FileStat, HashType, OpenFlags, OpenType, RenameFlags, Session, Sftp};

use crate::backup::{
    filesystem::Gate,
    objects::{hex, parse_id},
};

pub type Result<T> = std::result::Result<T, &'static str>;

pub fn validate(profile: &SftpProfile) -> Result<()> {
    let host_ok = !profile.host.is_empty()
        && profile.host.len() <= 253
        && profile
            .host
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || b"._:-".contains(&ch));
    let root = profile.directory.strip_prefix('/').unwrap_or("");
    if profile.port == 0
        || !host_ok
        || profile.label.trim().is_empty()
        || profile.label.len() > 128
        || profile.label.chars().any(char::is_control)
        || profile.username.trim().is_empty()
        || profile.username.len() > 128
        || profile.username.chars().any(char::is_control)
        || root.is_empty()
        || root.len() > 512
        || root.contains('\\')
        || root.split('/').any(|part| {
            part.is_empty() || part == "." || part == ".." || part.chars().any(char::is_control)
        })
        || parse_id(&profile.host_key_sha256.to_ascii_lowercase()).is_err()
        || !(2..=30).contains(&profile.timeout_seconds)
        || (profile.bytes_per_second != 0 && profile.bytes_per_second < 16_384)
        || (profile.interval_seconds != 0 && !(60..=31_536_000).contains(&profile.interval_seconds))
        || !(5..=3600).contains(&profile.retry_seconds)
        || !(u32::from(profile.retry_seconds)..=86_400).contains(&profile.maximum_retry_seconds)
    {
        return Err("INVALID_SFTP_PROFILE");
    }
    Ok(())
}

pub struct Connection {
    sftp: Sftp,
    root: String,
}

impl Connection {
    pub fn open(profile: &SftpProfile, secret: &[u8]) -> Result<Self> {
        validate(profile)?;
        let password = std::str::from_utf8(secret).map_err(|_| "REMOTE_CREDENTIAL_INVALID")?;
        if password.is_empty() || password.len() > 1024 || password.contains('\0') {
            return Err("REMOTE_CREDENTIAL_INVALID");
        }
        let timeout = Duration::from_secs(u64::from(profile.timeout_seconds));
        let deadline = Instant::now() + timeout;
        let addresses = (profile.host.as_str(), profile.port)
            .to_socket_addrs()
            .map_err(|_| "REMOTE_ADDRESS_UNAVAILABLE")?;
        let stream = addresses
            .take(16)
            .find_map(|addr| {
                let left = deadline.saturating_duration_since(Instant::now());
                (!left.is_zero())
                    .then(|| TcpStream::connect_timeout(&addr, left).ok())
                    .flatten()
            })
            .ok_or("REMOTE_CONNECT_FAILED")?;
        let mut session = Session::new().map_err(|_| "REMOTE_SSH_UNAVAILABLE")?;
        session.set_tcp_stream(stream);
        session.set_timeout(u32::from(profile.timeout_seconds) * 1000);
        session
            .handshake()
            .map_err(|_| "REMOTE_SSH_HANDSHAKE_FAILED")?;
        let expected = parse_id(&profile.host_key_sha256.to_ascii_lowercase())
            .map_err(|_| "INVALID_SFTP_PROFILE")?;
        let observed: [u8; 32] = session
            .host_key_hash(HashType::Sha256)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("REMOTE_HOST_KEY_UNAVAILABLE")?;
        if blake3::Hash::from_bytes(expected) != blake3::Hash::from_bytes(observed) {
            return Err("REMOTE_HOST_KEY_MISMATCH");
        }
        session
            .userauth_password(&profile.username, password)
            .map_err(|_| "REMOTE_AUTHENTICATION_FAILED")?;
        if !session.authenticated() {
            return Err("REMOTE_AUTHENTICATION_FAILED");
        }
        let sftp = session.sftp().map_err(|_| "REMOTE_SFTP_UNAVAILABLE")?;
        let connection = Self {
            sftp,
            root: profile.directory.clone(),
        };
        if !connection
            .sftp
            .lstat(Path::new(&connection.root))
            .is_ok_and(|stat| stat.is_dir())
        {
            return Err("REMOTE_DIRECTORY_UNAVAILABLE");
        }
        Ok(connection)
    }

    fn path(&self, part: &str) -> String {
        format!("{}/{part}", self.root)
    }

    pub fn namespace(&mut self, vault: &str, create: bool) -> Result<()> {
        parse_id(vault).map_err(|_| "REMOTE_VAULT_INVALID")?;
        self.root = self.path(vault);
        self.directory("", create)?;
        self.directory("objects", create)?;
        self.directory("points", create)
    }

    fn directory(&self, name: &str, create: bool) -> Result<()> {
        let full = self.path(name);
        let path = Path::new(full.trim_end_matches('/'));
        if let Ok(stat) = self.sftp.lstat(path) {
            return stat
                .is_dir()
                .then_some(())
                .ok_or("REMOTE_DIRECTORY_INVALID");
        }
        if create {
            let _ = self.sftp.mkdir(path, 0o700);
        }
        if self.sftp.lstat(path).is_ok_and(|stat| stat.is_dir()) {
            Ok(())
        } else {
            Err("REMOTE_DIRECTORY_UNAVAILABLE")
        }
    }

    fn size(&self, relative: &str) -> Result<Option<u64>> {
        match self.sftp.lstat(Path::new(&self.path(relative))) {
            Ok(stat) if stat.is_file() => stat.size.map(Some).ok_or("REMOTE_SIZE_UNKNOWN"),
            Ok(_) => Err("REMOTE_FILE_INVALID"),
            Err(error) if error.code() == ErrorCode::SFTP(2) => Ok(None),
            Err(_) => Err("REMOTE_STAT_FAILED"),
        }
    }

    pub fn download(
        &self,
        relative: &str,
        output: impl Write,
        length: u64,
        gate: &Gate,
    ) -> Result<String> {
        if self.size(relative)? != Some(length) {
            return Err("REMOTE_SIZE_MISMATCH");
        }
        let input = self
            .sftp
            .open(Path::new(&self.path(relative)))
            .map_err(|_| "REMOTE_READ_FAILED")?;
        copy_digest(input, output, length, gate).map_err(|error| code(&error, "REMOTE_READ_FAILED"))
    }

    pub fn read_small(&self, relative: &str, maximum: u64) -> Result<Vec<u8>> {
        let length = self
            .size(relative)?
            .filter(|n| *n <= maximum)
            .ok_or("REMOTE_POINT_UNAVAILABLE")?;
        let file = self
            .sftp
            .open(Path::new(&self.path(relative)))
            .map_err(|_| "REMOTE_READ_FAILED")?;
        let mut bytes = Vec::new();
        file.take(length + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "REMOTE_READ_FAILED")?;
        if bytes.len() as u64 != length {
            return Err("REMOTE_SIZE_MISMATCH");
        }
        Ok(bytes)
    }

    pub fn publish(
        &self,
        relative: &str,
        mut input: impl Read,
        length: u64,
        sha: &str,
        temp_id: &str,
        gate: &Gate,
    ) -> Result<bool> {
        if self.size(relative)?.is_some() {
            return (self.download(relative, io::sink(), length, gate)? == sha)
                .then_some(false)
                .ok_or("REMOTE_OBJECT_MISMATCH");
        }
        let (directory, _) = relative.rsplit_once('/').ok_or("REMOTE_FILE_INVALID")?;
        let pending = format!(
            "{directory}/.{temp_id}-{}.part",
            sha.get(..12).ok_or("REMOTE_FILE_INVALID")?
        );
        let pending_path = self.path(&pending);
        let pending_path = Path::new(&pending_path);
        let mut file = self
            .sftp
            .open_mode(
                pending_path,
                OpenFlags::CREATE | OpenFlags::EXCLUSIVE | OpenFlags::WRITE,
                0o600,
                OpenType::File,
            )
            .map_err(|_| "REMOTE_TEMP_OPEN_FAILED")?;
        let written = copy_digest(&mut input, &mut file, length, gate).map_err(|error| {
            // ssh2's Write implementation preserves the library message but drops the SFTP code.
            if error.kind() == io::ErrorKind::Other
                && matches!(
                    error.to_string().as_str(),
                    "no space on filesystem" | "quota exceeded"
                )
            {
                "REMOTE_STORAGE_FULL"
            } else {
                code(&error, "REMOTE_WRITE_FAILED")
            }
        });
        let sync = (written.as_deref() == Ok(sha)).then(|| file.fsync());
        let close = file.close();
        let result = (|| {
            if written? != sha {
                return Err("REMOTE_SOURCE_CHANGED");
            }
            // SFTP v3 does not require the fsync extension. Always verify after closing.
            if let Some(Err(error)) = sync
                && error.code() != ErrorCode::SFTP(8)
            {
                return Err("REMOTE_FLUSH_FAILED");
            }
            close.map_err(|_| "REMOTE_CLOSE_FAILED")?;
            if self.download(&pending, io::sink(), length, gate)? != sha {
                return Err("REMOTE_OBJECT_MISMATCH");
            }
            gate.check().map_err(|_| "REMOTE_INTERRUPTED")?;
            self.sftp
                .rename(
                    pending_path,
                    Path::new(&self.path(relative)),
                    Some(RenameFlags::empty()),
                )
                .map_err(|_| "REMOTE_PUBLISH_FAILED")?;
            if self.download(relative, io::sink(), length, gate)? != sha {
                return Err("REMOTE_OBJECT_MISMATCH");
            }
            Ok(true)
        })();
        if result.is_err() {
            let _ = self.sftp.unlink(pending_path);
        }
        result
    }

    pub fn points(&self, gate: &Gate, mut visitor: impl FnMut(&str, &FileStat)) -> Result<()> {
        let mut dir = self
            .sftp
            .opendir(Path::new(&self.path("points")))
            .map_err(|_| "REMOTE_DIRECTORY_UNAVAILABLE")?;
        loop {
            gate.check().map_err(|_| "REMOTE_INTERRUPTED")?;
            match dir.readdir() {
                Ok((path, stat)) => {
                    if let Some(name) = path.file_name().and_then(|v| v.to_str()) {
                        visitor(name, &stat);
                    }
                }
                Err(error) if error.code() == ErrorCode::Session(-16) => return Ok(()),
                Err(_) => return Err("REMOTE_LIST_FAILED"),
            }
        }
    }
}

pub fn copy_digest(
    mut input: impl Read,
    mut output: impl Write,
    length: u64,
    gate: &Gate,
) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut remaining = length;
    let mut bytes = vec![0; 64 * 1024];
    while remaining > 0 {
        gate.check()?;
        let chunk = remaining.min(bytes.len() as u64) as usize;
        let count = input.read(&mut bytes[..chunk])?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        output.write_all(&bytes[..count])?;
        hash.update(&bytes[..count]);
        remaining -= count as u64;
        gate.pace(count)?;
    }
    gate.check()?;
    if input.read(&mut [0])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(hex(&hash.finalize()))
}

pub fn code(error: &io::Error, fallback: &'static str) -> &'static str {
    if error.kind() == io::ErrorKind::Interrupted {
        "REMOTE_INTERRUPTED"
    } else if error.kind() == io::ErrorKind::StorageFull {
        "REMOTE_STORAGE_FULL"
    } else {
        fallback
    }
}
