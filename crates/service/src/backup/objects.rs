use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

use aead_stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::{Aes256Gcm, aead::KeyInit};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::filesystem::{self, Gate, Mark};

const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const MAX_FILE: u64 = 1 << 40;
const MAGIC: &[u8; 8] = b"FRTSOBJ1";
const HEADER: usize = 49;

#[derive(Clone, Debug)]
pub struct Object {
    pub id: String,
    pub token: String,
    pub sha: [u8; 32],
    pub length: u64,
    pub physical: u64,
    pub compression: i8,
}

pub struct Keys {
    cipher: Zeroizing<[u8; 32]>,
    dedup: Zeroizing<[u8; 32]>,
    manifest: Zeroizing<[u8; 32]>,
    remote: Zeroizing<[u8; 32]>,
}

impl Keys {
    pub fn derive(master: &[u8; 32]) -> Self {
        Self {
            cipher: Zeroizing::new(blake3::derive_key("Fortress v1 object cipher root", master)),
            dedup: Zeroizing::new(blake3::derive_key(
                "Fortress v1 deduplication token",
                master,
            )),
            manifest: Zeroizing::new(blake3::derive_key("Fortress v1 snapshot manifests", master)),
            remote: Zeroizing::new(blake3::derive_key("Fortress v1 remote backup root", master)),
        }
    }

    fn cipher(&self, id: &[u8; 32]) -> Aes256Gcm {
        let key = Zeroizing::new(*blake3::keyed_hash(&self.cipher, id).as_bytes());
        Aes256Gcm::new((&*key).into())
    }

    pub fn mac(&self) -> blake3::Hasher {
        blake3::Hasher::new_keyed(&self.manifest)
    }

    pub(super) fn remote_key(&self, context: &[u8]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*blake3::keyed_hash(&self.remote, context).as_bytes())
    }
}

const CATALOG: &[u8; 8] = b"FRTSCAT1";

pub(super) fn seal_catalog(
    keys: &Keys,
    mut input: File,
    file: File,
    gate: &Gate,
) -> io::Result<()> {
    let mut header = [0_u8; HEADER + 32];
    header[..8].copy_from_slice(CATALOG);
    random(&mut header[8..40])?;
    let length = input.metadata()?.len();
    header[40..48].copy_from_slice(&length.to_le_bytes());
    let key = keys.remote_key(&header[..40]);
    let cipher = Aes256Gcm::new((&*key).into());
    let mut output = Budget {
        file,
        remaining: None,
    };
    output.write_all(&header)?;
    let mut frames = FrameWriter {
        output,
        stream: EncryptorBE32::from_aead(cipher, &[0; 7].into()).into(),
        buffer: Zeroizing::new(Vec::with_capacity(CHUNK + TAG)),
        aad: header,
        gate,
    };
    copy_hash(&mut input, &mut frames, length, gate)?;
    frames.finish()?.file.sync_all()
}

pub(super) fn open_catalog(
    keys: &Keys,
    mut input: File,
    output: &mut File,
    gate: &Gate,
) -> io::Result<()> {
    let mut header = [0_u8; HEADER + 32];
    input.read_exact(&mut header)?;
    if &header[..8] != CATALOG || header[48..].iter().any(|byte| *byte != 0) {
        return Err(invalid("remote catalog format"));
    }
    let length = u64::from_le_bytes(header[40..48].try_into().expect("eight-byte length"));
    if length > input.metadata()?.len() {
        return Err(invalid("remote catalog length"));
    }
    let key = keys.remote_key(&header[..40]);
    let cipher = Aes256Gcm::new((&*key).into());
    let mut frames = FrameReader {
        input,
        stream: DecryptorBE32::from_aead(cipher, &[0; 7].into()).into(),
        buffer: Zeroizing::new(Vec::with_capacity(CHUNK + TAG)),
        start: 0,
        aad: header,
        finished: false,
        gate,
    };
    copy_hash(&mut frames, &mut *output, length, gate)?;
    output.sync_all()
}

pub struct Store {
    pub root: PathBuf,
    pub keys: Keys,
}

impl Store {
    pub fn open(root: PathBuf) -> io::Result<Self> {
        let master = match read_master(&root) {
            Ok(master) => master,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if root.join("metadata.db").exists()
                    || fs::read_dir(root.join("objects"))?.next().is_some()
                    || fs::read_dir(root.join("staging"))?.next().is_some()
                {
                    return Err(invalid("missing key for an initialized store"));
                }
                let mut master = Zeroizing::new([0; 32]);
                random(&mut *master)?;
                write_master(&root, &master)?;
                master
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            root,
            keys: Keys::derive(&master),
        })
    }

    pub fn inventory(
        &self,
        file: &mut File,
        mark: &Mark,
        level: i8,
        gate: &Gate,
    ) -> io::Result<Object> {
        let mut hash = blake3::Hasher::new_keyed(&self.keys.dedup);
        let mut sha = Sha256::new();
        let mut chunk = Zeroizing::new(vec![0; CHUNK]);
        let mut length = 0;
        let mut compression = 0;
        if mark.length > MAX_FILE {
            return Err(invalid("source exceeds format limit"));
        }
        loop {
            gate.check()?;
            let n = read_chunk(file, &mut chunk)?;
            if n == 0 {
                break;
            }
            gate.pace(n)?;
            if length == 0 && level != 0 && n >= 256 {
                let compressed = zstd::bulk::compress(&chunk[..n], level.into())?;
                if compressed.len() < n - n / 20 {
                    compression = level;
                }
            }
            length += n as u64;
            if length > mark.length {
                return Err(unstable());
            }
            hash.update(&chunk[..n]);
            sha.update(&chunk[..n]);
        }
        if length != mark.length || filesystem::mark(file)? != *mark {
            return Err(unstable());
        }
        Ok(Object {
            id: hex(&random_id()?),
            token: hex(hash.finalize().as_bytes()),
            sha: sha.finalize().into(),
            length,
            physical: 0,
            compression,
        })
    }

    pub fn stage(
        &self,
        file: &mut File,
        mark: &Mark,
        object: &mut Object,
        gate: &Gate,
        allowance: Option<u64>,
    ) -> io::Result<()> {
        use std::io::Seek;
        file.rewind()?;
        let id = parse_id(&object.id)?;
        let header = header(&id, object);
        let aad = associated(&header, object);
        let path = self.staged(&object.id)?;
        let result = (|| {
            let mut output = Budget {
                file: filesystem::create_file(&path)?,
                remaining: allowance,
            };
            output.write_all(&header)?;
            let mut frames = FrameWriter {
                output,
                stream: EncryptorBE32::from_aead(self.keys.cipher(&id), &[0; 7].into()).into(),
                buffer: Zeroizing::new(Vec::with_capacity(CHUNK + TAG)),
                aad,
                gate,
            };
            let digest = if object.compression == 0 {
                copy_hash(&mut *file, &mut frames, object.length, gate)
            } else {
                let mut encoder =
                    zstd::stream::write::Encoder::new(&mut frames, object.compression.into())?;
                encoder.window_log(23)?;
                let digest = copy_hash(&mut *file, &mut encoder, object.length, gate);
                if digest.is_ok() {
                    encoder.finish()?;
                }
                digest
            };
            let digest = match digest {
                Err(error)
                    if error.kind() == io::ErrorKind::InvalidData
                        && filesystem::mark(file)? != *mark =>
                {
                    return Err(unstable());
                }
                result => result?,
            };
            if digest != object.sha || filesystem::mark(file)? != *mark {
                return Err(unstable());
            }
            let output = frames.finish()?;
            output.file.sync_all()?;
            object.physical = output.file.metadata()?.len();
            self.verify_at(object, &path, io::sink(), gate)
        })();
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result
    }

    pub fn staged(&self, id: &str) -> io::Result<PathBuf> {
        parse_id(id)?;
        Ok(self.root.join("staging").join(format!("{id}.part")))
    }

    pub fn path(&self, id: &str) -> io::Result<PathBuf> {
        parse_id(id)?;
        Ok(self.root.join("objects").join(id))
    }

    pub fn publish(&self, id: &str) -> io::Result<()> {
        filesystem::native::publish(&self.staged(id)?, &self.path(id)?)
    }

    pub fn verify(&self, object: &Object, gate: &Gate) -> io::Result<()> {
        self.verify_at(object, &self.path(&object.id)?, io::sink(), gate)
    }

    pub fn restore(&self, object: &Object, output: impl Write, gate: &Gate) -> io::Result<()> {
        self.verify_at(object, &self.path(&object.id)?, output, gate)
    }

    pub(super) fn verify_at(
        &self,
        object: &Object,
        path: &Path,
        output: impl Write,
        gate: &Gate,
    ) -> io::Result<()> {
        let input = filesystem::safe_file(path)?;
        self.verify_container(object, &input, input.metadata()?.len(), output, gate)
    }

    pub(super) fn open_verified_ciphertext(
        &self,
        object: &Object,
        path: &Path,
        gate: &Gate,
    ) -> io::Result<(File, String)> {
        let mut file = filesystem::safe_file(path)?;
        let length = file.metadata()?.len();
        let mut checksum = Sha256::new();
        self.verify_container(
            object,
            HashingReader {
                input: &mut file,
                checksum: &mut checksum,
            },
            length,
            io::sink(),
            gate,
        )?;
        file.rewind()?;
        Ok((file, hex(&checksum.finalize())))
    }

    fn verify_container(
        &self,
        object: &Object,
        mut input: impl Read,
        length: u64,
        output: impl Write,
        gate: &Gate,
    ) -> io::Result<()> {
        if object.length > MAX_FILE || !(0..=10).contains(&object.compression) {
            return Err(invalid("object metadata"));
        }
        let id = parse_id(&object.id)?;
        if length != object.physical {
            return Err(invalid("container length"));
        }
        let mut actual = [0; HEADER];
        input.read_exact(&mut actual)?;
        if actual != header(&id, object) {
            return Err(invalid("container header"));
        }
        let mut frames = FrameReader {
            input,
            stream: DecryptorBE32::from_aead(self.keys.cipher(&id), &[0; 7].into()).into(),
            buffer: Zeroizing::new(Vec::with_capacity(CHUNK + TAG)),
            start: 0,
            aad: associated(&actual, object),
            finished: false,
            gate,
        };
        let digest = if object.compression == 0 {
            copy_hash(&mut frames, output, object.length, gate)?
        } else {
            let mut decoder = zstd::stream::read::Decoder::new(&mut frames)?;
            decoder.window_log_max(23)?;
            copy_hash(&mut decoder, output, object.length, gate)?
        };
        if !frames.finished || digest != object.sha {
            return Err(invalid("object checksum or terminal block"));
        }
        Ok(())
    }
}

pub fn read_master(root: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut master = Zeroizing::new([0; 32]);
    let file = filesystem::safe_file(&root.join("master.key"))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let stat = file.metadata()?;
        if stat.mode() & 0o077 != 0 || stat.uid() != fortress_platform_linux::socket::current_uid()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let mut blob = Zeroizing::new(Vec::new());
    file.take(65_537).read_to_end(&mut blob)?;
    if blob.len() > 65_536 {
        return Err(invalid("key envelope size"));
    }
    #[cfg(windows)]
    filesystem::native::unseal_key(&blob, &mut master)?;
    #[cfg(target_os = "linux")]
    {
        if blob.len() != master.len() {
            return Err(invalid("key length"));
        }
        master.copy_from_slice(&blob);
    }
    Ok(master)
}

pub fn write_master(root: &Path, master: &[u8; 32]) -> io::Result<()> {
    #[cfg(windows)]
    let blob = Zeroizing::new(filesystem::native::seal_key(master.as_ref())?);
    #[cfg(target_os = "linux")]
    let blob = Zeroizing::new(master.to_vec());
    let tmp = root.join(format!("key-{}.pending", hex(&random_id()?)));
    let mut file = filesystem::create_file(&tmp)?;
    let result = file.write_all(&blob).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| filesystem::native::publish(&tmp, &root.join("master.key")));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

struct Budget {
    file: File,
    remaining: Option<u64>,
}

impl Write for Budget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.remaining.is_some_and(|left| left < bytes.len() as u64) {
            return Err(io::Error::new(io::ErrorKind::StorageFull, "storage quota"));
        }
        let written = self.file.write(bytes)?;
        if let Some(left) = &mut self.remaining {
            *left -= written as u64;
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

struct FrameWriter<'a> {
    output: Budget,
    stream: Option<EncryptorBE32<Aes256Gcm>>,
    buffer: Zeroizing<Vec<u8>>,
    aad: [u8; HEADER + 32],
    gate: &'a Gate,
}

impl FrameWriter<'_> {
    fn send(&mut self, last: bool) -> io::Result<()> {
        self.gate.check()?;
        let result = if last {
            self.stream
                .take()
                .expect("cipher is active")
                .encrypt_last_in_place(&self.aad, &mut *self.buffer)
        } else {
            self.stream
                .as_mut()
                .expect("cipher is active")
                .encrypt_next_in_place(&self.aad, &mut *self.buffer)
        };
        result.map_err(|_| invalid("encryption failed"))?;
        self.output
            .write_all(&(self.buffer.len() as u32).to_le_bytes())?;
        self.output.write_all(&self.buffer)?;
        self.buffer.clear();
        Ok(())
    }

    fn finish(mut self) -> io::Result<Budget> {
        self.send(true)?;
        Ok(self.output)
    }
}

impl Write for FrameWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = bytes.len().min(CHUNK - self.buffer.len());
        self.buffer.extend_from_slice(&bytes[..count]);
        if self.buffer.len() == CHUNK {
            self.send(false)?;
        }
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

struct HashingReader<'a> {
    input: &'a mut File,
    checksum: &'a mut Sha256,
}

impl Read for HashingReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let read = self.input.read(output)?;
        self.checksum.update(&output[..read]);
        Ok(read)
    }
}

struct FrameReader<'a, R> {
    input: R,
    stream: Option<DecryptorBE32<Aes256Gcm>>,
    buffer: Zeroizing<Vec<u8>>,
    start: usize,
    aad: [u8; HEADER + 32],
    finished: bool,
    gate: &'a Gate,
}

impl<R: Read> FrameReader<'_, R> {
    fn next(&mut self) -> io::Result<()> {
        self.gate.check()?;
        let mut length = [0; 4];
        self.input.read_exact(&mut length)?;
        let length = u32::from_le_bytes(length) as usize;
        if !(TAG..=CHUNK + TAG).contains(&length) {
            return Err(invalid("frame length"));
        }
        self.buffer.resize(length, 0);
        self.input.read_exact(&mut self.buffer)?;
        let last = length < CHUNK + TAG;
        let result = if last {
            self.stream
                .take()
                .expect("cipher is active")
                .decrypt_last_in_place(&self.aad, &mut *self.buffer)
        } else {
            self.stream
                .as_mut()
                .expect("cipher is active")
                .decrypt_next_in_place(&self.aad, &mut *self.buffer)
        };
        result.map_err(|_| invalid("frame authentication"))?;
        if last {
            if self.input.read(&mut [0])? != 0 {
                return Err(invalid("trailing data"));
            }
            self.finished = true;
        }
        self.start = 0;
        Ok(())
    }
}

impl<R: Read> Read for FrameReader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.start == self.buffer.len() {
            if self.finished {
                return Ok(0);
            }
            self.next()?;
        }
        let count = output.len().min(self.buffer.len() - self.start);
        output[..count].copy_from_slice(&self.buffer[self.start..self.start + count]);
        self.start += count;
        Ok(count)
    }
}

fn copy_hash(
    mut input: impl Read,
    mut output: impl Write,
    expected: u64,
    gate: &Gate,
) -> io::Result<[u8; 32]> {
    let mut checksum = Sha256::new();
    let mut buffer = Zeroizing::new(vec![0; CHUNK]);
    let mut count = 0;
    loop {
        gate.check()?;
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        gate.pace(n)?;
        count += n as u64;
        if count > expected {
            return Err(invalid("uncompressed length"));
        }
        checksum.update(&buffer[..n]);
        output.write_all(&buffer[..n])?;
    }
    if count != expected {
        return Err(invalid("uncompressed length"));
    }
    Ok(checksum.finalize().into())
}

pub fn verify_restored(file: &mut File, object: &Object, gate: &Gate) -> io::Result<()> {
    if copy_hash(file, io::sink(), object.length, gate)? != object.sha {
        return Err(invalid("published file checksum"));
    }
    Ok(())
}

fn read_chunk(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut count = 0;
    while count < buffer.len() {
        let n = input.read(&mut buffer[count..])?;
        if n == 0 {
            break;
        }
        count += n;
    }
    Ok(count)
}

fn header(id: &[u8; 32], object: &Object) -> [u8; HEADER] {
    let mut header = [0; HEADER];
    header[..8].copy_from_slice(MAGIC);
    header[8..40].copy_from_slice(id);
    header[40..48].copy_from_slice(&object.length.to_le_bytes());
    header[48] = object.compression as u8;
    header
}

fn associated(header: &[u8; HEADER], object: &Object) -> [u8; HEADER + 32] {
    let mut result = [0; HEADER + 32];
    result[..HEADER].copy_from_slice(header);
    result[HEADER..].copy_from_slice(&object.sha);
    result
}

pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 15) as usize] as char);
    }
    hex
}

pub fn parse_id(id: &str) -> io::Result<[u8; 32]> {
    let mut result = [0; 32];
    if id.len() != 64
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("invalid object identifier"));
    }
    for (index, byte) in result.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&id[index * 2..index * 2 + 2], 16).map_err(io::Error::other)?;
    }
    Ok(result)
}

fn random_id() -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    random(&mut bytes)?;
    Ok(bytes)
}
fn random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|_| io::Error::other("OS random source failed"))
}
pub fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
pub fn unstable() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "source changed during backup")
}

pub fn validate_layout(root: &Path) -> io::Result<()> {
    for name in ["objects", "staging", "quarantine"] {
        filesystem::private_directory(&root.join(name))?;
    }
    let snapshots = root.join("snapshots");
    filesystem::private_directory(&snapshots)
}
