use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInOut, KeyInit},
};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use super::{
    database::{self as db},
    filesystem, lock_vault,
    objects::{Keys, invalid, read_master, write_master},
};
use crate::settings::{overlaps, verify_components};

const MAGIC: &[u8; 8] = b"FRTSKEY1";
const KDF: [u32; 3] = [65_536, 3, 4];
const HEADER: usize = 80;
const SIZE: usize = 128;

pub fn console(export: bool, vault: &Path, envelope: &Path) -> io::Result<()> {
    let vault = open_vault(vault)?;
    if !envelope.is_absolute()
        || overlaps(&vault, envelope)
        || envelope.extension().and_then(|ext| ext.to_str()) != Some("fortress-key")
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let parent = envelope.parent().ok_or(io::ErrorKind::InvalidInput)?;
    verify_components(parent)?;
    let parent = fs::canonicalize(parent)?;
    let envelope = parent.join(envelope.file_name().ok_or(io::ErrorKind::InvalidInput)?);
    if overlaps(&vault, &envelope) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let _lock = lock_vault(&vault)?;
    let conn = db::open(&vault, false)?;
    let id = db::existing_key_id(&conn)?.ok_or_else(|| invalid("missing vault identifier"))?;
    let password = Zeroizing::new(rpassword::prompt_password("Recovery passphrase: ")?);
    if export {
        let confirm = Zeroizing::new(rpassword::prompt_password("Repeat recovery passphrase: ")?);
        if *password != *confirm {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "passphrases differ",
            ));
        }
        let bytes = export_key(&vault, id, password.as_bytes())?;
        let mut file = filesystem::create_file(&envelope)?;
        let written = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = written {
            let _ = fs::remove_file(&envelope);
            return Err(error);
        }
        #[cfg(target_os = "linux")]
        fs::File::open(parent)?.sync_all()?;
    } else {
        let mut input = Vec::new();
        filesystem::safe_file(&envelope)?
            .take((SIZE + 1) as u64)
            .read_to_end(&mut input)?;
        import_key(&vault, id, &input, password.as_bytes())?;
    }
    println!(
        "{}",
        if export {
            "KEY_EXPORT_COMPLETE"
        } else {
            "KEY_IMPORT_COMPLETE"
        }
    );
    Ok(())
}

fn open_vault(path: &Path) -> io::Result<std::path::PathBuf> {
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    verify_components(path)?;
    let root = fs::canonicalize(path)?;
    filesystem::native::ensure_local(&root)?;
    #[cfg(windows)]
    filesystem::native::verify_private_directory(&root)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let stat = fs::metadata(&root)?;
        if stat.mode() & 0o077 != 0 || stat.uid() != fortress_platform_linux::socket::current_uid()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    filesystem::safe_file(&root.join("metadata.db"))?;
    Ok(root)
}

pub(super) fn export_key(root: &Path, id: [u8; 32], password: &[u8]) -> io::Result<[u8; SIZE]> {
    let master = read_master(root)?;
    if db::key_id(&Keys::derive(&master)) != id {
        return Err(invalid("active vault key authentication"));
    }
    if password.len() < 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "use a recovery passphrase of at least 16 bytes",
        ));
    }
    let mut out = [0_u8; SIZE];
    out[..8].copy_from_slice(MAGIC);
    out[8..40].copy_from_slice(&id);
    for (part, value) in out[40..52].as_chunks_mut::<4>().0.iter_mut().zip(KDF) {
        part.copy_from_slice(&value.to_le_bytes());
    }
    getrandom::fill(&mut out[52..80]).map_err(io::Error::other)?;
    let (header, body) = out.split_at_mut(HEADER);
    let key = derive(password, &header[52..68])?;
    let cipher = Aes256Gcm::new((&*key).into());
    let (encrypted, tag) = body.split_at_mut(32);
    encrypted.copy_from_slice(master.as_ref());
    let authentication = cipher
        .encrypt_inout_detached(
            (&header[68..80]).try_into().map_err(|_| invalid("nonce"))?,
            header,
            encrypted.into(),
        )
        .map_err(|_| invalid("key container encryption"))?;
    tag.copy_from_slice(&authentication);
    Ok(out)
}

pub(super) fn import_key(
    root: &Path,
    id: [u8; 32],
    input: &[u8],
    password: &[u8],
) -> io::Result<()> {
    let master = decode(id, input, password)?;
    match read_master(root) {
        Ok(active) if db::key_id(&Keys::derive(&active)) == id => return Ok(()),
        Ok(_) => return Err(invalid("active key differs from the vault")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    write_master(root, &master)
}

pub(super) fn decode(
    id: [u8; 32],
    input: &[u8],
    password: &[u8],
) -> io::Result<Zeroizing<[u8; 32]>> {
    if input.len() != SIZE || &input[..8] != MAGIC || input[8..40] != id {
        return Err(invalid("key container format or vault identifier"));
    }
    for (part, value) in input[40..52].as_chunks::<4>().0.iter().zip(KDF) {
        if *part != value.to_le_bytes() {
            return Err(invalid("key derivation parameters"));
        }
    }
    let key = derive(password, &input[52..68])?;
    let cipher = Aes256Gcm::new((&*key).into());
    let mut master = Zeroizing::new([0_u8; 32]);
    master.copy_from_slice(&input[80..112]);
    cipher
        .decrypt_inout_detached(
            (&input[68..80]).try_into().map_err(|_| invalid("nonce"))?,
            &input[..HEADER],
            (&mut master[..]).into(),
            (&input[112..128]).try_into().map_err(|_| invalid("tag"))?,
        )
        .map_err(|_| invalid("key container authentication"))?;
    if db::key_id(&Keys::derive(&master)) != id {
        return Err(invalid("imported key authentication"));
    }
    Ok(master)
}

fn derive(password: &[u8], salt: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    if password.is_empty() || password.len() > 1024 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let params = Params::new(KDF[0], KDF[1], KDF[2], Some(32)).map_err(io::Error::other)?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, key.as_mut())
        .map_err(io::Error::other)?;
    Ok(key)
}
