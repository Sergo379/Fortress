use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use fortress_core::DirectoryId;
use fortress_ipc::{
    AdminCommand, ClientIdentity, Password, Payload, ReplyError, SessionToken, TrustedOperation,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

use crate::Journal;
use crate::backup::filesystem;

const FILE: &str = "credential.json";
const IDLE: u16 = 300;
const MAX_SESSIONS: usize = 8;
const MAX_TRUSTED: usize = 32;
const AUTH_LIMIT: u8 = 5;
const AUTH_WINDOW: Duration = Duration::from_secs(60);
const MAX_AGE: Duration = Duration::from_secs(30 * 60);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    version: u8,
    salt: [u8; 16],
    verifier: [u8; 32],
    idle: u16,
}

impl Credential {
    fn new(secret: &Password, idle: u16) -> io::Result<Self> {
        let mut salt = [0; 16];
        getrandom::fill(&mut salt).map_err(io::Error::other)?;
        let verifier = *derive(secret.bytes(), &salt)?;
        Ok(Self {
            version: 1,
            salt,
            verifier,
            idle,
        })
    }
    fn accepts(&self, secret: &Password) -> io::Result<bool> {
        Ok(equal(&*derive(secret.bytes(), &self.salt)?, &self.verifier))
    }
}

fn derive(secret: &[u8], salt: &[u8; 16]) -> io::Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(65_536, 3, 4, Some(32)).map_err(io::Error::other)?;
    let mut verifier = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(secret, salt, verifier.as_mut())
        .map_err(io::Error::other)?;
    Ok(verifier)
}

fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    // BLAKE3's 32-byte Hash comparison uses constant-time equality.
    blake3::Hash::from_bytes(*a) == *b
}

struct Session {
    token: SessionToken,
    peer: ClientIdentity,
    expires: Instant,
    idle_until: Instant,
}

struct Trusted {
    directory: DirectoryId,
    executable: PathBuf,
    identity: String,
    digest: String,
    principal: [u32; 3],
    operation: TrustedOperation,
    expires: Instant,
}

struct Maintenance {
    expires: Instant,
    operation: Option<TrustedOperation>,
    reason: String,
}

pub struct Admin {
    root: PathBuf,
    credential: Option<Credential>,
    sessions: Vec<Session>,
    attempt_window: Instant,
    attempts: u8,
    maintenance: HashMap<DirectoryId, Maintenance>,
    trusted: HashMap<DirectoryId, Trusted>,
}

impl Admin {
    pub fn open(state: &Path) -> io::Result<Self> {
        let root = state.join("admin");
        filesystem::private_directory(&root)?;
        let credential = match filesystem::safe_file(&root.join(FILE)) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(4097).read_to_end(&mut bytes)?;
                if bytes.len() > 4096 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let credential: Credential = serde_json::from_slice(&bytes)?;
                if credential.version != 1 || !(30..=900).contains(&credential.idle) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Some(credential)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        Ok(Self {
            root,
            credential,
            sessions: Vec::new(),
            attempt_window: Instant::now(),
            attempts: 0,
            maintenance: HashMap::new(),
            trusted: HashMap::new(),
        })
    }

    fn save(&mut self, credential: Credential) -> io::Result<()> {
        write_credential(&self.root, &credential)?;
        self.credential = Some(credential);
        self.sessions.clear();
        Ok(())
    }

    fn reap(&mut self, now: Instant) {
        self.sessions
            .retain(|session| now < session.expires && now < session.idle_until);
        self.maintenance.retain(|_, rule| now < rule.expires);
        self.trusted.retain(|_, rule| now < rule.expires);
    }

    fn idle(&self) -> Duration {
        Duration::from_secs(u64::from(
            self.credential.as_ref().map_or(IDLE, |value| value.idle),
        ))
    }

    #[cfg(test)]
    fn authorize(
        &mut self,
        peer: Option<ClientIdentity>,
        token: Option<&SessionToken>,
        now: Instant,
    ) -> Result<(), ReplyError> {
        self.check_session(peer, token, now, true)
    }

    pub fn check_session(
        &mut self,
        peer: Option<ClientIdentity>,
        token: Option<&SessionToken>,
        now: Instant,
        refresh: bool,
    ) -> Result<(), ReplyError> {
        self.reap(now);
        let idle = self.idle();
        let (Some(peer), Some(token)) = (peer, token) else {
            return Err(ReplyError::code("ADMIN_SESSION_REQUIRED"));
        };
        let session = self
            .sessions
            .iter_mut()
            .find(|session| session.peer == peer && equal(session.token.bytes(), token.bytes()))
            .ok_or_else(|| ReplyError::code("ADMIN_SESSION_INVALID"))?;
        if refresh {
            session.idle_until = now + idle;
        }
        Ok(())
    }

    pub fn handle(
        &mut self,
        command: AdminCommand,
        peer: fortress_ipc::Peer,
        token: Option<&SessionToken>,
        journal: &Journal,
    ) -> Result<Payload, ReplyError> {
        let now = Instant::now();
        self.reap(now);
        match command {
            AdminCommand::SessionStatus => Ok(Payload::Done),
            AdminCommand::SessionDetails => {
                let remaining = self
                    .sessions
                    .iter()
                    .find(|session| {
                        token.is_some_and(|value| equal(value.bytes(), session.token.bytes()))
                    })
                    .map(|session| {
                        session
                            .expires
                            .min(session.idle_until)
                            .saturating_duration_since(now)
                            .as_secs()
                    })
                    .ok_or_else(|| ReplyError::code("ADMIN_SESSION_INVALID"))?;
                Ok(Payload::Admin(
                    json!({"remaining_seconds":remaining,"idle_seconds":self.idle().as_secs()}),
                ))
            }
            AdminCommand::TrustedRules => {
                let principal = trusted_principal(peer)?;
                let items = self
                    .trusted
                    .iter()
                    .filter(|(_, rule)| rule.principal == principal)
                    .map(|(id, rule)| {
                        json!({"id":id,"directory":rule.directory,"path":rule.executable,
                        "sha256":rule.digest,"operation":rule.operation,"principal":rule.principal,
                        "remaining_seconds":rule.expires.saturating_duration_since(now).as_secs(),
                        "effective":false,"signature":"unavailable"})
                    })
                    .collect::<Vec<_>>();
                Ok(Payload::Admin(json!({"items":items})))
            }
            AdminCommand::MaintenanceRules => Ok(Payload::Admin(json!({
                "items":self.maintenance.iter().map(|(id,rule)| json!({
                    "directory":id,
                    "remaining_seconds":rule.expires.saturating_duration_since(now).as_secs(),
                    "reason":rule.reason,"operation":rule.operation,"effective":false,
                })).collect::<Vec<_>>()
            }))),
            AdminCommand::Status => Ok(Payload::Admin(json!({
                "available":true,"enrolled":self.credential.is_some(),"idle_seconds":self.idle().as_secs(),
                "session_limit":MAX_SESSIONS, "trusted_rules":self.trusted.len(), "maintenance":self.maintenance.iter().map(|(id, rule)|
                    json!({"directory":id,"remaining_seconds":rule.expires.saturating_duration_since(now).as_secs()})).collect::<Vec<_>>()
            }))),
            AdminCommand::Enroll(secret) => {
                let _ = peer
                    .identity
                    .ok_or_else(|| ReplyError::code("ADMIN_PEER_UNVERIFIED"))?;
                if self.credential.is_some() {
                    return Err(ReplyError::code("ADMIN_ALREADY_ENROLLED"));
                }
                self.save(new_credential(&secret, IDLE)?)
                    .map_err(io_reply)?;
                journal.write("INFO", "ADMIN_ENROLLED", None, None);
                Ok(Payload::Done)
            }
            AdminCommand::Login(secret) => self.login(peer.identity, &secret, now, journal),
            AdminCommand::Logout => {
                self.sessions.retain(|session| {
                    !token.is_some_and(|token| equal(token.bytes(), session.token.bytes()))
                });
                journal.write("INFO", "ADMIN_LOGOUT", None, None);
                Ok(Payload::Done)
            }
            AdminCommand::Change(secret) => {
                self.save(new_credential(&secret, self.idle().as_secs() as u16)?)
                    .map_err(io_reply)?;
                journal.write("INFO", "ADMIN_PASSWORD_CHANGED", None, None);
                Ok(Payload::Done)
            }
            AdminCommand::ChangeVerified {
                current,
                replacement,
            } => {
                self.verify_password(&current, now, journal)?;
                self.save(new_credential(&replacement, self.idle().as_secs() as u16)?)
                    .map_err(io_reply)?;
                journal.write("INFO", "ADMIN_PASSWORD_CHANGED", None, None);
                Ok(Payload::Done)
            }
            AdminCommand::SetIdle { seconds } => {
                if !(30..=900).contains(&seconds) {
                    return Err(ReplyError::code("INVALID_ADMIN_TIMEOUT"));
                }
                let previous = self
                    .credential
                    .as_ref()
                    .ok_or_else(|| ReplyError::code("ADMIN_NOT_ENROLLED"))?;
                self.save(Credential {
                    idle: seconds,
                    ..*previous
                })
                .map_err(io_reply)?;
                journal.write("INFO", "ADMIN_TIMEOUT_CHANGED", None, None);
                Ok(Payload::Done)
            }
            AdminCommand::Maintenance { directory, seconds } => {
                self.start_maintenance(directory, seconds, None, String::new(), now, journal)
            }
            AdminCommand::MaintenanceScoped {
                directory,
                seconds,
                operation,
                reason,
            } => {
                let reason = reason.trim();
                if reason.is_empty() || reason.len() > 256 || reason.chars().any(char::is_control) {
                    return Err(ReplyError::code("INVALID_MAINTENANCE_REASON"));
                }
                self.start_maintenance(
                    directory,
                    seconds,
                    Some(operation),
                    reason.to_owned(),
                    now,
                    journal,
                )
            }
            AdminCommand::EndMaintenance { directory } => {
                self.maintenance.remove(&directory);
                journal.write("INFO", "MAINTENANCE_ENDED", Some(directory), None);
                Ok(Payload::Done)
            }
            AdminCommand::Trust {
                directory,
                executable,
                operation,
                seconds,
            } => {
                let principal = trusted_principal(peer)?;
                if self.trusted.len() >= MAX_TRUSTED {
                    return Err(ReplyError::code("TRUST_RULE_LIMIT"));
                }
                if !(30..=3600).contains(&seconds) {
                    return Err(ReplyError::code("INVALID_TRUST_DURATION"));
                }
                let path = Path::new(&executable);
                let parent = path
                    .parent()
                    .filter(|_| path.is_absolute())
                    .ok_or_else(|| ReplyError::code("INVALID_TRUST_PATH"))?;
                crate::settings::verify_components(parent).map_err(io_reply)?;
                let meta = fs::symlink_metadata(path).map_err(io_reply)?;
                if !meta.is_file() || crate::is_link(&meta) {
                    return Err(ReplyError::code("INVALID_TRUST_PATH"));
                }
                let executable = fs::canonicalize(path).map_err(io_reply)?;
                let (mark, digest) =
                    crate::integrity::executable_digest(&executable, 32 * 1024 * 1024)
                        .map_err(io_reply)?;
                let id = DirectoryId::new();
                let expires = now + Duration::from_secs(u64::from(seconds));
                self.trusted.insert(
                    id,
                    Trusted {
                        directory,
                        executable,
                        identity: mark.identity,
                        digest,
                        principal,
                        operation,
                        expires,
                    },
                );
                journal.write("INFO", "TRUST_RULE_REGISTERED", Some(directory), None);
                Ok(Payload::Admin(
                    json!({"id":id,"directory":directory,"expires_in_seconds":seconds,"effective":false}),
                ))
            }
            AdminCommand::VerifyTrust { id } => {
                let principal = trusted_principal(peer)?;
                let rule = self
                    .trusted
                    .get(&id)
                    .ok_or_else(|| ReplyError::code("TRUST_RULE_NOT_FOUND"))?;
                if rule.principal != principal {
                    return Err(ReplyError::code("TRUST_SUBJECT_MISMATCH"));
                }
                let matches =
                    crate::integrity::executable_digest(&rule.executable, 32 * 1024 * 1024)
                        .is_ok_and(|(mark, digest)| {
                            mark.identity == rule.identity && digest == rule.digest
                        });
                let payload = json!({"id":id,"directory":rule.directory,"operation":rule.operation,"identity_verified":matches,"effective":false});
                if !matches {
                    journal.write(
                        "WARN",
                        "TRUST_RULE_IDENTITY_CHANGED",
                        Some(rule.directory),
                        None,
                    );
                    self.trusted.remove(&id);
                }
                Ok(Payload::Admin(payload))
            }
            AdminCommand::RevokeTrust { id } => {
                let principal = trusted_principal(peer)?;
                let rule = self
                    .trusted
                    .get(&id)
                    .ok_or_else(|| ReplyError::code("TRUST_RULE_NOT_FOUND"))?;
                if rule.principal != principal {
                    return Err(ReplyError::code("TRUST_SUBJECT_MISMATCH"));
                }
                journal.write("INFO", "TRUST_RULE_REVOKED", Some(rule.directory), None);
                self.trusted.remove(&id);
                Ok(Payload::Done)
            }
        }
    }

    fn start_maintenance(
        &mut self,
        directory: DirectoryId,
        seconds: u16,
        operation: Option<TrustedOperation>,
        reason: String,
        now: Instant,
        journal: &Journal,
    ) -> Result<Payload, ReplyError> {
        if !(30..=3600).contains(&seconds) {
            return Err(ReplyError::code("INVALID_MAINTENANCE_DURATION"));
        }
        self.maintenance.insert(
            directory,
            Maintenance {
                expires: now + Duration::from_secs(u64::from(seconds)),
                operation,
                reason,
            },
        );
        journal.write("INFO", "MAINTENANCE_STARTED", Some(directory), None);
        Ok(Payload::Done)
    }

    fn login(
        &mut self,
        peer: Option<ClientIdentity>,
        secret: &Password,
        now: Instant,
        journal: &Journal,
    ) -> Result<Payload, ReplyError> {
        let peer = peer.ok_or_else(|| ReplyError::code("ADMIN_PEER_UNVERIFIED"))?;
        self.verify_password(secret, now, journal)?;
        self.sessions.retain(|session| session.peer != peer);
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(ReplyError::code("ADMIN_SESSION_LIMIT"));
        }
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|error| io_reply(io::Error::other(error)))?;
        let token = SessionToken::new(*bytes);
        self.sessions.push(Session {
            token: token.clone(),
            peer,
            expires: now + MAX_AGE,
            idle_until: now + self.idle(),
        });
        journal.write("INFO", "ADMIN_LOGIN", None, None);
        Ok(Payload::Session(token))
    }

    fn verify_password(
        &mut self,
        secret: &Password,
        now: Instant,
        journal: &Journal,
    ) -> Result<(), ReplyError> {
        let credential = self
            .credential
            .as_ref()
            .ok_or_else(|| ReplyError::code("ADMIN_NOT_ENROLLED"))?;
        if now.duration_since(self.attempt_window) >= AUTH_WINDOW {
            self.attempt_window = now;
            self.attempts = 0;
        }
        if self.attempts >= AUTH_LIMIT {
            return Err(ReplyError::code("ADMIN_RATE_LIMITED"));
        }
        if !(16..=1024).contains(&secret.bytes().len())
            || !credential.accepts(secret).map_err(io_reply)?
        {
            self.attempts += 1;
            journal.write("WARN", "ADMIN_LOGIN_DENIED", None, None);
            return Err(ReplyError::code("ADMIN_LOGIN_DENIED"));
        }
        Ok(())
    }
}

fn trusted_principal(peer: fortress_ipc::Peer) -> Result<[u32; 3], ReplyError> {
    peer.identity
        .filter(|_| peer.service_account)
        .map(|identity| identity.principal)
        .ok_or_else(|| ReplyError::code("TRUST_REQUIRES_SERVICE_ACCOUNT"))
}

fn io_reply(error: io::Error) -> ReplyError {
    ReplyError::io("ADMIN_STORAGE_ERROR", &error)
}

fn new_credential(secret: &Password, idle: u16) -> Result<Credential, ReplyError> {
    if !(16..=1024).contains(&secret.bytes().len()) {
        return Err(ReplyError::code("INVALID_ADMIN_PASSWORD_LENGTH"));
    }
    Credential::new(secret, idle).map_err(io_reply)
}

fn write_credential(root: &Path, credential: &Credential) -> io::Result<()> {
    filesystem::private_directory(root)?;
    let pending = root.join("credential.pending");
    match fs::remove_file(&pending) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = filesystem::create_file(&pending)?;
    serde_json::to_writer(&mut file, credential)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    fs::rename(pending, root.join(FILE))?;
    #[cfg(target_os = "linux")]
    if let Err(error) = fs::File::open(root).and_then(|file| file.sync_all()) {
        eprintln!(
            "ADMIN_DIRECTORY_SYNC_FAILED os_error={:?}",
            error.raw_os_error()
        );
    }
    Ok(())
}

pub fn prompt_new() -> io::Result<Password> {
    let secret = Password::new(rpassword::prompt_password("New Fortress passphrase: ")?);
    let confirm = Password::new(rpassword::prompt_password("Repeat Fortress passphrase: ")?);
    if secret != confirm {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "passphrases differ",
        ));
    }
    Ok(secret)
}

pub fn reset(state: &Path) -> io::Result<()> {
    let store = crate::settings::Store::open(state, &fortress_ipc::default_endpoint())?;
    let journal = Journal::open(store.root())?;
    let root = store.root().join("admin");
    filesystem::private_directory(&root)?;
    let credential = new_credential(&prompt_new()?, IDLE).map_err(io::Error::other)?;
    write_credential(&root, &credential)?;
    journal.write("WARN", "ADMIN_OFFLINE_RESET", None, None);
    Ok(())
}

pub fn authenticate_offline(state: &Path) -> io::Result<crate::settings::Store> {
    let store = crate::settings::Store::open(state, &fortress_ipc::default_endpoint())?;
    let admin = Admin::open(store.root())?;
    let journal = Journal::open(store.root())?;
    let credential = admin
        .credential
        .ok_or_else(|| io::Error::other("ADMIN_NOT_ENROLLED"))?;
    let password = Password::new(rpassword::prompt_password(
        "Fortress administrative passphrase: ",
    )?);
    if !(16..=1024).contains(&password.bytes().len()) || !credential.accepts(&password)? {
        journal.write("WARN", "ADMIN_OFFLINE_KEY_ACCESS_DENIED", None, None);
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    journal.write("INFO", "ADMIN_OFFLINE_KEY_ACCESS_GRANTED", None, None);
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_checks_process_identity_and_idle_deadline() {
        let now = Instant::now();
        let token = SessionToken::new([1; 32]);
        let peer = ClientIdentity {
            principal: [7, 8, 9],
            pid: 2,
            instance: fortress_ipc::ProcessInstance::StartTime(10),
        };
        let mut state = Admin {
            root: PathBuf::new(),
            credential: None,
            sessions: vec![Session {
                token: token.clone(),
                peer,
                expires: now + MAX_AGE,
                idle_until: now + Duration::from_secs(300),
            }],
            attempt_window: now,
            attempts: 0,
            maintenance: HashMap::new(),
            trusted: HashMap::new(),
        };
        let other = ClientIdentity {
            instance: fortress_ipc::ProcessInstance::StartTime(11),
            ..peer
        };
        assert_eq!(
            state
                .authorize(Some(other), Some(&token), now)
                .unwrap_err()
                .code,
            "ADMIN_SESSION_INVALID"
        );
        #[cfg(windows)]
        {
            let other_source = ClientIdentity {
                instance: fortress_ipc::ProcessInstance::Sequence(10),
                ..peer
            };
            assert_eq!(
                state
                    .authorize(Some(other_source), Some(&token), now)
                    .unwrap_err()
                    .code,
                "ADMIN_SESSION_INVALID"
            );
        }
        assert!(
            state
                .authorize(Some(peer), Some(&token), now + Duration::from_secs(100))
                .is_ok()
        );
        assert_eq!(
            state
                .authorize(Some(peer), Some(&token), now + Duration::from_secs(400))
                .unwrap_err()
                .code,
            "ADMIN_SESSION_INVALID"
        );
    }

    #[test]
    fn scoped_trust_and_maintenance_disappear_at_the_deadline() {
        let now = Instant::now();
        let directory = DirectoryId::new();
        let rule = DirectoryId::new();
        let expiry = now + Duration::from_secs(30);
        let mut state = Admin {
            root: PathBuf::new(),
            credential: None,
            sessions: Vec::new(),
            attempt_window: now,
            attempts: 0,
            maintenance: HashMap::from([(
                directory,
                Maintenance {
                    expires: expiry,
                    operation: None,
                    reason: String::new(),
                },
            )]),
            trusted: HashMap::from([(
                rule,
                Trusted {
                    directory,
                    executable: PathBuf::new(),
                    identity: String::new(),
                    digest: String::new(),
                    principal: [0; 3],
                    operation: TrustedOperation::Modify,
                    expires: expiry,
                },
            )]),
        };
        state.reap(expiry - Duration::from_millis(1));
        assert!(state.maintenance.contains_key(&directory) && state.trusted.contains_key(&rule));
        state.reap(expiry);
        assert!(state.maintenance.is_empty() && state.trusted.is_empty());
    }
}
