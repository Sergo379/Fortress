use fortress_ipc::{AdminCommand, Client, Command, Password, Payload, ReplyError};
use serde_json::{Value, json};

pub struct Session {
    ipc: Client,
    active: bool,
    remaining: u64,
}

impl Session {
    pub fn new() -> Self {
        Self {
            ipc: Client::from_env(),
            active: false,
            remaining: 0,
        }
    }

    #[cfg(test)]
    pub fn isolated(endpoint: String) -> Self {
        Self {
            ipc: Client::new(endpoint),
            active: false,
            remaining: 0,
        }
    }

    pub fn request(&mut self, command: Command) -> Result<Payload, ReplyError> {
        let result = self.ipc.request(command);
        if result.as_ref().is_err_and(|error| {
            matches!(
                error.code.as_str(),
                "ADMIN_SESSION_REQUIRED" | "ADMIN_SESSION_INVALID" | "PROTOCOL_VERSION_MISMATCH"
            )
        }) {
            self.clear();
        }
        result
    }

    pub fn data(&mut self, command: Command) -> Result<Value, ReplyError> {
        match self.request(command)? {
            Payload::Backup(data)
            | Payload::Risk(data)
            | Payload::Admin(data)
            | Payload::Journal(data) => Ok(data),
            Payload::Directory(data) => Ok(json!(data)),
            Payload::DirectoryDashboard(data) => Ok(json!(data)),
            Payload::Directories(data) => Ok(json!(data)),
            Payload::ProtectionCapabilities(data) => Ok(json!(data)),
            Payload::Status(data) => Ok(json!(data)),
            Payload::Diagnostics(data) => Ok(json!(data)),
            Payload::Added { id } => Ok(json!({"id":id})),
            Payload::Version(version) => Ok(json!(version)),
            Payload::Done | Payload::Session(_) => Err(ReplyError::code("INVALID_RESPONSE")),
        }
    }

    pub fn login(&mut self, password: Password) -> Result<(), ReplyError> {
        let Payload::Session(token) =
            self.request(Command::Admin(AdminCommand::Login(password)))?
        else {
            return Err(ReplyError::code("INVALID_RESPONSE"));
        };
        self.ipc.set_session(token);
        self.active = true;
        Ok(())
    }

    pub fn active(&self) -> bool {
        self.active
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    pub fn check(&mut self) {
        if self.active {
            match self.data(Command::Admin(AdminCommand::SessionDetails)) {
                Ok(value) => {
                    self.remaining = value["remaining_seconds"].as_u64().unwrap_or_default()
                }
                Err(_) => self.clear(),
            }
        }
    }

    pub fn logout(&mut self) {
        if self.active {
            let _ = self.request(Command::Admin(AdminCommand::Logout));
        }
        self.clear();
    }

    pub fn clear(&mut self) {
        self.ipc.clear_session();
        self.active = false;
        self.remaining = 0;
    }
}
