use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

#[derive(Clone, Eq, PartialEq)]
pub struct Password(Zeroizing<String>);

impl Password {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
    pub fn bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Serialize for Password {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Password {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        String::deserialize(de).map(Self::new)
    }
}

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
pub struct SessionToken([u8; 32]);

impl SessionToken {
    pub fn new(value: [u8; 32]) -> Self {
        Self(value)
    }
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for SessionToken {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "type",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AdminCommand {
    Status,
    Enroll(Password),
    Login(Password),
    Logout,
    SessionStatus,
    SessionDetails,
    TrustedRules,
    ChangeVerified {
        current: Password,
        replacement: Password,
    },
    Change(Password),
    SetIdle {
        seconds: u16,
    },
    Maintenance {
        directory: fortress_core::DirectoryId,
        seconds: u16,
    },
    MaintenanceScoped {
        directory: fortress_core::DirectoryId,
        seconds: u16,
        operation: TrustedOperation,
        reason: String,
    },
    MaintenanceRules,
    EndMaintenance {
        directory: fortress_core::DirectoryId,
    },
    Trust {
        directory: fortress_core::DirectoryId,
        executable: String,
        operation: TrustedOperation,
        seconds: u16,
    },
    VerifyTrust {
        id: fortress_core::DirectoryId,
    },
    RevokeTrust {
        id: fortress_core::DirectoryId,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustedOperation {
    Create,
    Modify,
    Rename,
    Remove,
}

impl AdminCommand {
    pub(crate) fn sends_password(&self) -> bool {
        matches!(
            self,
            Self::Enroll(_) | Self::Login(_) | Self::Change(_) | Self::ChangeVerified { .. }
        )
    }
}

/// Obtained from local OS credentials. Never provided by the IPC caller.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ClientIdentity {
    pub principal: [u32; 3],
    pub pid: u32,
    pub instance: ProcessInstance,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ProcessInstance {
    StartTime(u64),
    #[cfg(windows)]
    Sequence(u64),
}

pub struct Peer {
    pub control: bool,
    pub service_account: bool,
    pub identity: Option<ClientIdentity>,
    #[cfg(windows)]
    pub recovery_token: Option<fortress_platform_windows::access::ClientToken>,
}
