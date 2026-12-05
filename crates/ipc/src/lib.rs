#![forbid(unsafe_code)]

use fortress_core::{Capabilities, Error, MessageCode, MonitoringState};

pub const PROTOCOL_VERSION: u16 = 1;
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DISCONNECTED_CODE: MessageCode = MessageCode::TransportUnavailable;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    Status { protocol_version: u16 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceStatus {
    pub monitoring: MonitoringState,
    pub capabilities: Capabilities,
}

impl ServiceStatus {
    pub fn handle(self, request: Request) -> Result<Self, Error> {
        match request {
            Request::Status {
                protocol_version: PROTOCOL_VERSION,
            } => Ok(self),
            Request::Status { .. } => Err(Error::new(MessageCode::ProtocolVersionMismatch)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_requires_the_negotiated_protocol_version() {
        let status = ServiceStatus {
            monitoring: MonitoringState::Inactive,
            capabilities: Capabilities::default(),
        };
        assert_eq!(
            status
                .handle(Request::Status {
                    protocol_version: PROTOCOL_VERSION
                })
                .unwrap(),
            status
        );
        assert_eq!(
            status
                .handle(Request::Status {
                    protocol_version: 0
                })
                .unwrap_err()
                .code,
            MessageCode::ProtocolVersionMismatch
        );
    }
}
