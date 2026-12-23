use std::io::{self, Read, Write};
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::{
    ClientIdentity, Command, MAX_MESSAGE, PROTOCOL_VERSION, Payload, Peer, ProcessInstance,
    ReplyError, Request, Response, SessionToken, dispatch,
};

#[cfg(target_os = "linux")]
use fortress_platform_linux::{Stop, socket};
#[cfg(windows)]
use fortress_platform_windows::{Stop, pipe};

const TIMEOUT: Duration = Duration::from_secs(2);
const AUTH_TIMEOUT: Duration = Duration::from_secs(15);

pub fn default_endpoint() -> String {
    #[cfg(windows)]
    let endpoint = "system";
    #[cfg(target_os = "linux")]
    let endpoint = "/run/fortress/fortress.sock";
    endpoint.to_owned()
}

pub struct Client {
    endpoint: String,
    session: Option<SessionToken>,
}

impl Client {
    pub fn new(endpoint: String) -> Self {
        Self {
            endpoint,
            session: None,
        }
    }

    pub fn from_env() -> Self {
        Self::new(std::env::var("FORTRESS_ENDPOINT").unwrap_or_else(|_| default_endpoint()))
    }

    pub fn request(&self, command: Command) -> Result<Payload, ReplyError> {
        let control = command.requires_control();
        let mut request = Request::new(command);
        if request.command.requires_admin() {
            request.session = self.session.clone();
        }
        self.exchange(request, control)
    }

    pub fn set_session(&mut self, session: SessionToken) {
        self.session = Some(session);
    }

    pub fn clear_session(&mut self) {
        self.session = None;
    }

    /// Explicit endpoint selection lets a transport test exercise the read-only ACL.
    pub fn exchange(&self, request: Request, control: bool) -> Result<Payload, ReplyError> {
        let verify = request.session.is_some() || request.command.sends_password();
        let timeout = if verify { AUTH_TIMEOUT } else { TIMEOUT };
        #[cfg(windows)]
        let stream = if verify {
            if !control {
                return Err(ReplyError::code("ACCESS_DENIED"));
            }
            pipe::Client::connect_verified(&self.endpoint, timeout)
        } else {
            pipe::Client::connect(&self.endpoint, control, timeout)
        };
        #[cfg(target_os = "linux")]
        let stream = {
            let _ = control;
            let path = std::path::Path::new(&self.endpoint);
            socket::Connection::connect(path, timeout).and_then(|stream| {
                if verify {
                    stream.verify_server(path)?;
                }
                Ok(stream)
            })
        };
        let mut stream = stream.map_err(|error| {
            let code = if error.kind() == io::ErrorKind::PermissionDenied {
                "ACCESS_DENIED"
            } else {
                "TRANSPORT_UNAVAILABLE"
            };
            ReplyError::io(code, &error)
        })?;
        write_frame(&mut stream, &request).map_err(transport_error)?;
        let response: Response = read_frame(&mut stream).map_err(transport_error)?;
        // A named pipe disconnect may discard unread data. The server waits for this
        // acknowledgement of the complete response, or for disconnect/deadline.
        let _ = stream.write_all(&[0]);
        if response.protocol_version != PROTOCOL_VERSION {
            return Err(ReplyError::code("PROTOCOL_VERSION_MISMATCH"));
        }
        response.result
    }
}

pub struct Listener {
    #[cfg(windows)]
    pipe: pipe::Listener,
    #[cfg(windows)]
    control: bool,
    #[cfg(target_os = "linux")]
    socket: socket::Listener,
    #[cfg(target_os = "linux")]
    owner_control: bool,
    stop: Stop,
}

impl Listener {
    pub fn bind(endpoint: &str, owner_control: bool, stop: Stop) -> io::Result<Vec<Self>> {
        #[cfg(windows)]
        {
            let mut listeners = Vec::new();
            for control in [false, true] {
                listeners.push(Self {
                    pipe: pipe::Listener::bind(endpoint, control, owner_control, stop.clone())?,
                    control,
                    stop: stop.clone(),
                });
            }
            Ok(listeners)
        }
        #[cfg(target_os = "linux")]
        Ok(vec![Self {
            socket: socket::Listener::bind(std::path::Path::new(endpoint), stop.clone())?,
            owner_control,
            stop,
        }])
    }

    pub fn run(
        &self,
        handler: impl Fn(Command, Option<SessionToken>, Peer) -> Result<Payload, ReplyError>,
    ) -> io::Result<()> {
        while !self.stop.wait(Some(Duration::ZERO))? {
            #[cfg(windows)]
            {
                match self.pipe.accept(TIMEOUT) {
                    Ok(mut stream) => serve(
                        &mut stream,
                        |stream, request| {
                            if self.control && request.command.sends_password() {
                                stream.extend_deadline(AUTH_TIMEOUT);
                            }
                            let recovery = self.control
                                && matches!(&request.command, Command::Recovery(command) if command.needs_peer());
                            let scoped = recovery
                                || matches!(
                                    &request.command,
                                    Command::Admin(
                                        crate::AdminCommand::Trust { .. }
                                            | crate::AdminCommand::VerifyTrust { .. }
                                            | crate::AdminCommand::TrustedRules
                                            | crate::AdminCommand::RevokeTrust { .. }
                                    )
                                );
                            let needs_identity = request.command.requires_admin()
                                || request.command.sends_password();
                            Peer {
                                control: self.control,
                                service_account: self.control && scoped && stream.service_account(),
                                recovery_token: if recovery {
                                    stream.client_token()
                                } else {
                                    None
                                },
                                identity: if needs_identity && self.control {
                                    stream.client_identity().map(|(principal, pid, instance)| {
                                        let instance = match instance {
                                            pipe::ProcessInstance::StartTime(value) => {
                                                ProcessInstance::StartTime(value)
                                            }
                                            pipe::ProcessInstance::Sequence(value) => {
                                                ProcessInstance::Sequence(value)
                                            }
                                        };
                                        ClientIdentity {
                                            principal,
                                            pid,
                                            instance,
                                        }
                                    })
                                } else {
                                    None
                                },
                            }
                        },
                        &handler,
                    ),
                    Err(error) => {
                        if self.stop.wait(Some(Duration::ZERO))? {
                            break;
                        }
                        if error.raw_os_error() != Some(232) {
                            return Err(error);
                        }
                    }
                }
            }
            #[cfg(target_os = "linux")]
            {
                let Some(mut stream) = self.socket.accept(TIMEOUT)? else {
                    break;
                };
                let peer = stream.peer_uid();
                let owner = peer.as_ref().is_ok_and(|uid| *uid == socket::current_uid());
                let authorized = peer.is_ok_and(|uid| {
                    uid == 0 || (self.owner_control && uid == socket::current_uid())
                });
                serve(
                    &mut stream,
                    |stream, request| {
                        if authorized && request.command.sends_password() {
                            stream.extend_deadline(AUTH_TIMEOUT);
                        }
                        Peer {
                            control: authorized,
                            service_account: owner,
                            identity: if authorized
                                && (request.command.requires_admin()
                                    || request.command.sends_password())
                            {
                                stream
                                    .client_identity()
                                    .ok()
                                    .map(|(principal, pid, started)| ClientIdentity {
                                        principal,
                                        pid,
                                        instance: ProcessInstance::StartTime(started),
                                    })
                            } else {
                                None
                            },
                        }
                    },
                    &handler,
                );
            }
        }
        Ok(())
    }
}

fn serve<T: Read + Write>(
    stream: &mut T,
    authorized: impl FnOnce(&mut T, &Request) -> Peer,
    handler: impl FnOnce(Command, Option<SessionToken>, Peer) -> Result<Payload, ReplyError>,
) {
    let result = match read_frame::<Request>(stream) {
        Ok(mut request) => {
            let peer = authorized(stream, &request);
            let session = request.session.take();
            dispatch(request, peer.control, |command| {
                handler(command, session, peer)
            })
        }
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            Err(ReplyError::code("INVALID_REQUEST"))
        }
        Err(_) => return,
    };
    let response = Response {
        protocol_version: PROTOCOL_VERSION,
        result,
    };
    if write_frame(stream, &response).is_ok() {
        let _ = stream.read_exact(&mut [0]);
    }
}

fn transport_error(error: io::Error) -> ReplyError {
    ReplyError::io("TRANSPORT_UNAVAILABLE", &error)
}

fn read_frame<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<T> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > MAX_MESSAGE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = Zeroizing::new(vec![0; length]);
    reader.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn write_frame<T: Serialize>(writer: &mut impl Write, value: &T) -> io::Result<()> {
    let mut body = FrameBuffer(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut body, value).map_err(|error| {
        io::Error::new(
            error.io_error_kind().unwrap_or(io::ErrorKind::InvalidData),
            error,
        )
    })?;
    writer.write_all(&(body.0.len() as u32).to_le_bytes())?;
    writer.write_all(&body.0)?;
    writer.flush()
}

struct FrameBuffer(Zeroizing<Vec<u8>>);

impl Write for FrameBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_MESSAGE - self.0.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let needed = self.0.len() + bytes.len();
        if needed > self.0.capacity() {
            let capacity = (2 * self.0.capacity())
                .max(128)
                .max(needed)
                .min(MAX_MESSAGE);
            let mut replacement = Zeroizing::new(Vec::with_capacity(capacity));
            replacement.extend_from_slice(&self.0);
            self.0 = replacement;
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_oversized_frames_and_invalid_json() {
        let length = (MAX_MESSAGE as u32 + 1).to_le_bytes();
        assert_eq!(
            read_frame::<Request>(&mut &length[..]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            read_frame::<Request>(&mut &b"\x01\0\0\0?"[..])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn framed_status_request_round_trips() {
        let mut frame = Vec::new();
        let request = Request::new(Command::Status);
        write_frame(&mut frame, &request).unwrap();
        assert_eq!(read_frame::<Request>(&mut &frame[..]).unwrap(), request);
    }

    #[test]
    fn oversized_reply_does_not_write_a_partial_frame() {
        let mut wire = Vec::new();
        assert_eq!(
            write_frame(&mut wire, &"x".repeat(MAX_MESSAGE - 1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
        assert!(wire.is_empty());
        write_frame(&mut wire, &"x".repeat(MAX_MESSAGE - 2)).unwrap();
        assert_eq!(wire.len(), MAX_MESSAGE + 4);
    }

    #[test]
    fn frame_decoder_handles_all_single_byte_mutations_and_truncations() {
        let mut frame = Vec::new();
        write_frame(&mut frame, &Request::new(Command::Status)).unwrap();
        for end in 0..frame.len() {
            assert!(read_frame::<Request>(&mut &frame[..end]).is_err());
        }
        let mut mutated = frame.clone();
        for (position, &original) in frame.iter().enumerate() {
            for byte in u8::MIN..=u8::MAX {
                mutated[position] = byte;
                let _ = read_frame::<Request>(&mut mutated.as_slice());
            }
            mutated[position] = original;
        }
    }
}
