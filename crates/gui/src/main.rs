#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![deny(unsafe_code)]

slint::slint! {
    #[edition = "1.19"]
    export component FortressWindow inherits Window {
        in property <string> version;
        in property <string> connection-code;
        in property <string> service-status: "Connecting to service";
        in property <string> protection-status;
        title: "Fortress";
        preferred-width: 460px;
        preferred-height: 230px;
        background: #f4f6f8;

        VerticalLayout {
            padding: 28px;
            spacing: 12px;
            alignment: center;
            Text {
                text: "Fortress";
                color: #182435;
                font-size: 30px;
                font-weight: 700;
            }
            Text {
                text: root.service-status;
                color: #34445b;
                font-size: 17px;
            }
            Text {
                text: root.connection-code + " / " + root.version;
                color: #34445b;
                font-size: 13px;
            }
            Text {
                text: root.protection-status;
                color: #34445b;
                font-size: 13px;
            }
        }
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let window = FortressWindow::new()?;
    window.set_version(fortress_ipc::PRODUCT_VERSION.into());
    let weak = window.as_weak();
    std::thread::spawn(move || {
        use fortress_ipc::{Client, Command, Payload};
        let client = Client::from_env();
        let result = client.request(Command::Status);
        let (state, code) = match result {
            Ok(Payload::Status(status)) => (
                format!(
                    "Service {:?} · {} active",
                    status.state, status.active_count
                ),
                String::new(),
            ),
            Err(error) => ("Service disconnected".to_owned(), error.code),
            _ => (
                "Service unavailable".to_owned(),
                "INVALID_RESPONSE".to_owned(),
            ),
        };
        let protection = match client.request(Command::ProtectionCapabilities) {
            Ok(Payload::ProtectionCapabilities(features)) => format!(
                "{} mode · {}",
                features.response_mode,
                if features.kernel_backend_connected {
                    "Kernel backend connected"
                } else {
                    "Kernel backend disconnected"
                }
            ),
            _ => String::new(),
        };
        let _ = weak.upgrade_in_event_loop(move |window| {
            window.set_service_status(state.into());
            window.set_connection_code(code.into());
            window.set_protection_status(protection.into());
        });
    });
    window.run()
}
