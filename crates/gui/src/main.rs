#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![deny(unsafe_code)]

slint::slint! {
    #[edition = "1.19"]
    export component FortressWindow inherits Window {
        in property <string> version;
        in property <string> connection-code;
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
                text: "Service disconnected";
                color: #34445b;
                font-size: 17px;
            }
            Text {
                text: root.connection-code + " / " + root.version;
                color: #34445b;
                font-size: 13px;
            }
        }
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let window = FortressWindow::new()?;
    window.set_version(fortress_ipc::PRODUCT_VERSION.into());
    window.set_connection_code(fortress_ipc::DISCONNECTED_CODE.as_str().into());
    window.run()
}
