#![forbid(unsafe_code)]

use std::process::ExitCode;

use fortress_ipc::{DISCONNECTED_CODE, PRODUCT_VERSION, PROTOCOL_VERSION};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--version" => {
            println!("fortress-cli {PRODUCT_VERSION} protocol={PROTOCOL_VERSION}");
            ExitCode::SUCCESS
        }
        [command] if command == "status" => {
            eprintln!("code={DISCONNECTED_CODE}");
            ExitCode::FAILURE
        }
        [] => {
            println!("Usage: fortress-cli [--version | status]");
            ExitCode::SUCCESS
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!("Usage: fortress-cli [--version | status]");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Usage: fortress-cli [--version | status]");
            ExitCode::from(2)
        }
    }
}
