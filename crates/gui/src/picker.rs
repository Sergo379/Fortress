use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub fn directory(stop: &AtomicBool) -> io::Result<Option<String>> {
    #[cfg(windows)]
    let mut command =
        {
            use std::os::windows::process::CommandExt;
            let shell =
                PathBuf::from(std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?)
                    .join("System32/WindowsPowerShell/v1.0/powershell.exe");
            let mut command = Command::new(shell);
            command.creation_flags(0x0800_0000).args([
            "-NoProfile", "-STA", "-NonInteractive", "-Command",
            concat!(
                "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); ",
                "Add-Type -AssemblyName System.Windows.Forms; ",
                "$dialog=New-Object System.Windows.Forms.FolderBrowserDialog; ",
                "try { if ($dialog.ShowDialog() -eq [Windows.Forms.DialogResult]::OK) ",
                "{ [Console]::WriteLine($dialog.SelectedPath) } } finally { $dialog.Dispose() }",
            ),
        ]);
            command
        };
    #[cfg(not(windows))]
    let mut command = {
        let mut command = Command::new("zenity");
        command.args(["--file-selection", "--directory"]);
        command
    };
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    loop {
        if stop.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        if child.try_wait()?.is_some() {
            break;
        }
        std::thread::park_timeout(Duration::from_millis(100));
    }
    let output = child.wait_with_output()?;
    #[cfg(windows)]
    if !output.status.success() {
        return Err(io::Error::other("the Windows folder picker failed"));
    }
    let path = String::from_utf8(output.stdout).map_err(io::Error::other)?;
    let path = path.trim_end_matches(['\r', '\n']);
    Ok(PathBuf::from(path).is_absolute().then(|| path.to_owned()))
}
