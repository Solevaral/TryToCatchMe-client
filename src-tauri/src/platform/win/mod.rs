//! Windows-specific integration.
//!
//! - Wintun (wintun.dll) is shipped next to the sing-box sidecar for TUN mode.
//! - Elevation check + relaunch for TUN (which needs administrator rights).

use std::process::Command;

/// True if the process is running with administrator rights.
pub fn is_elevated() -> bool {
    is_elevated::is_elevated()
}

/// Relaunch this executable elevated via a UAC prompt. The caller exits afterwards.
pub fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new("powershell");
    // Pass the executable path as data; report the outcome of the user prompt.
    cmd.env("TTCM_RELAUNCH_EXE", exe);
    cmd.args([
        "-NoProfile",
        "-WindowStyle",
        "Hidden",
        "-Command",
        &format!("try {{ Start-Process -FilePath $env:TTCM_RELAUNCH_EXE -ArgumentList '--wait-for-previous={}' -Verb RunAs -ErrorAction Stop; exit 0 }} catch {{ exit 1 }}", std::process::id()),
    ]);
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let status = cmd.status().map_err(|e| format!("Не удалось запросить перезапуск: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("Перезапуск отменён или не удался. Приложение осталось открытым.".into())
    }
}

// The previous instance must stay alive until approval. Let it release the
// single-instance lock before registering the new window. Never signal it.
pub fn wait_for_previous() {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{OpenProcess, WaitForSingleObject},
    };
    let Some(pid) = std::env::args().find_map(|arg|
        arg.strip_prefix("--wait-for-previous=")?.parse::<u32>().ok()
    ) else { return };
    if pid == std::process::id() { return; }
    unsafe {
        let previous = OpenProcess(0x0010_0000, 0, pid); // SYNCHRONIZE only
        if !previous.is_null() {
            WaitForSingleObject(previous, 30_000);
            CloseHandle(previous);
        }
    }
}
