use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
pub struct Program {
    path: String,
    system: bool,
}

#[cfg(windows)]
fn powershell(script: &str) -> Result<String, String> {
    let root = std::env::var_os("SystemRoot").ok_or("Не найден каталог Windows")?;
    let mut cmd = std::process::Command::new(
        std::path::PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
    );
    crate::core::no_window(&mut cmd);
    // Fixed scripts only. Never interpolate a path or a search string.
    let output = cmd
        .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", script])
        .output()
        .map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err("Не удалось получить данные через Windows PowerShell".into());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn list() -> Result<Vec<Program>, String> {
    #[cfg(windows)]
    {
        let paths = powershell(
            r#"[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
Get-Process | ForEach-Object { try { $_.Path } catch {} } | Where-Object { $_ } | Sort-Object -Unique"#,
        )?;
        let root = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_default());
        Ok(paths
            .lines()
            .map(|path| Program {
                path: path.into(),
                system: std::path::Path::new(path).starts_with(&root),
            })
            .collect())
    }
    #[cfg(not(windows))]
    {
        let paths: std::collections::BTreeSet<_> = std::fs::read_dir("/proc")
            .map_err(|e| e.to_string())?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok())
            .filter_map(|e| std::fs::read_link(e.path().join("exe")).ok())
            .collect();
        Ok(paths
            .into_iter()
            .map(|p| Program {
                system: p.starts_with("/usr/lib") || p.starts_with("/usr/sbin"),
                path: p.to_string_lossy().into_owned(),
            })
            .collect())
    }
}

#[tauri::command]
pub async fn program_list() -> Result<Vec<Program>, String> {
    tauri::async_runtime::spawn_blocking(list)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn program_pick() -> Result<String, String> {
    #[cfg(windows)]
    return tauri::async_runtime::spawn_blocking(|| {
        powershell(
            r#"
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.Windows.Forms
$d = New-Object System.Windows.Forms.OpenFileDialog
$d.Filter = 'Programs (*.exe)|*.exe'
if ($d.ShowDialog() -eq 'OK') { $d.FileName }
$d.Dispose()"#,
        )
    })
    .await
    .map_err(|e| e.to_string())?;
    #[cfg(not(windows))]
    Err("Введите путь к файлу вручную".into())
}

#[derive(Serialize, Debug)]
pub struct Flow {
    id: String,
    program: String,
    route: &'static str,
    upload: u64,
    download: u64,
}

fn flows(body: &str) -> Result<Vec<Flow>, String> {
    let data: Value = serde_json::from_str(body).map_err(|_| "Некорректный ответ ядра")?;
    let entries = data["connections"]
        .as_array()
        .ok_or("Нет данных о соединениях")?;
    Ok(entries
        .iter()
        .filter_map(|c| {
            let chains = c["chains"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str);
            let route = chains
                .filter_map(|tag| match tag {
                    "proxy" => Some("vpn"),
                    t if t.starts_with("via-") => Some("vpn"),
                    "wg" => Some("wg"),
                    "direct" | "direct-physical" => Some("direct"),
                    _ => None,
                })
                .next()
                .unwrap_or("other");
            // Clash may suffix the path with " (domain\user)" or " (uid)".
            let raw = c["metadata"]["processPath"].as_str().unwrap_or("");
            let path = raw
                .strip_suffix(')')
                .and_then(|s| s.rsplit_once(" ("))
                .map_or(raw, |(p, _)| p);
            let name = path.rsplit(['/', '\\']).next().unwrap_or("");
            let program = if name.is_empty() || name.parse::<u32>().is_ok() {
                "Не определено"
            } else {
                name
            };
            Some(Flow {
                id: c["id"].as_str()?.into(),
                program: program.into(),
                route,
                upload: c["upload"].as_u64().unwrap_or(0),
                download: c["download"].as_u64().unwrap_or(0),
            })
        })
        .collect())
}

#[derive(Serialize)]
pub struct Snapshot {
    running: bool,
    tun: bool,
    flows: Vec<Flow>,
}

#[tauri::command]
pub async fn program_traffic(
    core: tauri::State<'_, crate::core::CoreState>,
) -> Result<Snapshot, String> {
    let status = core.status();
    let flows = if status.running {
        tauri::async_runtime::spawn_blocking(|| {
            let body = crate::network::clash_get("/connections", 1500).ok_or("Ядро не ответило")?;
            flows(&body)
        })
        .await
        .map_err(|e| e.to_string())??
    } else {
        Vec::new()
    };
    Ok(Snapshot {
        running: status.running,
        tun: status.tun,
        flows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_routes_and_strips_account() {
        let rows = flows(r#"{"connections":[
          {"id":"1","chains":["via-abc"],"metadata":{"processPath":"C:\\Program Files (x86)\\app.exe (PC\\user)"},"download":123},
          {"id":"2","chains":["direct-physical"]},
          {"id":"3","chains":["wg"]},
          {"id":"4","chains":["proxy"],"metadata":{"processPath":"/bin/app (1000)"}},
          {"id":"5","chains":[]}
        ]}"#).unwrap();
        assert_eq!(
            rows.iter().map(|r| r.route).collect::<Vec<_>>(),
            ["vpn", "direct", "wg", "vpn", "other"]
        );
        assert_eq!(rows[0].program, "app.exe");
        assert_eq!(rows[0].download, 123);
        assert_eq!(rows[3].program, "app");
        assert_eq!(rows[1].program, "Не определено");
        assert!(flows("{}").is_err());
    }
}
