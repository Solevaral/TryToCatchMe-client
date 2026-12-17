//! Service and Antifilter rule-set downloads, done by the app — not by sing-box.
//!
//! Files live in `<app config>/rules/` and are referenced as LOCAL rule-sets, so a failed
//! download can never abort the core. A download tries through the VPN first (the ISP
//! often blocks raw.githubusercontent.com) and falls back to a direct connection. New
//! files replace the old ones only when every file downloaded and validated, so a failed
//! refresh keeps the previous lists.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tauri::{AppHandle, Manager};
use ttcm_core::config::{geo_port, MIXED_LISTEN};
use ttcm_core::routing::{list_to_rule_set, GeoFile, GeoKind};

/// sing-box binary rule-set magic: "SRS" + format version.
const SRS_MAGIC: &[u8] = b"SRS";
/// Refresh lists older than this in the background after connecting.
pub const MAX_AGE: Duration = Duration::from_secs(24 * 3600);

static BUSY: AtomicBool = AtomicBool::new(false);

pub fn dir(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("rules"))
}

pub fn present(app: &AppHandle, file: &GeoFile) -> bool {
    dir(app)
        .and_then(|d| fs::metadata(d.join(&file.file_name)).ok())
        .map(|m| m.len() > 0)
        .unwrap_or(false)
}

pub fn all_present(app: &AppHandle, files: &[GeoFile]) -> bool {
    !files.is_empty() && files.iter().all(|f| present(app, f))
}

/// Age of the oldest of `files`, if all are present.
pub fn oldest_age(app: &AppHandle, files: &[GeoFile]) -> Option<Duration> {
    let d = dir(app)?;
    files
        .iter()
        .map(|f| fs::metadata(d.join(&f.file_name)).ok()?.modified().ok()?.elapsed().ok())
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .max()
}

/// Remove files (e.g. when sing-box reports them as corrupt).
pub fn remove(app: &AppHandle, files: &[GeoFile]) {
    if let Some(d) = dir(app) {
        for f in files {
            let _ = fs::remove_file(d.join(&f.file_name));
        }
    }
}

/// Download a list file; text lists (antifilter) are converted to a JSON rule-set.
async fn fetch_file(file: &GeoFile, proxy: Option<&str>) -> Result<Vec<u8>, String> {
    let body = fetch(&file.url, proxy).await?;
    match file.kind {
        GeoKind::Srs => {
            if !body.starts_with(SRS_MAGIC) {
                return Err("получен не файл списка (возможно, страница блокировки провайдера)".into());
            }
            Ok(body)
        }
        kind => list_to_rule_set(kind, &String::from_utf8_lossy(&body)).map(String::into_bytes),
    }
}

async fn fetch(url: &str, proxy: Option<&str>) -> Result<Vec<u8>, String> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60));
    builder = match proxy {
        Some(p) => builder.proxy(reqwest::Proxy::all(p).map_err(|e| e.to_string())?),
        None => builder.no_proxy(),
    };
    let client = builder.build().map_err(|e| e.to_string())?;
    let resp = client.get(url).send().await.map_err(|e| describe_reqwest(&e))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("сервер ответил {status}"));
    }
    let body = resp.bytes().await.map_err(|e| describe_reqwest(&e))?;
    Ok(body.to_vec())
}

pub fn describe_reqwest(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "таймаут".into()
    } else if e.is_connect() {
        "не удалось подключиться".into()
    } else {
        // Include the source chain: the top-level message alone is often vague.
        let mut msg = e.to_string();
        let mut src = std::error::Error::source(e);
        while let Some(s) = src {
            msg.push_str(": ");
            msg.push_str(&s.to_string());
            src = s.source();
        }
        msg
    }
}

/// Download `files`. `vpn_port` = the local proxy port while connected (downloads then
/// go through the VPN first). Returns how they were downloaded.
pub async fn download(app: &AppHandle, files: &[GeoFile], vpn_port: Option<u16>) -> Result<String, String> {
    if files.is_empty() {
        return Err("нечего скачивать".into());
    }
    if BUSY.swap(true, Ordering::SeqCst) {
        return Err("списки уже скачиваются".into());
    }
    let result = download_inner(app, files, vpn_port).await;
    BUSY.store(false, Ordering::SeqCst);
    result
}

async fn download_inner(app: &AppHandle, files: &[GeoFile], vpn_port: Option<u16>) -> Result<String, String> {
    let dir = dir(app).ok_or("нет папки настроек")?;
    fs::create_dir_all(&dir).map_err(|e| format!("не удалось создать папку списков: {e}"))?;

    let mut attempts: Vec<(&str, Option<String>)> = Vec::new();
    if let Some(port) = vpn_port {
        attempts.push(("через VPN", Some(format!("http://{MIXED_LISTEN}:{}", geo_port(port)))));
    }
    attempts.push(("напрямую", None));

    let mut errors = Vec::new();
    'attempt: for (label, proxy) in attempts {
        let mut fetched = Vec::new();
        for f in files {
            match fetch_file(f, proxy.as_deref()).await {
                Ok(bytes) => fetched.push((f, bytes)),
                Err(e) => {
                    errors.push(format!("{label}: {} — {e}", f.file_name));
                    continue 'attempt;
                }
            }
        }
        // Everything downloaded: write temp files, then swap them in.
        for (f, bytes) in &fetched {
            let tmp = dir.join(format!("{}.tmp", f.file_name));
            fs::write(&tmp, bytes).map_err(|e| format!("не удалось записать {}: {e}", f.file_name))?;
        }
        for (f, _) in &fetched {
            let tmp = dir.join(format!("{}.tmp", f.file_name));
            fs::rename(&tmp, dir.join(&f.file_name))
                .map_err(|e| format!("не удалось сохранить {}: {e}", f.file_name))?;
        }
        return Ok(label.to_string());
    }
    Err(errors.join("; "))
}
