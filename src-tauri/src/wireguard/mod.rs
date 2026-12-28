//! Built-in WireGuard tunnels: the `wireguard.json` store and the Tauri commands.
//!
//! The tunnel itself runs inside sing-box (see `ttcm_core::wireguard`); this module only
//! keeps the tunnels and tells the core which one is active. Private keys are stored in
//! the app's config dir (user-only on Windows by the profile's ACL, 0600 on Linux) —
//! the project has no OS keychain integration yet, and the core needs the key in its
//! config.json anyway while connected.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Instant;

use parking_lot::Mutex;
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use ttcm_core::wgprobe::{self, Probe};
use ttcm_core::wireguard::{self as wg, Migration, WgStore, WgTunnel};

use crate::core::CoreState;
use crate::settings::SettingsStore;

#[derive(Default)]
pub struct WgState {
    pub(crate) file_guard: crate::storage::LoadGuard,
    inner: Mutex<WgStore>,
    runtime: Mutex<(bool, u16)>,
    /// The tunnel the running core was started with (`None`: no tunnel in the config).
    applied: Mutex<Option<String>>,
    /// Why the chosen tunnel is held off right now (another copy of it is running, or it
    /// stopped answering). The choice itself stays; connecting it again clears this.
    suspended: Mutex<Option<String>>,
    /// The last check through the running tunnel: (answered, when, what it found).
    /// Cleared when the core restarts — "connected" in the UI only after a check answered.
    health: Mutex<Option<(bool, Instant, String)>>,
    /// The host:port behind the tunnel that answered last: asked alone first next time.
    last_target: Mutex<Option<SocketAddr>>,
    /// Destinations of the current reachability check, including its remembered target.
    probe_targets: Mutex<Vec<SocketAddr>>,
}

impl WgState {
    fn file(app: &AppHandle) -> Result<PathBuf, String> {
        let dir = app
            .path()
            .app_config_dir()
            .map_err(|e| format!("no app config dir: {e}"))?;
        Ok(dir.join("wireguard.json"))
    }

    pub fn load(&self, app: &AppHandle) {
        if let Some(s) = self.file_guard.load(Self::file(app)) {
            *self.inner.lock() = s;
        }
    }

    pub fn set_runtime(&self, internet: bool, port: u16) { *self.runtime.lock() = (internet, port); }

    pub fn get(&self) -> WgStore {
        self.inner.lock().clone()
    }

    /// The tunnel to run: the chosen one, unless it's suspended.
    pub fn active(&self) -> Option<WgTunnel> {
        if self.suspended.lock().is_some() {
            return None;
        }
        self.inner.lock().active_tunnel().cloned()
    }

    /// Hold the chosen tunnel off (see `suspended`), with the reason for the UI.
    pub fn suspend(&self, reason: String) {
        *self.suspended.lock() = Some(reason);
    }

    pub fn resume(&self) {
        *self.suspended.lock() = None;
    }

    /// The running core has a tunnel in it.
    pub fn is_applied(&self) -> bool {
        self.applied.lock().is_some()
    }

    /// Another adapter holding the tunnel's address (the WireGuard app running the same
    /// `.conf`)? Then the tunnel is suspended — two copies of one key break each other —
    /// and the reason is returned. Runs a system query: not for tight loops.
    pub fn check_conflict(&self) -> Option<String> {
        let t = self.active()?;
        let adapter = wg::conflicting_adapter(&t, &crate::platform::interface_addresses())?;
        let reason = format!(
            "адрес туннеля «{}» уже занят адаптером «{adapter}» — этот же туннель запущен в программе WireGuard (или другом клиенте). Один ключ не может работать в двух местах: встроенный туннель выключен, VPN работает без него. Выключите туннель там и нажмите «Подключить снова» здесь.",
            t.name
        );
        self.suspend(reason.clone());
        Some(reason)
    }

    /// Called by the core on start/stop: which tunnel (if any) it runs with.
    pub fn set_applied(&self, id: Option<String>) {
        *self.applied.lock() = id;
        *self.health.lock() = None;
        *self.last_target.lock() = None;
        self.probe_targets.lock().clear();
    }

    pub fn log_probe_targets(&self) -> Vec<SocketAddr> {
        self.probe_targets.lock().clone()
    }

    /// Record a check through the tunnel (the watchdog's or the "check" button's);
    /// returns the previous result (None: not checked since the start).
    pub fn set_health(&self, ok: bool, detail: String) -> Option<bool> {
        self.health.lock().replace((ok, Instant::now(), detail)).map(|(was, _, _)| was)
    }

    /// The last check's result (None: not checked since the start).
    pub fn alive(&self) -> Option<bool> {
        self.health.lock().as_ref().map(|(ok, _, _)| *ok)
    }

    /// The tunnel the running core was started with.
    fn applied_tunnel(&self) -> Option<WgTunnel> {
        let id = self.applied.lock().clone()?;
        self.inner.lock().tunnels.iter().find(|t| t.id == id).cloned()
    }

    fn with<R>(&self, app: &AppHandle, f: impl FnOnce(&mut WgStore) -> Result<R, String>) -> Result<R, String> {
        let mut g = self.inner.lock();
        let result = crate::storage::transaction(&mut *g, f, |next| self.file_guard.save(&Self::file(app)?, next))?;
        let _ = tauri::Emitter::emit(app, "wg://changed", ());
        Ok(result)
    }
}

/// The offer to move from the old "direct traffic through an interface" options.
pub fn migration_offer(app: &AppHandle) -> Option<Migration> {
    let s = app.state::<SettingsStore>().get();
    if s.wg_migrated {
        return None;
    }
    let legacy = wg::LegacyOptions {
        direct_interface: s.direct_interface,
        proxy_via_direct_interface: s.proxy_via_direct_interface,
        tun_bypass_addresses: s.tun_bypass_addresses,
    };
    wg::migration_offer(&legacy, !app.state::<WgState>().get().tunnels.is_empty())
}

// ---- commands ----

#[tauri::command]
pub fn wg_list(state: State<'_, WgState>) -> WgStore {
    state.get()
}

/// Import a `.conf` (pasted text or file contents) as a new tunnel.
#[tauri::command]
pub fn wg_import(app: AppHandle, state: State<'_, WgState>, text: String, name: String) -> Result<WgTunnel, String> {
    let (interface, peers) = wg::parse_conf(&text)?;
    state.with(&app, |s| {
        let base = wg::name_from_file(&name);
        let base = if base.is_empty() { "WireGuard".to_string() } else { base };
        // A free name: "home", "home (2)", …
        let mut candidate = base.clone();
        let mut n = 2;
        while wg::validate_name(&candidate, &s.tunnels, None).is_err() {
            candidate = format!("{base} ({n})");
            n += 1;
            if n > 1000 {
                return Err("не удалось подобрать имя туннеля".into());
            }
        }
        let t = WgTunnel { id: uuid::Uuid::new_v4().to_string(), name: candidate, interface, peers };
        s.tunnels.push(t.clone());
        Ok(t)
    })
}

/// Save an edited tunnel (structured fields from the form).
#[tauri::command]
pub fn wg_update(app: AppHandle, state: State<'_, WgState>, tunnel: WgTunnel) -> Result<(), String> {
    wg::validate(&tunnel.interface, &tunnel.peers)?;
    state.with(&app, |s| {
        let name = wg::validate_name(&tunnel.name, &s.tunnels, Some(&tunnel.id))?;
        let slot = s.tunnels.iter_mut().find(|t| t.id == tunnel.id).ok_or("туннель не найден")?;
        *slot = WgTunnel { name, ..tunnel };
        Ok(())
    })
}

/// Convert the editor draft without reading or writing the saved tunnel.
#[tauri::command]
pub fn wg_draft_text(tunnel: WgTunnel) -> String {
    wg::to_conf(&tunnel.interface, &tunnel.peers)
}

#[tauri::command]
pub fn wg_draft_form(mut tunnel: WgTunnel, text: String) -> Result<WgTunnel, String> {
    let (interface, peers) = wg::parse_conf(&text)?;
    tunnel.interface = interface;
    tunnel.peers = peers;
    Ok(tunnel)
}

/// Replace a tunnel's settings with an edited `.conf` text (name and id are kept).
#[tauri::command]
pub fn wg_update_conf(app: AppHandle, state: State<'_, WgState>, id: String, text: String) -> Result<WgTunnel, String> {
    let (interface, peers) = wg::parse_conf(&text)?;
    state.with(&app, |s| {
        let slot = s.tunnels.iter_mut().find(|t| t.id == id).ok_or("туннель не найден")?;
        slot.interface = interface;
        slot.peers = peers;
        Ok(slot.clone())
    })
}

#[tauri::command]
pub fn wg_export(state: State<'_, WgState>, id: String) -> Result<String, String> {
    let s = state.get();
    let t = s.tunnels.iter().find(|t| t.id == id).ok_or("туннель не найден")?;
    Ok(wg::to_conf(&t.interface, &t.peers))
}

/// Delete a tunnel. Deleting the connected one also takes it out of the running core
/// (it used to keep running until the next restart).
#[tauri::command]
pub async fn wg_remove(app: AppHandle, id: String) -> Result<(), String> {
    let was_active = app.state::<WgState>().with(&app, |s| {
        s.tunnels.retain(|t| t.id != id);
        let was = s.active.as_deref() == Some(id.as_str());
        if was {
            s.active = None;
        }
        Ok(was)
    })?;
    if !was_active {
        return Ok(());
    }
    app.state::<WgState>().resume();
    let app2 = app.clone();
    tauri::async_runtime::spawn_blocking(move || crate::core::apply(&app2))
        .await
        .map_err(|e| format!("внутренняя ошибка: {e}"))?
}

/// Restart the core with the current tunnel settings (edited tunnel, modes, "not
/// through the tunnel" list) and lift a suspension. The VPN stays as it is.
#[tauri::command]
pub async fn wg_restart(app: AppHandle) -> Result<(), String> {
    app.state::<WgState>().resume();
    let app2 = app.clone();
    let r = tauri::async_runtime::spawn_blocking(move || crate::core::apply(&app2))
        .await
        .map_err(|e| format!("внутренняя ошибка: {e}"))?;
    if let Err(e) = &r {
        let _ = tauri::Emitter::emit(&app, "app://error", format!("WireGuard: {e}"));
    }
    r
}

/// Connect a tunnel (`Some`) or disconnect (`None`), independently of the VPN: the core
/// starts for the tunnel alone, is restarted to add/remove it, or stops when neither
/// the tunnel nor the VPN is on.
#[tauri::command]
pub async fn wg_set_active(app: AppHandle, id: Option<String>) -> Result<(), String> {
    app.state::<WgState>().with(&app, |s| {
        if let Some(id) = &id {
            if !s.tunnels.iter().any(|t| &t.id == id) {
                return Err("туннель не найден".into());
            }
        }
        s.active = id;
        Ok(())
    })?;
    app.state::<WgState>().resume();
    let app2 = app.clone();
    let r = tauri::async_runtime::spawn_blocking(move || crate::core::apply(&app2))
        .await
        .map_err(|e| format!("внутренняя ошибка: {e}"))?;
    if let Err(e) = &r {
        let _ = tauri::Emitter::emit(&app, "app://error", format!("WireGuard: {e}"));
    }
    r
}

#[derive(Serialize)]
pub struct WgStatus {
    /// The tunnel the running core uses (None: the core is off or runs without one).
    pub running: Option<String>,
    /// Its server, as configured.
    pub endpoint: Option<String>,
    /// Open connections through the tunnel and their traffic so far (sing-box exposes
    /// per-connection counters only — no handshake time, no interface totals).
    pub connections: u64,
    pub upload: u64,
    pub download: u64,
    /// Why the chosen tunnel is held off (another copy running / not answering).
    pub suspended: Option<String>,
    /// The connection can be checked: internet traffic goes through the tunnel (a test
    /// URL), or the tunnel has networks of its own (hosts behind it are asked).
    pub checkable: bool,
    /// What the check asks: "internet" (a test URL through the tunnel) or "networks"
    /// (hosts behind the tunnel).
    pub check_kind: Option<String>,
    /// The last check: answered or not, how many seconds ago, what it found. `None`: not yet.
    pub alive: Option<bool>,
    pub checked_ago: Option<u64>,
    pub detail: Option<String>,
}

/// The outcome of one check through the running tunnel.
pub struct Check {
    /// Answered / didn't; `None`: the check couldn't run (nothing to ask, core's proxy
    /// not answering) — nothing is recorded then.
    pub ok: Option<bool>,
    pub text: String,
    /// Internet traffic goes through the tunnel (a failure there breaks the internet).
    pub internet: bool,
}

/// Check the running tunnel now and record the result. Blocking (up to ~8 s).
///
/// Internet traffic through it: a test URL through the tunnel. Only its own networks:
/// hosts behind it (see `ttcm_core::wgprobe`) — before, this mode wasn't checked at all
/// and the UI said "running" even with no handshake.
pub fn check_tunnel(app: &AppHandle) -> Check {
    let core = app.state::<CoreState>();
    let _operation = core.op.lock();
    let state = app.state::<WgState>();
    let internet = internet_through_tunnel(app);
    let none = |text: &str| {
        *state.health.lock() = None;
        Check { ok: None, text: text.to_string(), internet }
    };
    if !app.state::<CoreState>().status().running {
        return none("туннель не подключён");
    }
    let Some(t) = state.applied_tunnel() else {
        return none("туннель не подключён");
    };
    if internet {
        let r = crate::network::clash_delay_via(wg::WG_TAG, "http://www.gstatic.com/generate_204", 5000);
        let (ok, text) = match r {
            Some(ms) => (true, format!("связь есть: интернет через туннель отвечает, {ms} мс")),
            None => (false, "нет ответа через туннель (сервер недоступен, неверные ключи или Endpoint)".to_string()),
        };
        state.set_health(ok, text.clone());
        return Check { ok: Some(ok), text, internet };
    }
    let targets = wgprobe::probe_targets(&t);
    *state.probe_targets.lock() = targets.clone();
    let port = state.runtime.lock().1;
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let first = *state.last_target.lock();
    let started = Instant::now();
    match wgprobe::probe(proxy, &targets, first, wgprobe::PROBE_WAIT) {
        Probe::Answered(a) => {
            *state.last_target.lock() = Some(a);
            let ms = started.elapsed().as_millis();
            let text = format!("связь есть: ответил {a} за туннелем, {ms} мс");
            state.set_health(true, text.clone());
            Check { ok: Some(true), text, internet }
        }
        Probe::Silent => {
            let hosts: Vec<String> = wgprobe::probe_hosts(&t).iter().map(|h| h.to_string()).collect();
            let text = format!(
                "нет связи через туннель: никто за ним не ответил ({}). Скорее всего нет рукопожатия с сервером — он выключен, неверные ключи или Endpoint, либо UDP до него блокируется",
                hosts.join(", ")
            );
            state.set_health(false, text.clone());
            Check { ok: Some(false), text, internet }
        }
        Probe::NoProxy => none("локальный прокси ядра не отвечает — проверить нечем (перезапустите WG)"),
        Probe::NoTargets => none("у туннеля нет своих сетей (AllowedIPs только 0.0.0.0/0) — проверять нечего"),
    }
}

/// The running tunnel can be checked in the current mode.
fn is_checkable(app: &AppHandle, t: &WgTunnel) -> bool {
    internet_through_tunnel(app) || !wgprobe::probe_hosts(t).is_empty()
}

/// Internet traffic goes through the running tunnel (the modes) — so a request through
/// it to a test URL proves it works.
pub fn internet_through_tunnel(app: &AppHandle) -> bool {
    app.state::<WgState>().runtime.lock().0
}

#[tauri::command]
/// `light`: just the state (the sidebar polls it) — skip the per-connection traffic,
/// which means pulling the whole connection list (thousands of entries in TUN).
pub async fn wg_status(app: AppHandle, light: Option<bool>) -> WgStatus {
    let core_running = app.state::<CoreState>().status().running;
    let state = app.state::<WgState>();
    let running = if core_running { state.applied.lock().clone() } else { None };
    let endpoint = running.as_ref().and_then(|id| {
        let s = state.get();
        let t = s.tunnels.iter().find(|t| &t.id == id)?;
        t.peers.iter().find_map(|p| p.endpoint.clone())
    });
    let (mut connections, mut upload, mut download) = (0, 0, 0);
    if running.is_some() && !light.unwrap_or(false) {
        let body = tauri::async_runtime::spawn_blocking(|| crate::network::clash_get("/connections", 2000))
            .await
            .ok()
            .flatten();
        if let Some(v) = body.and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok()) {
            for c in v["connections"].as_array().into_iter().flatten() {
                let through = c["chains"].as_array().is_some_and(|ch| ch.iter().any(|t| t == wg::WG_TAG));
                if through {
                    connections += 1;
                    upload += c["upload"].as_u64().unwrap_or(0);
                    download += c["download"].as_u64().unwrap_or(0);
                }
            }
        }
    }
    let suspended = state.suspended.lock().clone();
    let tunnel = running.as_ref().and_then(|_| state.applied_tunnel());
    let checkable = tunnel.as_ref().is_some_and(|t| is_checkable(&app, t));
    let check_kind = checkable.then(|| if internet_through_tunnel(&app) { "internet" } else { "networks" }.to_string());
    let health = if running.is_some() { state.health.lock().clone().filter(|(_, at, _)| at.elapsed().as_secs() < 45) } else { None };
    let alive = health.as_ref().map(|(ok, _, _)| *ok);
    let checked_ago = health.as_ref().map(|(_, at, _)| at.elapsed().as_secs());
    let detail = health.map(|(_, _, d)| d);
    WgStatus {
        running,
        endpoint,
        connections,
        upload,
        download,
        suspended,
        checkable,
        check_kind,
        alive,
        checked_ago,
        detail,
    }
}

/// Check the tunnel now (the "check" button): what answered, or why not.
#[tauri::command]
pub async fn wg_check(app: AppHandle) -> Result<String, String> {
    let c = tauri::async_runtime::spawn_blocking(move || check_tunnel(&app))
        .await
        .map_err(|e| format!("внутренняя ошибка: {e}"))?;
    match c.ok {
        Some(true) => Ok(c.text),
        _ => Err(c.text),
    }
}

#[tauri::command]
pub fn wg_migration_offer(app: AppHandle) -> Option<Migration> {
    migration_offer(&app)
}

/// Accept the migration: the built-in tunnel takes over from the old interface options.
#[tauri::command]
pub fn wg_migrate(app: AppHandle, store: State<'_, SettingsStore>) -> Result<(), String> {
    let m = migration_offer(&app).ok_or("нечего переносить")?;
    let mut s = store.get();
    s.wg_direct_via_tunnel = m.direct_via_tunnel;
    s.wg_vpn_over_tunnel = m.vpn_over_tunnel;
    for e in m.provider_list {
        if !s.provider_list.contains(&e) {
            s.provider_list.push(e);
        }
    }
    // The old options stay as they are: while a built-in tunnel is on they're not
    // applied, and an older version (a rollback) keeps routing exactly as before —
    // clearing them once sent all direct traffic past the user's VPN after a rollback.
    s.wg_migrated = true;
    store.set(&app, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_probe_targets_are_a_snapshot_cleared_on_core_restart() {
        let state = WgState::default();
        let target = "10.6.0.1:80".parse().unwrap();
        assert!(state.log_probe_targets().is_empty());
        state.probe_targets.lock().push(target);
        let mut snapshot = state.log_probe_targets();
        snapshot.clear();
        assert_eq!(state.log_probe_targets(), [target]);
        state.set_applied(Some("test-tunnel".into()));
        assert!(state.log_probe_targets().is_empty());
        state.probe_targets.lock().push(target);
        state.set_applied(None);
        assert!(state.log_probe_targets().is_empty());
    }
}
