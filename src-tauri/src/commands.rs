//! Tauri command surface exposed to the React frontend.
//! Keep these thin: delegate to the layered modules.

use crate::clash::ClashStreams;
use crate::core::{CoreState, CoreStatus};
use crate::diag::{self, DiagInput, DiagReport};
use crate::links::Profile;
use crate::profiles::{ImportResult, ProfileStore, Subscription};
use crate::routing::{RoutingSnapshot, RoutingStore};
use crate::settings::{Settings, SettingsStore};
use tauri::{AppHandle, Emitter, Manager, State};
use ttcm_core::routing::{RoutingConfig, Service};

#[tauri::command]
pub fn app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Running under the All in One host: it owns autostart, so the UI hides that toggle.
#[tauri::command]
pub fn is_hosted(link: State<'_, crate::hostlink::HostLink>) -> bool {
    link.is_hosted()
}

// ---- core ----

/// Run a blocking core operation off the UI thread; any failure is also written to
/// the log console so the user always sees WHY, not just "Ошибка".
async fn run_core<F>(app: &AppHandle, op: F) -> Result<(), String>
where
    F: FnOnce(&AppHandle) -> Result<(), String> + Send + 'static,
{
    let app2 = app.clone();
    let result = tauri::async_runtime::spawn_blocking(move || op(&app2))
        .await
        .map_err(|e| format!("внутренняя ошибка: {e}"))
        .and_then(|r| r);
    if let Err(e) = &result {
        let _ = app.emit("app://error", format!("Не удалось подключиться: {e}"));
    }
    result
}

/// Turn the VPN on. A running core (a WireGuard tunnel alone) is restarted with it.
#[tauri::command]
pub async fn core_start(app: AppHandle) -> Result<(), String> {
    app.state::<CoreState>().set_vpn(true);
    let r = run_core(&app, crate::core::apply).await;
    if r.is_err() {
        app.state::<CoreState>().set_vpn(false);
    }
    r
}

/// Turn the VPN off. A built-in WireGuard tunnel that's on keeps running.
#[tauri::command]
pub async fn core_stop(app: AppHandle) -> Result<(), String> {
    app.state::<CoreState>().set_vpn(false);
    let app2 = app.clone();
    tauri::async_runtime::spawn_blocking(move || crate::core::apply(&app2))
        .await
        .map_err(|e| format!("внутренняя ошибка: {e}"))?
}

#[tauri::command]
pub async fn core_restart(app: AppHandle) -> Result<(), String> {
    app.state::<ClashStreams>().stop();
    run_core(&app, |a| a.state::<CoreState>().restart(a)).await?;
    app.state::<ClashStreams>().start(app.clone());
    Ok(())
}

#[tauri::command]
pub fn core_status(state: State<'_, CoreState>) -> CoreStatus {
    state.status()
}

/// Update the tray icon state: "connected" | "error" | "idle".
#[tauri::command]
pub fn tray_set_state(app: AppHandle, state: String) {
    crate::tray::set_state(&app, &state);
}

// ---- profiles ----

#[tauri::command]
pub fn profiles_list(store: State<'_, ProfileStore>) -> Vec<Profile> {
    store.list()
}

#[tauri::command]
pub fn profiles_active(store: State<'_, ProfileStore>) -> Option<String> {
    store.active_id()
}

/// Links / a base64 blob are parsed as is; a single https:// URL is a subscription
/// that is downloaded and kept for updates.
#[tauri::command]
pub async fn profiles_import(app: AppHandle, text: String) -> ImportResult {
    match ttcm_core::subscription::as_url(&text) {
        Some(url) => import_subscription(&app, &url, None).await,
        None => app.state::<ProfileStore>().import(&app, &text),
    }
}

/// The local proxy port while connected with a profile (downloads then go through the VPN).
fn vpn_port(app: &AppHandle) -> Option<u16> {
    let running = app.state::<CoreState>().vpn_connected();
    let has_proxy = app.state::<ProfileStore>().active_outbound().is_some();
    (running && has_proxy).then(|| app.state::<SettingsStore>().get().proxy_port)
}

async fn import_subscription(app: &AppHandle, url: &str, expected_id: Option<&str>) -> ImportResult {
    match crate::subscription::fetch(app, url, vpn_port(app)).await {
        Ok(fetched) => {
            let store = app.state::<ProfileStore>();
            let result = store.apply_subscription(app, url, fetched, expected_id);
            if !result.added.is_empty() {
                store.reconcile_routes(app);
            }
            result
        }
        Err(e) => ImportResult::error(format!("не удалось скачать подписку: {e}")),
    }
}

#[tauri::command]
pub fn subscriptions_list(store: State<'_, ProfileStore>) -> Vec<Subscription> {
    store.subscriptions()
}

#[tauri::command]
pub fn subscription_set_auto(app: AppHandle, store: State<'_, ProfileStore>, id: String, enabled: bool) -> Result<(), String> {
    store.set_subscription_auto(&app, &id, enabled)
}

/// «Обновить»: download the subscription again and replace its servers.
#[tauri::command]
pub async fn subscription_update(app: AppHandle, id: String) -> ImportResult {
    let Some(url) = app.state::<ProfileStore>().subscription_url(&id) else {
        return ImportResult::error("подписка не найдена".into());
    };
    import_subscription(&app, &url, Some(&id)).await
}

#[tauri::command]
pub fn subscription_remove(app: AppHandle, store: State<'_, ProfileStore>, id: String) -> Result<(), String> {
    store.remove_subscription(&app, &id)?;
    store.reconcile_routes(&app);
    Ok(())
}

#[tauri::command]
pub fn profiles_remove(app: AppHandle, store: State<'_, ProfileStore>, id: String) -> Result<(), String> {
    store.remove(&app, &id)?;
    store.reconcile_routes(&app);
    Ok(())
}

/// TCP-connect latency to a profile's server (ms), or null if unreachable.
#[tauri::command]
pub fn profiles_set_active(
    app: AppHandle,
    store: State<'_, ProfileStore>,
    id: Option<String>,
) -> Result<(), String> {
    store.set_active(&app, id)
}

// ---- routing ----

#[tauri::command]
pub fn routing_get(store: State<'_, RoutingStore>) -> RoutingSnapshot {
    store.snapshot()
}

#[tauri::command]
pub fn routing_set_config(
    app: AppHandle,
    store: State<'_, RoutingStore>,
    config: RoutingConfig,
) -> Result<(), String> {
    store.set_config(&app, config)
}

#[tauri::command]
pub fn service_upsert(app: AppHandle, store: State<'_, RoutingStore>, service: Service) -> Result<(), String> {
    store.upsert_service(&app, service)
}

#[tauri::command]
pub fn service_remove(app: AppHandle, store: State<'_, RoutingStore>, id: String) -> Result<(), String> {
    store.remove_service(&app, &id)
}

/// Open an https:// link in the user's browser. On Windows through explorer.exe: the
/// browser then starts as the user even when this app runs elevated (TUN, All in One).
#[tauri::command]
pub fn open_url(url: String) -> Result<(), String> {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_whitespace() || c == '"') {
        return Err("открываются только ссылки https://".into());
    }
    #[cfg(windows)]
    let result = std::process::Command::new("explorer.exe").arg(&url).spawn();
    #[cfg(not(windows))]
    let result = std::process::Command::new("xdg-open").arg(&url).spawn();
    result.map(|_| ()).map_err(|e| e.to_string())
}

/// The large read-only service library the user can add presets from.
#[tauri::command]
pub fn services_library(app: AppHandle) -> Vec<Service> {
    crate::routing::library_with_updates(&app)
}

/// «Обновить сервисы» / «Обновить список» in the library: download it from GitHub now
/// (through the VPN when connected) and apply it to the user's services.
#[tauri::command]
pub async fn services_library_refresh(app: AppHandle) -> ServicesRefreshResult {
    let running = app.state::<CoreState>().vpn_connected();
    let has_proxy = app.state::<ProfileStore>().active_outbound().is_some();
    let vpn_port = (running && has_proxy).then(|| app.state::<SettingsStore>().get().proxy_port);
    match crate::library::refresh_now(&app, vpn_port).await {
        Ok((n, report)) => {
            let changes = crate::library::describe(&report);
            let message = match &changes {
                Some(c) => format!("Библиотека GitHub: {n} сервисов. Ваши сервисы: {c}"),
                None => format!("Библиотека GitHub: {n} сервисов. Ваши сервисы уже актуальны"),
            };
            ServicesRefreshResult { ok: true, message, changed: changes.is_some() }
        }
        Err(e) => {
            let mut message = format!("Не удалось обновить список: {e}. Используется сохранённый.");
            if vpn_port.is_none() {
                message.push_str(" Подключите VPN и повторите — GitHub может быть недоступен напрямую.");
            }
            ServicesRefreshResult { ok: false, message, changed: false }
        }
    }
}

#[derive(serde::Serialize)]
pub struct ServicesRefreshResult {
    pub ok: bool,
    pub message: String,
    /// The user's services changed (the running tunnel needs a reload to use them).
    pub changed: bool,
}

#[derive(serde::Serialize)]
pub struct GeoRefreshResult {
    pub ok: bool,
    pub message: String,
}

/// Re-download geo lists and report what really happened. Downloads go through the VPN
/// when connected, falling back to direct; the old lists stay if the download fails.
#[tauri::command]
pub async fn geo_refresh(app: AppHandle) -> GeoRefreshResult {
    let result = |ok: bool, message: String| {
        let _ = app.emit(if ok { "app://log" } else { "app://error" }, message.clone());
        GeoRefreshResult { ok, message }
    };
    let files = app.state::<RoutingStore>().plan().files();
    if files.is_empty() {
        return result(
            false,
            "В режиме Rule включите Antifilter или сервис с полным списком доменов.".into(),
        );
    }
    let running = app.state::<CoreState>().vpn_connected();
    let has_proxy = app.state::<ProfileStore>().active_outbound().is_some();
    let vpn_port = (running && has_proxy).then(|| app.state::<SettingsStore>().get().proxy_port);
    let had_old = crate::geo::all_present(&app, &files);

    match crate::geo::download(&app, &files, vpn_port).await {
        Ok(how) if running => {
            let how = format!("{} шт., {how}", files.len());
            app.state::<ClashStreams>().stop();
            match run_core(&app, |a| a.state::<CoreState>().restart(a)).await {
                Ok(()) => {
                    app.state::<ClashStreams>().start(app.clone());
                    result(true, format!("Списки скачаны ({how}) и применены"))
                }
                Err(e) => result(false, format!("Списки скачаны ({how}), но перезапустить туннель не удалось: {e}")),
            }
        }
        Ok(how) => result(true, format!("Списки скачаны ({} шт., {how}) — применятся при подключении", files.len())),
        Err(e) => {
            let mut msg = format!("Не удалось скачать списки: {e}.");
            if had_old {
                msg.push_str(" Сохранённые списки оставлены.");
            }
            if vpn_port.is_none() {
                msg.push_str(" Подключите VPN и повторите — GitHub может быть недоступен напрямую.");
            }
            result(false, msg)
        }
    }
}

// ---- system proxy ----

#[tauri::command]
pub fn sysproxy_status(state: State<'_, crate::sysproxy::SysProxyState>) -> crate::sysproxy::SysProxyStatus {
    state.status()
}

/// Point the system proxy back at us after another program overwrote it.
#[tauri::command]
pub fn sysproxy_reapply(app: AppHandle, state: State<'_, crate::sysproxy::SysProxyState>) -> Result<(), String> {
    state.reapply()?;
    let _ = app.emit("app://log", "Системный прокси снова указывает на TryToCatchMe".to_string());
    Ok(())
}

// ---- settings ----

#[tauri::command]
pub fn settings_get(store: State<'_, SettingsStore>) -> Settings {
    store.get()
}

#[tauri::command]
pub fn settings_set(app: AppHandle, store: State<'_, SettingsStore>, mut settings: Settings) -> Result<(), String> {
    ttcm_core::config::validate_ports(settings.proxy_port, 9090, cfg!(target_os = "linux"))?;
    settings.direct_interface = settings
        .direct_interface
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    store.set(&app, settings)
}

/// Names of the system's network interfaces (for the direct-traffic interface choice).
#[tauri::command]
pub async fn network_interfaces() -> Vec<String> {
    tauri::async_runtime::spawn_blocking(crate::platform::network_interfaces)
        .await
        .unwrap_or_default()
}

/// Whether the app currently runs with administrator rights (needed for TUN).
#[tauri::command]
pub fn is_admin() -> bool {
    crate::platform::is_elevated()
}

/// Relaunch the app elevated (UAC), then exit this instance.
#[tauri::command]
pub fn relaunch_admin(app: AppHandle) {
    if crate::platform::relaunch_elevated().is_ok() {
        app.exit(0);
    }
}

// ---- diagnostics ----

#[tauri::command]
pub async fn diag_run(app: AppHandle, targets: Option<Vec<String>>) -> DiagReport {
    let server = app.state::<ProfileStore>().active_endpoint();
    let core_running = app.state::<CoreState>().vpn_connected();
    let mut targets: Vec<String> = targets
        .unwrap_or_default()
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    if targets.is_empty() {
        targets.push("www.google.com".to_string());
    }
    let input = DiagInput {
        server,
        udp_only: app.state::<ProfileStore>().active_outbound().is_some_and(|o| o["type"] == "hysteria2"),
        core_running,
        targets,
    };
    let mut report = tauri::async_runtime::spawn_blocking(move || diag::run(input))
        .await
        .unwrap_or(DiagReport {
            steps: vec![],
            verdict: "Не удалось запустить диагностику".to_string(),
        });
    // Through the active profile: exit IP, the country Google sees, AI service regions.
    if core_running && app.state::<ProfileStore>().active_outbound().is_some() {
        let port = app.state::<SettingsStore>().get().proxy_port;
        let extra = diag::service_checks(port).await;
        if report.verdict == "Всё в порядке" {
            if let Some(bad) = extra.iter().find(|s| s.status == "fail") {
                report.verdict = format!("Туннель работает, но: {} — {}", bad.label, bad.detail);
            }
        }
        report.steps.extend(extra);
    }
    report
}
