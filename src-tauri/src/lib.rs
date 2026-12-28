//! TryToCatchMe VPN client — Rust backend (Tauri v2).
//!
//! Modules:
//!   core     — sing-box sidecar lifecycle
//!   config   — profiles + rules -> sing-box config.json
//!   links    — vless/vmess/ss/trojan/hysteria2/subscription parsers
//!   clash    — Clash API client for traffic/logs
//!   routing  — routing model + service presets
//!   network  — shared network helpers
//!   monitor  — auto-failover between profiles
//!   platform — OS-specific bits (elevation, wintun)

pub mod applog;
pub mod clash;
pub mod commands;
pub mod core;
mod network;
pub mod geo;
pub mod hostlink;
pub mod library;
pub mod pingall;
mod programs;
pub mod platform;
pub mod monitor;
pub mod profiles;
pub mod routing;
pub mod settings;
mod storage;
pub mod subscription;
pub mod sysproxy;
pub mod tray;
pub mod wireguard;

// Pure, platform-independent logic lives in the ttcm-core crate; re-export it under
// the familiar `crate::config` / `crate::links` paths.
pub use ttcm_core::{config, links};

use clash::ClashStreams;
use core::CoreState;
use profiles::ProfileStore;
use routing::RoutingStore;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    platform::win::wait_for_previous();
    let host_args = hostlink::parse_args();
    let hide_window = host_args.hosted || host_args.minimized;

    tauri::Builder::default()
        // Must be first: a second launch just brings the running window forward.
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            tray::show_main(app);
        }))
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .manage(CoreState::default())
        .manage(ProfileStore::default())
        .manage(ClashStreams::default())
        .manage(RoutingStore::default())
        .manage(settings::SettingsStore::default())
        .manage(monitor::Monitor::default())
        .manage(sysproxy::SysProxyState::default())
        .manage(tray::TrayMenu::default())
        .manage(hostlink::HostLink::default())
        .manage(wireguard::WgState::default())
        .setup(move |app| {
            // Load saved profiles + routing + settings from disk at startup.
            let store = app.state::<ProfileStore>();
            let profiles_loaded = store.load(app.handle());
            app.state::<RoutingStore>().load(app.handle());
            // A missing or unreadable profile file is not proof of deletion.
            if profiles_loaded {
                store.reconcile_routes(app.handle());
            }
            app.state::<settings::SettingsStore>().load(app.handle());
            app.state::<wireguard::WgState>().load(app.handle());
            applog::init(app.handle());
            // Clean up a system proxy left pointing at us by a crash/kill (or by an
            // older version that let sing-box own it). Report once the UI is listening.
            let port = app.state::<settings::SettingsStore>().get().proxy_port;
            if let Some(msg) = app.state::<sysproxy::SysProxyState>().recover(app.handle(), port) {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    let _ = tauri::Emitter::emit(&handle, "app://log", msg);
                });
            }
            // A built-in WireGuard tunnel left on stays on across restarts (like the
            // WireGuard app); the VPN itself is still connected by hand.
            if let Some(t) = app.state::<wireguard::WgState>().active() {
                let handle = app.handle().clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    let _ = tauri::Emitter::emit(&handle, "app://log", format!("WireGuard: туннель «{}» был включён — подключаю", t.name));
                    if let Err(e) = core::apply(&handle) {
                        let _ = tauri::Emitter::emit(&handle, "app://error", format!("WireGuard: {e}"));
                    }
                });
            }
            // Service library from GitHub (directly; after connecting — through the VPN).
            library::schedule(app.handle(), None);
            // System tray (starts in the idle/blue state) — also under the All in One host.
            tray::build(app.handle())?;
            if host_args.hosted {
                // Under the All in One host: it also drives the app over a pipe.
                hostlink::start(app.handle().clone(), host_args.pipe.clone());
            }
            // The window starts hidden (tauri.conf.json); show it unless launched by
            // autostart (--minimized) or by the host (it opens the window on demand).
            if !hide_window {
                tray::show_main(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Close-to-tray: hide the window instead of quitting; exit via the tray menu.
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_version,
            commands::is_hosted,
            commands::core_start,
            commands::core_stop,
            commands::core_restart,
            commands::core_status,
            commands::tray_set_state,
            commands::profiles_list,
            commands::profiles_active,
            commands::profiles_import,
            commands::subscriptions_list,
            commands::subscription_set_auto,
            commands::subscription_update,
            commands::subscription_remove,
            commands::profiles_remove,
            commands::profiles_set_active,
            commands::routing_get,
            commands::routing_set_config,
            commands::service_upsert,
            commands::service_remove,
            commands::services_library,
            commands::open_url,
            commands::services_library_refresh,
            commands::geo_refresh,
            commands::sysproxy_status,
            commands::sysproxy_reapply,
            commands::storage_errors,
            commands::settings_get,
            commands::settings_set,
            commands::network_interfaces,
            wireguard::wg_list,
            wireguard::wg_import,
            wireguard::wg_update,
            wireguard::wg_update_conf,
            wireguard::wg_draft_text,
            wireguard::wg_draft_form,
            wireguard::wg_export,
            wireguard::wg_remove,
            wireguard::wg_set_active,
            wireguard::wg_restart,
            wireguard::wg_status,
            wireguard::wg_check,
            wireguard::wg_migration_offer,
            wireguard::wg_migrate,
            commands::is_admin,
            commands::relaunch_admin,
            programs::program_list,
            programs::program_pick,
            programs::program_traffic,
            pingall::profiles_ping_all,
            pingall::recommend_service_server,
        ])
        .build(tauri::generate_context!())
        .expect("error while building TryToCatchMe application")
        .run(|app, event| {
            // Safety net: whatever triggers exit, stop the core so the OS system
            // proxy is reverted and no sing-box process is left running.
            if let tauri::RunEvent::Exit = event {
                app.state::<monitor::Monitor>().stop();
                app.state::<ClashStreams>().stop();
                let _ = app.state::<CoreState>().stop(app);
            }
        });
}
