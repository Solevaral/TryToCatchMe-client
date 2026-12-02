//! sing-box sidecar lifecycle management.
//!
//! Generates a config.json, spawns the sing-box process (`run -c config.json`),
//! waits for the Clash API controller to come up, applies/releases the OS system proxy
//! and keeps geo lists downloaded.

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, ReentrantMutex};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

use crate::clash::ClashStreams;
use crate::config::{self, geo_port, GenOptions, CLASH_CONTROLLER, MIXED_LISTEN};
use crate::sysproxy::SysProxyState;
use crate::profiles::ProfileStore;
use crate::routing::RoutingStore;
use crate::wireguard::WgState;
use ttcm_core::routing::{antifilter_files, profile_tag, service_geo_file, GeoFile, GeoInput};

#[derive(Default)]
pub struct CoreState {
    inner: Mutex<Inner>,
    /// The core is supposed to be running (set on successful start, cleared on stop).
    expected: AtomicBool,
    /// The user wants the VPN (the active profile) on. The core also runs without it
    /// while a built-in WireGuard tunnel is on — the two are switched separately.
    vpn: AtomicBool,
    /// Serializes start / stop / restart / apply: the UI, the tray, the startup tunnel
    /// and the watchdogs can all ask at once, and two interleaved starts left two cores
    /// fighting over the ports ("9090 занят"). Re-entrant: restart = stop + start.
    pub(crate) op: ReentrantMutex<()>,
    /// Coalesces `apply` calls that pile up behind `op`.
    applies: ApplyQueue,
}

/// `apply` requests and which of them a finished (re)start already covers.
///
/// A start reads the VPN / tunnel / settings state once it holds `op`, so it satisfies
/// every request made before that moment. A request still waiting behind it then has
/// nothing left to do — without this, the app's start-up (the tunnel left on, and the
/// All in One host's "connect" a moment later) restarted the core twice in 3 s, dropping
/// connections and flipping the system proxy off and on.
#[derive(Default)]
struct ApplyQueue {
    /// Requests so far (each caller takes the next number before waiting for `op`).
    requested: AtomicU64,
    /// Every request up to this number is covered by a successful apply.
    covered: AtomicU64,
}

impl ApplyQueue {
    /// Take a number — after changing what the core should run, before waiting for `op`.
    fn ticket(&self) -> u64 {
        self.requested.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Holding `op`: a later apply already ran with state at least as new as this one's.
    fn is_covered(&self, ticket: u64) -> bool {
        self.covered.load(Ordering::SeqCst) >= ticket
    }

    /// Holding `op`, before reading the state: the requests this apply will cover.
    fn begin(&self) -> u64 {
        self.requested.load(Ordering::SeqCst)
    }

    /// After a successful apply.
    fn finish(&self, upto: u64) {
        self.covered.fetch_max(upto, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Inner {
    child: Option<Child>,
    started: Option<Instant>,
    profile_name: Option<String>,
    applied_vpn: bool,
    tun: bool,
    tun_up: Option<bool>,
    capture_up: Option<(bool, Instant)>,
    health: Option<(bool, Instant)>,
    health_probe_port: Option<u16>,
    generation: u64,
}

#[derive(Serialize, Clone)]
pub struct CoreStatus {
    pub running: bool,
    pub pid: Option<u32>,
    /// The VPN is on (the core may also run for a WireGuard tunnel alone).
    pub vpn: bool,
    pub health: Option<bool>,
    pub checked_ago: Option<u64>,
    pub uptime: Option<u64>,
    pub profile_name: Option<String>,
    pub tun: bool,
    pub tun_up: Option<bool>,
    pub capture_up: Option<bool>,
}

/// Bring the core in line with what's switched on: the VPN and/or the built-in WireGuard
/// tunnel. Either one on → the core runs (restarted to pick up the change); both off →
/// it stops. Blocking — call off the UI thread.
pub fn apply(app: &AppHandle) -> Result<(), String> {
    let core = app.state::<CoreState>();
    let ticket = core.applies.ticket();
    let vpn = core.vpn.load(Ordering::SeqCst);
    // Tunnel alone: don't start a core for a tunnel that can't run (start() would only
    // find the conflict after the system proxy / TUN are already set up).
    if !vpn {
        if let Some(reason) = app.state::<WgState>().check_conflict() {
            let _ = app.emit("app://error", format!("WireGuard: {reason}"));
        }
    }
    let streams = app.state::<ClashStreams>();
    let monitor = app.state::<crate::monitor::Monitor>();
    // The monitor first, outside the lock: its watchdogs take the lock themselves, and
    // joining it while holding the lock could deadlock.
    monitor.stop();
    streams.stop();
    // Decide and act as one step: nothing else may start or stop the core in between.
    let _op = core.op.lock();
    let want = core.vpn.load(Ordering::SeqCst) || app.state::<WgState>().active().is_some();
    if core.applies.is_covered(ticket) && want == core.status().running {
        // Already (re)started with this state while we waited: just bring back the
        // monitor and the UI streams stopped above.
        if want {
            streams.start(app.clone());
            monitor.start(app.clone());
        }
        return Ok(());
    }
    let upto = core.applies.begin();
    if want {
        if core.status().running {
            core.restart(app)?;
        } else {
            core.start(app)?;
        }
        streams.start(app.clone());
        monitor.start(app.clone());
    } else {
        core.stop(app)?;
    }
    core.applies.finish(upto);
    Ok(())
}

#[cfg(test)]
mod apply_queue_tests {
    use super::ApplyQueue;

    #[test]
    fn a_lone_request_is_not_covered() {
        let q = ApplyQueue::default();
        let t = q.ticket();
        assert!(!q.is_covered(t));
    }

    #[test]
    fn request_made_before_a_start_is_covered_by_it() {
        let q = ApplyQueue::default();
        // Start-up tunnel and the host's "connect" both ask before either runs.
        let tunnel = q.ticket();
        let connect = q.ticket();
        // The tunnel's apply gets the lock first and reads the state after both asked.
        assert!(!q.is_covered(tunnel));
        let upto = q.begin();
        q.finish(upto);
        // The connect request waiting behind it has nothing left to do.
        assert!(q.is_covered(connect));
    }

    #[test]
    fn request_made_during_a_start_is_not_covered() {
        let q = ApplyQueue::default();
        let first = q.ticket();
        let upto = q.begin();
        // A change after the running apply read the state needs its own apply.
        let later = q.ticket();
        q.finish(upto);
        assert!(q.is_covered(first));
        assert!(!q.is_covered(later));
    }

    #[test]
    fn a_failed_start_covers_nothing() {
        let q = ApplyQueue::default();
        let _first = q.ticket();
        let second = q.ticket();
        let _upto = q.begin(); // the start fails: finish() is never called
        assert!(!q.is_covered(second));
    }

    #[test]
    fn coverage_never_goes_back() {
        let q = ApplyQueue::default();
        let a = q.ticket();
        let b = q.ticket();
        q.finish(2);
        q.finish(1);
        assert!(q.is_covered(a) && q.is_covered(b));
    }
}

impl CoreState {
    pub fn status(&self) -> CoreStatus {
        let mut g = self.inner.lock();
        // Reap the child if it exited on its own.
        let running = match g.child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(_)) => {
                    g.child = None;
                    false
                }
                Ok(None) => true,
                Err(_) => true,
            },
            None => false,
        };
        CoreStatus {
            running,
            pid: g.child.as_ref().map(|c| c.id()),
            vpn: running && g.applied_vpn,
            health: if running { fresh_result(g.health.map(|(ok, t)| (ok, t.elapsed().as_secs())), 45) } else { None },
            checked_ago: g.health.map(|(_, t)| t.elapsed().as_secs()),
            uptime: if running { g.started.map(|t| t.elapsed().as_secs()) } else { None },
            profile_name: if running { g.profile_name.clone() } else { None },
            tun: running && g.tun,
            tun_up: if running { g.tun_up } else { None },
            capture_up: if running { fresh_result(g.capture_up.map(|(ok, t)| (ok, t.elapsed().as_secs())), 15) } else { None },
        }
    }

    pub fn start(&self, app: &AppHandle) -> Result<(), String> {
        let _op = self.op.lock();
        if self.inner.lock().child.is_some() {
            return Ok(());
        }

        let bin = resolve_singbox(app)?;
        app_log(app, format!("Ядро: {}", bin.display()));
        let work_dir = bin
            .parent()
            .map(PathBuf::from)
            .ok_or_else(|| "sing-box binary has no parent dir".to_string())?;

        let cfg_dir = app
            .path()
            .app_config_dir()
            .map_err(|e| format!("не найдена папка настроек: {e}"))?;
        fs::create_dir_all(&cfg_dir).map_err(|e| format!("не удалось создать папку настроек: {e}"))?;
        let cfg_path = cfg_dir.join("config.json");

        // Inject the active profile's outbound (if any) so traffic actually goes
        // through the selected server; otherwise fall back to direct-only.
        let profiles = app.state::<ProfileStore>();
        let vpn = self.vpn.load(Ordering::SeqCst);
        let proxy_outbound = if vpn { profiles.active_outbound() } else { None };
        match profiles.active_summary() {
            _ if !vpn => app_log(app, "VPN выключен — работает только туннель WireGuard".to_string()),
            Some(s) => app_log(app, format!("Профиль: {s}")),
            None => app_log(app, "Профиль не выбран — весь трафик пойдёт напрямую".to_string()),
        }
        let settings = app.state::<crate::settings::SettingsStore>().get();
        if vpn && proxy_outbound.is_none() { return Err("Выберите доступный профиль перед подключением".into()); }
        let tun = settings.capture_tun;
        let port = settings.proxy_port;

        // Geo lists (region + lists backing services) are local files the app downloads
        // itself; missing ones are simply left out and downloaded after connecting.
        let routing = app.state::<RoutingStore>();
        let plan = routing.plan();
        let geo_files = plan.files();
        let geo_dir = crate::geo::dir(app).map(|d| d.to_string_lossy().to_string()).unwrap_or_default();
        let region_ready = crate::geo::all_present(app, &plan.region_files());
        let service_ready: Vec<String> = plan
            .service_geosites
            .iter()
            .filter(|n| crate::geo::present(app, &service_geo_file(n)))
            .cloned()
            .collect();
        let missing: Vec<String> = geo_files
            .iter()
            .filter(|f| !crate::geo::present(app, f))
            .map(|f| f.file_name.clone())
            .collect();
        if !geo_files.is_empty() {
            if missing.is_empty() {
                app_log(app, format!("Гео-списки: загружены ({} шт.)", geo_files.len()));
            } else {
                app_log(
                    app,
                    format!("Гео-списки ещё не скачаны ({}) — подключаюсь без них и скачаю после подключения", missing.join(", ")),
                );
            }
        }
        let antifilter_ready = plan.antifilter && crate::geo::all_present(app, &antifilter_files());
        let geo_input = GeoInput { dir: &geo_dir, region_ready, geosites: &service_ready, antifilter_ready };
        let mut spec = routing.route_spec(Some(&geo_input));
        let proxy_list_missing = (plan.antifilter && !antifilter_ready)
            || plan.proxy_geosites.iter().any(|g| !service_ready.contains(g));
        let safe_final = ttcm_core::routing::final_while_lists_missing(&spec.final_action, proxy_outbound.is_some(), proxy_list_missing);
        if safe_final != spec.final_action {
            app_log(app, "Списки для VPN ещё не скачаны — до их загрузки весь остальной трафик тоже идёт через VPN, чтобы ничего не ушло мимо".to_string());
            spec.final_action = safe_final.to_string();
        }

        // Services pinned to other profiles get their own outbounds.
        let active_id = profiles.active_id();
        let mut extra_outbounds = Vec::new();
        for pid in &plan.pinned_profiles {
            if Some(pid) == active_id.as_ref() {
                continue; // same server as the active profile: the rule falls back to it
            }
            match profiles.outbound_of(pid, &profile_tag(pid)) {
                Some(ob) => {
                    app_log(
                        app,
                        format!("Отдельный сервер для сервиса: «{}»", profiles.name_of(pid).unwrap_or_default()),
                    );
                    extra_outbounds.push(ob);
                }
                None => app_error(
                    app,
                    "Сервис закреплён за удалённым профилем — он пойдёт через активный профиль".to_string(),
                ),
            }
        }

        // Another VPN client fights over the system proxy / routes; tests "through
        // TryToCatchMe" then silently go through it.
        let others = crate::platform::running_vpn_clients();
        if !others.is_empty() {
            app_error(
                app,
                format!(
                    "Запущен другой VPN-клиент: {}. Он может перехватывать системный прокси и маршруты — трафик пойдёт через него. Для корректной работы закройте его.",
                    others.join(", ")
                ),
            );
        }
        app_log(
            app,
            format!(
                "Перехват: {} · правил маршрутизации: {} · остальной трафик: {}",
                if tun { "TUN (весь трафик)".to_string() } else { format!("системный прокси {MIXED_LISTEN}:{port}") },
                spec.rules.len(),
                if proxy_outbound.is_some() { spec.final_action.as_str() } else { "direct" }
            ),
        );

        // TUN creates a virtual network adapter and needs administrator rights.
        // Ask the UI to relaunch elevated instead of failing cryptically.
        if tun && !crate::platform::is_elevated() {
            let _ = app.emit(
                "app://needs-admin",
                "Режим TUN требует прав администратора.".to_string(),
            );
            return Err(
                "Включён режим TUN, но приложение запущено без прав администратора. Перезапустите от имени администратора или переключите «Перехват трафика» на «Системный прокси».".to_string(),
            );
        }

        // Linux: the GUI stays a user process, sing-box gets CAP_NET_ADMIN instead —
        // installed once, behind the system password dialog.
        #[cfg(target_os = "linux")]
        let (bin, work_dir) = if tun {
            let b = crate::platform::linux::tun_core(&bin).map_err(|e| {
                format!("TUN недоступен: {e}. Подключитесь ещё раз или переключите «Перехват трафика» на «Системный прокси».")
            })?;
            app_log(app, format!("Ядро для TUN: {}", b.display()));
            let d = b.parent().map(PathBuf::from).unwrap_or(work_dir);
            (b, d)
        } else {
            (bin, work_dir)
        };
        // Linux TUN: the core resolves direct domains itself, never through
        // systemd-resolved — resolved's DNS is the tun, which would loop the query back.
        #[cfg(target_os = "linux")]
        let direct_dns = if tun { crate::platform::linux::upstream_dns() } else { Vec::new() };
        #[cfg(not(target_os = "linux"))]
        let direct_dns: Vec<String> = Vec::new();
        if tun && cfg!(target_os = "linux") {
            match direct_dns.first() {
                Some(s) => app_log(app, format!("DNS для прямых сайтов: {s}")),
                None => app_error(
                    app,
                    "Не найден DNS-сервер сети (в resolv.conf только локальная заглушка) — прямые сайты резолвятся через системный резолвер, в TUN это может не работать.".to_string(),
                ),
            }
        }
        // TUN: no IPv6 on the tun unless the uplink really has it (see
        // GenOptions::tun_ipv6). Otherwise Windows too believes IPv6 works: apps pick
        // AAAA addresses, which die in a tunnel without IPv6 and leave the VPN server
        // from its other (IPv6) exit — slower, and a second IP for sites like Google.
        // The same answer decides IPv4-only everywhere (DNS, the VPN, the tunnel): a
        // network without IPv6 gains nothing from it, only half-working connections.
        // The "Только IPv4" setting forces it on networks that do have IPv6.
        #[cfg(target_os = "linux")]
        let uplink_ipv6 = crate::platform::linux::uplink_has_ipv6();
        #[cfg(windows)]
        let uplink_ipv6 = crate::platform::uplink_has_ipv6();
        #[cfg(not(any(target_os = "linux", windows)))]
        let uplink_ipv6 = true;
        let ipv4_only = settings.ipv4_only || !uplink_ipv6;
        let tun_ipv6 = !ipv4_only;
        if ipv4_only {
            let why = if settings.ipv4_only { "включено в настройках" } else { "IPv6 у сети нет" };
            app_log(app, format!("Только IPv4 ({why}): DNS, VPN и туннель без IPv6"));
        }
        // Built-in WireGuard: the active tunnel runs inside the core. It replaces the
        // external-interface options below — said out loud, never silently.
        // The same tunnel already up in the WireGuard app: hold ours off (both would die).
        if let Some(reason) = app.state::<WgState>().check_conflict() {
            app_error(app, format!("WireGuard: {reason}"));
        }
        let wg_tunnel = app.state::<WgState>().active();
        // Internet traffic into the tunnel (the modes): its peer must take any address.
        let wg_full = settings.wg_direct_via_tunnel || (settings.wg_vpn_over_tunnel && proxy_outbound.is_some());
        if let Some(t) = &wg_tunnel {
            let server = t.peers.iter().find_map(|p| p.endpoint.clone()).unwrap_or_default();
            app_log(app, format!("WireGuard: туннель «{}» ({server})", t.name));
            app_log(
                app,
                format!(
                    "WireGuard: прямой трафик — {}; VPN поверх туннеля — {}",
                    if settings.wg_direct_via_tunnel { "через туннель" } else { "через провайдера" },
                    if settings.wg_vpn_over_tunnel && proxy_outbound.is_some() { "да" } else { "нет" },
                ),
            );
            if let Some(iface) = &settings.direct_interface {
                app_error(
                    app,
                    format!("Включён встроенный WireGuard — настройка «Прямой трафик через интерфейс» ({iface}) не применяется. Перенесите её на вкладке WireGuard."),
                );
            }
        }
        // "Not through the tunnel": services picked from the catalog + the typed list.
        let catalog = app.state::<RoutingStore>().snapshot().catalog;
        let (provider_service_domains, provider_service_cidrs) =
            config::provider_from_services(&catalog, &settings.provider_services);
        if !settings.provider_list.is_empty() || !settings.provider_services.is_empty() {
            let names: Vec<&str> = catalog
                .iter()
                .filter(|s| settings.provider_services.contains(&s.id))
                .map(|s| s.name.as_str())
                .collect();
            app_log(
                app,
                format!(
                    "Не через туннель (напрямую через провайдера): сервисы [{}], сайты [{}]",
                    names.join(", "),
                    settings.provider_list.join(", ")
                ),
            );
        }
        // Direct traffic through a chosen interface (e.g. another VPN's full tunnel).
        // An interface that isn't up right now falls back to automatic: binding to a
        // missing interface would break all direct traffic.
        // With `proxy_via_direct_interface` the VPN server is reached through it as well.
        let proxy_via = settings.proxy_via_direct_interface && proxy_outbound.is_some();
        let legacy = settings.direct_interface.clone().filter(|_| wg_tunnel.is_none());
        let direct_interface = legacy.filter(|iface| {
            if crate::platform::network_interfaces().iter().any(|n| n == iface) {
                app_log(app, format!("Прямой трафик через интерфейс: {iface}"));
                if proxy_via {
                    app_log(app, format!("Подключение к VPN-серверу тоже через интерфейс: {iface}"));
                }
                true
            } else {
                let what = if proxy_via { "прямой трафик и подключение к VPN-серверу пойдут" } else { "прямой трафик пойдёт" };
                app_error(app, format!("Интерфейс «{iface}» не найден — {what} как обычно (Авто)"));
                false
            }
        });
        // TUN captures the other VPN's own packets to its server too; sent to `direct`,
        // now bound to that VPN's tunnel, they'd loop back into it and kill the tunnel.
        // The bypass lists send them to the unbound uplink instead (only in this case:
        // process lookup costs CPU).
        let (bypass_processes, bypass_cidrs) = match (&direct_interface, tun) {
            (Some(iface), true) => {
                let processes: Vec<String> = settings
                    .tun_bypass_processes
                    .iter()
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                let cidrs = bypass_cidrs(app, &settings.tun_bypass_addresses);
                if processes.is_empty() && cidrs.is_empty() {
                    app_error(
                        app,
                        format!("TUN + прямой трафик через «{iface}»: списки «Пропускать мимо TUN» пусты — пакеты самого VPN «{iface}» к его серверу попадут в TUN и уйдут обратно в туннель, он может оборваться. Добавьте программу или адрес сервера этого VPN в настройках."),
                    );
                } else {
                    app_log(
                        app,
                        format!(
                            "Мимо TUN напрямую через провайдера: программы [{}], адреса [{}]",
                            processes.join(", "),
                            cidrs.join(", ")
                        ),
                    );
                }
                (processes, cidrs)
            }
            _ => (Vec::new(), Vec::new()),
        };

        ensure_port_free(CLASH_CONTROLLER, "Clash API")?;
        ensure_port_free(&format!("{MIXED_LISTEN}:{port}"), "локальный прокси")?;
        if proxy_outbound.is_some() {
            ensure_port_free(
                &format!("{MIXED_LISTEN}:{}", geo_port(port)),
                "служебный порт загрузки гео-списков (порт прокси + 1)",
            )?;
        }

        let options = |route_rules: Vec<serde_json::Value>, rule_sets: Vec<serde_json::Value>| GenOptions {
            mixed_port: port,
            proxy_outbound: proxy_outbound.clone(),
            extra_outbounds: extra_outbounds.clone(),
            route_rules,
            rule_sets,
            final_action: spec.final_action.clone(),
            dns_doh: settings.dns_doh,
            block_quic: settings.block_quic,
            tun,
            direct_dns: direct_dns.clone(),
            tun_ipv6,
            direct_interface: direct_interface.clone(),
            proxy_via_direct_interface: settings.proxy_via_direct_interface,
            tun_bypass_processes: bypass_processes.clone(),
            tun_bypass_cidrs: bypass_cidrs.clone(),
            wg: wg_tunnel.as_ref().map(|t| ttcm_core::wireguard::endpoint(t, ttcm_core::wireguard::WG_TAG, wg_full)),
            wg_routes: wg_tunnel.as_ref().map(ttcm_core::wireguard::routed_subnets).unwrap_or_default(),
            wg_dns: wg_tunnel.as_ref().map(|t| ttcm_core::wireguard::dns_servers(&t.interface)).unwrap_or_default(),
            direct_via_wg: settings.wg_direct_via_tunnel,
            proxy_via_wg: settings.wg_vpn_over_tunnel,
            provider_list: settings.provider_list.clone(),
            provider_service_domains: provider_service_domains.clone(),
            provider_service_cidrs: provider_service_cidrs.clone(),
            ipv4_only,
            udp_independent_nat: settings.udp_independent_nat_on(),
            // `info` logs every connection — real CPU cost in TUN mode.
            log_level: if settings.verbose_logs { "info".into() } else { "warn".into() },
        };
        let write_cfg = |opts: &GenOptions| -> Result<(), String> {
            fs::write(&cfg_path, config::to_string(&config::generate(opts)))
                .map_err(|e| format!("не удалось записать config.json: {e}"))
        };
        write_cfg(&options(spec.rules.clone(), spec.rule_sets.clone()))?;
        app_log(app, format!("Конфиг: {}", cfg_path.display()));

        // Pre-flight (`sing-box check`) surfaces the REAL reason for a bad profile/rule
        // instead of a generic "did not come up"; then spawn and wait for the core.
        let check_and_spawn = || -> Result<(), String> {
            preflight_check(&bin, &work_dir, &cfg_path)
                .map_err(|err| format!("sing-box отклонил конфигурацию: {err}"))?;
            app_log(app, "Конфиг прошёл проверку, запускаю ядро…".to_string());
            self.spawn_and_wait(app, &bin, &work_dir, &cfg_path)
        };

        let mut geo_missing = !missing.is_empty();
        match check_and_spawn() {
            Ok(()) => {}
            Err(e) if !spec.rule_sets.is_empty() && e.to_lowercase().contains("rule-set") => {
                // A downloaded list is unreadable (check or run rejected it): drop the
                // lists, run without them, and re-download after connecting.
                app_error(app, format!("Сохранённые гео-списки повреждены — удаляю и запускаюсь без них ({e})"));
                crate::geo::remove(app, &geo_files);
                let rules = spec.rules.iter().filter(|r| r.get("rule_set").is_none()).cloned().collect();
                write_cfg(&options(rules, Vec::new()))?;
                check_and_spawn()?;
                geo_missing = true;
            }
            Err(e) => return Err(e),
        }
        app_log(app, "Ядро запущено".to_string());
        {
            let mut g = self.inner.lock();
            g.started = Some(Instant::now());
            g.profile_name = if vpn { profiles.active_name() } else { None };
            g.applied_vpn = vpn;
            g.tun = tun;
            g.tun_up = None;
            g.capture_up = None;
            g.health = None;
            g.health_probe_port = proxy_outbound.as_ref().map(|_| geo_port(port));
        }
        self.expected.store(true, Ordering::SeqCst);
        app.state::<WgState>().set_runtime(settings.wg_direct_via_tunnel || (settings.wg_vpn_over_tunnel && proxy_outbound.is_some()), port);
        app.state::<WgState>().set_applied(wg_tunnel.as_ref().map(|t| t.id.clone()));

        // The app — not sing-box — owns the OS system proxy (see crate::sysproxy).
        // In TUN mode only when asked (`tun_system_proxy`): it keeps apps that read the
        // system proxy away from a proxy left by another client (e.g. Hiddify), but some
        // apps break on any system proxy (Mir Tankov hangs on login).
        // Linux: a PAC script with the same routing, so apps send only VPN-routed hosts
        // to the proxy and connect directly otherwise (see ttcm_core::pac).
        if tun && !settings.tun_system_proxy {
            app_log(
                app,
                format!("Системный прокси не трогаю — TUN ловит весь трафик (сейчас: {})", crate::sysproxy::os::describe()),
            );
        } else {
            #[cfg(target_os = "linux")]
            let pac = Some(pac_script(&bin, &spec.rules, &spec.rule_sets, &spec.final_action, port));
            #[cfg(not(target_os = "linux"))]
            let pac: Option<String> = None;
            let with_pac = pac.is_some();
            match app.state::<SysProxyState>().apply(app, port, pac) {
                Ok(note) => {
                    if let Some(n) = note {
                        app_error(app, n);
                    }
                    let how = if with_pac { " (PAC: в прокси только то, что идёт через VPN)" } else { "" };
                    if tun {
                        app_log(app, format!("Системный прокси тоже направлен в VPN: {MIXED_LISTEN}:{port}{how} (программы, читающие прокси, не уйдут мимо TUN)"));
                    } else {
                        app_log(app, format!("Системный прокси включён: {MIXED_LISTEN}:{port}{how}"));
                    }
                }
                Err(e) if tun => app_error(
                    app,
                    format!("TUN работает, но системный прокси перенаправить не удалось: {e}. Программы, использующие системный прокси, могут идти мимо VPN."),
                ),
                Err(e) => app_error(
                    app,
                    format!("Ядро работает, но включить системный прокси не удалось: {e}. Укажите вручную {MIXED_LISTEN}:{port}."),
                ),
            }
        }

        if let Some(ob) = &proxy_outbound {
            let pinned: Vec<String> = extra_outbounds
                .iter()
                .filter_map(|o| o["tag"].as_str().map(str::to_string))
                .collect();
            // Hysteria2 работает по UDP (QUIC): его режет провайдер или zapret.
            let hy2_server = (ob["type"] == "hysteria2").then(|| ob["server"].as_str().unwrap_or("").to_string());
            if let Some(server) = &hy2_server {
                if crate::diag::zapret_running() {
                    app_error(
                        app,
                        format!("Запущен zapret (winws.exe): с Game Filter или IPSet «Все адреса» он может ломать UDP-соединение Hysteria2. Если сервер не отвечает — добавьте {server} в исключения IP zapret или выберите сервер VLESS."),
                    );
                }
            }
            warm_up(app, pinned, hy2_server);
        }
        if !geo_files.is_empty() {
            schedule_geo(app, geo_files, proxy_outbound.is_some().then_some(port), geo_missing);
        }
        crate::library::schedule(app, proxy_outbound.is_some().then_some(port));
        Ok(())
    }

    /// Spawn sing-box, stream its stdout/stderr into the log console, and wait for
    /// the Clash API to come up. Rolls back (kills the child) if it doesn't.
    fn spawn_and_wait(
        &self,
        app: &AppHandle,
        bin: &PathBuf,
        work_dir: &PathBuf,
        cfg_path: &PathBuf,
    ) -> Result<(), String> {
        let tail: LogTail = Arc::new(Mutex::new(Vec::new()));
        {
            let mut g = self.inner.lock();
            if g.child.is_some() {
                return Ok(());
            }
            // Working dir = binary dir so wintun.dll (TUN mode) resolves.
            let mut cmd = Command::new(bin);
            cmd.arg("run")
                .arg("-c")
                .arg(cfg_path)
                .current_dir(work_dir)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            no_window(&mut cmd);
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("не удалось запустить sing-box: {e}"))?;
            // Forward the core's own logs to the console (this is where startup
            // errors show up before the Clash API is even reachable).
            if let Some(out) = child.stdout.take() {
                pipe_logs(app.clone(), out, tail.clone());
            }
            if let Some(err) = child.stderr.take() {
                pipe_logs(app.clone(), err, tail.clone());
            }
            g.child = Some(child);
        }

        // Wait for the Clash API, but bail out immediately if the core exits.
        let deadline = Instant::now() + Duration::from_secs(10);
        let sock: std::net::SocketAddr = CLASH_CONTROLLER.parse().expect("valid controller addr");
        loop {
            // Take the status in its own statement so the lock guard is dropped
            // before we lock again below (parking_lot mutexes aren't reentrant).
            let exited = {
                let mut g = self.inner.lock();
                let status = g.child.as_mut().and_then(|c| c.try_wait().ok().flatten());
                if status.is_some() {
                    g.child = None;
                }
                status
            };
            if let Some(status) = exited {
                // Give the pipe readers a moment to flush the final lines.
                std::thread::sleep(Duration::from_millis(300));
                return Err(format!(
                    "ядро sing-box завершилось при запуске (код {}): {}",
                    status.code().map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
                    summarize_tail(&tail)
                ));
            }
            if TcpStream::connect_timeout(&sock, Duration::from_millis(300)).is_ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }

        // Roll back the process we just started.
        let mut g = self.inner.lock();
        if let Some(mut child) = g.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        Err(format!(
            "ядро не ответило за 10 с: {}",
            summarize_tail(&tail)
        ))
    }

    /// Stop then start with a freshly generated config (apply routing changes).
    pub fn restart(&self, app: &AppHandle) -> Result<(), String> {
        serialized_restart(&self.op, || self.stop(app), || self.start(app))
    }

    pub fn health_probe_endpoint(&self) -> Option<(u32, u16)> {
        let g = self.inner.lock();
        Some((g.child.as_ref()?.id(), g.health_probe_port?))
    }

    pub fn record_health(&self, app: &AppHandle, ok: bool) {
        if !self.vpn_connected() { return; }
        self.inner.lock().health = Some((ok, Instant::now()));
        let status = self.status();
        crate::tray::set_state(app, if status.vpn { if ok { "connected" } else { "degraded" } } else { "idle" });
        let _ = app.emit("core://status", status);
    }

    pub fn refresh_capture(&self, app: &AppHandle) {
        let status = self.status();
        if !status.running { return; }
        let up = if status.tun { crate::platform::tun_is_up() } else { app.state::<SysProxyState>().status().ours };
        let mut g = self.inner.lock();
        g.capture_up = Some((up, Instant::now()));
        g.tun_up = if status.tun { Some(up) } else { None };
    }

    pub fn set_vpn(&self, on: bool) {
        self.vpn.store(on, Ordering::SeqCst);
    }

    /// The VPN is on and the core is up (what "Подключено" means in the UI and tray).
    pub fn vpn_connected(&self) -> bool {
        self.status().vpn
    }

    /// Stop the core and give the system proxy back. On Windows sing-box is hard-killed
    /// (there is no graceful stop signal there), which is exactly why the app — not sing-box —
    /// owns the system proxy: the kill can no longer leave it pointing at a dead port.
    pub fn stop(&self, app: &AppHandle) -> Result<(), String> {
        let _op = self.op.lock();
        self.expected.store(false, Ordering::SeqCst);
        {
            let mut g = self.inner.lock();
            g.generation += 1;
            g.health = None;
            g.health_probe_port = None;
            g.tun_up = None;
        }
        app.state::<WgState>().set_applied(None);
        let killed = {
            let mut g = self.inner.lock();
            match g.child.take() {
                Some(mut child) => {
                    #[cfg(unix)]
                    terminate(&mut child);
                    let r = child.kill().map_err(|e| format!("не удалось остановить sing-box: {e}"));
                    let _ = child.wait();
                    r
                }
                None => Ok(()),
            }
        };
        if let Some(msg) = app.state::<SysProxyState>().release(app) {
            app_log(app, msg);
        }
        killed
    }

    /// True when the core should be running but its process is gone (crashed).
    pub fn died_unexpectedly(&self) -> bool {
        self.expected.load(Ordering::SeqCst) && !self.status().running
    }
}

/// The first request over some transports (e.g. gRPC + Reality) takes several seconds
/// while the connection is set up. Open the tunnel right away so the user's first page
/// doesn't hang, and tell the UI when it's ready (or that it isn't passing traffic).
fn warm_up(app: &AppHandle, pinned_tags: Vec<String>, hy2_server: Option<String>) {
    // Servers that services are pinned to pay the same first-connection cost.
    for tag in pinned_tags {
        std::thread::spawn(move || {
            let _ = crate::diag::clash_delay_via(&tag, "http://www.gstatic.com/generate_204", 15000);
        });
    }
    let generation = app.state::<CoreState>().inner.lock().generation;
    let app = app.clone();
    std::thread::spawn(move || {
        let _ = app.emit("vpn://warm", "start".to_string());
        let started = Instant::now();
        let deadline = started + Duration::from_secs(30);
        while Instant::now() < deadline {
            if app.state::<CoreState>().inner.lock().generation != generation { return; }
            if !app.state::<CoreState>().status().running {
                let _ = app.emit("vpn://warm", "done".to_string());
                return;
            }
            if crate::diag::clash_delay("http://www.gstatic.com/generate_204", 8000).is_some() {
                let core = app.state::<CoreState>();
                let _op = core.op.lock();
                if core.inner.lock().generation != generation { return; }
                core.record_health(&app, true);
                app_log(&app, format!("Туннель готов (прогрев {:.1} с)", started.elapsed().as_secs_f32()));
                let _ = app.emit("vpn://warm", "done".to_string());
                return;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let core = app.state::<CoreState>();
        let _op = core.op.lock();
        if core.inner.lock().generation != generation { return; }
        core.record_health(&app, false);
        let _ = app.emit("vpn://warm", "fail".to_string());
        let hint = if hy2_server.is_some() {
            " Сервер Hysteria2 работает по UDP: провайдер или zapret могут его резать — попробуйте сервер VLESS."
        } else {
            ""
        };
        app_error(
            &app,
            format!("Туннель поднят, но трафик через сервер не проходит уже 30 с — проверьте профиль (сервер может не работать) или запустите «Диагностику».{hint}"),
        );
    });
}

/// Download geo lists after connecting: when missing (then restart to apply them) or
/// when older than a day (applied on the next connect, no interruption).
fn schedule_geo(app: &AppHandle, files: Vec<GeoFile>, vpn_port: Option<u16>, missing: bool) {
    let stale = crate::geo::oldest_age(app, &files).map(|a| a > crate::geo::MAX_AGE).unwrap_or(true);
    if !missing && !stale {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        app_log(&app, format!("Скачиваю гео-списки ({} шт.)…", files.len()));
        match crate::geo::download(&app, &files, vpn_port).await {
            Ok(how) if missing => {
                app_log(&app, format!("Гео-списки скачаны ({how}) — перезапускаю туннель, чтобы применить их"));
                let app2 = app.clone();
                let _ = tauri::async_runtime::spawn_blocking(move || {
                    let core = app2.state::<CoreState>();
                    if !core.status().running {
                        return;
                    }
                    app2.state::<ClashStreams>().stop();
                    match core.restart(&app2) {
                        Ok(()) => app2.state::<ClashStreams>().start(app2.clone()),
                        Err(e) => {
                            crate::tray::set_state(&app2, "error");
                            let _ = app2.emit("vpn://state", "error".to_string());
                            app_error(&app2, format!("Не удалось перезапустить туннель после загрузки списков: {e}"));
                        }
                    }
                })
                .await;
            }
            Ok(how) => app_log(&app, format!("Гео-списки обновлены ({how}) — применятся при следующем подключении")),
            Err(e) => app_error(
                &app,
                format!(
                    "Не удалось скачать гео-списки: {e}. {}",
                    if missing { "Работаю без них." } else { "Использую сохранённые." }
                ),
            ),
        }
    });
}

/// Validate the config with `sing-box check`. Returns the combined output on error.
fn preflight_check(bin: &PathBuf, work_dir: &PathBuf, cfg_path: &PathBuf) -> Result<(), String> {
    let mut cmd = Command::new(bin);
    cmd.arg("check").arg("-c").arg(cfg_path).current_dir(work_dir);
    no_window(&mut cmd);
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run sing-box check: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let mut msg = String::from_utf8_lossy(&out.stderr).to_string();
    msg.push_str(&String::from_utf8_lossy(&out.stdout));
    Err(msg.trim().to_string())
}

type LogTail = Arc<Mutex<Vec<String>>>;

/// Informational step in the log console (so it's never empty on failure).
/// The TUN bypass addresses as CIDRs: IPs/CIDRs as is, domains resolved now (all their
/// addresses). Unresolvable entries are reported and skipped.
fn bypass_cidrs(app: &AppHandle, entries: &[String]) -> Vec<String> {
    use std::net::ToSocketAddrs;
    let mut out: Vec<String> = Vec::new();
    for entry in entries.iter().map(|e| e.trim()).filter(|e| !e.is_empty()) {
        let cidrs: Vec<String> = match config::bypass_cidr(entry) {
            Some(c) => vec![c],
            None => (entry, 0)
                .to_socket_addrs()
                .map(|addrs| addrs.filter_map(|a| config::bypass_cidr(&a.ip().to_string())).collect())
                .unwrap_or_default(),
        };
        if cidrs.is_empty() {
            app_error(app, format!("Пропуск мимо TUN: «{entry}» — не IP-адрес и не удалось определить адрес домена"));
        }
        for c in cidrs {
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

fn app_log(app: &AppHandle, msg: String) {
    let _ = app.emit("app://log", msg);
}

/// Error line in the log console (also shown under the connection status).
fn app_error(app: &AppHandle, msg: String) {
    let _ = app.emit("app://error", msg);
}

/// Fail early with a clear message if a port we need is taken by another program.
/// PAC script for the system proxy from the same route rules sing-box runs. Rule-set
/// files are read here: source JSON as is, binary .srs decompiled by the core. A list
/// that can't be read is left out (its rule then just doesn't match).
#[cfg(target_os = "linux")]
fn pac_script(
    bin: &std::path::Path,
    rules: &[serde_json::Value],
    rule_sets: &[serde_json::Value],
    final_action: &str,
    port: u16,
) -> String {
    let mut sets = std::collections::HashMap::new();
    for rs in rule_sets {
        let (Some(tag), Some(path)) = (rs["tag"].as_str(), rs["path"].as_str()) else { continue };
        let text = if rs["format"] == "binary" {
            let out = std::env::temp_dir().join(format!("ttcm-pac-{}-{tag}.json", std::process::id()));
            let ok = Command::new(bin)
                .args(["rule-set", "decompile", "-o"])
                .arg(&out)
                .arg(path)
                .output()
                .is_ok_and(|o| o.status.success());
            let text = ok.then(|| fs::read_to_string(&out).ok()).flatten();
            let _ = fs::remove_file(&out);
            text
        } else {
            fs::read_to_string(path).ok()
        };
        if let Some(Ok(data)) = text.map(|t| ttcm_core::pac::parse_rule_set(&t)) {
            sets.insert(tag.to_string(), data);
        }
    }
    ttcm_core::pac::generate(rules, final_action, &sets, &format!("{MIXED_LISTEN}:{port}"))
}

fn ensure_port_free(addr: &str, what: &str) -> Result<(), String> {
    std::net::TcpListener::bind(addr).map(|_| ()).map_err(|_| {
        format!("порт {addr} ({what}) занят другой программой — закройте её или другой VPN-клиент, использующий этот порт")
    })
}

/// The most useful lines from the core's output: FATAL/ERROR first, else the last line.
fn summarize_tail(tail: &LogTail) -> String {
    let lines = tail.lock();
    let errors: Vec<&String> = lines
        .iter()
        .filter(|l| {
            let u = l.to_uppercase();
            u.contains("FATAL") || u.contains("ERROR")
        })
        .collect();
    if !errors.is_empty() {
        return errors.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" | ");
    }
    lines
        .last()
        .cloned()
        .unwrap_or_else(|| "ядро ничего не вывело".to_string())
}

/// Strip ANSI color codes sing-box puts in its console output.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // Skip "ESC[ ... letter".
            if chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Read a child pipe line-by-line, keeping the last lines so a startup failure can
/// quote the real reason. Only errors reach the log console: everything else already
/// arrives over the Clash API log stream, and emitting both doubles the flood.
fn pipe_logs<R: Read + Send + 'static>(app: AppHandle, reader: R, tail: LogTail) {
    std::thread::spawn(move || {
        let buf = BufReader::new(reader);
        for raw in buf.lines().map_while(Result::ok) {
            let line = strip_ansi(&raw);
            if line.trim().is_empty() {
                continue;
            }
            {
                let mut t = tail.lock();
                t.push(line.clone());
                if t.len() > 50 {
                    t.remove(0);
                }
            }
            let upper = line.to_uppercase();
            let level = if upper.contains("FATAL") || upper.contains("ERROR") {
                "error"
            } else if upper.contains("WARN") {
                "warning"
            } else {
                "info"
            };
            // Ошибки отдельных соединений («ERROR [id 12ms] connection: …») приходят и по
            // API логов — здесь их не повторяем. Остаются ошибки запуска и FATAL.
            let per_connection = upper.split_once("ERROR ").is_some_and(|(_, rest)| rest.starts_with('['));
            if level == "error" && !per_connection {
                let payload =
                    serde_json::json!({ "type": level, "payload": line }).to_string();
                let _ = app.emit("clash://log", payload);
            }
        }
    });
}

/// Resolve the sing-box binary: bundled resource first, dev source tree as fallback.
pub(crate) fn resolve_singbox(app: &AppHandle) -> Result<PathBuf, String> {
    let name = if cfg!(windows) {
        "binaries/sing-box.exe"
    } else {
        "binaries/sing-box"
    };
    if let Ok(p) = app.path().resolve(name, tauri::path::BaseDirectory::Resource) {
        if p.exists() {
            return Ok(p);
        }
    }
    // Dev fallback: src-tauri/binaries/... (path baked at compile time).
    let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(name);
    if dev.exists() {
        return Ok(dev);
    }
    Err("sing-box binary not found (run scripts/fetch-core.ps1 or fetch-core.sh)".to_string())
}

/// Unix: SIGTERM first, so sing-box removes its TUN routes and ip rules itself; the
/// caller's kill() is the fallback if it hasn't exited within 3 s.
#[cfg(unix)]
fn terminate(child: &mut Child) {
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Prevent a console window from flashing when spawning the child on Windows.
#[cfg(windows)]
pub(crate) fn no_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
pub(crate) fn no_window(_cmd: &mut Command) {}

/// Keep the operation guard alive across both halves, including failures.
fn serialized_restart(
    operation: &ReentrantMutex<()>,
    stop: impl FnOnce() -> Result<(), String>,
    start: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let _operation = operation.lock();
    stop()?;
    start()
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;

    #[test]
    fn restart_excludes_another_operation_between_stop_and_start() {
        let operation = Arc::new(ReentrantMutex::new(()));
        let other = operation.clone();
        let (probe, ready) = std::sync::mpsc::channel();
        let (answer, result) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            for _ in 0..2 {
                ready.recv().unwrap();
                answer.send(other.try_lock().is_none()).unwrap();
            }
        });
        let stage = std::cell::Cell::new(0);
        serialized_restart(&operation, || {
            stage.set(1);
            probe.send(()).unwrap();
            assert!(result.recv().unwrap());
            Ok(())
        }, || {
            assert_eq!(stage.get(), 1);
            probe.send(()).unwrap();
            assert!(result.recv().unwrap());
            stage.set(2);
            Ok(())
        }).unwrap();
        thread.join().unwrap();
        assert_eq!(stage.get(), 2);
        assert!(operation.try_lock().is_some());
    }

    #[test]
    fn stale_or_missing_checks_never_confirm_connectivity() {
        assert_eq!(fresh_result(None, 45), None);
        assert_eq!(fresh_result(Some((true, 44)), 45), Some(true));
        assert_eq!(fresh_result(Some((false, 44)), 45), Some(false));
        assert_eq!(fresh_result(Some((true, 45)), 45), None);
        assert_eq!(fresh_result(Some((true, 15)), 15), None);
    }

    #[test]
    fn failed_stop_does_not_start_and_releases_operation() {
        let operation = ReentrantMutex::new(());
        assert!(serialized_restart(&operation, || Err("stop".into()), || panic!("must not start")).is_err());
        assert!(operation.try_lock().is_some());
    }
}

fn fresh_result(result: Option<(bool, u64)>, max_age: u64) -> Option<bool> {
    result.filter(|(_, age)| *age < max_age).map(|(ok, _)| ok)
}
