//! «Пинг» on the Profiles page: every profile tested for real, through its own server.
//!
//! A TCP connect to the server (the old ping) says nothing about the VPN working — and
//! in TUN mode it went through the active VPN itself. Instead a short-lived second
//! sing-box gets every profile as an outbound, all bound to the physical network adapter
//! (so neither the running core's TUN nor its proxy is in the path), and times a request
//! through each one via its own Clash API: Google (what most blocks break) and
//! Cloudflare (to tell "server dead" from "server up, Google unreachable through it").
//! The user's running core is never touched.

use std::collections::HashMap;
use std::io::Write;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tauri::{AppHandle, Manager};
use ttcm_core::links::Profile;
use ttcm_core::pingall::{self, PingResult};

use crate::profiles::ProfileStore;

const GOOGLE: &str = "https://www.gstatic.com/generate_204";
const CLOUDFLARE: &str = "https://cp.cloudflare.com/generate_204";
const TEST_TIMEOUT_MS: u64 = 3000;
const MAX_PROBES: usize = 24;
const START_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_SERVICE_CANDIDATES: usize = 6;
const SPEED_TEST_HOST: &str = "speed.cloudflare.com";
const SPEED_TEST_BYTES: usize = 256 * 1024;

static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A separate test core, stopped by its own handle when dropped.
struct TestCore {
    child: Child,
}

impl Drop for TestCore {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> Result<u16, String> {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|e| format!("нет свободного порта: {e}"))
}

fn start_test_core(app: &AppHandle, config: &serde_json::Value, port: u16) -> Result<TestCore, String> {
    let mut cmd = Command::new(crate::core::resolve_singbox(app)?);
    cmd.args(["run", "-c", "stdin"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    crate::core::no_window(&mut cmd);
    let child = cmd.spawn().map_err(|e| format!("не удалось запустить проверочное ядро: {e}"))?;
    let mut core = TestCore { child };
    // Send credentials via stdin so the measurement creates no configuration file.
    let mut stdin = core.child.stdin.take().ok_or("не удалось открыть канал конфигурации")?;
    stdin.write_all(&serde_json::to_vec(config).map_err(|e| e.to_string())?)
        .map_err(|e| format!("не удалось передать конфигурацию проверки: {e}"))?;
    drop(stdin);

    let controller = format!("127.0.0.1:{port}");
    let started = Instant::now();
    loop {
        if let Some(status) = core.child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("проверочное ядро завершилось ({status})"));
        }
        if crate::network::http_get_at(&controller, "/version", 500).is_some_and(|body| is_version_reply(&body)) {
            return Ok(core);
        }
        if started.elapsed() > START_TIMEOUT {
            return Err("проверочное ядро не ответило за 8 с".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[tauri::command]
pub async fn profiles_ping_all(
    app: AppHandle,
    subscription_id: Option<String>,
    progress: tauri::ipc::Channel<(String, PingResult)>,
) -> Result<HashMap<String, PingResult>, String> {
    if BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Err("проверка уже идёт".into());
    }
    let r = tauri::async_runtime::spawn_blocking(move || run(&app, subscription_id.as_deref(), progress))
        .await
        .map_err(|e| format!("внутренняя ошибка: {e}"))
        .and_then(|r| r);
    BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
    r
}

fn run(
    app: &AppHandle,
    subscription_id: Option<&str>,
    progress: tauri::ipc::Channel<(String, PingResult)>,
) -> Result<HashMap<String, PingResult>, String> {
    let profiles: Vec<_> = app.state::<ProfileStore>().list().into_iter()
        .filter(|profile| profile.subscription.as_deref() == subscription_id)
        .collect();
    if profiles.is_empty() {
        return Ok(HashMap::new());
    }
    // The physical adapter, or no test at all: an unbound test could go through the
    // active VPN and show its result for every profile.
    let uplink = crate::network::physical_uplink().ok_or(
        "не найден физический сетевой адаптер с выходом в интернет — без него проверка пошла бы через VPN",
    )?;
    let port = free_port()?;
    let outbounds: Vec<_> = profiles.iter().map(|p| p.outbound.clone()).collect();
    let config = pingall::build_test_config(&outbounds, Some(&uplink), port);
    let _core = start_test_core(app, &config, port)?;
    let controller = format!("127.0.0.1:{port}");

    let mut results = HashMap::with_capacity(profiles.len());
    probe_all(profiles.len(), |index| {
        let tag = pingall::test_tag(index);
        let google = crate::network::clash_delay_at(&controller, &tag, GOOGLE, TEST_TIMEOUT_MS);
        let fallback = if google.is_none() {
            crate::network::clash_delay_at(&controller, &tag, CLOUDFLARE, TEST_TIMEOUT_MS)
        } else { None };
        pingall::classify(google, fallback)
    }, |index, result| {
        let id = profiles[index].id.clone();
        let _ = progress.send((id.clone(), result.clone()));
        results.insert(id, result);
    })?;
    Ok(results)
}

// Keep the concurrency limit even on large subscriptions. A slow probe only
// occupies its own slot. Deliver completions serially in arrival order.
fn probe_all(
    count: usize,
    probe: impl Fn(usize) -> PingResult + Sync,
    mut report: impl FnMut(usize, PingResult),
) -> Result<(), String> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for _ in 0..count.min(MAX_PROBES) {
            let (tx, next, probe) = (tx.clone(), &next, &probe);
            workers.push(scope.spawn(move || loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= count || tx.send((index, probe(index))).is_err() {
                    break;
                }
            }));
        }
        drop(tx);
        for (index, result) in rx {
            report(index, result);
        }
        for worker in workers {
            worker.join().map_err(|_| "ошибка потока проверки")?;
        }
        Ok(())
    })
}

#[derive(serde::Serialize)]
pub struct ServiceRecommendation {
    profile_id: String,
    profile_name: String,
    download_ms: u64,
    tested: usize,
    passed: usize,
    service_checked: bool,
}

#[tauri::command]
pub async fn recommend_service_server(app: AppHandle, service_id: String) -> Result<ServiceRecommendation, String> {
    if BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Err("проверка уже идёт".into());
    }
    let result = tauri::async_runtime::spawn_blocking(move || recommend(&app, &service_id))
        .await
        .map_err(|_| "не удалось завершить подбор сервера".to_string())
        .and_then(|result| result);
    BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
    result
}

fn recommend(app: &AppHandle, service_id: &str) -> Result<ServiceRecommendation, String> {
    let routing = app.state::<crate::routing::RoutingStore>().snapshot();
    let selection = routing.config.services.iter().find(|service| service.id == service_id && service.action == "proxy")
        .filter(|_| routing.config.mode == "rule")
        .ok_or("включите для сервиса маршрут «через VPN»")?;
    let service = routing.catalog.iter().find(|service| service.id == service_id)
        .ok_or("сервис больше не найден")?;
    let domains = service_test_domains(&service.domains);

    let settings = app.state::<crate::settings::SettingsStore>().get();
    if settings.wg_vpn_over_tunnel || (settings.proxy_via_direct_interface && settings.direct_interface.is_some()) {
        return Err("автоподбор пока доступен при прямом подключении к VPN-серверам".into());
    }
    let profile_store = app.state::<ProfileStore>();
    let profiles = profile_store.list();
    let active = profile_store.active_id();
    let current = current_profile(&profiles, selection.profile.as_deref(), active.as_deref())
        .ok_or("сначала выберите основной VPN-сервер")?;
    let candidates = service_candidates(&profiles, current);
    if candidates.len() < 2 {
        return Err("для подбора нужны два разных сервера в текущей группе".into());
    }
    let uplink = crate::network::physical_uplink()
        .ok_or("не найден физический адаптер для независимой проверки")?;
    let mut passed = 0;
    let mut best: Option<(&Profile, u64)> = None;
    for candidate in &candidates {
        if let Ok(Some(ms)) = measure_service(app, candidate, &uplink, &domains) {
            passed += 1;
            if best.map_or(true, |(_, best_ms)| ms < best_ms) {
                best = Some((candidate, ms));
            }
        }
    }
    let (winner, download_ms) = best.ok_or("ни один из проверенных серверов не прошёл тест загрузки")?;
    if !profile_store.list().iter().any(|profile| profile.id == winner.id && profile.outbound == winner.outbound) {
        return Err("список серверов изменился во время проверки, запустите подбор снова".into());
    }
    Ok(ServiceRecommendation {
        profile_id: winner.id.clone(),
        profile_name: winner.name.clone(),
        download_ms,
        tested: candidates.len(),
        passed,
        service_checked: !domains.is_empty(),
    })
}

fn is_version_reply(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body).ok()
        .and_then(|v| v.get("version")?.as_str().map(|s| !s.trim().is_empty())) == Some(true)
}

fn current_profile<'a>(profiles: &'a [Profile], pinned: Option<&str>, active: Option<&str>) -> Option<&'a Profile> {
    [pinned, active].into_iter().flatten().find_map(|id| profiles.iter().find(|profile| profile.id == id))
}

fn service_candidates<'a>(profiles: &'a [Profile], current: &'a Profile) -> Vec<&'a Profile> {
    let mut candidates = vec![current];
    for profile in profiles.iter().filter(|profile| profile.subscription == current.subscription) {
        if !candidates.iter().any(|candidate| same_outbound(&candidate.outbound, &profile.outbound)) {
            candidates.push(profile);
        }
        if candidates.len() == MAX_SERVICE_CANDIDATES { break; }
    }
    candidates
}

fn same_outbound(left: &serde_json::Value, right: &serde_json::Value) -> bool {
    let (Some(left), Some(right)) = (left.as_object(), right.as_object()) else { return left == right };
    left.iter().all(|(key, value)| key == "tag" || right.get(key) == Some(value))
        && right.keys().all(|key| key == "tag" || left.contains_key(key))
}

fn service_test_domains(entries: &[String]) -> Vec<String> {
    let mut domains = Vec::new();
    for entry in entries {
        let host = entry.trim();
        let host = host.strip_prefix("*.").unwrap_or(host);
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let Some((_, suffix)) = host.rsplit_once('.') else { continue };
        if !suffix.bytes().any(|byte| byte.is_ascii_alphabetic())
            || matches!(suffix, "local" | "localhost" | "internal" | "lan" | "home" | "onion")
            || host == "home.arpa" || host.ends_with(".home.arpa")
            || host.len() > 253 || !host.split('.').all(|label| {
                !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
                    && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            || reqwest::Url::parse(&format!("https://{host}/")).is_err()
        {
            continue;
        }
        if !domains.contains(&host) { domains.push(host); }
        if domains.len() == 2 { break; }
    }
    domains
}

fn measure_service(app: &AppHandle, profile: &Profile, uplink: &str, domains: &[String]) -> Result<Option<u64>, String> {
    // Reserve both loopback ports simultaneously, so they cannot be the same.
    let probe_listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let probe_port = probe_listener.local_addr().map_err(|e| e.to_string())?.port();
    let controller = free_port()?;
    let mut config = pingall::build_test_config(std::slice::from_ref(&profile.outbound), Some(uplink), controller);
    config["inbounds"] = serde_json::json!([{"type":"http","listen":"127.0.0.1","listen_port":probe_port}]);
    let mut allowed = domains.to_vec();
    allowed.push(SPEED_TEST_HOST.into());
    config["route"]["rules"] = serde_json::json!([
        {"domain":allowed,"outbound":pingall::test_tag(0)}, {"action":"reject"}
    ]);
    drop(probe_listener);
    let _core = start_test_core(app, &config, controller)?;

    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{probe_port}")).map_err(|e| e.to_string())?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .build().map_err(|e| e.to_string())?;
    Ok(tauri::async_runtime::block_on(measure_download(&client, domains)))
}

async fn measure_download(client: &reqwest::Client, domains: &[String]) -> Option<u64> {
    if !domains.is_empty() {
        let mut reached = false;
        for domain in domains {
            if client.head(format!("https://{domain}/")).send().await.is_ok_and(|response| {
                response.status().is_success() || response.status().is_redirection()
            }) {
                reached = true;
                break;
            }
        }
        if !reached { return None; }
    }
    let started = Instant::now();
    let url = format!("https://{SPEED_TEST_HOST}/__down?bytes={SPEED_TEST_BYTES}");
    let mut response = client.get(url).send().await.ok()?;
    if response.status() != reqwest::StatusCode::OK { return None; }
    let mut bytes = 0;
    while let Some(chunk) = response.chunk().await.ok()? {
        bytes += chunk.len();
        if bytes > SPEED_TEST_BYTES { return None; }
    }
    (bytes == SPEED_TEST_BYTES).then(|| (started.elapsed().as_millis() as u64).max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_first_probe_does_not_block_later_results() {
        let (release, wait) = std::sync::mpsc::channel();
        let wait = std::sync::Mutex::new(wait);
        let mut seen = Vec::new();
        probe_all(MAX_PROBES * 3, |index| {
            if index == 0 {
                wait.lock().unwrap().recv_timeout(Duration::from_secs(3)).unwrap();
            }
            pingall::classify(Some(index as u64), None)
        }, |index, result| {
            if index == MAX_PROBES {
                release.send(()).unwrap();
            }
            assert_eq!(result, pingall::classify(Some(index as u64), None));
            seen.push(index);
        }).unwrap();
        seen.sort_unstable();
        assert_eq!(seen, (0..MAX_PROBES * 3).collect::<Vec<_>>());
    }

    #[test]
    fn controller_readiness_requires_a_version() {
        assert!(is_version_reply(r#"{"version":"1.14"}"#));
        for reply in ["", "ok", "{}", r#"{"version":" "}"#, r#"{"version":123}"#] {
            assert!(!is_version_reply(reply));
        }
    }

    #[test]
    fn deleted_service_pin_falls_back_to_active_profile() {
        let make = |id: &str| Profile { id: id.into(), name: id.into(), protocol: "vless".into(),
            server: "node.invalid".into(), port: 443, outbound: serde_json::json!({}),
            link: None, subscription: None };
        let profiles = [make("a"), make("b")];
        for (pin, active, expected) in [(Some("deleted"), Some("a"), Some("a")),
            (Some("b"), Some("a"), Some("b")), (Some("deleted"), None, None)] {
            assert_eq!(current_profile(&profiles, pin, active).map(|p| p.id.as_str()), expected);
        }
    }

    #[test]
    fn aliases_match_even_when_only_one_has_a_tag() {
        let a = serde_json::json!({"server":"edge.invalid"});
        let b = serde_json::json!({"server":"edge.invalid","tag":"alias"});
        assert!(same_outbound(&a,&b));
        assert!(same_outbound(&b,&a));
    }

    #[test]
    fn candidates_with_different_transport_settings_stay_distinct() {
        let a = serde_json::json!({"server":"edge.invalid"});
        let b = serde_json::json!({"server":"edge.invalid","tls":{"enabled":true}});
        assert!(!same_outbound(&a,&b));
        assert!(!same_outbound(&b,&a));
    }

    #[test]
    fn rejects_home_network_names_and_malformed_dns_labels() {
        for host in ["home.arpa", "router.home.arpa", "a..com", "-bad.org", "bad-.org",
            "*.*.example.com", "example.com..", &format!("{}.com", "a".repeat(64))] {
            assert!(service_test_domains(&[host.to_owned()]).is_empty(), "{host}");
        }
    }

    #[test]
    fn custom_service_domains_are_normalized_and_bounded() {
        let domains = ["127.0.0.1", "private.local", "*.EXAMPLE.COM.", "example.com", "api.example.org", "third.example.org"]
            .map(str::to_string);
        assert_eq!(service_test_domains(&domains), ["example.com", "api.example.org"]);
    }

    #[test]
    fn service_candidates_keep_the_current_subscription_and_skip_duplicate_outbounds() {
        let make = |id: &str, host: &str, subscription: &str| Profile {
            id: id.into(), name: id.into(), protocol: "vless".into(), server: host.into(),
            port: 443, outbound: serde_json::json!({"type":"vless","server":host}),
            link: None, subscription: Some(subscription.into()),
        };
        let profiles = [
            make("other", "other.example", "external"),
            make("duplicate", "current.example", "active"),
            make("alternative", "alt.example", "active"),
            make("current", "current.example", "active"),
        ];
        let result = service_candidates(&profiles, &profiles[3]);
        assert_eq!(result.iter().map(|profile| profile.id.as_str()).collect::<Vec<_>>(), ["current", "alternative"]);
    }
}
