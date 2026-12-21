use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::Command;
use std::time::Duration;

use crate::config::CLASH_CONTROLLER;
use ttcm_core::gateway::RouteCandidate;
#[cfg(not(windows))]
use ttcm_core::gateway::parse_linux_routes;
#[cfg(windows)]
use ttcm_core::gateway::{parse_route_print, parse_windows_routes};

/// Запущен ли zapret (winws.exe): он обрабатывает UDP и может ломать Hysteria2 (QUIC).
pub fn zapret_running() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let out = Command::new("tasklist")
            .args(["/fi", "imagename eq winws.exe", "/fo", "csv", "/nh"])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .output();
        out.map(|o| String::from_utf8_lossy(&o.stdout).to_ascii_lowercase().contains("winws.exe"))
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Ask the Clash API to time a request through the active proxy outbound.
pub fn clash_delay(test_url: &str, timeout_ms: u64) -> Option<u64> {
    clash_delay_via("proxy", test_url, timeout_ms)
}

/// Same, through a specific outbound tag (e.g. a profile a service is pinned to).
pub fn clash_delay_via(tag: &str, test_url: &str, timeout_ms: u64) -> Option<u64> {
    let enc: String = test_url.bytes().map(|b| format!("%{b:02X}")).collect();
    let path = format!("/proxies/{tag}/delay?timeout={timeout_ms}&url={enc}");
    let body = http_get_localhost(CLASH_CONTROLLER, &path, timeout_ms + 1000)?;
    // Response: {"delay": 123} on success; {"message": "..."} on failure.
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    v.get("delay").and_then(|d| d.as_u64())
}

/// GET a Clash API path (e.g. `/connections`); the response body.
pub fn clash_get(path: &str, timeout_ms: u64) -> Option<String> {
    http_get_localhost(CLASH_CONTROLLER, path, timeout_ms)
}

/// GET a path from another local controller (the profile-test core's).
pub fn http_get_at(authority: &str, path: &str, timeout_ms: u64) -> Option<String> {
    http_get_localhost(authority, path, timeout_ms)
}

/// A timed request through outbound `tag` of the Clash API at `authority`.
pub fn clash_delay_at(authority: &str, tag: &str, test_url: &str, timeout_ms: u64) -> Option<u64> {
    let enc = test_url.replace(':', "%3A").replace('/', "%2F");
    let path = format!("/proxies/{tag}/delay?timeout={timeout_ms}&url={enc}");
    let body = http_get_localhost(authority, &path, timeout_ms + 1000)?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    v.get("delay").and_then(|d| d.as_u64())
}

/// Minimal HTTP/1.0 GET against a localhost endpoint; returns the response body.
fn http_get_localhost(authority: &str, path: &str, timeout_ms: u64) -> Option<String> {
    let socket = authority.to_socket_addrs().ok()?.next()?;
    let mut stream =
        TcpStream::connect_timeout(&socket, Duration::from_millis(timeout_ms)).ok()?;
    stream.set_read_timeout(Some(Duration::from_millis(timeout_ms))).ok()?;
    stream.set_write_timeout(Some(Duration::from_millis(timeout_ms))).ok()?;
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = String::new();
    const LIMIT: u64 = 16 * 1024 * 1024;
    stream.take(LIMIT + 1).read_to_string(&mut buf).ok()?;
    if buf.len() as u64 > LIMIT { return None; }
    successful_http_body(&buf).map(str::to_owned)
}

fn successful_http_body(response: &str) -> Option<&str> {
    let (headers, body) = response.split_once("\r\n\r\n")?;
    let mut status = headers.lines().next()?.split_ascii_whitespace();
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) || status.next()? != "200" {
        return None;
    }
    Some(body)
}

#[cfg(test)]
mod controller_response_tests {
    use super::*;

    #[test]
    fn accepts_normal_controller_responses() {
        for version in ["HTTP/1.0", "HTTP/1.1"] {
            assert_eq!(successful_http_body(&format!("{version} 200 OK\r\nX-Test: ok\r\n\r\nbody")), Some("body"));
        }
    }

    #[test]
    fn rejects_error_status_even_with_a_valid_looking_body() {
        for status in ["302 Found", "401 Unauthorized", "500 Internal Server Error"] {
            assert_eq!(successful_http_body(&format!("HTTP/1.1 {status}\r\n\r\n{{}}")), None);
        }
    }

    #[test]
    fn rejects_incomplete_and_malformed_http_headers() {
        for reply in ["", "HTTP/1.1 200 OK", "garbage 200\r\n\r\n", "HTTP/1.1 2000\r\n\r\n"] {
            assert_eq!(successful_http_body(reply), None);
        }
    }
}

/// The physical adapter that carries internet traffic, by the name sing-box's
/// `bind_interface` takes — never a VPN / virtual one (None then).
pub fn physical_uplink() -> Option<String> {
    ttcm_core::gateway::physical_gateway(&default_routes()).map(|r| r.adapter.clone())
}

/// The system's IPv4 default routes.
#[cfg(windows)]
fn default_routes() -> Vec<RouteCandidate> {
    use std::os::windows::process::CommandExt;
    // UTF-8: adapter names may be localized («Беспроводная сеть») and are used verbatim.
    const QUERY: &str = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; Get-NetRoute -DestinationPrefix 0.0.0.0/0 -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $a = Get-NetAdapter -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue; '{0}|{1}|{2}|{3}' -f $_.NextHop, ($_.RouteMetric + $_.InterfaceMetric), $a.Name, $a.InterfaceDescription }";
    let mut ps = Command::new("powershell");
    ps.args(["-NoProfile", "-NonInteractive", "-Command", QUERY]);
    ps.creation_flags(0x0800_0000);
    let mut routes = ps
        .output()
        .map(|o| parse_windows_routes(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    if routes.is_empty() {
        // Fallback without adapter names: `route print` (locale-independent rows).
        let mut rp = Command::new("route");
        rp.args(["print", "0.0.0.0"]);
        rp.creation_flags(0x0800_0000);
        routes = rp
            .output()
            .map(|o| parse_route_print(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();
    }
    routes
}

/// Linux: `ip route show default` (tun/wg/docker/… are skipped by the pickers).
#[cfg(not(windows))]
fn default_routes() -> Vec<RouteCandidate> {
    Command::new("ip")
        .args(["route", "show", "default"])
        .output()
        .map(|o| parse_linux_routes(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}
