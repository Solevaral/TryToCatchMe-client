//! Subscription URLs (https://…): recognizing them and reading what the panel sends
//! along with the link list (title, traffic, expiry) — Remnawave / Marzban / 3x-ui style.
//! Downloading is done by the app; everything here is pure.

use base64::Engine;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::links::{self, Profile};

mod config;

/// Traffic and expiry from the `subscription-userinfo` header (bytes / unix seconds).
#[derive(Serialize, Deserialize, Clone, Default, Debug, PartialEq)]
pub struct SubInfo {
    pub upload: u64,
    pub download: u64,
    /// 0 = unlimited.
    pub total: u64,
    /// None or 0 = never expires.
    pub expire: Option<u64>,
}

/// The text is a single http(s) URL — a subscription to download, not links to parse.
pub fn as_url(text: &str) -> Option<String> {
    let target = import_target(text);
    let t = target.trim();
    // Fragments in pasted launcher links are display labels, never sent over HTTP.
    let t = if t != text.trim() { t.split('#').next()? } else { t };
    if t.contains(char::is_whitespace) {
        return None;
    }
    let url = Url::parse(t).ok()?;
    (matches!(url.scheme(), "http" | "https") && url.host_str().is_some()).then(|| t.to_string())
}

/// Accept a pasted import link from other clients. The command still validates
/// the destination as HTTP(S) before downloading it.
pub fn import_target(text: &str) -> std::borrow::Cow<'_, str> {
    let text = text.trim().trim_start_matches('\u{feff}').trim_start();
    let Some((scheme, rest)) = text.split_once("://") else { return text.into() };
    if scheme.eq_ignore_ascii_case("hiddify") {
        if let Some(target) = rest.strip_prefix("import/") {
            return if target.contains("://") { target.into() } else {
                percent_encoding::percent_decode_str(target).decode_utf8().unwrap_or_else(|_| text.into())
            };
        }
    }
    if !matches!(scheme.to_ascii_lowercase().as_str(),
        "hiddify" | "v2ray" | "v2rayn" | "v2rayng" | "clash" | "clashmeta" | "sing-box")
    {
        return text.into();
    }
    if let Ok(url) = Url::parse(text) {
        if matches!(url.host_str(), Some("install-sub" | "install-config" | "install-proxy" | "import-remote-profile")) {
            if let Some((_, target)) = url.query_pairs().find(|(key, _)| key == "url") {
                return target.into_owned().into();
            }
        }
    }
    text.into()
}

/// Plain `http://` to a host outside the LAN: anyone on the path (the ISP) can swap the
/// servers in it. Such a subscription is fetched only through the VPN, never directly.
pub fn needs_tunnel(url: &str) -> bool {
    let Ok(u) = Url::parse(url.trim()) else { return false };
    if u.scheme() != "http" {
        return false;
    }
    match u.host() {
        Some(url::Host::Ipv4(ip)) => !(ip.is_private() || ip.is_loopback() || ip.is_link_local()),
        Some(url::Host::Ipv6(ip)) => !(ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00 || (ip.segments()[0] & 0xffc0) == 0xfe80),
        Some(url::Host::Domain(d)) => !d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// `upload=0; download=123; total=0; expire=1808933689`
pub fn parse_userinfo(header: &str) -> Option<SubInfo> {
    let mut info = SubInfo::default();
    let mut any = false;
    for part in header.split(';') {
        let Some((k, v)) = part.split_once('=') else { continue };
        let Ok(n) = v.trim().parse::<f64>() else { continue };
        let n = n.max(0.0) as u64;
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => info.upload = n,
            "download" => info.download = n,
            "total" => info.total = n,
            "expire" => info.expire = (n > 0).then_some(n),
            _ => continue,
        }
        any = true;
    }
    any.then_some(info)
}

/// Header text that panels may send as `base64:<utf-8>` (e.g. `profile-title`).
pub fn header_text(raw: &str) -> String {
    let raw = raw.trim();
    if let Some(b64) = raw.strip_prefix("base64:") {
        let e = &base64::engine::general_purpose::STANDARD;
        if let Some(s) = e.decode(b64.trim()).ok().and_then(|b| String::from_utf8(b).ok()) {
            return s.trim().to_string();
        }
    }
    raw.to_string()
}

/// Display name for a subscription: the panel's title, or the URL's host.
pub fn title(profile_title: Option<&str>, url: &str) -> String {
    profile_title
        .map(header_text)
        .filter(|s| !s.is_empty())
        .or_else(|| Url::parse(url).ok()?.host_str().map(str::to_string))
        .unwrap_or_else(|| url.to_string())
}

/// Stub entries panels return instead of real servers ("App not supported",
/// "HWID limit reached", "Subscription expired", …): they point at 0.0.0.0.
pub fn is_stub(p: &Profile) -> bool {
    p.server == "0.0.0.0" || p.port <= 1
}

/// Parse a downloaded subscription body. Stub entries are dropped and their names
/// (the panel's explanation) are reported as errors.
pub fn parse_body(body: &str) -> (Vec<Profile>, Vec<String>) {
    let body = import_target(body);
    let t = body.trim_start();
    let decoded = if !t.contains("://") && !t.starts_with(['{', '[']) {
        links::b64_decode(t).and_then(|bytes| String::from_utf8(bytes).ok())
    } else {
        None
    };
    let t = decoded.as_deref().unwrap_or(t).trim_start_matches('\u{feff}').trim_start();
    if t.starts_with('{') || t.starts_with('[') {
        let result = serde_json::from_str(t).map_err(|_| "не удалось прочитать JSON подписки");
        return parse_config(result);
    }
    if t.lines().any(|line| line.starts_with("proxies:") || line.starts_with("proxy-providers:")) {
        let result = serde_yaml_ng::from_str(t).map_err(|_| "не удалось прочитать YAML подписки");
        return parse_config(result);
    }
    if t.starts_with('<') {
        return (Vec::new(), vec!["сервер подписки вернул веб-страницу".into()]);
    }
    filter_stubs(links::parse_many(t))
}

fn parse_config(result: Result<serde_json::Value, &str>) -> (Vec<Profile>, Vec<String>) {
    match result {
        Ok(config) => filter_stubs(config::parse(&config)),
        Err(err) => (Vec::new(), vec![err.into()]),
    }
}

fn filter_stubs((parsed, mut errors): (Vec<Profile>, Vec<String>)) -> (Vec<Profile>, Vec<String>) {
    let (stubs, profiles): (Vec<_>, Vec<_>) = parsed.into_iter().partition(is_stub);
    for s in stubs {
        errors.push(format!("сервер подписки ответил заглушкой: «{}»", s.name));
    }
    (profiles, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xray_subscription_maps_reality_and_skips_non_proxy_outbounds() {
        let input = serde_json::json!([{
            "remarks": "Пример",
            "inbounds": [{"port": 1080, "protocol": "socks"}],
            "routing": {"rules": []},
            "outbounds": [
                {"protocol":"freedom", "tag":"direct"},
                {
                    "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": "demo.invalid", "port": 443, "users": [{
                            "id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "xtls-rprx-vision"
                        }]
                    }]},
                    "streamSettings": {
                        "network": "raw", "security": "reality",
                        "realitySettings": {"serverName": "demo.invalid", "password": "example-key", "shortId": "abba"}
                    }
                }
            ]
        }]);
        for body in [input.to_string(), b64(&input.to_string())] {
            let (ps, errs) = parse_body(&body);
            assert!(errs.is_empty(), "{errs:?}");
            assert_eq!(ps.len(), 1);
            let p = &ps[0];
            assert_eq!(p.name, "Пример");
            assert_eq!(p.outbound["tls"]["reality"]["public_key"], "example-key");
            assert_eq!(p.outbound["tls"]["reality"]["short_id"], "abba");
            assert_eq!(p.outbound["flow"], "xtls-rprx-vision");
            assert!(p.outbound.get("transport").is_none());
            assert!(p.link.is_none());
        }
    }

    #[test]
    fn unsupported_xray_nodes_are_reported_without_blocking_good_ones() {
        let input = serde_json::json!({"outbounds": [
            {"protocol": "trojan", "settings": {"servers": [{"address":"demo.invalid","port":443,"password":"secret"}]},
             "streamSettings": {"network":"xhttp"}},
            {"protocol": "trojan", "settings": {"servers": [{"address":"demo.invalid","port":443,"password":"secret"}]},
             "streamSettings": {"sockopt": {"dialerProxy": "other"}}},
            {"protocol": "trojan", "settings": {"servers": [{"address":"demo.invalid","port":443,"password":"secret"}]},
             "streamSettings": {"security":"tls","network":"grpc","grpcSettings":{"serviceName":"demo"}}}
        ]});
        let (ps, errs) = parse_body(&input.to_string());
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].outbound["transport"]["service_name"], "demo");
        assert_eq!(ps[0].outbound["tls"]["alpn"][0], "h2");
        assert_eq!(errs.len(), 2);
        assert!(errs[0].contains("XHTTP"));
        assert!(errs[1].contains("цепочки"));
        assert!(!errs.join(" ").contains("secret"));
    }

    #[test]
    fn sing_box_does_not_import_routing_or_local_file_references() {
        let input = r#"{"outbounds":[
            {"type":"selector","tag":"select","outbounds":["ok"]},
            {"type":"trojan","tag":"ok","server":"2001:db8::3","server_port":443,"password":"dummy","tls":{"enabled":true}},
            {"type":"trojan","server":"files.invalid","server_port":443,"password":"dummy","tls":{"enabled":true,"certificate_path":"/private/file"}},
            {"type":"trojan","server":"chain.invalid","server_port":443,"password":"dummy","detour":"direct"},
            {"type":"trojan","server":"bad.invalid","server_port":65600,"password":"dummy"}
        ]}"#;
        let (ps, errs) = parse_body(input);
        assert_eq!(ps.len(), 1);
        assert_eq!(ps[0].name, "ok");
        assert_eq!(ps[0].server, "2001:db8::3");
        assert!(ps[0].outbound.get("tag").is_none());
        assert_eq!(errs.len(), 3);
        assert!(!errs.join(" ").contains("/private/file"));
    }

    #[test]
    fn clash_yaml_accepts_bom_inline_maps_and_urls_in_provider_metadata() {
        let input = "\u{feff}# demo\nproxies:\n  - {name: 'DE', type: ss, server: de.invalid, port: 443, cipher: aes-128-gcm, password: dummy}\n  - name: FR\n    type: trojan\n    server: fr.invalid\n    port: 443\n    password: dummy\n    network: ws\n    ws-opts: {path: /demo, headers: {Host: edge.invalid}}\nproxy-providers:\n  test: {url: 'https://example.invalid/list'}\n";
        let (ps, errs) = parse_body(input);
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0].protocol, "shadowsocks");
        assert_eq!(ps[1].outbound["transport"]["headers"]["Host"], "edge.invalid");
        assert_eq!(ps[1].outbound["tls"]["enabled"], true);
    }

    #[test]
    fn pasted_import_wrappers_resolve_only_known_actions_and_http_downloads() {
        assert_eq!(as_url("hiddify://import/https://sub.invalid/a#My VPN").as_deref(),
            Some("https://sub.invalid/a"));
        assert_eq!(as_url("clash://install-config?url=https%3A%2F%2Fsub.invalid%2Fa").as_deref(),
            Some("https://sub.invalid/a"));
        assert!(as_url("hiddify://install-config?url=file%3A%2F%2F%2Ftest").is_none());
        assert!(as_url("hiddify://settings?url=https%3A%2F%2Fsub.invalid").is_none());
        assert_eq!(parse_body("hiddify://import/trojan://dummy@test.invalid:443#Demo").0.len(), 1);
    }

    #[test]
    fn empty_and_wrong_format_responses_never_create_profiles() {
        for input in ["", "[]", "{}", "null", "<html><a href=\"trojan://dummy@test.invalid:443\">", "proxies: [{name:"] {
            let (ps, errs) = parse_body(input);
            assert!(ps.is_empty(), "{input}");
            assert!(!errs.is_empty(), "{input}");
        }
    }

    #[test]
    fn tuic_and_anytls_links_keep_authentication_out_of_errors() {
        let (ps, errs) = parse_body(concat!(
            "tuic://11111111-2222-3333-4444-555555555555:test%3Apass@[2001:db8::1]:443?alpn=h3&congestion_control=bbr#QUIC\n",
            "anytls://test%40pass@any.invalid:443?sni=edge.invalid#TLS\n",
            "tuic://bad:test-secret@bad.invalid:443",
        ));
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0].outbound["password"], "test:pass");
        assert_eq!(ps[0].outbound["tls"]["alpn"][0], "h3");
        assert_eq!(ps[1].outbound["password"], "test@pass");
        assert_eq!(errs.len(), 1);
        assert!(!errs[0].contains("test-secret"));
    }

    #[test]
    fn plain_http_to_public_hosts_needs_the_tunnel() {
        assert!(needs_tunnel("http://1.2.3.4:2096/sub/x"));
        assert!(needs_tunnel("HTTP://panel.example.com/sub"));
        assert!(!needs_tunnel("https://panel.example.com/sub"));
        assert!(!needs_tunnel("http://192.168.1.10:2096/sub"));
        assert!(!needs_tunnel("http://127.0.0.1:8080/sub"));
        assert!(!needs_tunnel("http://localhost/sub"));
        assert!(!needs_tunnel("http://[fd00::1]/sub"));
        assert!(needs_tunnel("http://[2001:db8::1]/sub"));
    }

    #[test]
    fn unknown_userinfo_fields_do_not_invent_zero_usage() {
        assert!(parse_userinfo("unrelated=42; upload=broken").is_none());
        assert_eq!(parse_userinfo("download=42; unknown=7").unwrap().download, 42);
    }

    fn b64(s: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(s)
    }

    #[test]
    fn recognizes_only_a_single_http_url() {
        assert_eq!(as_url("  https://sub.example.com/AbC123 \n").as_deref(), Some("https://sub.example.com/AbC123"));
        assert!(as_url("http://1.2.3.4:2096/sub/x").is_some());
        assert!(as_url("vless://u@h:443").is_none());
        assert!(as_url("https://a.com/1\nhttps://b.com/2").is_none());
        assert!(as_url(&b64("vless://u@h:443")).is_none());
    }

    #[test]
    fn userinfo() {
        let i = parse_userinfo("upload=10; download=115147583447; total=0; expire=1808933689").unwrap();
        assert_eq!(i, SubInfo { upload: 10, download: 115147583447, total: 0, expire: Some(1808933689) });
        assert_eq!(parse_userinfo("expire=0").unwrap().expire, None);
        assert!(parse_userinfo("garbage").is_none());
    }

    #[test]
    fn title_from_header_or_host() {
        assert_eq!(title(Some(&format!("base64:{}", b64("Geo Net"))), "https://x.org/a"), "Geo Net");
        assert_eq!(title(Some("Plain"), "https://x.org/a"), "Plain");
        assert_eq!(title(None, "https://sub.x.org/a"), "sub.x.org");
    }

    #[test]
    fn stub_is_reported_not_imported() {
        let body = b64("vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?encryption=none&type=tcp&security=none#App%20not%20supported");
        let (ps, errs) = parse_body(&body);
        assert!(ps.is_empty());
        assert!(errs[0].contains("App not supported"));
    }

    #[test]
    fn body_with_links() {
        let body = b64("vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443?security=reality&pbk=K&sid=ab&type=tcp#a\nhysteria2://pw@1.2.3.4:8444/?sni=s.net#b");
        let (ps, errs) = parse_body(&body);
        assert_eq!(ps.len(), 2);
        assert!(errs.is_empty());
    }

    #[test]
    fn malformed_json_is_a_clear_error_without_echoing_input() {
        let (ps, errs) = parse_body("{SECRET");
        assert!(ps.is_empty());
        assert!(errs[0].contains("JSON"));
        assert!(!errs[0].contains("SECRET"));
    }
}
