//! Connection-link parsers.
//!
//! Parse share links (vless://, vmess://, ss://, trojan://, hysteria2://) and subscriptions
//! (base64 blobs / multi-line lists) into a normalized [`Profile`] whose `outbound`
//! is a ready-to-use sing-box outbound object (the generator sets its `tag`).

use std::collections::HashMap;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

#[derive(Serialize, Deserialize, Clone)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    /// sing-box outbound object (without the "tag" field).
    pub outbound: Value,
    /// The original share link, kept so profiles can be re-parsed after fixes.
    #[serde(default)]
    pub link: Option<String>,
    /// Id of the subscription this profile came from (replaced on its update).
    #[serde(default)]
    pub subscription: Option<String>,
}

impl Profile {
    pub(crate) fn new(name: String, protocol: &str, server: String, port: u16, outbound: Value) -> Self {
        Profile {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            protocol: protocol.to_string(),
            server,
            port,
            outbound,
            link: None,
            subscription: None,
        }
    }
}

/// Parse one or many links / a subscription blob into profiles.
/// Returns the profiles that parsed and a list of human-readable errors.
pub fn parse_many(text: &str) -> (Vec<Profile>, Vec<String>) {
    let mut profiles = Vec::new();
    let mut errors = Vec::new();
    for (index, link) in extract_links(text).into_iter().enumerate() {
        match parse_link(&link) {
            Ok(p) => profiles.push(p),
            Err(e) => errors.push(format!("ссылка {}: {e}", index + 1)),
        }
    }
    if profiles.is_empty() && errors.is_empty() {
        errors.push("No connection links found in the text".to_string());
    }
    (profiles, errors)
}

/// Pull individual links out of raw text; decode a base64 subscription blob if needed.
fn extract_links(text: &str) -> Vec<String> {
    let t = text.trim().trim_start_matches('\u{feff}');
    let body = if t.contains("://") {
        t.to_string()
    } else {
        b64_decode(t)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| t.to_string())
    };
    body.trim_start_matches('\u{feff}').lines()
        .filter(|line| !line.trim_start().starts_with(['#', ';']))
        .flat_map(str::split_whitespace)
        .map(|s| s.trim())
        .filter(|s| s.contains("://"))
        .map(|s| s.to_string())
        .collect()
}

pub fn parse_link(raw: &str) -> Result<Profile, String> {
    let raw = raw.trim();
    let mut profile = parse_scheme(raw)?;
    profile.link = Some(raw.to_string());
    Ok(profile)
}

fn parse_scheme(raw: &str) -> Result<Profile, String> {
    let scheme = raw.split_once("://").map(|(s, _)| s.to_lowercase());
    match scheme.as_deref() {
        Some("vless") => parse_vless(raw),
        Some("vmess") => parse_vmess(raw),
        Some("ss") => parse_ss(raw),
        Some("trojan") => parse_trojan(raw),
        Some("hysteria2") | Some("hy2") => parse_hysteria2(raw),
        Some("tuic") => parse_tls_password(raw, "tuic"),
        Some("anytls") => parse_tls_password(raw, "anytls"),
        Some("wireguard") | Some("wg") => Err(
            "WireGuard share links are not standardized; import via config file (planned)".into(),
        ),
        Some(_) => Err("неподдерживаемый протокол ссылки".into()),
        None => Err("Not a connection link".into()),
    }
}

fn parse_tls_password(raw: &str, protocol: &str) -> Result<Profile, String> {
    let url = Url::parse(raw).map_err(|_| "некорректная ссылка")?;
    let server = url_server(&url)?;
    let port = url.port().filter(|port| *port > 0).ok_or("некорректный порт")?;
    let q = query_map(&url);
    let mut tls = build_tls(&q, &server, false);
    if protocol == "tuic" {
        tls.as_object_mut().expect("build_tls returns an object").remove("utls");
    }
    let (user, password) = if protocol == "tuic" {
        let uuid = uuid::Uuid::parse_str(&pct(url.username())).map_err(|_| "некорректный UUID TUIC")?;
        (Some(uuid), url.password().map(pct).unwrap_or_default())
    } else {
        (None, pct(url.username()))
    };
    if password.is_empty() {
        return Err("отсутствует пароль сервера".into());
    }
    let mut outbound = json!({
        "type": protocol, "server": server, "server_port": port, "password": password, "tls": tls,
    });
    if let Some(uuid) = user {
        outbound["uuid"] = json!(uuid.to_string());
        for key in ["congestion_control", "udp_relay_mode"] {
            if let Some(value) = q.get(key) {
                let supported = match key {
                    "congestion_control" => matches!(value.as_str(), "cubic" | "new_reno" | "bbr"),
                    _ => matches!(value.as_str(), "native" | "quic"),
                };
                if !supported {
                    return Err(format!("неподдерживаемый параметр TUIC: {key}"));
                }
                outbound[key] = json!(value);
            }
        }
    }
    Ok(Profile::new(frag_name(&url, &server), protocol, server, port, outbound))
}

// ---------------------------------------------------------------------------
// VLESS
// ---------------------------------------------------------------------------
fn parse_vless(raw: &str) -> Result<Profile, String> {
    let url = Url::parse(raw).map_err(|e| format!("bad url: {e}"))?;
    let uuid = pct(url.username());
    if uuid.is_empty() {
        return Err("missing uuid".into());
    }
    let server = url_server(&url)?;
    let port = url.port().filter(|p| *p > 0).ok_or("не указан или неверный порт")?;
    let q = query_map(&url);
    let name = frag_name(&url, &server);

    let mut ob = json!({
        "type": "vless",
        "server": server,
        "server_port": port,
        "uuid": uuid,
    });
    if let Some(flow) = q.get("flow").filter(|s| !s.is_empty()) {
        ob["flow"] = json!(flow);
    }

    let security = q.get("security").map(|s| s.as_str()).unwrap_or("none");
    if security == "tls" || security == "reality" {
        ob["tls"] = build_tls(&q, &server, security == "reality");
    }
    if let Some(tr) = build_transport(&q, &server)? {
        ob["transport"] = tr;
    }
    ensure_grpc_alpn(&mut ob, &q);

    Ok(Profile::new(name, "vless", server, port, ob))
}

// ---------------------------------------------------------------------------
// VMess (base64-encoded JSON)
// ---------------------------------------------------------------------------
fn parse_vmess(raw: &str) -> Result<Profile, String> {
    let b64 = raw.split_once("://").ok_or("bad url")?.1.trim();
    let bytes = b64_decode(b64).ok_or("bad base64")?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| format!("bad json: {e}"))?;

    let server = v["add"].as_str().ok_or("missing add")?.to_string();
    let port = num_field(&v["port"])
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0)
        .ok_or("неверный порт")?;
    let uuid = v["id"].as_str().ok_or("missing id")?.to_string();
    let aid = num_field(&v["aid"]).unwrap_or(0);
    let scy = v["scy"].as_str().filter(|s| !s.is_empty()).unwrap_or("auto");
    let net = v["net"].as_str().unwrap_or("tcp");
    let name = v["ps"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| server.clone());

    let mut ob = json!({
        "type": "vmess",
        "server": server,
        "server_port": port,
        "uuid": uuid,
        "alter_id": aid,
        "security": scy,
    });

    if v["tls"].as_str() == Some("tls") {
        let sni = v["sni"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| v["host"].as_str())
            .unwrap_or(&server);
        let mut tls = json!({ "enabled": true, "server_name": sni });
        if let Some(alpn) = v["alpn"].as_str().filter(|s| !s.is_empty()) {
            tls["alpn"] = json!(alpn.split(',').map(|s| s.trim()).collect::<Vec<_>>());
        }
        ob["tls"] = tls;
    }

    // transport
    let host_hdr = v["host"].as_str().unwrap_or("").to_string();
    let path = v["path"].as_str().unwrap_or("/").to_string();
    match net {
        "ws" => {
            let mut ws = json!({ "type": "ws", "path": path });
            if !host_hdr.is_empty() {
                ws["headers"] = json!({ "Host": host_hdr });
            }
            ob["transport"] = ws;
        }
        "grpc" => {
            ob["transport"] = json!({ "type": "grpc", "service_name": path });
        }
        "h2" | "http" => {
            let mut h = json!({ "type": "http", "path": path });
            if !host_hdr.is_empty() {
                h["host"] = json!([host_hdr]);
            }
            ob["transport"] = h;
        }
        "httpupgrade" => {
            let mut hu = json!({ "type": "httpupgrade", "path": path });
            if !host_hdr.is_empty() {
                hu["host"] = json!(host_hdr);
            }
            ob["transport"] = hu;
        }
        "quic" => ob["transport"] = json!({ "type": "quic" }),
        "" | "tcp" | "raw" => {}
        other => return Err(unsupported_transport(other)),
    }

    Ok(Profile::new(name, "vmess", server, port, ob))
}

// ---------------------------------------------------------------------------
// Shadowsocks
// ---------------------------------------------------------------------------
fn parse_ss(raw: &str) -> Result<Profile, String> {
    let body = raw.split_once("://").ok_or("bad url")?.1;
    let (main, frag) = match body.split_once('#') {
        Some((m, f)) => (m, pct(f)),
        None => (body, String::new()),
    };
    // Reject unsupported plugins instead of silently importing a broken profile.
    if let Some((_, query)) = main.split_once('?') {
        if url::form_urlencoded::parse(query.as_bytes()).any(|(key, value)| key == "plugin" && !value.is_empty()) {
            return Err("плагины Shadowsocks не поддерживаются".into());
        }
    }
    let main = main.split('?').next().unwrap_or(main).trim_end_matches('/');

    let (method, password, server, port) = if let Some((userinfo, hostport)) = main.rsplit_once('@')
    {
        // ss://base64(method:password)@host:port  (or plain method:password@host:port)
        let creds = b64_decode(userinfo)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| pct(userinfo));
        let (m, p) = creds.split_once(':').ok_or("bad ss credentials")?;
        let (h, port) = split_hostport(hostport)?;
        (m.to_string(), p.to_string(), h, port)
    } else {
        // ss://base64(method:password@host:port)
        let decoded = b64_decode(main)
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or("bad ss base64")?;
        let (creds, hostport) = decoded.rsplit_once('@').ok_or("bad ss format")?;
        let (m, p) = creds.split_once(':').ok_or("bad ss credentials")?;
        let (h, port) = split_hostport(hostport)?;
        (m.to_string(), p.to_string(), h, port)
    };

    let name = if frag.is_empty() { server.clone() } else { frag };
    let ob = json!({
        "type": "shadowsocks",
        "server": server,
        "server_port": port,
        "method": method,
        "password": password,
    });
    Ok(Profile::new(name, "shadowsocks", server, port, ob))
}

// ---------------------------------------------------------------------------
// Trojan
// ---------------------------------------------------------------------------
fn parse_trojan(raw: &str) -> Result<Profile, String> {
    let url = Url::parse(raw).map_err(|e| format!("bad url: {e}"))?;
    let password = pct(url.username());
    if password.is_empty() {
        return Err("missing password".into());
    }
    let server = url_server(&url)?;
    let port = url.port().filter(|p| *p > 0).ok_or("не указан или неверный порт")?;
    let q = query_map(&url);
    let name = frag_name(&url, &server);

    let mut ob = json!({
        "type": "trojan",
        "server": server,
        "server_port": port,
        "password": password,
    });
    // Trojan is TLS by default.
    ob["tls"] = build_tls(&q, &server, false);
    if let Some(tr) = build_transport(&q, &server)? {
        ob["transport"] = tr;
    }
    ensure_grpc_alpn(&mut ob, &q);
    Ok(Profile::new(name, "trojan", server, port, ob))
}

// ---------------------------------------------------------------------------
// Hysteria2 (QUIC)
// ---------------------------------------------------------------------------
fn parse_hysteria2(raw: &str) -> Result<Profile, String> {
    let url = Url::parse(raw).map_err(|e| format!("bad url: {e}"))?;
    // Auth is `password@` or `user:password@` (sent to the server as one string).
    let password = match url.password() {
        Some(p) => format!("{}:{}", pct(url.username()), pct(p)),
        None => pct(url.username()),
    };
    if password.is_empty() {
        return Err("missing password".into());
    }
    let server = url_server(&url)?;
    // Hysteria2's default port is 443.
    let port = url.port().unwrap_or(443);
    if port == 0 {
        return Err("неверный порт".into());
    }
    let q = query_map(&url);
    let name = frag_name(&url, &server);

    let sni = q
        .get("sni")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| server.clone());
    let mut tls = json!({ "enabled": true, "server_name": sni });
    if matches!(q.get("insecure").map(|s| s.as_str()), Some("1") | Some("true")) {
        tls["insecure"] = json!(true);
    }
    if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
        tls["alpn"] = json!(alpn.split(',').map(|s| s.trim()).collect::<Vec<_>>());
    }

    let mut ob = json!({
        "type": "hysteria2",
        "server": server,
        "server_port": port,
        "password": password,
        "tls": tls,
    });
    match q.get("obfs").map(|s| s.as_str()) {
        None | Some("") | Some("none") => {}
        Some("salamander") => {
            let pw = q.get("obfs-password").cloned().unwrap_or_default();
            ob["obfs"] = json!({ "type": "salamander", "password": pw });
        }
        Some(other) => return Err(format!("обфускация «{other}» не поддерживается")),
    }
    Ok(Profile::new(name, "hysteria2", server, port, ob))
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------
fn url_server(url: &Url) -> Result<String, String> {
    let host = url.host_str().filter(|h| !h.is_empty()).ok_or("missing host")?;
    Ok(host.trim_start_matches('[').trim_end_matches(']').to_string())
}

pub(crate) fn build_tls(q: &HashMap<String, String>, server: &str, reality: bool) -> Value {
    let sni = q
        .get("sni")
        .filter(|s| !s.is_empty())
        .or_else(|| q.get("peer").filter(|s| !s.is_empty()))
        .cloned()
        .unwrap_or_else(|| server.to_string());
    let mut tls = json!({ "enabled": true, "server_name": sni });
    if ["allowInsecure", "insecure"].iter().any(|key| {
        matches!(q.get(*key).map(String::as_str), Some("1") | Some("true"))
    }) {
        tls["insecure"] = json!(true);
    }
    if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
        tls["alpn"] = json!(alpn.split(',').map(|s| s.trim()).collect::<Vec<_>>());
    }
    let fp = q
        .get("fp")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "chrome".to_string());
    tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
    if reality {
        let pbk = q.get("pbk").cloned().unwrap_or_default();
        let sid = q.get("sid").cloned().unwrap_or_default();
        tls["reality"] = json!({ "enabled": true, "public_key": pbk, "short_id": sid });
    }
    tls
}

/// Map a share-link transport to a sing-box transport. Plain TCP => `Ok(None)`.
/// Transports the sing-box core can't speak (e.g. Xray's xhttp) are an error, so
/// the user sees why instead of getting a silently broken TCP profile.
pub(crate) fn build_transport(q: &HashMap<String, String>, server: &str) -> Result<Option<Value>, String> {
    let net = q.get("type").map(|s| s.as_str()).unwrap_or("tcp");
    let host_hdr = q.get("host").filter(|s| !s.is_empty()).cloned();
    let path = q.get("path").cloned().unwrap_or_else(|| "/".to_string());
    Ok(match net {
        "" | "tcp" | "raw" => None,
        "ws" => {
            let mut ws = json!({ "type": "ws", "path": path });
            if let Some(h) = host_hdr.or_else(|| Some(server.to_string())) {
                ws["headers"] = json!({ "Host": h });
            }
            Some(ws)
        }
        "grpc" => {
            // Different share-link dialects put the gRPC service name in either
            // `serviceName` or `path`.
            let svc = q
                .get("serviceName")
                .or_else(|| q.get("path"))
                .cloned()
                .unwrap_or_default();
            Some(json!({ "type": "grpc", "service_name": svc }))
        }
        "http" | "h2" => {
            let mut h = json!({ "type": "http", "path": path });
            if let Some(hh) = host_hdr {
                h["host"] = json!([hh]);
            }
            Some(h)
        }
        "httpupgrade" => {
            let mut hu = json!({ "type": "httpupgrade", "path": path });
            if let Some(hh) = host_hdr {
                hu["host"] = json!(hh);
            }
            Some(hu)
        }
        "quic" => Some(json!({ "type": "quic" })),
        other => return Err(unsupported_transport(other)),
    })
}

fn unsupported_transport(net: &str) -> String {
    format!(
        "транспорт «{net}» не поддерживается ядром sing-box (поддерживаются tcp, ws, grpc, http, httpupgrade, quic)"
    )
}

/// gRPC over TLS needs the h2 ALPN; add it when the link didn't specify one.
pub(crate) fn ensure_grpc_alpn(ob: &mut Value, q: &HashMap<String, String>) {
    if q.get("type").map(|s| s.as_str()) == Some("grpc") {
        if let Some(tls) = ob.get_mut("tls") {
            if tls.get("alpn").is_none() {
                tls["alpn"] = json!(["h2"]);
            }
        }
    }
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn frag_name(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(pct)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn split_hostport(hp: &str) -> Result<(String, u16), String> {
    crate::wireguard::parse_endpoint(hp)
}

/// Percent-decode a string (lossy).
fn pct(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

/// Accept a JSON number that may be encoded as a number or a string.
fn num_field(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

/// Try several base64 alphabets/paddings.
pub(crate) fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    STANDARD
        .decode(&s)
        .ok()
        .or_else(|| URL_SAFE.decode(&s).ok())
        .or_else(|| STANDARD_NO_PAD.decode(&s).ok())
        .or_else(|| URL_SAFE_NO_PAD.decode(&s).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_unicode_link_does_not_panic() {
        let (profiles, errors) = parse_many(&format!("broken://{}", "я".repeat(40)));
        assert!(profiles.is_empty());
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn vmess_scheme_case_and_port_bounds() {
        for port in [json!(0), json!(65536), json!("999999"), json!("bad"), Value::Null] {
            let body = json!({"add":"example.invalid", "id":"u", "port":port});
            let link = format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(body.to_string()));
            assert!(parse_link(&link).is_err(), "port {port}");
        }
        for aid in [json!(0), json!("16")] {
            let body = json!({"add":"example.invalid", "id":"u", "port":"65535", "aid":aid, "net":"", "tls":""});
            let link = format!("VMESS://{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(body.to_string()));
            let profile = parse_link(&link).unwrap();
            assert_eq!(profile.port, 65535);
            assert!(profile.outbound.get("transport").is_none());
            assert_eq!(profile.outbound["alter_id"], num_field(&aid).unwrap());
        }
    }

    #[test]
    fn url_protocols_validate_ports_and_normalize_ipv6() {
        for scheme in ["vless", "trojan", "hy2"] {
            let p = parse_link(&format!("{scheme}://u@[2001:db8::1]:65535#%F0%9F%87%A7%F0%9F%87%BE+A%20B")).unwrap();
            assert_eq!(p.server, "2001:db8::1");
            assert_eq!(p.outbound["server"], "2001:db8::1");
            assert_eq!(p.name, "🇧🇾+A B");
            for port in ["0", "65536", "bad"] {
                assert!(parse_link(&format!("{scheme}://u@example.invalid:{port}")).is_err());
            }
        }
        assert!(parse_link("vless://u@example.invalid").is_err());
    }

    #[test]
    fn sip002_trailing_slash_ipv6_and_password_colons() {
        for engine in [base64::engine::general_purpose::STANDARD, base64::engine::general_purpose::URL_SAFE_NO_PAD] {
            let creds = engine.encode("aes-256-gcm:pass:word");
            let p = parse_link(&format!("SS://{creds}@[2001:db8::1]:8388/#name")).unwrap();
            assert_eq!(p.server, "2001:db8::1");
            assert_eq!(p.outbound["password"], "pass:word");
            let legacy = engine.encode("aes-256-gcm:pass:word@example.invalid:8388");
            assert_eq!(parse_link(&format!("ss://{legacy}")).unwrap().outbound["password"], "pass:word");
        }
    }

    #[test]
    fn tls_aliases_and_transport_fields() {
        for flag in ["allowInsecure", "insecure"] {
            let p = parse_link(&format!("VLESS://u@example.invalid:443?security=tls&sni=&peer=peer.invalid&{flag}=1&type=grpc&serviceName=svc")).unwrap();
            assert_eq!(p.outbound["tls"]["server_name"], "peer.invalid");
            assert_eq!(p.outbound["tls"]["insecure"], true);
            assert_eq!(p.outbound["tls"]["alpn"], json!(["h2"]));
            assert_eq!(p.outbound["transport"]["service_name"], "svc");
        }
        for transport in ["ws", "httpupgrade"] {
            let p = parse_link(&format!("trojan://u@example.invalid:443?type={transport}&path=%2Fx%3Fa%3D1&host=cdn.invalid&alpn=h2,http%2F1.1")).unwrap();
            assert_eq!(p.outbound["transport"]["path"], "/x?a=1");
            assert_eq!(p.outbound["tls"]["alpn"], json!(["h2", "http/1.1"]));
        }
    }

    #[test]
    fn subscription_bom_comments_wrapped_base64_and_partial_errors() {
        let body = "\u{feff}# trojan://ignored@h.invalid:443\r\n; vless://ignored@h.invalid:443\r\nvless://u@h.invalid:443\r\nbad://broken trojan://pw@h.invalid:443";
        for input in [body.to_string(), base64::engine::general_purpose::STANDARD.encode(body)] {
            let input = if input.contains("://") { input } else {
                input.as_bytes().chunks(20).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\r\n")
            };
            let (profiles, errors) = parse_many(&input);
            assert_eq!(profiles.len(), 2);
            assert_eq!(errors.len(), 1);
        }
    }

    #[test]
    fn unsupported_ss_plugin_must_be_reported() {
        assert!(parse_link("ss://aes-256-gcm:pw@example.invalid:8388/?plugin=v2ray-plugin%3Btls").is_err());
        assert!(parse_link("ss://aes-256-gcm:pw@example.invalid:8388/?plugin=").is_ok());
    }

    #[test]
    fn parse_shadowsocks_sip002() {
        // ss://base64(method:password)@host:port#name
        let creds = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:secret");
        let link = format!("ss://{creds}@1.2.3.4:8388#My%20SS");
        let p = parse_link(&link).unwrap();
        assert_eq!(p.protocol, "shadowsocks");
        assert_eq!(p.server, "1.2.3.4");
        assert_eq!(p.port, 8388);
        assert_eq!(p.name, "My SS");
        assert_eq!(p.outbound["method"], "aes-256-gcm");
        assert_eq!(p.outbound["password"], "secret");
    }

    #[test]
    fn parse_vless_reality() {
        let link = "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=www.microsoft.com&pbk=KEY&sid=ab&fp=chrome&type=tcp&flow=xtls-rprx-vision#node";
        let p = parse_link(link).unwrap();
        assert_eq!(p.protocol, "vless");
        assert_eq!(p.port, 443);
        assert_eq!(p.outbound["flow"], "xtls-rprx-vision");
        assert_eq!(p.outbound["tls"]["reality"]["public_key"], "KEY");
        assert_eq!(p.outbound["tls"]["server_name"], "www.microsoft.com");
    }

    #[test]
    fn parse_trojan_ws() {
        let link = "trojan://pass@host.net:443?type=ws&path=/ws&sni=host.net#t";
        let p = parse_link(link).unwrap();
        assert_eq!(p.protocol, "trojan");
        assert_eq!(p.outbound["password"], "pass");
        assert_eq!(p.outbound["transport"]["type"], "ws");
        assert_eq!(p.outbound["tls"]["enabled"], true);
    }

    #[test]
    fn parse_vmess_json() {
        let inner = json!({
            "v":"2","ps":"vm","add":"a.b.c","port":"443","id":"uuid-x",
            "aid":"0","net":"ws","host":"a.b.c","path":"/p","tls":"tls","scy":"auto"
        })
        .to_string();
        let b64 = base64::engine::general_purpose::STANDARD.encode(inner);
        let link = format!("vmess://{b64}");
        let p = parse_link(&link).unwrap();
        assert_eq!(p.protocol, "vmess");
        assert_eq!(p.port, 443);
        assert_eq!(p.outbound["transport"]["type"], "ws");
        assert_eq!(p.outbound["tls"]["enabled"], true);
    }

    #[test]
    fn unsupported_transport_is_a_clear_error() {
        let link = "vless://11111111-1111-1111-1111-111111111111@h.net:8443?security=reality&pbk=K&sid=ab&type=xhttp&path=/x#xh";
        let err = parse_link(link).err().expect("xhttp must not import as tcp");
        assert!(err.contains("xhttp"));
    }

    #[test]
    fn link_is_kept_for_reparsing() {
        let link = "trojan://pass@host.net:443?sni=host.net#t";
        assert_eq!(parse_link(link).unwrap().link.as_deref(), Some(link));
    }

    #[test]
    fn parse_hysteria2_salamander() {
        let link = "hysteria2://secret@1.2.3.4:8444/?sni=hy.example.com&obfs=salamander&obfs-password=ob&insecure=1#%F0%9F%87%A9%F0%9F%87%AA%20DE";
        let p = parse_link(link).unwrap();
        assert_eq!(p.protocol, "hysteria2");
        assert_eq!(p.port, 8444);
        assert_eq!(p.name, "🇩🇪 DE");
        assert_eq!(p.outbound["password"], "secret");
        assert_eq!(p.outbound["tls"]["server_name"], "hy.example.com");
        assert_eq!(p.outbound["tls"]["insecure"], true);
        assert_eq!(p.outbound["obfs"]["type"], "salamander");
        assert_eq!(p.outbound["obfs"]["password"], "ob");
    }

    #[test]
    fn parse_hy2_alias_user_pass_default_port() {
        let p = parse_link("hy2://user:pw@h.net?sni=s.net#x").unwrap();
        assert_eq!(p.protocol, "hysteria2");
        assert_eq!(p.port, 443);
        assert_eq!(p.outbound["password"], "user:pw");
        assert!(p.outbound.get("obfs").is_none());
    }

    #[test]
    fn subscription_multi() {
        let creds = base64::engine::general_purpose::STANDARD.encode("aes-256-gcm:s");
        let list = format!("ss://{creds}@1.1.1.1:80#a\ntrojan://p@h.net:443#b");
        let (ps, errs) = parse_many(&list);
        assert_eq!(ps.len(), 2);
        assert!(errs.is_empty());
    }
}
