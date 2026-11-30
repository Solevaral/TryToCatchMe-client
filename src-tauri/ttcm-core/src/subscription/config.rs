//! Import server definitions into TTCM's own routing configuration.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

use crate::links::{build_tls, build_transport, ensure_grpc_alpn, Profile};

const PROTOCOLS: &[&str] = &[
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "tuic",
    "anytls",
];
const POLICY_OUTBOUNDS: &[&str] = &[
    "direct",
    "block",
    "dns",
    "selector",
    "urltest",
    "freedom",
    "blackhole",
    "loopback",
];

pub(super) fn parse(document: &Value) -> (Vec<Profile>, Vec<String>) {
    let configs = document
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(document));
    let mut profiles = Vec::new();
    let mut errors = Vec::new();
    let mut seen = HashSet::new();
    for config in configs {
        let (entries, clash) = if let Some(entries) = config["proxies"].as_array() {
            (entries.as_slice(), true)
        } else if let Some(entries) = config["outbounds"].as_array() {
            (entries.as_slice(), false)
        } else if config.get("type").is_some() || config.get("protocol").is_some() {
            (std::slice::from_ref(config), false)
        } else {
            errors.push("в конфигурации нет списка серверов outbounds или proxies".into());
            continue;
        };
        for (index, entry) in entries.iter().enumerate() {
            let kind = entry["type"]
                .as_str()
                .or_else(|| entry["protocol"].as_str());
            if kind.is_some_and(|kind| POLICY_OUTBOUNDS.contains(&kind)) {
                continue;
            }
            let result = if clash {
                from_clash(entry)
            } else if entry.get("protocol").is_some() {
                from_xray(entry, config["remarks"].as_str())
            } else {
                from_sing_box(entry)
            };
            match result {
                Ok(profile) => {
                    let key = (profile.name.clone(), profile.outbound.to_string());
                    if seen.insert(key) {
                        profiles.push(profile);
                    }
                }
                Err(err) => errors.push(format!("сервер {}: {err}", index + 1)),
            }
        }
    }
    if profiles.is_empty() && errors.is_empty() {
        errors.push("в конфигурации нет серверов подключения".into());
    }
    (profiles, errors)
}

fn from_xray(entry: &Value, remarks: Option<&str>) -> Result<Profile, String> {
    if entry.get("proxySettings").is_some()
        || entry["streamSettings"]["sockopt"]
            .get("dialerProxy")
            .is_some()
    {
        return Err("сервер зависит от цепочки прокси Xray".into());
    }
    let settings = &entry["settings"];
    let kind = nonempty(&entry["protocol"]).ok_or("отсутствует протокол")?;
    let (protocol, server, user) = match kind {
        "vless" | "vmess" => {
            let server = single(&settings["vnext"])?;
            (kind, server, single(&server["users"])?)
        }
        "trojan" | "shadowsocks" => {
            let server = single(&settings["servers"])?;
            (kind, server, server)
        }
        _ => return Err("протокол Xray не поддерживается при импорте".into()),
    };
    if kind == "vless" && nonempty(&user["encryption"]).is_some_and(|enc| enc != "none") {
        return Err("шифрование VLESS из профиля Xray не поддерживается".into());
    }

    let stream = &entry["streamSettings"];
    let network = nonempty(&stream["network"]).unwrap_or("tcp");
    let transport = match network {
        "tcp" | "raw" => {
            for key in ["tcpSettings", "rawSettings"] {
                if nonempty(&stream[key]["header"]["type"]).is_some_and(|mode| mode != "none") {
                    return Err("маскировка заголовка TCP из Xray не поддерживается".into());
                }
            }
            &Value::Null
        }
        "ws" => &stream["wsSettings"],
        "grpc" => {
            if stream["grpcSettings"]["multiMode"] == true {
                return Err("режим gRPC multiMode из Xray не поддерживается".into());
            }
            &stream["grpcSettings"]
        }
        "http" | "h2" => &stream["httpSettings"],
        "httpupgrade" => &stream["httpupgradeSettings"],
        _ => return Err(transport_error(network)),
    };
    let mut query = HashMap::from([("type".into(), network.into())]);
    query_field(&mut query, "path", &transport["path"]);
    query_field(&mut query, "host", &transport["host"]);
    query_field(&mut query, "host", &transport["headers"]["Host"]);
    query_field(&mut query, "serviceName", &transport["serviceName"]);

    let security = nonempty(&stream["security"]).unwrap_or("none");
    match security {
        "tls" => {
            let tls = &stream["tlsSettings"];
            if tls.get("certificates").is_some()
                || tls.get("pinnedPeerCertificateChainSha256").is_some()
            {
                return Err("сервер использует особую проверку сертификата Xray".into());
            }
            tls_options(&mut query, tls, "serverName", "allowInsecure");
        }
        "reality" => {
            let tls = &stream["realitySettings"];
            tls_options(&mut query, tls, "serverName", "allowInsecure");
            let key = nonempty(&tls["publicKey"])
                .or_else(|| nonempty(&tls["password"]))
                .ok_or("отсутствует публичный ключ Reality")?;
            query.insert("pbk".into(), key.into());
            query_field(&mut query, "sid", &tls["shortId"]);
            if tls.get("mldsa65Verify").is_some() {
                return Err("проверка ML-DSA из Xray не поддерживается".into());
            }
        }
        "none" => {}
        _ => return Err("режим TLS из Xray не поддерживается".into()),
    }

    let mut outbound = json!({
        "type": protocol, "server": server["address"], "server_port": server["port"],
    });
    match protocol {
        "vless" => {
            outbound["uuid"] = user["id"].clone();
            if let Some(flow) = nonempty(&user["flow"]) {
                outbound["flow"] = json!(flow);
            }
        }
        "vmess" => {
            outbound["uuid"] = user["id"].clone();
            outbound["security"] = json!(nonempty(&user["security"]).unwrap_or("auto"));
            outbound["alter_id"] = json!(port_or_zero(&user["alterId"]).unwrap_or(0));
        }
        "trojan" | "shadowsocks" => {
            outbound["password"] = user["password"].clone();
            if protocol == "shadowsocks" {
                outbound["method"] = user["method"].clone();
            }
        }
        _ => unreachable!(),
    }
    translated_profile(
        outbound,
        remarks.or_else(|| nonempty(&entry["tag"])),
        &query,
        security,
    )
}

fn from_clash(entry: &Value) -> Result<Profile, String> {
    if [
        "dialer-proxy",
        "plugin",
        "smux",
        "ech-opts",
        "certificate",
        "ca",
        "ca-str",
        "fingerprint",
    ]
    .iter()
    .any(|key| entry.get(*key).is_some())
    {
        return Err("сервер использует дополнительные настройки Clash".into());
    }
    let protocol = match nonempty(&entry["type"]) {
        Some("ss") => "shadowsocks",
        Some(kind) if PROTOCOLS.contains(&kind) => kind,
        _ => return Err("протокол Clash не поддерживается при импорте".into()),
    };
    let network = nonempty(&entry["network"]).unwrap_or("tcp");
    let mut query = HashMap::from([("type".into(), network.into())]);
    match network {
        "tcp" => {
            if entry.get("tcp-opts").is_some() {
                return Err("tcp-opts из Clash не поддерживается".into());
            }
        }
        "ws" => {
            query_field(&mut query, "path", &entry["ws-opts"]["path"]);
            query_field(&mut query, "host", &entry["ws-opts"]["headers"]["Host"]);
        }
        "grpc" => query_field(
            &mut query,
            "serviceName",
            &entry["grpc-opts"]["grpc-service-name"],
        ),
        "http" | "h2" => {
            let settings_key = if network == "http" {
                "http-opts"
            } else {
                "h2-opts"
            };
            query_field(&mut query, "path", &entry[settings_key]["path"]);
            query_field(&mut query, "host", &entry[settings_key]["host"]);
            query_field(&mut query, "host", &entry[settings_key]["headers"]["Host"]);
        }
        "httpupgrade" => {
            query_field(&mut query, "path", &entry["http-upgrade-opts"]["path"]);
            query_field(&mut query, "host", &entry["http-upgrade-opts"]["host"]);
        }
        _ => return Err(transport_error(network)),
    }

    tls_options(&mut query, entry, "sni", "skip-cert-verify");
    query_field(&mut query, "sni", &entry["servername"]);
    query_field(&mut query, "fp", &entry["client-fingerprint"]);
    let security = if let Some(reality) = entry.get("reality-opts") {
        let key = nonempty(&reality["public-key"]).ok_or("отсутствует публичный ключ Reality")?;
        query.insert("pbk".into(), key.into());
        query_field(&mut query, "sid", &reality["short-id"]);
        "reality"
    } else if entry["tls"] == true || matches!(protocol, "trojan" | "hysteria2" | "tuic" | "anytls")
    {
        "tls"
    } else {
        "none"
    };

    let mut outbound = json!({
        "type": protocol, "server": entry["server"], "server_port": entry["port"],
    });
    match protocol {
        "vless" | "vmess" | "tuic" => outbound["uuid"] = entry["uuid"].clone(),
        _ => {}
    }
    match protocol {
        "trojan" | "shadowsocks" | "hysteria2" | "tuic" | "anytls" => {
            outbound["password"] = entry["password"].clone();
        }
        _ => {}
    }
    match protocol {
        "vless" => {
            if nonempty(&entry["encryption"]).is_some_and(|v| v != "none") {
                return Err("шифрование VLESS из Clash не поддерживается".into());
            }
            if let Some(flow) = nonempty(&entry["flow"]) {
                outbound["flow"] = json!(flow);
            }
            if let Some(encoding) = nonempty(&entry["packet-encoding"]) {
                outbound["packet_encoding"] = json!(encoding);
            }
        }
        "vmess" => {
            outbound["security"] = json!(nonempty(&entry["cipher"]).unwrap_or("auto"));
            outbound["alter_id"] = json!(port_or_zero(&entry["alterId"]).unwrap_or(0));
        }
        "shadowsocks" => outbound["method"] = entry["cipher"].clone(),
        "hysteria2" => {
            if let Some(kind) = nonempty(&entry["obfs"]) {
                outbound["obfs"] = json!({"type": kind, "password": entry["obfs-password"]});
            }
            if entry.get("ports").is_some() {
                return Err("переключение портов Clash не поддерживается".into());
            }
            for (source, target) in [("up", "up_mbps"), ("down", "down_mbps")] {
                if let Some(rate) = entry.get(source) {
                    let rate = rate
                        .as_u64()
                        .or_else(|| {
                            let text = rate.as_str()?.trim();
                            text.strip_suffix("Mbps")
                                .unwrap_or(text)
                                .trim()
                                .parse()
                                .ok()
                        })
                        .ok_or("не удалось прочитать скорость Hysteria2")?;
                    outbound[target] = json!(rate);
                }
            }
        }
        "tuic" => {
            for (from, to) in [
                ("congestion-controller", "congestion_control"),
                ("udp-relay-mode", "udp_relay_mode"),
            ] {
                if let Some(value) = nonempty(&entry[from]) {
                    outbound[to] = json!(value);
                }
            }
        }
        _ => {}
    }
    translated_profile(outbound, nonempty(&entry["name"]), &query, security)
}

fn from_sing_box(entry: &Value) -> Result<Profile, String> {
    let mut outbound = entry.clone();
    let fields = outbound
        .as_object_mut()
        .ok_or("ожидался объект сервера sing-box")?;
    fields.remove("tag");
    if fields.keys().any(|key| {
        !matches!(
            key.as_str(),
            "type"
                | "server"
                | "server_port"
                | "uuid"
                | "password"
                | "method"
                | "flow"
                | "security"
                | "alter_id"
                | "global_padding"
                | "authenticated_length"
                | "network"
                | "packet_encoding"
                | "tls"
                | "transport"
                | "multiplex"
                | "obfs"
                | "up_mbps"
                | "down_mbps"
                | "congestion_control"
                | "udp_relay_mode"
                | "zero_rtt_handshake"
                | "heartbeat"
                | "idle_session_check_interval"
                | "idle_session_timeout"
                | "min_idle_session"
        )
    }) || has_file_reference(&outbound)
    {
        return Err(
            "сервер sing-box использует внешние файлы, цепочку или дополнительные параметры".into(),
        );
    }
    profile(outbound, nonempty(&entry["tag"]))
}

fn has_file_reference(value: &Value) -> bool {
    match value {
        Value::Object(fields) => fields
            .iter()
            .any(|(key, value)| key.ends_with("_path") || has_file_reference(value)),
        Value::Array(values) => values.iter().any(has_file_reference),
        _ => false,
    }
}

fn translated_profile(
    mut outbound: Value,
    name: Option<&str>,
    query: &HashMap<String, String>,
    security: &str,
) -> Result<Profile, String> {
    let server = nonempty(&outbound["server"]).ok_or("отсутствует адрес сервера")?;
    if let Some(transport) = build_transport(query, server)? {
        outbound["transport"] = transport;
    }
    if security != "none" {
        let mut tls = build_tls(
            query,
            nonempty(&outbound["server"]).unwrap_or_default(),
            security == "reality",
        );
        if matches!(outbound["type"].as_str(), Some("tuic" | "hysteria2")) {
            if let Some(options) = tls.as_object_mut() {
                options.remove("utls");
            }
        }
        outbound["tls"] = tls;
    }
    ensure_grpc_alpn(&mut outbound, query);
    profile(outbound, name)
}

fn profile(mut outbound: Value, name: Option<&str>) -> Result<Profile, String> {
    let protocol = nonempty(&outbound["type"])
        .filter(|protocol| PROTOCOLS.contains(protocol))
        .ok_or("протокол сервера не поддерживается")?
        .to_owned();
    let host = nonempty(&outbound["server"]).ok_or("отсутствует адрес сервера")?;
    let server = url::Host::parse(host)
        .or_else(|_| host.parse::<std::net::Ipv6Addr>().map(url::Host::Ipv6))
        .map_err(|_| "некорректный адрес сервера")?;
    let server = match server {
        url::Host::Ipv6(ip) => ip.to_string(),
        other => other.to_string(),
    };
    let port = port_or_zero(&outbound["server_port"])
        .filter(|port| *port > 0)
        .ok_or("некорректный порт")?;
    if matches!(protocol.as_str(), "vless" | "vmess" | "tuic")
        && nonempty(&outbound["uuid"])
            .and_then(|uuid| uuid::Uuid::parse_str(uuid).ok())
            .is_none()
    {
        return Err("отсутствует или некорректен UUID сервера".into());
    }
    if matches!(
        protocol.as_str(),
        "trojan" | "shadowsocks" | "hysteria2" | "tuic" | "anytls"
    ) && nonempty(&outbound["password"]).is_none()
    {
        return Err("отсутствует пароль сервера".into());
    }
    if protocol == "shadowsocks" && nonempty(&outbound["method"]).is_none() {
        return Err("отсутствует метод Shadowsocks".into());
    }
    if let Some(network) = nonempty(&outbound["transport"]["type"]) {
        if !matches!(network, "ws" | "grpc" | "http" | "httpupgrade" | "quic") {
            return Err(transport_error(network));
        }
    }
    outbound["server"] = json!(server);
    outbound["server_port"] = json!(port);
    let name = name
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(&server)
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    Ok(Profile::new(name, &protocol, server, port, outbound))
}

fn tls_options(query: &mut HashMap<String, String>, tls: &Value, sni: &str, insecure: &str) {
    query_field(query, "sni", &tls[sni]);
    query_field(query, "fp", &tls["fingerprint"]);
    if let Some(alpn) = tls["alpn"].as_array() {
        let alpn: Vec<_> = alpn.iter().filter_map(nonempty).collect();
        if !alpn.is_empty() {
            query.insert("alpn".into(), alpn.join(","));
        }
    }
    if tls[insecure] == true {
        query.insert("allowInsecure".into(), "1".into());
    }
}

fn query_field(query: &mut HashMap<String, String>, key: &str, value: &Value) {
    if let Some(value) = nonempty(value).or_else(|| value.as_array()?.first().and_then(nonempty)) {
        query.insert(key.into(), value.into());
    }
}

fn transport_error(network: &str) -> String {
    match network {
        "xhttp" | "splithttp" => "транспорт XHTTP требует ядра Xray".into(),
        _ => "транспорт сервера не поддерживается при импорте".into(),
    }
}

fn nonempty(value: &Value) -> Option<&str> {
    value.as_str().filter(|value| !value.trim().is_empty())
}

fn port_or_zero(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .or_else(|| value.as_str()?.parse().ok())
}

fn single(value: &Value) -> Result<&Value, String> {
    match value.as_array().map(Vec::as_slice) {
        Some([entry]) => Ok(entry),
        _ => Err("ожидался один сервер и одна учётная запись в записи Xray".into()),
    }
}
