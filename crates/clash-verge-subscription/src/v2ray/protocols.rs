use super::parse::{
    decode_and_trim, decode_base64_or_original, decode_base64_utf8, first_non_empty, insert_bool, insert_mapping,
    insert_seq, insert_str, insert_u64, non_empty_trimmed, normalize_cipher, normalize_host, parse_bool,
    parse_bool_or_presence, parse_host_port, parse_port, parse_port_or_default, parse_query_normalized, parse_url_like,
    percent_decode, split_csv,
};
use serde_json::Value as JsonValue;
use serde_yaml_ng::{Mapping, Value};
use std::collections::HashMap;

pub(super) fn parse_vless(after_scheme: &str) -> Option<Mapping> {
    let (parts, is_shadowrocket) = match parse_url_like(after_scheme).filter(|p| p.auth.is_some() && p.port.is_some()) {
        Some(parts) => (parts, false),
        None => {
            let (base64_part, query_and_frag) = after_scheme.split_once('?')?;
            let decoded = decode_base64_utf8(base64_part)?;
            let combined = format!("{decoded}?{query_and_frag}");
            return parse_vless_inner(&combined, true);
        }
    };
    build_vless(&parts, is_shadowrocket)
}

fn parse_vless_inner(after_scheme: &str, is_shadowrocket: bool) -> Option<Mapping> {
    let parts = parse_url_like(after_scheme)?;
    build_vless(&parts, is_shadowrocket)
}

fn build_vless(parts: &super::parse::UrlLikeParts<'_>, is_shadowrocket: bool) -> Option<Mapping> {
    let port = parse_port(parts.port?)?;
    let raw_uuid = parts.auth?;
    let stripped_uuid = if is_shadowrocket {
        raw_uuid.rsplit_once(':').map_or(raw_uuid, |(_, uuid)| uuid)
    } else {
        raw_uuid
    };
    let uuid = percent_decode(stripped_uuid);
    if uuid.trim().is_empty() {
        return None;
    }

    let params = parse_query_normalized(parts.query);
    let name = decode_and_trim(parts.fragment)
        .or_else(|| first_non_empty(&params, &["remarks", "remark"]).map(str::to_owned))
        .unwrap_or_else(|| format!("VLESS {}:{port}", parts.host));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "vless");
    insert_str(&mut proxy, "server", parts.host);
    insert_u64(&mut proxy, "port", u64::from(port));
    insert_str(&mut proxy, "uuid", uuid);
    insert_bool(&mut proxy, "udp", true);

    if let Some(encryption) = first_non_empty(&params, &["encryption"])
        && !encryption.eq_ignore_ascii_case("none")
    {
        insert_str(&mut proxy, "encryption", encryption);
    }

    let security = first_non_empty(&params, &["security"]);
    let tls = security.is_some_and(|s| !s.eq_ignore_ascii_case("none"))
        || (is_shadowrocket && params.get("tls").and_then(|v| parse_bool(v)) == Some(true));
    if tls {
        insert_bool(&mut proxy, "tls", true);
    }

    if let Some(sni) = first_non_empty(&params, &["sni", "peer"]) {
        insert_str(&mut proxy, "servername", sni);
    }
    if let Some(flow) = first_non_empty(&params, &["flow"]).and_then(parse_vless_flow) {
        insert_str(&mut proxy, "flow", flow);
    }
    if let Some(fp) = first_non_empty(&params, &["fp", "client-fingerprint"]) {
        insert_str(&mut proxy, "client-fingerprint", fp);
    }
    if let Some(alpn) = first_non_empty(&params, &["alpn"]) {
        insert_seq(&mut proxy, "alpn", split_csv(alpn));
    }
    if let Some(value) = params.get("allowinsecure").or_else(|| params.get("insecure")) {
        insert_bool(&mut proxy, "skip-cert-verify", parse_bool_or_presence(value));
    }

    if security.is_some_and(|s| s.eq_ignore_ascii_case("reality")) {
        let mut reality = Mapping::new();
        if let Some(pbk) = first_non_empty(&params, &["pbk"]) {
            insert_str(&mut reality, "public-key", pbk);
        }
        if let Some(sid) = first_non_empty(&params, &["sid"]) {
            insert_str(&mut reality, "short-id", sid);
        }
        insert_mapping(&mut proxy, "reality-opts", reality);
    }

    apply_vless_transport(&mut proxy, &params, is_shadowrocket, tls);
    Some(proxy)
}

fn parse_vless_flow(flow: &str) -> Option<&str> {
    if flow.eq_ignore_ascii_case("none") {
        return None;
    }
    let mut chars = flow.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphanumeric() {
        return None;
    }
    if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '-') {
        return None;
    }
    Some(flow)
}

fn apply_vless_transport(proxy: &mut Mapping, params: &HashMap<String, String>, is_shadowrocket: bool, tls: bool) {
    let mut httpupgrade = false;
    let network = if first_non_empty(params, &["headertype"]) == Some("http") {
        "http"
    } else {
        match first_non_empty(params, &["type"]) {
            Some("ws" | "websocket") => "ws",
            Some("sw") if is_shadowrocket => "ws",
            Some("httpupgrade") => {
                httpupgrade = true;
                "ws"
            }
            Some("grpc") => "grpc",
            Some("h2") => "h2",
            Some("http") => "http",
            Some("xhttp") => "xhttp",
            _ => "tcp",
        }
    };
    insert_str(proxy, "network", network);

    let host = first_non_empty(params, &["host", "obfsparam"]);
    let path = first_non_empty(params, &["path", "servicename"]);
    match network {
        "grpc" => {
            if let Some(service_name) = path {
                let mut opts = Mapping::new();
                insert_str(&mut opts, "grpc-service-name", service_name);
                insert_mapping(proxy, "grpc-opts", opts);
            }
        }
        "h2" => {
            let mut opts = Mapping::new();
            if let Some(h) = host {
                insert_seq(&mut opts, "host", vec![Value::String(h.to_owned())]);
            }
            if let Some(p) = path {
                insert_str(&mut opts, "path", p);
            }
            insert_mapping(proxy, "h2-opts", opts);
        }
        "http" => {
            let mut opts = Mapping::new();
            if let Some(p) = path {
                insert_seq(&mut opts, "path", vec![Value::String(p.to_owned())]);
            }
            if let Some(h) = host {
                let mut headers = Mapping::new();
                insert_seq(&mut headers, "Host", vec![Value::String(h.to_owned())]);
                insert_mapping(&mut opts, "headers", headers);
            }
            insert_mapping(proxy, "http-opts", opts);
        }
        "ws" => {
            let mut opts = Mapping::new();
            if let Some(p) = path {
                insert_str(&mut opts, "path", p);
            }
            if let Some(h) = host {
                let mut headers = Mapping::new();
                insert_str(&mut headers, "Host", h);
                insert_mapping(&mut opts, "headers", headers);
            }
            if httpupgrade {
                insert_bool(&mut opts, "v2ray-http-upgrade", true);
                insert_bool(&mut opts, "v2ray-http-upgrade-fast-open", true);
            }
            insert_mapping(proxy, "ws-opts", opts);
        }
        "xhttp" => {
            let mut opts = Mapping::new();
            if let Some(h) = host {
                insert_str(&mut opts, "host", h);
            }
            if let Some(p) = path {
                insert_str(&mut opts, "path", p);
            }
            if let Some(mode) = first_non_empty(params, &["mode"]) {
                insert_str(&mut opts, "mode", mode);
            }
            insert_mapping(proxy, "xhttp-opts", opts);
        }
        _ => {}
    }

    if tls
        && !proxy.contains_key("servername")
        && let Some(h) = host
    {
        insert_str(proxy, "servername", h);
    }
}

pub(super) fn parse_vmess(after_scheme: &str) -> Option<Mapping> {
    let decoded = decode_base64_utf8(after_scheme)?;
    let json: JsonValue = serde_json::from_str(&decoded).ok()?;
    let obj = json.as_object()?;

    let server = json_str(obj, "add").map(normalize_host).and_then(non_empty_trimmed)?;
    let port = json_u16(obj, "port").filter(|&p| p > 0)?;
    let uuid = json_str(obj, "id").and_then(non_empty_trimmed)?;

    let name = json_str(obj, "ps")
        .or_else(|| json_str(obj, "remarks"))
        .and_then(non_empty_trimmed)
        .map_or_else(|| format!("VMess {server}:{port}"), str::to_owned);

    let cipher = normalize_cipher(json_str(obj, "scy").or(Some("auto")));
    let alter_id = json_u64(obj, "aid").or_else(|| json_u64(obj, "alterId")).unwrap_or(0);
    let tls = matches!(
        obj.get("tls"),
        Some(JsonValue::Bool(true)) | Some(JsonValue::Number(_)) if obj.get("tls").and_then(JsonValue::as_u64) != Some(0)
    ) || json_str(obj, "tls")
        .is_some_and(|v| v.eq_ignore_ascii_case("tls") || v.eq_ignore_ascii_case("true") || v == "1");

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "vmess");
    insert_str(&mut proxy, "server", server);
    insert_u64(&mut proxy, "port", u64::from(port));
    insert_str(&mut proxy, "uuid", uuid);
    insert_u64(&mut proxy, "alterId", alter_id);
    insert_str(&mut proxy, "cipher", cipher);
    insert_bool(&mut proxy, "udp", true);

    if tls {
        insert_bool(&mut proxy, "tls", true);
        if let Some(sni) = json_str(obj, "sni").and_then(non_empty_trimmed) {
            insert_str(&mut proxy, "servername", sni);
        }
    }
    if let Some(fp) = json_str(obj, "fp").and_then(non_empty_trimmed) {
        insert_str(&mut proxy, "client-fingerprint", fp);
    }
    if let Some(alpn) = json_str(obj, "alpn").and_then(non_empty_trimmed) {
        insert_seq(&mut proxy, "alpn", split_csv(alpn));
    }
    if let Some(skip) = json_bool(obj, "skip-cert-verify") {
        insert_bool(&mut proxy, "skip-cert-verify", skip);
    } else if let Some(verify) = json_bool(obj, "verify_cert") {
        insert_bool(&mut proxy, "skip-cert-verify", !verify);
    }

    apply_vmess_transport(&mut proxy, obj, tls);
    Some(proxy)
}

fn apply_vmess_transport(proxy: &mut Mapping, obj: &serde_json::Map<String, JsonValue>, tls: bool) {
    let net = json_str(obj, "net").unwrap_or("");
    let header_type = json_str(obj, "type").unwrap_or("");
    let host = json_str(obj, "host").and_then(non_empty_trimmed);
    let path = json_str(obj, "path").and_then(non_empty_trimmed);

    let (network, httpupgrade) = match net {
        "ws" | "websocket" => (Some("ws"), false),
        "httpupgrade" => (Some("ws"), true),
        "grpc" => (Some("grpc"), false),
        "h2" => (Some("h2"), false),
        "http" => (Some("http"), false),
        _ if header_type == "http" => (Some("http"), false),
        _ => (None, false),
    };

    let Some(network) = network else {
        return;
    };
    insert_str(proxy, "network", network);

    match network {
        "ws" => {
            let mut opts = Mapping::new();
            if let Some(p) = path {
                insert_str(&mut opts, "path", p);
            }
            if let Some(h) = host {
                let mut headers = Mapping::new();
                insert_str(&mut headers, "Host", h);
                insert_mapping(&mut opts, "headers", headers);
            }
            if httpupgrade {
                insert_bool(&mut opts, "v2ray-http-upgrade", true);
                insert_bool(&mut opts, "v2ray-http-upgrade-fast-open", true);
            }
            insert_mapping(proxy, "ws-opts", opts);
        }
        "grpc" => {
            if let Some(service_name) = path {
                let mut opts = Mapping::new();
                insert_str(&mut opts, "grpc-service-name", service_name);
                insert_mapping(proxy, "grpc-opts", opts);
            }
        }
        "h2" => {
            let mut opts = Mapping::new();
            if let Some(h) = host {
                insert_seq(&mut opts, "host", vec![Value::String(h.to_owned())]);
            }
            if let Some(p) = path {
                insert_str(&mut opts, "path", p);
            }
            insert_mapping(proxy, "h2-opts", opts);
        }
        "http" => {
            let mut opts = Mapping::new();
            insert_seq(&mut opts, "path", vec![Value::String(path.unwrap_or("/").to_owned())]);
            if let Some(h) = host {
                let mut headers = Mapping::new();
                insert_seq(&mut headers, "Host", vec![Value::String(h.to_owned())]);
                insert_mapping(&mut opts, "headers", headers);
            }
            insert_mapping(proxy, "http-opts", opts);
        }
        _ => {}
    }

    if tls
        && !proxy.contains_key("servername")
        && let Some(h) = host
    {
        insert_str(proxy, "servername", h);
    }
}

pub(super) fn parse_trojan(after_scheme: &str) -> Option<Mapping> {
    let parts = parse_url_like(after_scheme)?;
    let password = percent_decode(parts.auth?);
    let port = parse_port_or_default(parts.port, 443)?;
    let params = parse_query_normalized(parts.query);
    let name = decode_and_trim(parts.fragment).unwrap_or_else(|| format!("Trojan {}:{port}", parts.host));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "trojan");
    insert_str(&mut proxy, "server", parts.host);
    insert_u64(&mut proxy, "port", u64::from(port));
    insert_str(&mut proxy, "password", password);
    insert_bool(&mut proxy, "udp", true);

    if let Some(sni) = first_non_empty(&params, &["sni", "peer"]) {
        insert_str(&mut proxy, "sni", sni);
    }
    if let Some(alpn) = first_non_empty(&params, &["alpn"]) {
        insert_seq(&mut proxy, "alpn", split_csv(alpn));
    }
    if let Some(value) = params
        .get("skip-cert-verify")
        .or_else(|| params.get("allowinsecure"))
        .or_else(|| params.get("insecure"))
    {
        insert_bool(&mut proxy, "skip-cert-verify", parse_bool_or_presence(value));
    }
    if let Some(fp) = first_non_empty(&params, &["client-fingerprint", "fp"]) {
        insert_str(&mut proxy, "client-fingerprint", fp);
    }
    if let Some(fingerprint) = first_non_empty(&params, &["fingerprint"]) {
        insert_str(&mut proxy, "fingerprint", fingerprint);
    }

    let network = first_non_empty(&params, &["type"]);
    if let Some(net) = network
        && matches!(net, "ws" | "grpc" | "h2" | "tcp")
    {
        insert_str(&mut proxy, "network", net);
        let host = first_non_empty(&params, &["host"]);
        let path = first_non_empty(&params, &["path", "servicename"]);
        match net {
            "ws" => {
                let mut opts = Mapping::new();
                if let Some(h) = host {
                    let mut headers = Mapping::new();
                    insert_str(&mut headers, "Host", h);
                    insert_mapping(&mut opts, "headers", headers);
                }
                if let Some(p) = path {
                    insert_str(&mut opts, "path", p);
                }
                insert_mapping(&mut proxy, "ws-opts", opts);
            }
            "grpc" => {
                if let Some(service_name) = path {
                    let mut opts = Mapping::new();
                    insert_str(&mut opts, "grpc-service-name", service_name);
                    insert_mapping(&mut proxy, "grpc-opts", opts);
                }
            }
            _ => {}
        }
    }

    Some(proxy)
}

pub(super) fn parse_ss(after_scheme: &str) -> Option<Mapping> {
    let (without_hash, hash_raw) = match after_scheme.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (after_scheme, None),
    };
    let (main_raw, query_raw) = match without_hash.split_once('?') {
        Some((before, query)) => (before, Some(query)),
        None => (without_hash, None),
    };
    let params = parse_query_normalized(query_raw);

    let main = if main_raw.contains('@') {
        main_raw.to_owned()
    } else {
        decode_base64_or_original(main_raw)
    };
    let (user_info_raw, server_part) = main.rsplit_once('@')?;
    let authority = server_part.split_once('/').map_or(server_part, |(a, _)| a);
    let (server, port_raw) = parse_host_port(authority)?;
    let port = parse_port(port_raw?)?;

    let user_info = decode_base64_or_original(&percent_decode(user_info_raw));
    let (cipher_raw, password) = user_info.split_once(':')?;
    let name = decode_and_trim(hash_raw).unwrap_or_else(|| format!("SS {server}:{port}"));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "ss");
    insert_str(&mut proxy, "server", server);
    insert_u64(&mut proxy, "port", u64::from(port));
    insert_str(&mut proxy, "cipher", normalize_cipher(Some(cipher_raw)));
    insert_str(&mut proxy, "password", password);
    insert_bool(&mut proxy, "udp", true);

    if let Some(plugin) = first_non_empty(&params, &["plugin"]) {
        apply_ss_plugin(&mut proxy, plugin)?;
    }
    if params.get("uot").is_some_and(|v| parse_bool_or_presence(v)) {
        insert_bool(&mut proxy, "udp-over-tcp", true);
    }
    if params.get("tfo").is_some_and(|v| parse_bool_or_presence(v)) {
        insert_bool(&mut proxy, "tfo", true);
    }

    Some(proxy)
}

fn apply_ss_plugin(proxy: &mut Mapping, plugin_raw: &str) -> Option<()> {
    let mut parts = plugin_raw.split(';');
    let name = parts.next()?.trim();
    let mut opts = HashMap::new();
    for item in parts {
        if item.is_empty() {
            continue;
        }
        let (k, v) = match item.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => (item.trim(), ""),
        };
        if !k.is_empty() {
            opts.insert(k, v);
        }
    }

    match name {
        "obfs-local" | "simple-obfs" => {
            insert_str(proxy, "plugin", "obfs");
            let mut plugin_opts = Mapping::new();
            if let Some(mode) = opts.get("obfs").copied().and_then(non_empty_trimmed) {
                insert_str(&mut plugin_opts, "mode", mode);
            }
            if let Some(host) = opts.get("obfs-host").copied().and_then(non_empty_trimmed) {
                insert_str(&mut plugin_opts, "host", host);
            }
            insert_mapping(proxy, "plugin-opts", plugin_opts);
            Some(())
        }
        "v2ray-plugin" => {
            insert_str(proxy, "plugin", "v2ray-plugin");
            let mut plugin_opts = Mapping::new();
            insert_str(&mut plugin_opts, "mode", "websocket");
            if let Some(host) = opts
                .get("obfs-host")
                .or_else(|| opts.get("host"))
                .copied()
                .and_then(non_empty_trimmed)
            {
                insert_str(&mut plugin_opts, "host", host);
            }
            if let Some(path) = opts.get("path").copied().and_then(non_empty_trimmed) {
                insert_str(&mut plugin_opts, "path", path);
            }
            if opts.contains_key("tls") {
                insert_bool(&mut plugin_opts, "tls", true);
            }
            insert_mapping(proxy, "plugin-opts", plugin_opts);
            Some(())
        }
        _ => None,
    }
}

pub(super) fn parse_ssr(after_scheme: &str) -> Option<Mapping> {
    let line = decode_base64_utf8(after_scheme)?;
    let (main_part, query_part) = match line.split_once("/?") {
        Some((before, query)) => (before, Some(query)),
        None => (line.as_str(), None),
    };
    let split_idx = main_part.find(":origin").or_else(|| main_part.find(":auth_"))?;
    let (server, port_raw) = parse_host_port(&main_part[..split_idx])?;
    let port = parse_port(port_raw?)?;

    let fields: Vec<&str> = main_part[split_idx + 1..].split(':').collect();
    if fields.len() < 4 {
        return None;
    }
    let password = decode_base64_or_original(fields[3]);
    let params = parse_query_normalized(query_part);

    let name = first_non_empty(&params, &["remarks"])
        .map(decode_base64_or_original)
        .and_then(|s| non_empty_trimmed(&s).map(str::to_owned))
        .unwrap_or_else(|| format!("SSR {server}:{port}"));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "ssr");
    insert_str(&mut proxy, "server", server);
    insert_u64(&mut proxy, "port", u64::from(port));
    insert_str(&mut proxy, "protocol", fields[0]);
    insert_str(&mut proxy, "cipher", normalize_cipher(Some(fields[1])));
    insert_str(&mut proxy, "obfs", fields[2]);
    insert_str(&mut proxy, "password", password);
    insert_bool(&mut proxy, "udp", true);

    if let Some(proto) = first_non_empty(&params, &["protoparam"]) {
        let decoded: String = decode_base64_or_original(proto)
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        if !decoded.is_empty() {
            insert_str(&mut proxy, "protocol-param", decoded);
        }
    }
    if let Some(obfs) = first_non_empty(&params, &["obfsparam"]) {
        let decoded: String = decode_base64_or_original(obfs)
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        if !decoded.is_empty() {
            insert_str(&mut proxy, "obfs-param", decoded);
        }
    }

    Some(proxy)
}

pub(super) fn parse_hysteria2(after_scheme: &str) -> Option<Mapping> {
    let parts = parse_url_like(after_scheme)?;
    let password = percent_decode(parts.auth?);
    let port = parse_port_or_default(parts.port, 443)?;
    let params = parse_query_normalized(parts.query);
    let name = decode_and_trim(parts.fragment).unwrap_or_else(|| format!("Hysteria2 {}:{port}", parts.host));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "hysteria2");
    insert_str(&mut proxy, "server", parts.host);
    insert_u64(&mut proxy, "port", u64::from(port));
    insert_str(&mut proxy, "password", password);

    if let Some(sni) = first_non_empty(&params, &["sni", "peer"]) {
        insert_str(&mut proxy, "sni", sni);
    }
    if let Some(obfs) = first_non_empty(&params, &["obfs"])
        && !obfs.eq_ignore_ascii_case("none")
    {
        insert_str(&mut proxy, "obfs", obfs);
    }
    if let Some(obfs_pw) = first_non_empty(&params, &["obfs-password"]) {
        insert_str(&mut proxy, "obfs-password", obfs_pw);
    }
    if let Some(ports) = first_non_empty(&params, &["mport"]) {
        insert_str(&mut proxy, "ports", ports);
    }
    if let Some(alpn) = first_non_empty(&params, &["alpn"]) {
        insert_seq(&mut proxy, "alpn", split_csv(alpn));
    }
    if let Some(value) = params.get("insecure").or_else(|| params.get("skip-cert-verify")) {
        insert_bool(&mut proxy, "skip-cert-verify", parse_bool_or_presence(value));
    }
    if let Some(value) = params.get("fastopen") {
        insert_bool(&mut proxy, "tfo", parse_bool_or_presence(value));
    }
    if let Some(pin) = first_non_empty(&params, &["pinsha256"]) {
        insert_str(&mut proxy, "fingerprint", pin);
    }

    Some(proxy)
}

pub(super) fn parse_hysteria(after_scheme: &str) -> Option<Mapping> {
    let parts = parse_url_like(after_scheme)?;
    let port = parse_port_or_default(parts.port, 443)?;
    let params = parse_query_normalized(parts.query);
    let name = decode_and_trim(parts.fragment).unwrap_or_else(|| format!("Hysteria {}:{port}", parts.host));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "hysteria");
    insert_str(&mut proxy, "server", parts.host);
    insert_u64(&mut proxy, "port", u64::from(port));
    insert_str(
        &mut proxy,
        "protocol",
        first_non_empty(&params, &["protocol"]).unwrap_or("udp"),
    );

    if let Some(auth) = first_non_empty(&params, &["auth"]) {
        insert_str(&mut proxy, "auth-str", auth);
    }
    if let Some(up) = first_non_empty(&params, &["upmbps"]) {
        insert_str(&mut proxy, "up", up);
    }
    if let Some(down) = first_non_empty(&params, &["downmbps"]) {
        insert_str(&mut proxy, "down", down);
    }
    if let Some(obfs) = first_non_empty(&params, &["obfsparam", "obfs"]) {
        insert_str(&mut proxy, "obfs", obfs);
    }
    if let Some(sni) = first_non_empty(&params, &["sni", "peer"]) {
        insert_str(&mut proxy, "sni", sni);
    }
    if let Some(alpn) = first_non_empty(&params, &["alpn"]) {
        insert_seq(&mut proxy, "alpn", split_csv(alpn));
    }
    if let Some(value) = params.get("insecure") {
        insert_bool(&mut proxy, "skip-cert-verify", parse_bool_or_presence(value));
    }
    if let Some(ports) = first_non_empty(&params, &["mport"]) {
        insert_str(&mut proxy, "ports", ports);
    }
    if let Some(value) = params.get("fast-open") {
        insert_bool(&mut proxy, "fast-open", parse_bool_or_presence(value));
    }

    Some(proxy)
}

pub(super) fn parse_tuic(after_scheme: &str) -> Option<Mapping> {
    let parts = parse_url_like(after_scheme)?;
    let (uuid, password_raw) = parts.auth?.split_once(':')?;
    let port = parse_port_or_default(parts.port, 443)?;
    let params = parse_query_normalized(parts.query);
    let name = decode_and_trim(parts.fragment).unwrap_or_else(|| format!("TUIC {}:{port}", parts.host));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "tuic");
    insert_str(&mut proxy, "server", parts.host);
    insert_u64(&mut proxy, "port", u64::from(port));
    insert_str(&mut proxy, "uuid", percent_decode(uuid));
    insert_str(&mut proxy, "password", percent_decode(password_raw));

    if let Some(sni) = first_non_empty(&params, &["sni"]) {
        insert_str(&mut proxy, "sni", sni);
    }
    if let Some(alpn) = first_non_empty(&params, &["alpn"]) {
        insert_seq(&mut proxy, "alpn", split_csv(alpn));
    }
    if let Some(cc) = first_non_empty(&params, &["congestion-controller"]) {
        insert_str(&mut proxy, "congestion-controller", cc);
    }
    if let Some(mode) = first_non_empty(&params, &["udp-relay-mode"]) {
        insert_str(&mut proxy, "udp-relay-mode", mode);
    }
    if let Some(value) = params.get("disable-sni") {
        insert_bool(&mut proxy, "disable-sni", parse_bool_or_presence(value));
    }
    if let Some(value) = params.get("reduce-rtt") {
        insert_bool(&mut proxy, "reduce-rtt", parse_bool_or_presence(value));
    }
    if let Some(value) = params.get("fast-open") {
        insert_bool(&mut proxy, "fast-open", parse_bool_or_presence(value));
    }
    if let Some(value) = params
        .get("skip-cert-verify")
        .or_else(|| params.get("allow-insecure"))
        .or_else(|| params.get("insecure"))
    {
        insert_bool(&mut proxy, "skip-cert-verify", parse_bool_or_presence(value));
    }

    Some(proxy)
}

pub(super) fn parse_anytls(after_scheme: &str) -> Option<Mapping> {
    let parts = parse_url_like(after_scheme)?;
    let port = parse_port_or_default(parts.port, 443)?;
    let params = parse_query_normalized(parts.query);
    let name = decode_and_trim(parts.fragment).unwrap_or_else(|| format!("AnyTLS {}:{port}", parts.host));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "anytls");
    insert_str(&mut proxy, "server", parts.host);
    insert_u64(&mut proxy, "port", u64::from(port));

    if let Some(auth_raw) = parts.auth {
        let auth = percent_decode(auth_raw);
        let password = auth.split_once(':').map_or(auth.as_str(), |(_, pw)| pw);
        insert_str(&mut proxy, "password", password);
    }
    if let Some(sni) = first_non_empty(&params, &["sni"]) {
        insert_str(&mut proxy, "sni", sni);
    }
    if let Some(alpn) = first_non_empty(&params, &["alpn"]) {
        insert_seq(&mut proxy, "alpn", split_csv(alpn));
    }
    if let Some(fp) = first_non_empty(&params, &["fingerprint", "hpkp"]) {
        insert_str(&mut proxy, "fingerprint", fp);
    }
    if let Some(cfp) = first_non_empty(&params, &["client-fingerprint", "fp"]) {
        insert_str(&mut proxy, "client-fingerprint", cfp);
    }
    if let Some(value) = params.get("skip-cert-verify").or_else(|| params.get("insecure")) {
        insert_bool(&mut proxy, "skip-cert-verify", parse_bool_or_presence(value));
    }
    let udp = params.get("udp").is_none_or(|v| parse_bool_or_presence(v));
    insert_bool(&mut proxy, "udp", udp);

    for key in [
        "idle-session-check-interval",
        "idle-session-timeout",
        "min-idle-session",
    ] {
        if let Some(num) = params.get(key).and_then(|v| v.trim().parse::<u64>().ok()) {
            insert_u64(&mut proxy, key, num);
        }
    }

    Some(proxy)
}

pub(super) fn parse_socks(after_scheme: &str) -> Option<Mapping> {
    let parts = parse_url_like(after_scheme)?;
    let port = parse_port_or_default(parts.port, 1080)?;
    let params = parse_query_normalized(parts.query);
    let name = decode_and_trim(parts.fragment).unwrap_or_else(|| format!("SOCKS5 {}:{port}", parts.host));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "socks5");
    insert_str(&mut proxy, "server", parts.host);
    insert_u64(&mut proxy, "port", u64::from(port));

    if let Some(auth_raw) = parts.auth {
        let auth = percent_decode(auth_raw);
        match auth.split_once(':') {
            Some((user, pass)) => {
                insert_str(&mut proxy, "username", user);
                insert_str(&mut proxy, "password", pass);
            }
            None => insert_str(&mut proxy, "username", auth),
        }
    }
    if let Some(value) = params.get("tls") {
        insert_bool(&mut proxy, "tls", parse_bool_or_presence(value));
    }
    if let Some(value) = params.get("skip-cert-verify") {
        insert_bool(&mut proxy, "skip-cert-verify", parse_bool_or_presence(value));
    }
    if let Some(value) = params.get("udp") {
        insert_bool(&mut proxy, "udp", parse_bool_or_presence(value));
    }

    Some(proxy)
}

fn json_str<'a>(obj: &'a serde_json::Map<String, JsonValue>, key: &str) -> Option<&'a str> {
    obj.get(key)?.as_str()
}

fn json_u64(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Option<u64> {
    match obj.get(key)? {
        JsonValue::Number(num) => num.as_u64(),
        JsonValue::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn json_u16(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Option<u16> {
    u16::try_from(json_u64(obj, key)?).ok()
}

fn json_bool(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Option<bool> {
    match obj.get(key)? {
        JsonValue::Bool(flag) => Some(*flag),
        JsonValue::Number(num) => num.as_u64().map(|n| n != 0),
        JsonValue::String(text) => parse_bool(text),
        _ => None,
    }
}
