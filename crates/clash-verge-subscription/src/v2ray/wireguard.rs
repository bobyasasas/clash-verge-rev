use super::parse::{
    decode_and_trim, decode_base64_bytes, first_non_empty, insert_bool, insert_seq, insert_str, insert_u64,
    non_empty_trimmed, parse_bool_or_presence, parse_port_or_default, parse_query_normalized, parse_url_like,
    percent_decode, split_csv,
};
use serde_yaml_ng::{Mapping, Value};
use std::collections::HashMap;
use std::net::IpAddr;

pub(super) fn parse_wireguard(after_scheme: &str) -> Option<Mapping> {
    let parts = parse_url_like(after_scheme)?;
    let port = parse_port_or_default(parts.port, 443)?;
    let params = parse_query_normalized(parts.query);

    let private_key = parts
        .auth
        .map(percent_decode)
        .and_then(|decoded| non_empty_trimmed(&decoded).map(str::to_owned))
        .or_else(|| first_non_empty(&params, &["private-key", "privatekey", "secretkey"]).map(str::to_owned))?;

    let public_key = first_non_empty(
        &params,
        &["publickey", "public-key", "peer-public-key", "peerpublickey"],
    )?
    .to_owned();

    let name = decode_and_trim(parts.fragment)
        .or_else(|| first_non_empty(&params, &["remarks", "remark"]).map(str::to_owned))
        .unwrap_or_else(|| format!("WireGuard {}:{port}", parts.host));

    let mut proxy = Mapping::new();
    insert_str(&mut proxy, "name", name);
    insert_str(&mut proxy, "type", "wireguard");
    insert_str(&mut proxy, "server", parts.host);
    insert_u64(&mut proxy, "port", u64::from(port));
    insert_str(&mut proxy, "private-key", private_key);
    insert_str(&mut proxy, "public-key", public_key);

    apply_addresses(&mut proxy, &params);
    apply_optional_fields(&mut proxy, &params);

    let udp = params.get("udp").is_none_or(|value| parse_bool_or_presence(value));
    insert_bool(&mut proxy, "udp", udp);

    Some(proxy)
}

fn apply_addresses(proxy: &mut Mapping, params: &HashMap<String, String>) {
    let mut ipv4 = None;
    let mut ipv6 = None;

    for key in ["address", "ip", "ipv6"] {
        let Some(raw) = params.get(key) else {
            continue;
        };
        for item in raw.split(',') {
            let Some(ip) = parse_address_token(item) else {
                continue;
            };
            match ip {
                IpAddr::V4(addr) => ipv4 = Some(addr.to_string()),
                IpAddr::V6(addr) => ipv6 = Some(addr.to_string()),
            }
        }
    }

    if let Some(ip) = ipv4 {
        insert_str(proxy, "ip", ip);
    }
    if let Some(ip) = ipv6 {
        insert_str(proxy, "ipv6", ip);
    }
}

fn parse_address_token(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_cidr = unbracketed.split_once('/').map_or(unbracketed, |(ip, _)| ip);
    let ip_str = without_cidr
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(without_cidr)
        .trim();
    ip_str.parse::<IpAddr>().ok()
}

fn apply_optional_fields(proxy: &mut Mapping, params: &HashMap<String, String>) {
    if let Some(psk) = first_non_empty(params, &["pre-shared-key", "presharedkey", "psk"]) {
        insert_str(proxy, "pre-shared-key", psk);
    }
    if let Some(reserved) = params.get("reserved").and_then(|raw| parse_reserved(raw)) {
        insert_seq(
            proxy,
            "reserved",
            reserved.into_iter().map(|byte| Value::Number(byte.into())).collect(),
        );
    }
    if let Some(mtu) = params
        .get("mtu")
        .and_then(|raw| raw.trim().parse::<u16>().ok())
        .filter(|&mtu| mtu > 0)
    {
        insert_u64(proxy, "mtu", u64::from(mtu));
    }
    if let Some(allowed_ips) = first_non_empty(params, &["allowed-ips", "allowedips"]) {
        insert_seq(proxy, "allowed-ips", split_csv(allowed_ips));
    }
    if let Some(keepalive) =
        first_non_empty(params, &["persistent-keepalive", "keepalive"]).and_then(|raw| raw.parse::<u32>().ok())
    {
        insert_u64(proxy, "persistent-keepalive", u64::from(keepalive));
    }
    if let Some(workers) = first_non_empty(params, &["workers", "wn"])
        .and_then(|raw| raw.parse::<u16>().ok())
        .filter(|&workers| workers > 0)
    {
        insert_u64(proxy, "workers", u64::from(workers));
    }
    if let Some(value) = params.get("remote-dns-resolve") {
        insert_bool(proxy, "remote-dns-resolve", parse_bool_or_presence(value));
    }
    if let Some(dns) = first_non_empty(params, &["dns"]) {
        insert_seq(proxy, "dns", split_csv(dns));
    }
    if let Some(dialer) = first_non_empty(params, &["dialer-proxy"]) {
        insert_str(proxy, "dialer-proxy", dialer);
    }
}

fn parse_reserved(raw: &str) -> Option<[u8; 3]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut bytes = [0u8; 3];
    let mut count = 0usize;
    let mut all_valid_csv = true;
    for part in trimmed.split(',') {
        if count >= 3 {
            all_valid_csv = false;
            break;
        }
        match part.trim().parse::<u8>() {
            Ok(byte) => {
                bytes[count] = byte;
                count += 1;
            }
            Err(_) => {
                all_valid_csv = false;
                break;
            }
        }
    }
    if all_valid_csv && count == 3 {
        return Some(bytes);
    }

    let decoded = decode_base64_bytes(trimmed)?;
    decoded.try_into().ok()
}
