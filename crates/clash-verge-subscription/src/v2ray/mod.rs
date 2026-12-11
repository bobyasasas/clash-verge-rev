mod parse;
mod protocols;
mod wireguard;

use self::parse::{decode_base64_utf8, insert_seq, insert_str, insert_u64, split_scheme};
use serde_yaml_ng::{Mapping, Value};
use std::collections::HashSet;

const BUILTIN_PROXY_NAMES: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"];
const HEALTH_CHECK_URL: &str = "http://cp.cloudflare.com/generate_204";
const LAN_DIRECT_RULES: &[&str] = &[
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN,localhost,DIRECT",
];

pub(crate) fn convert_v2ray_subscription(body: &str) -> Option<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }

    let proxies = parse_proxy_lines(trimmed).or_else(|| {
        let decoded = decode_base64_utf8(trimmed)?;
        parse_proxy_lines(&decoded)
    })?;

    build_clash_yaml(proxies)
}

fn parse_proxy_lines(content: &str) -> Option<Vec<Mapping>> {
    let mut used_names: HashSet<String> = BUILTIN_PROXY_NAMES.iter().map(|&name| name.to_owned()).collect();
    let mut proxies = Vec::new();

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(mut proxy) = parse_proxy_uri(line) else {
            continue;
        };
        deduplicate_proxy_name(&mut proxy, &mut used_names);
        proxies.push(proxy);
    }

    if proxies.is_empty() { None } else { Some(proxies) }
}

fn parse_proxy_uri(line: &str) -> Option<Mapping> {
    let (scheme, rest) = split_scheme(line)?;
    if rest.is_empty() {
        return None;
    }
    match scheme.as_str() {
        "wireguard" | "wg" => wireguard::parse_wireguard(rest),
        "vless" => protocols::parse_vless(rest),
        "vmess" => protocols::parse_vmess(rest),
        "trojan" => protocols::parse_trojan(rest),
        "ss" => protocols::parse_ss(rest),
        "ssr" => protocols::parse_ssr(rest),
        "hysteria2" | "hy2" => protocols::parse_hysteria2(rest),
        "hysteria" | "hy" => protocols::parse_hysteria(rest),
        "tuic" => protocols::parse_tuic(rest),
        "anytls" => protocols::parse_anytls(rest),
        "socks5" | "socks" => protocols::parse_socks(rest),
        _ => None,
    }
}

fn deduplicate_proxy_name(proxy: &mut Mapping, used_names: &mut HashSet<String>) {
    let base = proxy.get("name").and_then(Value::as_str).unwrap_or("Proxy").to_owned();
    let unique = next_unique_name(&base, used_names);
    if unique != base {
        insert_str(proxy, "name", unique);
    }
}

fn next_unique_name(base: &str, used_names: &mut HashSet<String>) -> String {
    if used_names.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut index = 2usize;
    loop {
        let candidate = format!("{base} {index}");
        if used_names.insert(candidate.clone()) {
            return candidate;
        }
        index += 1;
    }
}

fn build_clash_yaml(proxies: Vec<Mapping>) -> Option<String> {
    let mut used_names: HashSet<String> = BUILTIN_PROXY_NAMES.iter().map(|&name| name.to_owned()).collect();
    let mut proxy_names = Vec::with_capacity(proxies.len());
    for proxy in &proxies {
        if let Some(name) = proxy.get("name").and_then(Value::as_str) {
            used_names.insert(name.to_owned());
            proxy_names.push(name.to_owned());
        }
    }

    let select_group = next_unique_name("PROXY", &mut used_names);
    let auto_group = next_unique_name("AUTO", &mut used_names);

    let mut select_members = Vec::with_capacity(proxy_names.len() + 2);
    select_members.push(Value::String(auto_group.clone()));
    select_members.push(Value::String("DIRECT".to_owned()));
    select_members.extend(proxy_names.iter().cloned().map(Value::String));

    let mut select_mapping = Mapping::new();
    insert_str(&mut select_mapping, "name", select_group.clone());
    insert_str(&mut select_mapping, "type", "select");
    insert_seq(&mut select_mapping, "proxies", select_members);

    let mut auto_mapping = Mapping::new();
    insert_str(&mut auto_mapping, "name", auto_group);
    insert_str(&mut auto_mapping, "type", "url-test");
    insert_str(&mut auto_mapping, "url", HEALTH_CHECK_URL);
    insert_u64(&mut auto_mapping, "interval", 300);
    insert_u64(&mut auto_mapping, "tolerance", 50);
    insert_seq(
        &mut auto_mapping,
        "proxies",
        proxy_names.into_iter().map(Value::String).collect(),
    );

    let mut rules: Vec<Value> = LAN_DIRECT_RULES
        .iter()
        .map(|&rule| Value::String(rule.to_owned()))
        .collect();
    rules.push(Value::String(format!("MATCH,{select_group}")));

    let mut root = Mapping::new();
    insert_seq(&mut root, "proxies", proxies.into_iter().map(Value::Mapping).collect());
    insert_seq(
        &mut root,
        "proxy-groups",
        vec![Value::Mapping(select_mapping), Value::Mapping(auto_mapping)],
    );
    insert_seq(&mut root, "rules", rules);

    serde_yaml_ng::to_string(&root).ok()
}
