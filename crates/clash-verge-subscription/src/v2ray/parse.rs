use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use percent_encoding::percent_decode_str;
use serde_yaml_ng::{Mapping, Value};
use std::collections::HashMap;

pub(super) struct UrlLikeParts<'a> {
    pub(super) auth: Option<&'a str>,
    pub(super) host: &'a str,
    pub(super) port: Option<&'a str>,
    pub(super) query: Option<&'a str>,
    pub(super) fragment: Option<&'a str>,
}

pub(super) fn split_scheme(uri: &str) -> Option<(String, &str)> {
    let trimmed = uri.trim();
    let (scheme, rest) = trimmed.split_once("://")?;
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '.' | '-')) {
        return None;
    }
    Some((scheme.to_ascii_lowercase(), rest))
}

/// Percent-decodes without converting literal `+` to space, preserving Base64 keys.
pub(super) fn percent_decode(input: &str) -> String {
    percent_decode_str(input).decode_utf8_lossy().into_owned()
}

pub(super) fn decode_and_trim(input: Option<&str>) -> Option<String> {
    let decoded = percent_decode(input?);
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

pub(super) fn non_empty_trimmed(input: &str) -> Option<&str> {
    let trimmed = input.trim();
    if trimmed.is_empty() { None } else { Some(trimmed) }
}

pub(super) fn parse_url_like(after_scheme: &str) -> Option<UrlLikeParts<'_>> {
    let (before_fragment, fragment) = match after_scheme.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (after_scheme, None),
    };
    let (before_query, query) = match before_fragment.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (before_fragment, None),
    };
    // Split on the last `@` before stripping path `/` so unencoded Base64 keys containing `/` stay intact.
    let (auth, host_port_path) = match before_query.rfind('@') {
        Some(at_idx) => (non_empty_trimmed(&before_query[..at_idx]), &before_query[at_idx + 1..]),
        None => (None, before_query),
    };
    let authority = host_port_path
        .split_once('/')
        .map_or(host_port_path, |(authority, _)| authority);
    let (host, port) = parse_host_port(authority)?;
    Some(UrlLikeParts {
        auth,
        host,
        port,
        query,
        fragment,
    })
}

pub(super) fn parse_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close_idx = rest.find(']')?;
        let host = non_empty_trimmed(&rest[..close_idx])?;
        let trailing = &rest[close_idx + 1..];
        if trailing.is_empty() {
            return Some((host, None));
        }
        let port = trailing.strip_prefix(':')?;
        if port.is_empty() {
            return None;
        }
        return Some((host, Some(port)));
    }

    if let Some((host_part, port_part)) = authority.rsplit_once(':')
        && !host_part.contains(':')
    {
        let host = non_empty_trimmed(host_part)?;
        if port_part.is_empty() {
            return None;
        }
        return Some((host, Some(port_part)));
    }

    let host = non_empty_trimmed(authority)?;
    Some((host, None))
}

pub(super) fn normalize_host(host: &str) -> &str {
    host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host)
}

pub(super) fn parse_query_normalized(query: Option<&str>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(query) = query else {
        return out;
    };
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (key_raw, value_raw) = match part.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (part, None),
        };
        let key = key_raw.trim().to_ascii_lowercase().replace('_', "-");
        if key.is_empty() {
            continue;
        }
        let value = value_raw.map_or_else(String::new, percent_decode);
        out.insert(key, value);
    }
    out
}

pub(super) fn parse_port(raw: &str) -> Option<u16> {
    let port = raw.trim().parse::<u16>().ok()?;
    if port == 0 { None } else { Some(port) }
}

pub(super) fn parse_port_or_default(raw: Option<&str>, default: u16) -> Option<u16> {
    match raw {
        Some(port) => parse_port(port),
        None => Some(default),
    }
}

pub(super) fn parse_bool(value: &str) -> Option<bool> {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
        Some(true)
    } else if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
        Some(false)
    } else {
        None
    }
}

pub(super) fn parse_bool_or_presence(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty() || trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
}

pub(super) fn decode_base64_bytes(input: &str) -> Option<Vec<u8>> {
    let mut cleaned = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        match byte {
            b'-' => cleaned.push('+'),
            b'_' => cleaned.push('/'),
            b'=' => {}
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => cleaned.push(byte as char),
            _ => return None,
        }
    }
    if cleaned.is_empty() || cleaned.len() % 4 == 1 {
        return None;
    }
    STANDARD_NO_PAD.decode(cleaned.as_bytes()).ok()
}

pub(super) fn decode_base64_utf8(input: &str) -> Option<String> {
    let bytes = decode_base64_bytes(input)?;
    let decoded = String::from_utf8(bytes).ok()?;
    let is_text = decoded
        .bytes()
        .all(|b| matches!(b, b'\t' | b'\n' | b'\r') || (b >= 32 && b != 127));
    if is_text { Some(decoded) } else { None }
}

pub(super) fn decode_base64_or_original(input: &str) -> String {
    decode_base64_utf8(input).unwrap_or_else(|| input.to_owned())
}

pub(super) fn first_non_empty<'a>(params: &'a HashMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| params.get(*key).and_then(|value| non_empty_trimmed(value)))
}

pub(super) fn split_csv(value: &str) -> Vec<Value> {
    value
        .split(',')
        .filter_map(non_empty_trimmed)
        .map(|item| Value::String(item.to_owned()))
        .collect()
}

pub(super) fn insert_str(map: &mut Mapping, key: &str, value: impl Into<String>) {
    map.insert(Value::String(key.to_owned()), Value::String(value.into()));
}

pub(super) fn insert_bool(map: &mut Mapping, key: &str, value: bool) {
    map.insert(Value::String(key.to_owned()), Value::Bool(value));
}

pub(super) fn insert_u64(map: &mut Mapping, key: &str, value: u64) {
    map.insert(Value::String(key.to_owned()), Value::Number(value.into()));
}

pub(super) fn insert_seq(map: &mut Mapping, key: &str, values: Vec<Value>) {
    if !values.is_empty() {
        map.insert(Value::String(key.to_owned()), Value::Sequence(values));
    }
}

pub(super) fn insert_mapping(map: &mut Mapping, key: &str, value: Mapping) {
    if !value.is_empty() {
        map.insert(Value::String(key.to_owned()), Value::Mapping(value));
    }
}

pub(super) fn normalize_cipher(raw: Option<&str>) -> &'static str {
    match raw.map(str::trim) {
        None => "none",
        Some("none") => "none",
        Some("auto") => "auto",
        Some("dummy") => "dummy",
        Some("aes-128-gcm") => "aes-128-gcm",
        Some("aes-192-gcm") => "aes-192-gcm",
        Some("aes-256-gcm") => "aes-256-gcm",
        Some("lea-128-gcm") => "lea-128-gcm",
        Some("lea-192-gcm") => "lea-192-gcm",
        Some("lea-256-gcm") => "lea-256-gcm",
        Some("aes-128-gcm-siv") => "aes-128-gcm-siv",
        Some("aes-256-gcm-siv") => "aes-256-gcm-siv",
        Some("2022-blake3-aes-128-gcm") => "2022-blake3-aes-128-gcm",
        Some("2022-blake3-aes-256-gcm") => "2022-blake3-aes-256-gcm",
        Some("aes-128-cfb") => "aes-128-cfb",
        Some("aes-192-cfb") => "aes-192-cfb",
        Some("aes-256-cfb") => "aes-256-cfb",
        Some("aes-128-ctr") => "aes-128-ctr",
        Some("aes-192-ctr") => "aes-192-ctr",
        Some("aes-256-ctr") => "aes-256-ctr",
        Some("chacha20") => "chacha20",
        Some("chacha20-ietf") => "chacha20-ietf",
        Some("chacha20-poly1305" | "chacha20-ietf-poly1305") => "chacha20-ietf-poly1305",
        Some("2022-blake3-chacha20-poly1305") => "2022-blake3-chacha20-poly1305",
        Some("rabbit128-poly1305") => "rabbit128-poly1305",
        Some("xchacha20-ietf-poly1305") => "xchacha20-ietf-poly1305",
        Some("xchacha20") => "xchacha20",
        Some("aegis-128l") => "aegis-128l",
        Some("aegis-256") => "aegis-256",
        Some("aez-384") => "aez-384",
        Some("deoxys-ii-256-128") => "deoxys-ii-256-128",
        Some("rc4-md5") => "rc4-md5",
        Some(_) => "auto",
    }
}
