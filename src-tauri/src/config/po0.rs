use crate::utils::{dirs, help};
use anyhow::{Result, bail};
use clash_verge_logging::{Type, logging};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use tauri::Url;

pub(crate) const DEFAULT_PO0_API_BASE: &str = "https://124.221.69.228/api/firewall";
pub(crate) const DEFAULT_CONFIRM_INTERVAL_SECS: u64 = 60;
pub(crate) const MIN_CONFIRM_INTERVAL_SECS: u64 = 15;
pub(crate) const MAX_CONFIRM_INTERVAL_SECS: u64 = 3600;

static PO0_CONFIG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, Deserialize, Serialize, specta::Type)]
#[serde(default)]
pub struct Po0Entry {
    pub uid: String,
    pub name: String,
    /// Full PO0 URL (e.g. `https://124.221.69.228/api/firewall/pgnfw_xxx[/add][?slot=0]`) or raw token (`pgnfw_xxx[@0]`).
    pub endpoint: String,
    /// Optional fixed slot (`@0`..`@4`). `None` uses dynamic FIFO rotation.
    pub slot: Option<u32>,
    /// Clash proxy node names bound to this PO0 firewall entry.
    pub bound_nodes: Vec<String>,
    /// Keep periodically confirming even when none of `bound_nodes` is currently active.
    pub always_keep_alive: bool,
    pub enabled: bool,
}

impl Default for Po0Entry {
    fn default() -> Self {
        Self {
            uid: String::new(),
            name: String::new(),
            endpoint: String::new(),
            slot: None,
            bound_nodes: Vec::new(),
            always_keep_alive: false,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, specta::Type)]
#[serde(default)]
pub struct Po0Config {
    pub auto_confirm_enabled: bool,
    pub confirm_interval_seconds: u64,
    pub entries: Vec<Po0Entry>,
}

impl Default for Po0Config {
    fn default() -> Self {
        Self {
            auto_confirm_enabled: true,
            confirm_interval_seconds: DEFAULT_CONFIRM_INTERVAL_SECS,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, specta::Type)]
pub struct Po0EntryInput {
    pub uid: Option<String>,
    pub name: Option<String>,
    pub endpoint: String,
    pub slot: Option<u32>,
    pub bound_nodes: Vec<String>,
    pub always_keep_alive: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedPo0Endpoint {
    pub(crate) base_url: String,
    pub(crate) token: String,
    pub(crate) slot: Option<u32>,
    pub(crate) bypass_host: String,
}

impl ParsedPo0Endpoint {
    pub(crate) fn status_url(&self) -> String {
        format!("{}/{}", self.base_url, self.token)
    }

    pub(crate) fn add_url(&self) -> String {
        match self.slot {
            Some(slot) => format!("{}/{}/add?slot={slot}", self.base_url, self.token),
            None => format!("{}/{}/add", self.base_url, self.token),
        }
    }

    pub(crate) fn masked_token(&self) -> String {
        mask_token(&self.token)
    }
}

pub(crate) fn mask_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 10 {
        return "***".to_owned();
    }
    let prefix: String = chars.iter().take(6).collect();
    let suffix: String = chars
        .iter()
        .rev()
        .take(4)
        .copied()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{prefix}…{suffix}")
}

fn split_token_and_at_slot(raw: &str) -> Result<(String, Option<u32>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("PO0 token cannot be empty");
    }
    match trimmed.rsplit_once('@') {
        Some((tok, slot_raw)) => {
            let tok = tok.trim();
            if tok.is_empty() {
                bail!("PO0 token cannot be empty");
            }
            let slot_str = slot_raw.trim();
            if slot_str.is_empty() {
                bail!("PO0 slot after '@' cannot be empty");
            }
            let slot = slot_str
                .parse::<u32>()
                .map_err(|_| anyhow::anyhow!("invalid PO0 slot '@{slot_str}' (must be a non-negative integer)"))?;
            Ok((tok.to_owned(), Some(slot)))
        }
        None => Ok((trimmed.to_owned(), None)),
    }
}

/// Parses standard po0fw inputs:
/// - Full URL: `https://124.221.69.228/api/firewall/pgnfw_xxx[/add][?slot=N]`
/// - Custom host with `/api/firewall/<token>[/add][?slot=N]`
/// - Bare token: `pgnfw_xxx` or `pgnfw_xxx@N`
pub(crate) fn parse_po0_endpoint(raw: &str, explicit_slot: Option<u32>) -> Result<ParsedPo0Endpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("PO0 endpoint or token cannot be empty");
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let url = Url::parse(trimmed).map_err(|err| anyhow::anyhow!("invalid PO0 URL: {err}"))?;
        let host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("PO0 URL must include a host"))?
            .to_owned();
        let query_slot = url
            .query_pairs()
            .find(|(key, _)| key.eq_ignore_ascii_case("slot"))
            .and_then(|(_, value)| {
                let v = value.trim();
                if v.is_empty() { None } else { Some(v.to_owned()) }
            })
            .map(|v| {
                v.parse::<u32>()
                    .map_err(|_| anyhow::anyhow!("invalid PO0 query slot '{v}'"))
            })
            .transpose()?;

        let mut segments: Vec<&str> = url.path().split('/').filter(|segment| !segment.is_empty()).collect();
        if segments.last().is_some_and(|last| last.eq_ignore_ascii_case("add")) {
            segments.pop();
        }
        let raw_token = segments
            .pop()
            .ok_or_else(|| anyhow::anyhow!("PO0 URL is missing firewall token segment"))?;
        let (token, at_slot) = split_token_and_at_slot(raw_token)?;

        let mut base = format!("{}://{}", url.scheme(), host);
        if let Some(port) = url.port() {
            base.push_str(&format!(":{port}"));
        }
        if !segments.is_empty() {
            base.push('/');
            base.push_str(&segments.join("/"));
        }

        return Ok(ParsedPo0Endpoint {
            base_url: base,
            token,
            slot: explicit_slot.or(query_slot).or(at_slot),
            bypass_host: host,
        });
    }

    if trimmed.contains("://") || trimmed.contains('/') || trimmed.contains('?') {
        bail!("invalid PO0 endpoint: enter an http(s):// URL or a PO0 token (e.g. pgnfw_xxx[@0])");
    }

    let (token, at_slot) = split_token_and_at_slot(trimmed)?;
    let default_host = Url::parse(DEFAULT_PO0_API_BASE)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "124.221.69.228".to_owned());

    Ok(ParsedPo0Endpoint {
        base_url: DEFAULT_PO0_API_BASE.to_owned(),
        token,
        slot: explicit_slot.or(at_slot),
        bypass_host: default_host,
    })
}

/// Checks whether two IPv4 addresses or `/24` CIDRs fall in the same C-block (`/24`).
pub(crate) fn same_c24(entry_ip: &str, current_ip: &str) -> bool {
    let a = entry_ip.trim();
    let b = current_ip.trim();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    let has_c24 = a.ends_with("/24") || b.ends_with("/24");
    if !has_c24 {
        return false;
    }
    let Ok(ip_a) = a.trim_end_matches("/24").parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(ip_b) = b.trim_end_matches("/24").parse::<Ipv4Addr>() else {
        return false;
    };
    ip_a.octets()[..3] == ip_b.octets()[..3]
}

fn clamp_interval(seconds: u64) -> u64 {
    seconds.clamp(MIN_CONFIRM_INTERVAL_SECS, MAX_CONFIRM_INTERVAL_SECS)
}

async fn read_config_unlocked() -> Po0Config {
    let Ok(path) = dirs::po0_config_path() else {
        return Po0Config::default();
    };
    if !path.exists() {
        return Po0Config::default();
    }
    match help::read_yaml::<Po0Config>(&path).await {
        Ok(mut cfg) => {
            cfg.confirm_interval_seconds = clamp_interval(cfg.confirm_interval_seconds);
            cfg
        }
        Err(err) => {
            logging!(warn, Type::Config, "failed to read po0.yaml: {err:#}");
            Po0Config::default()
        }
    }
}

async fn write_config_unlocked(config: &Po0Config) -> Result<()> {
    let path = dirs::po0_config_path()?;
    help::save_yaml(&path, config, Some("# PO0 Whitelist Config for Clash Verge")).await
}

pub(crate) async fn load_po0_config() -> Po0Config {
    let _guard = PO0_CONFIG_LOCK.lock().await;
    read_config_unlocked().await
}

pub(crate) async fn collect_po0_bypass_hosts() -> Vec<String> {
    let config = load_po0_config().await;
    bypass_hosts_from_config(&config)
}

pub(crate) fn bypass_hosts_from_config(config: &Po0Config) -> Vec<String> {
    let mut hosts = BTreeSet::new();
    for entry in &config.entries {
        if !entry.enabled {
            continue;
        }
        if let Ok(parsed) = parse_po0_endpoint(&entry.endpoint, entry.slot) {
            hosts.insert(parsed.bypass_host);
        }
    }
    hosts.into_iter().collect()
}

pub(crate) async fn update_po0_settings(
    auto_confirm_enabled: bool,
    confirm_interval_seconds: u64,
) -> Result<Po0Config> {
    let _guard = PO0_CONFIG_LOCK.lock().await;
    let mut config = read_config_unlocked().await;
    config.auto_confirm_enabled = auto_confirm_enabled;
    config.confirm_interval_seconds = clamp_interval(confirm_interval_seconds);
    write_config_unlocked(&config).await?;
    Ok(config)
}

pub(crate) async fn upsert_po0_entry(input: Po0EntryInput) -> Result<(Po0Config, bool)> {
    let parsed = parse_po0_endpoint(&input.endpoint, input.slot)?;

    let bound_nodes: Vec<String> = input
        .bound_nodes
        .into_iter()
        .map(|node| node.trim().to_owned())
        .filter(|node| !node.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let name = input
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| bound_nodes.first().cloned())
        .unwrap_or_else(|| format!("PO0 ({})", parsed.masked_token()));

    let _guard = PO0_CONFIG_LOCK.lock().await;
    let mut config = read_config_unlocked().await;
    let prev_hosts = bypass_hosts_from_config(&config);

    let uid = input
        .uid
        .filter(|id| !id.trim().is_empty())
        .unwrap_or_else(|| help::get_uid("po0"));

    let entry = Po0Entry {
        uid: uid.clone(),
        name,
        endpoint: input.endpoint.trim().to_owned(),
        slot: parsed.slot,
        bound_nodes,
        always_keep_alive: input.always_keep_alive,
        enabled: input.enabled,
    };

    if let Some(existing) = config.entries.iter_mut().find(|item| item.uid == uid) {
        *existing = entry;
    } else {
        config.entries.push(entry);
    }

    write_config_unlocked(&config).await?;
    let hosts_changed = bypass_hosts_from_config(&config) != prev_hosts;
    Ok((config, hosts_changed))
}

pub(crate) async fn delete_po0_entry(uid: &str) -> Result<(Po0Config, bool)> {
    let _guard = PO0_CONFIG_LOCK.lock().await;
    let mut config = read_config_unlocked().await;
    let prev_hosts = bypass_hosts_from_config(&config);
    let before = config.entries.len();
    config.entries.retain(|item| item.uid != uid);
    if config.entries.len() == before {
        bail!("PO0 entry \"{uid}\" not found");
    }
    write_config_unlocked(&config).await?;
    let hosts_changed = bypass_hosts_from_config(&config) != prev_hosts;
    Ok((config, hosts_changed))
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_PO0_API_BASE, parse_po0_endpoint, same_c24};

    #[test]
    fn parses_po0_urls_and_tokens_with_optional_slot() -> anyhow::Result<()> {
        let from_full = parse_po0_endpoint("https://124.221.69.228/api/firewall/pgnfw_abc123/add?slot=2", None)?;
        assert_eq!(from_full.base_url, DEFAULT_PO0_API_BASE);
        assert_eq!(from_full.token, "pgnfw_abc123");
        assert_eq!(from_full.slot, Some(2));
        assert_eq!(from_full.bypass_host, "124.221.69.228");
        assert_eq!(
            from_full.status_url(),
            "https://124.221.69.228/api/firewall/pgnfw_abc123"
        );
        assert_eq!(
            from_full.add_url(),
            "https://124.221.69.228/api/firewall/pgnfw_abc123/add?slot=2"
        );

        let override_slot = parse_po0_endpoint("https://po0.example.com/api/firewall/pgnfw_xyz?slot=1", Some(4))?;
        assert_eq!(override_slot.base_url, "https://po0.example.com/api/firewall");
        assert_eq!(override_slot.token, "pgnfw_xyz");
        assert_eq!(override_slot.slot, Some(4));
        assert_eq!(override_slot.bypass_host, "po0.example.com");

        let from_token = parse_po0_endpoint("pgnfw_token99@0", None)?;
        assert_eq!(from_token.base_url, DEFAULT_PO0_API_BASE);
        assert_eq!(from_token.token, "pgnfw_token99");
        assert_eq!(from_token.slot, Some(0));

        let dynamic = parse_po0_endpoint("pgnfw_dynamic", None)?;
        assert_eq!(dynamic.slot, None);
        assert_eq!(
            dynamic.add_url(),
            "https://124.221.69.228/api/firewall/pgnfw_dynamic/add"
        );
        Ok(())
    }

    #[test]
    fn matches_same_ipv4_c24_block() {
        assert!(same_c24("203.0.113.0/24", "203.0.113.42"));
        assert!(same_c24("203.0.113.42", "203.0.113.0/24"));
        assert!(same_c24("203.0.113.42", "203.0.113.42"));
        assert!(!same_c24("203.0.113.0/24", "203.0.114.42"));
        assert!(!same_c24("203.0.113.1", "203.0.113.2"));
    }
}
