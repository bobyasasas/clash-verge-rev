use crate::config::{
    Config,
    po0::{self, ParsedPo0Endpoint, Po0Config, Po0Entry, parse_po0_endpoint, same_c24},
};
use crate::core::handle;
use crate::process::AsyncHandler;
use crate::singleton;
use anyhow::Result;
use clash_verge_logging::{Type, logging};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tauri_plugin_mihomo::models::{Proxies, ProxyType};
use tokio::sync::watch;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const PRE_SWITCH_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_HTTP_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Serialize, specta::Type)]
pub struct Po0WhitelistItem {
    pub ip: String,
    pub slot: Option<u32>,
    pub is_current: bool,
}

#[derive(Debug, Clone, Default, Serialize, specta::Type)]
pub struct Po0EntryStatus {
    pub uid: String,
    pub whitelisted: Option<bool>,
    pub firewall_enabled: Option<bool>,
    pub current_ip: Option<String>,
    pub matched_slot: Option<u32>,
    pub used_slots: Option<usize>,
    pub limit: Option<usize>,
    pub whitelist: Vec<Po0WhitelistItem>,
    pub last_action: Option<String>,
    pub last_checked_at: Option<i64>,
    pub last_confirmed_at: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, specta::Type)]
pub struct Po0StateView {
    pub config: Po0Config,
    pub statuses: Vec<Po0EntryStatus>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawWhitelistEntry {
    Object {
        ip: String,
        #[serde(default)]
        slot: Option<u32>,
    },
    Plain(String),
}

#[derive(Debug, Deserialize)]
struct RawPo0Response {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(rename = "currentIp", default)]
    current_ip: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    whitelist: Option<Vec<RawWhitelistEntry>>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

pub struct Po0Manager {
    client: reqwest::Client,
    statuses: Arc<RwLock<HashMap<String, Po0EntryStatus>>>,
    wakeup_tx: watch::Sender<u64>,
    started: parking_lot::Mutex<bool>,
}

singleton!(Po0Manager, PO0_MANAGER);

impl Po0Manager {
    fn new() -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let (wakeup_tx, _) = watch::channel(0u64);
        Self {
            client,
            statuses: Arc::new(RwLock::new(HashMap::new())),
            wakeup_tx,
            started: parking_lot::Mutex::new(false),
        }
    }

    pub fn init(&self) {
        let mut started = self.started.lock();
        if *started {
            return;
        }
        *started = true;
        drop(started);

        let mut wakeup_rx = self.wakeup_tx.subscribe();
        AsyncHandler::spawn(move || async move {
            Self::run_scheduler(&mut wakeup_rx).await;
        });
    }

    pub fn notify_config_changed(&self) {
        self.wakeup_tx.send_modify(|seq| *seq = seq.wrapping_add(1));
    }

    pub fn prune_status(&self, uid: &str) {
        self.statuses.write().remove(uid);
    }

    pub async fn get_state(&self) -> Po0StateView {
        let config = po0::load_po0_config().await;
        let map = self.statuses.read();
        let statuses = config
            .entries
            .iter()
            .map(|entry| {
                map.get(&entry.uid).cloned().unwrap_or_else(|| Po0EntryStatus {
                    uid: entry.uid.clone(),
                    ..Po0EntryStatus::default()
                })
            })
            .collect();
        Po0StateView { config, statuses }
    }

    async fn run_scheduler(wakeup_rx: &mut watch::Receiver<u64>) {
        // Give mihomo a brief window to finish booting before the first check.
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(5)) => {}
            res = wakeup_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
        }

        loop {
            let config = po0::load_po0_config().await;
            if !config.auto_confirm_enabled || config.entries.is_empty() {
                if wakeup_rx.changed().await.is_err() {
                    return;
                }
                continue;
            }

            Self::global().confirm_active_entries_inner(&config, false).await;

            let interval = Duration::from_secs(config.confirm_interval_seconds);
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                res = wakeup_rx.changed() => {
                    if res.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Ensures PO0 whitelist is active before routing traffic through `proxy_name`.
    pub async fn ensure_whitelisted_for_node(&self, proxy_name: &str) {
        let config = po0::load_po0_config().await;
        if config.entries.is_empty() {
            return;
        }

        let target_nodes = resolve_target_nodes(proxy_name).await;
        let matching: Vec<Po0Entry> = config
            .entries
            .into_iter()
            .filter(|entry| {
                entry.enabled
                    && entry
                        .bound_nodes
                        .iter()
                        .any(|bound| target_nodes.contains(bound.as_str()))
            })
            .collect();

        if matching.is_empty() {
            return;
        }

        for entry in matching {
            let masked = parse_po0_endpoint(&entry.endpoint, entry.slot)
                .map_or_else(|_| "***".to_owned(), |parsed| parsed.masked_token());
            logging!(
                info,
                Type::Core,
                "[PO0] Ensuring whitelist before switching to bound node {proxy_name}: {} ({masked})",
                entry.name
            );
            match tokio::time::timeout(PRE_SWITCH_TIMEOUT, self.ensure_entry_whitelisted(&entry, false)).await {
                Ok(Ok(status)) => {
                    logging!(
                        info,
                        Type::Core,
                        "[PO0] Whitelist ready for {} (egress: {}, action: {})",
                        entry.name,
                        status.current_ip.as_deref().unwrap_or("unknown"),
                        status.last_action.as_deref().unwrap_or("ok")
                    );
                }
                Ok(Err(err)) => {
                    logging!(
                        warn,
                        Type::Core,
                        "[PO0] Pre-switch whitelist failed for {}: {err:#}",
                        entry.name
                    );
                }
                Err(_) => {
                    logging!(
                        warn,
                        Type::Core,
                        "[PO0] Pre-switch whitelist timed out for {}",
                        entry.name
                    );
                }
            }
        }
    }

    pub async fn check_entry_by_uid(&self, uid: &str) -> Result<Po0EntryStatus> {
        let entry = find_entry_by_uid(uid).await?;
        self.check_entry_status(&entry).await
    }

    pub async fn whitelist_entry_by_uid(&self, uid: &str, force_add: bool) -> Result<Po0EntryStatus> {
        let entry = find_entry_by_uid(uid).await?;
        self.ensure_entry_whitelisted(&entry, force_add).await
    }

    pub async fn confirm_active_entries(&self, force_add: bool) -> Po0StateView {
        let config = po0::load_po0_config().await;
        self.confirm_active_entries_inner(&config, force_add).await;
        self.get_state().await
    }

    async fn confirm_active_entries_inner(&self, config: &Po0Config, force_add: bool) {
        let active_nodes = collect_active_leaf_nodes().await;
        for entry in &config.entries {
            if !entry.enabled {
                continue;
            }
            let is_bound_active = entry
                .bound_nodes
                .iter()
                .any(|node| active_nodes.contains(node.as_str()));
            if !entry.always_keep_alive && !is_bound_active {
                continue;
            }
            if let Err(err) = self.ensure_entry_whitelisted(entry, force_add).await {
                logging!(
                    warn,
                    Type::Core,
                    "[PO0] Periodic confirmation failed for {}: {err:#}",
                    entry.name
                );
            }
        }
    }

    async fn check_entry_status(&self, entry: &Po0Entry) -> Result<Po0EntryStatus> {
        let parsed = parse_po0_endpoint(&entry.endpoint, entry.slot)?;
        let (code, body) = match self.send_with_retry(reqwest::Method::GET, &parsed.status_url()).await {
            Ok(res) => res,
            Err(err) => {
                let status = self.record_error(&entry.uid, format!("{err:#}"));
                return Ok(status);
            }
        };

        let status = evaluate_response(&entry.uid, &parsed, code, &body, "checked", false);
        self.store_status(status.clone());
        Ok(status)
    }

    async fn ensure_entry_whitelisted(&self, entry: &Po0Entry, force_add: bool) -> Result<Po0EntryStatus> {
        let parsed = parse_po0_endpoint(&entry.endpoint, entry.slot)?;

        if !force_add {
            match self.send_with_retry(reqwest::Method::GET, &parsed.status_url()).await {
                Ok((code, body)) => {
                    let checked = evaluate_response(&entry.uid, &parsed, code, &body, "checked", false);
                    if checked.firewall_enabled == Some(false) {
                        self.store_status(checked.clone());
                        return Ok(checked);
                    }
                    if checked.whitelisted == Some(true) {
                        self.store_status(checked.clone());
                        return Ok(checked);
                    }
                }
                Err(err) => {
                    logging!(
                        debug,
                        Type::Core,
                        "[PO0] Read-only status check failed for {}, falling back to POST add: {err:#}",
                        entry.name
                    );
                }
            }
        }

        let (code, body) = match self.send_with_retry(reqwest::Method::POST, &parsed.add_url()).await {
            Ok(res) => res,
            Err(err) => {
                let status = self.record_error(&entry.uid, format!("{err:#}"));
                return Ok(status);
            }
        };

        let status = evaluate_response(&entry.uid, &parsed, code, &body, "added", true);
        self.store_status(status.clone());
        Ok(status)
    }

    async fn send_with_retry(&self, method: reqwest::Method, url: &str) -> Result<(u16, String)> {
        let mut last_err = None;
        for attempt in 0..MAX_HTTP_ATTEMPTS {
            if attempt > 0 {
                let backoff = Duration::from_millis(500 * (attempt as u64 + 1));
                tokio::time::sleep(backoff).await;
            }
            match self.client.request(method.clone(), url).send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let body = resp.text().await.unwrap_or_default();
                    if is_retryable(status, &body) && attempt + 1 < MAX_HTTP_ATTEMPTS {
                        last_err = Some(anyhow::anyhow!("HTTP {status}: {}", body.trim()));
                        continue;
                    }
                    return Ok((status, body));
                }
                Err(err) => {
                    last_err = Some(anyhow::anyhow!("network error: {err}"));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("PO0 request failed")))
    }

    fn store_status(&self, mut next: Po0EntryStatus) {
        let mut map = self.statuses.write();
        if next.last_confirmed_at.is_none()
            && let Some(prev) = map.get(&next.uid)
        {
            next.last_confirmed_at = prev.last_confirmed_at;
        }
        map.insert(next.uid.clone(), next);
    }

    fn record_error(&self, uid: &str, message: String) -> Po0EntryStatus {
        let now = chrono::Local::now().timestamp();
        let mut map = self.statuses.write();
        let mut status = map.get(uid).cloned().unwrap_or_else(|| Po0EntryStatus {
            uid: uid.to_owned(),
            ..Po0EntryStatus::default()
        });
        status.last_checked_at = Some(now);
        status.last_action = Some("error".to_owned());
        status.last_error = Some(message);
        map.insert(uid.to_owned(), status.clone());
        status
    }
}

fn is_retryable(status: u16, body: &str) -> bool {
    if status >= 500 || status == 429 {
        return true;
    }
    if (200..300).contains(&status) || status == 403 {
        return false;
    }
    !body.trim_start().starts_with('{')
}

fn evaluate_response(
    uid: &str,
    parsed: &ParsedPo0Endpoint,
    code: u16,
    body: &str,
    action: &str,
    is_write: bool,
) -> Po0EntryStatus {
    let now = chrono::Local::now().timestamp();
    let mut status = Po0EntryStatus {
        uid: uid.to_owned(),
        last_checked_at: Some(now),
        ..Po0EntryStatus::default()
    };

    if code == 403 && is_write {
        status.whitelisted = Some(false);
        status.last_action = Some("error".to_owned());
        status.last_error = Some(
            "Slot conflict (HTTP 403): current IP already occupies another slot; release the old slot in the PO0 panel first"
                .to_owned(),
        );
        return status;
    }

    let parsed_json = serde_json::from_str::<RawPo0Response>(body).ok();
    if code >= 400 {
        let detail = parsed_json
            .as_ref()
            .and_then(|r| r.message.as_deref().or(r.error.as_deref()))
            .filter(|msg| !msg.trim().is_empty())
            .map_or_else(
                || {
                    let raw = body.trim();
                    if raw.is_empty() {
                        format!("HTTP {code}")
                    } else {
                        format!("HTTP {code}: {raw}")
                    }
                },
                str::to_owned,
            );
        status.last_action = Some("error".to_owned());
        status.last_error = Some(detail);
        return status;
    }

    let Some(resp) = parsed_json.filter(|r| r.whitelist.is_some()) else {
        status.last_action = Some("error".to_owned());
        status.last_error = Some("Unexpected PO0 response format (missing whitelist field)".to_owned());
        return status;
    };

    let current_ip = resp.current_ip.filter(|ip| !ip.trim().is_empty());
    let enabled = resp.enabled.unwrap_or(true);
    let raw_entries = resp.whitelist.unwrap_or_default();

    let mut matched_entry_slot: Option<Option<u32>> = None;
    let mut items = Vec::with_capacity(raw_entries.len());
    for raw in raw_entries {
        let (ip, slot) = match raw {
            RawWhitelistEntry::Object { ip, slot } => (ip, slot),
            RawWhitelistEntry::Plain(ip) => (ip, None),
        };
        let is_current = current_ip.as_deref().is_some_and(|cur| same_c24(&ip, cur));
        if is_current && matched_entry_slot.is_none() {
            matched_entry_slot = Some(slot);
        }
        items.push(Po0WhitelistItem { ip, slot, is_current });
    }

    status.firewall_enabled = Some(enabled);
    status.current_ip = current_ip;
    status.used_slots = Some(items.len());
    status.limit = Some(resp.limit.unwrap_or(5));
    status.whitelist = items;

    if !enabled {
        status.whitelisted = Some(false);
        status.last_action = Some("disabled".to_owned());
        status.last_error = Some("PO0 firewall is disabled".to_owned());
        return status;
    }

    match matched_entry_slot {
        Some(actual_slot) => {
            status.matched_slot = actual_slot;
            if let Some(expected_slot) = parsed.slot
                && actual_slot != Some(expected_slot)
            {
                status.whitelisted = Some(false);
                status.last_action = Some("error".to_owned());
                status.last_error = Some(format!(
                    "Egress IP is whitelisted on slot {:?} instead of configured slot @{expected_slot}",
                    actual_slot
                ));
            } else {
                status.whitelisted = Some(true);
                status.last_action = Some(action.to_owned());
                status.last_confirmed_at = Some(now);
            }
        }
        None => {
            status.whitelisted = Some(false);
            status.last_action = Some(if is_write { "error" } else { "checked" }.to_owned());
            if is_write {
                status.last_error = Some(
                    "Whitelist request succeeded, but current egress IP is still missing from the whitelist".to_owned(),
                );
            }
        }
    }

    status
}

async fn find_entry_by_uid(uid: &str) -> Result<Po0Entry> {
    let config = po0::load_po0_config().await;
    config
        .entries
        .into_iter()
        .find(|entry| entry.uid == uid)
        .ok_or_else(|| anyhow::anyhow!("PO0 entry \"{uid}\" not found"))
}

async fn resolve_target_nodes(proxy_name: &str) -> HashSet<String> {
    let mut nodes = HashSet::new();
    nodes.insert(proxy_name.to_owned());

    let Ok(snapshot) = handle::Handle::mihomo().get_proxies().await else {
        return nodes;
    };
    collect_descendant_now(&snapshot, proxy_name, &mut nodes, 0);
    nodes
}

fn collect_descendant_now(snapshot: &Proxies, name: &str, out: &mut HashSet<String>, depth: usize) {
    if depth >= 6 {
        return;
    }
    let Some(proxy) = snapshot.proxies.get(name) else {
        return;
    };
    if let Some(now) = proxy.now.as_deref()
        && !now.is_empty()
        && out.insert(now.to_owned())
    {
        collect_descendant_now(snapshot, now, out, depth + 1);
    }
}

async fn collect_active_leaf_nodes() -> HashSet<String> {
    let mut active = HashSet::new();

    if let Ok(snapshot) = handle::Handle::mihomo().get_proxies().await {
        for proxy in snapshot.proxies.values() {
            if matches!(
                proxy.proxy_type,
                ProxyType::Selector | ProxyType::URLTest | ProxyType::Fallback | ProxyType::LoadBalance
            ) && let Some(now) = proxy.now.as_deref()
                && !now.is_empty()
            {
                active.insert(now.to_owned());
                collect_descendant_now(&snapshot, now, &mut active, 0);
            }
        }
        return active;
    }

    // Fallback to saved profile selections if core is temporarily unavailable.
    let profiles = Config::profiles().await.latest_arc();
    if let Some(current) = profiles.current.as_deref()
        && let Ok(item) = profiles.get_item(current)
        && let Some(selected) = item.selected.as_deref()
    {
        for entry in selected {
            if let Some(now) = entry.now.as_deref()
                && !now.is_empty()
            {
                active.insert(now.to_owned());
            }
        }
    }

    active
}

#[cfg(test)]
mod tests {
    use super::evaluate_response;
    use crate::config::po0::parse_po0_endpoint;

    #[test]
    fn evaluates_whitelisted_and_slot_mismatch_responses() -> anyhow::Result<()> {
        let parsed = parse_po0_endpoint("pgnfw_demo123456@0", None)?;
        let body =
            r#"{"enabled":true,"currentIp":"203.0.113.88","limit":5,"whitelist":[{"ip":"203.0.113.0/24","slot":0}]}"#;
        let ok = evaluate_response("u1", &parsed, 200, body, "checked", false);
        assert_eq!(ok.whitelisted, Some(true));
        assert_eq!(ok.matched_slot, Some(0));
        assert_eq!(ok.used_slots, Some(1));
        assert!(ok.last_error.is_none());

        let wrong_slot_body =
            r#"{"enabled":true,"currentIp":"203.0.113.88","limit":5,"whitelist":[{"ip":"203.0.113.0/24","slot":2}]}"#;
        let mismatch = evaluate_response("u1", &parsed, 200, wrong_slot_body, "checked", false);
        assert_eq!(mismatch.whitelisted, Some(false));
        assert!(mismatch.last_error.is_some());

        let conflict = evaluate_response("u1", &parsed, 403, r#"{"error":"conflict"}"#, "added", true);
        assert_eq!(conflict.whitelisted, Some(false));
        assert!(conflict.last_error.as_deref().is_some_and(|e| e.contains("403")));
        Ok(())
    }
}
