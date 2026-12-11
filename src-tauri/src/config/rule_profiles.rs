use crate::utils::{
    dirs, help,
    network::{NetworkManager, ProxyType},
};
use anyhow::{Context as _, Result, bail};
use clash_verge_config_render::{BUILTIN_RULE_PRESETS, find_builtin_rule_preset, validate_rule_profile_yaml};
use clash_verge_logging::{Type, logging};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Mapping;
use std::path::PathBuf;
use tauri::Url;
use tokio::fs;

static RULE_PROFILES_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Default, Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
struct RuleProfilesStore {
    current: Option<String>,
    items: Vec<StoredRuleProfile>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct StoredRuleProfile {
    uid: String,
    name: String,
    #[serde(default)]
    desc: String,
    source: String,
    file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated: Option<usize>,
}

#[derive(Debug, Clone, Serialize, specta::Type)]
pub struct RuleProfileInfo {
    pub uid: String,
    pub name: String,
    pub desc: String,
    pub source: String,
    pub url: Option<String>,
    pub updated: Option<usize>,
    pub readonly: bool,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, specta::Type)]
pub struct RuleProfilesState {
    pub current: Option<String>,
    pub items: Vec<RuleProfileInfo>,
}

impl From<&StoredRuleProfile> for RuleProfileInfo {
    fn from(item: &StoredRuleProfile) -> Self {
        Self {
            uid: item.uid.clone(),
            name: item.name.clone(),
            desc: item.desc.clone(),
            source: item.source.clone(),
            url: item.url.clone(),
            updated: item.updated,
            readonly: false,
            tags: if item.source == "remote" {
                vec!["远程模板".to_owned()]
            } else {
                vec!["自定义".to_owned()]
            },
        }
    }
}

fn builtin_items() -> Vec<RuleProfileInfo> {
    BUILTIN_RULE_PRESETS
        .iter()
        .map(|preset| RuleProfileInfo {
            uid: preset.uid.to_owned(),
            name: preset.name.to_owned(),
            desc: preset.desc.to_owned(),
            source: "builtin".to_owned(),
            url: None,
            updated: None,
            readonly: true,
            tags: preset.tags.iter().map(|&tag| tag.to_owned()).collect(),
        })
        .collect()
}

async fn read_store() -> RuleProfilesStore {
    let Ok(path) = dirs::rule_profiles_path() else {
        return RuleProfilesStore::default();
    };
    if !path.exists() {
        return RuleProfilesStore::default();
    }
    match help::read_yaml::<RuleProfilesStore>(&path).await {
        Ok(store) => store,
        Err(err) => {
            logging!(warn, Type::Config, "failed to read rule_profiles.yaml: {err:#}");
            RuleProfilesStore::default()
        }
    }
}

async fn write_store(store: &RuleProfilesStore) -> Result<()> {
    let path = dirs::rule_profiles_path()?;
    help::save_yaml(&path, store, Some("# Rule Profiles Config for Clash Verge")).await
}

fn rule_profile_file_path(file: &str) -> Result<PathBuf> {
    if file.is_empty() || file.contains('/') || file.contains('\\') {
        bail!("invalid rule profile filename");
    }
    Ok(dirs::app_rule_profiles_dir()?.join(file))
}

fn uid_exists(store: &RuleProfilesStore, uid: &str) -> bool {
    find_builtin_rule_preset(uid).is_some() || store.items.iter().any(|item| item.uid == uid)
}

fn now_timestamp() -> usize {
    chrono::Local::now().timestamp().max(0) as usize
}

pub(crate) async fn get_rule_profiles_state() -> RuleProfilesState {
    let _guard = RULE_PROFILES_LOCK.lock().await;
    let store = read_store().await;
    let current = store.current.as_ref().filter(|uid| uid_exists(&store, uid)).cloned();
    let mut items = builtin_items();
    items.extend(store.items.iter().map(RuleProfileInfo::from));
    RuleProfilesState { current, items }
}

pub(crate) async fn load_active_rule_profile_mapping() -> Result<Option<Mapping>> {
    let _guard = RULE_PROFILES_LOCK.lock().await;
    let store = read_store().await;
    let Some(current_uid) = store.current.as_deref() else {
        return Ok(None);
    };

    if let Some(preset) = find_builtin_rule_preset(current_uid) {
        let mapping = validate_rule_profile_yaml(preset.yaml).map_err(|err| anyhow::anyhow!(err))?;
        return Ok(Some(mapping));
    }

    let Some(item) = store.items.iter().find(|item| item.uid == current_uid) else {
        logging!(
            warn,
            Type::Config,
            "active rule profile {current_uid} not found; falling back to profile rules"
        );
        return Ok(None);
    };

    let path = rule_profile_file_path(&item.file)?;
    let content = fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read rule profile file \"{}\"", path.display()))?;
    let mapping = validate_rule_profile_yaml(&content).map_err(|err| anyhow::anyhow!(err))?;
    Ok(Some(mapping))
}

pub(crate) async fn set_current_rule_profile(uid: Option<String>) -> Result<Option<String>> {
    let _guard = RULE_PROFILES_LOCK.lock().await;
    let mut store = read_store().await;
    let normalized = uid.filter(|id| !id.trim().is_empty());

    if let Some(ref target) = normalized
        && !uid_exists(&store, target)
    {
        bail!("rule profile \"{target}\" does not exist");
    }

    let previous = store.current.clone();
    store.current = normalized;
    write_store(&store).await?;
    Ok(previous)
}

pub(crate) async fn restore_current_rule_profile(previous: Option<String>) -> Result<()> {
    let _guard = RULE_PROFILES_LOCK.lock().await;
    let mut store = read_store().await;
    store.current = previous;
    write_store(&store).await
}

pub(crate) async fn create_local_rule_profile(
    name: String,
    desc: Option<String>,
    content: String,
) -> Result<RuleProfileInfo> {
    validate_rule_profile_yaml(&content).map_err(|err| anyhow::anyhow!(err))?;

    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        bail!("rule profile name cannot be empty");
    }

    let _guard = RULE_PROFILES_LOCK.lock().await;
    let dir = dirs::app_rule_profiles_dir()?;
    fs::create_dir_all(&dir).await?;

    let uid = help::get_uid("rp");
    let file = format!("{uid}.yaml");
    let path = rule_profile_file_path(&file)?;
    fs::write(&path, content.as_bytes())
        .await
        .with_context(|| format!("failed to write rule profile \"{file}\""))?;

    let stored = StoredRuleProfile {
        uid,
        name: trimmed_name.to_owned(),
        desc: desc.unwrap_or_default().trim().to_owned(),
        source: "local".to_owned(),
        file,
        url: None,
        updated: Some(now_timestamp()),
    };
    let info = RuleProfileInfo::from(&stored);

    let mut store = read_store().await;
    store.items.push(stored);
    write_store(&store).await?;
    Ok(info)
}

async fn download_rule_yaml(url: &str, use_clash_proxy: bool) -> Result<(Url, String)> {
    let parsed =
        Url::parse(url.trim()).with_context(|| format!("invalid rule profile URL: {}", help::mask_url(url)))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("rule profile URL must start with http:// or https://");
    }
    let proxy = if use_clash_proxy {
        ProxyType::Localhost
    } else {
        ProxyType::None
    };
    let resp = NetworkManager::new()
        .get(parsed.as_str(), proxy, Some(30), None, false)
        .await
        .context("failed to download rule profile")?;
    let status = resp.status();
    if !status.is_success() {
        bail!("failed to download rule profile with HTTP status {status}");
    }
    let body = resp.text().to_owned();
    validate_rule_profile_yaml(&body).map_err(|err| anyhow::anyhow!(err))?;
    Ok((parsed, body))
}

fn infer_name_from_url(url: &Url) -> String {
    url.path()
        .rsplit('/')
        .next()
        .filter(|segment| !segment.trim().is_empty())
        .map(|segment| {
            let decoded = percent_encoding::percent_decode_str(segment).decode_utf8_lossy();
            decoded
                .strip_suffix(".yaml")
                .or_else(|| decoded.strip_suffix(".yml"))
                .unwrap_or(&decoded)
                .trim()
                .to_owned()
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "Remote Rules".to_owned())
}

pub(crate) async fn import_remote_rule_profile(
    url: String,
    name: Option<String>,
    desc: Option<String>,
    use_clash_proxy: bool,
) -> Result<RuleProfileInfo> {
    let (parsed_url, body) = download_rule_yaml(&url, use_clash_proxy).await?;
    let resolved_name = name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| infer_name_from_url(&parsed_url), str::to_owned);

    let _guard = RULE_PROFILES_LOCK.lock().await;
    let dir = dirs::app_rule_profiles_dir()?;
    fs::create_dir_all(&dir).await?;

    let uid = help::get_uid("rp");
    let file = format!("{uid}.yaml");
    let path = rule_profile_file_path(&file)?;
    fs::write(&path, body.as_bytes())
        .await
        .with_context(|| format!("failed to write rule profile \"{file}\""))?;

    let stored = StoredRuleProfile {
        uid,
        name: resolved_name,
        desc: desc.unwrap_or_default().trim().to_owned(),
        source: "remote".to_owned(),
        file,
        url: Some(parsed_url.to_string()),
        updated: Some(now_timestamp()),
    };
    let info = RuleProfileInfo::from(&stored);

    let mut store = read_store().await;
    store.items.push(stored);
    write_store(&store).await?;
    Ok(info)
}

pub(crate) struct SavedRuleContentBackup {
    pub(crate) path: PathBuf,
    pub(crate) previous_content: String,
    pub(crate) was_active: bool,
    pub(crate) info: Option<RuleProfileInfo>,
}

pub(crate) async fn update_remote_rule_profile(uid: &str, use_clash_proxy: bool) -> Result<SavedRuleContentBackup> {
    let (url, file, was_active) = {
        let _guard = RULE_PROFILES_LOCK.lock().await;
        let store = read_store().await;
        let item = store
            .items
            .iter()
            .find(|item| item.uid == uid)
            .ok_or_else(|| anyhow::anyhow!("rule profile \"{uid}\" not found"))?;
        let url = item
            .url
            .clone()
            .ok_or_else(|| anyhow::anyhow!("rule profile \"{uid}\" has no remote URL"))?;
        (url, item.file.clone(), store.current.as_deref() == Some(uid))
    };

    let (_, body) = download_rule_yaml(&url, use_clash_proxy).await?;

    let _guard = RULE_PROFILES_LOCK.lock().await;
    let path = rule_profile_file_path(&file)?;
    let previous_content = fs::read_to_string(&path).await.unwrap_or_default();
    fs::write(&path, body.as_bytes())
        .await
        .with_context(|| format!("failed to write rule profile \"{file}\""))?;

    let mut store = read_store().await;
    let info = if let Some(item) = store.items.iter_mut().find(|item| item.uid == uid) {
        item.updated = Some(now_timestamp());
        Some(RuleProfileInfo::from(&*item))
    } else {
        None
    };
    write_store(&store).await?;

    Ok(SavedRuleContentBackup {
        path,
        previous_content,
        was_active,
        info,
    })
}

pub(crate) async fn read_rule_profile_content(uid: &str) -> Result<String> {
    if let Some(preset) = find_builtin_rule_preset(uid) {
        return Ok(preset.yaml.to_owned());
    }

    let _guard = RULE_PROFILES_LOCK.lock().await;
    let store = read_store().await;
    let item = store
        .items
        .iter()
        .find(|item| item.uid == uid)
        .ok_or_else(|| anyhow::anyhow!("rule profile \"{uid}\" not found"))?;
    let path = rule_profile_file_path(&item.file)?;
    fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read rule profile \"{}\"", path.display()))
}

pub(crate) async fn write_rule_profile_content(uid: &str, content: &str) -> Result<SavedRuleContentBackup> {
    if find_builtin_rule_preset(uid).is_some() {
        bail!("built-in rule presets are read-only; duplicate it to customize");
    }
    validate_rule_profile_yaml(content).map_err(|err| anyhow::anyhow!(err))?;

    let _guard = RULE_PROFILES_LOCK.lock().await;
    let mut store = read_store().await;
    let was_active = store.current.as_deref() == Some(uid);
    let file = {
        let item = store
            .items
            .iter_mut()
            .find(|item| item.uid == uid)
            .ok_or_else(|| anyhow::anyhow!("rule profile \"{uid}\" not found"))?;
        item.updated = Some(now_timestamp());
        item.file.clone()
    };

    let path = rule_profile_file_path(&file)?;
    let previous_content = fs::read_to_string(&path).await.unwrap_or_default();
    fs::write(&path, content.as_bytes())
        .await
        .with_context(|| format!("failed to write rule profile \"{file}\""))?;
    write_store(&store).await?;

    Ok(SavedRuleContentBackup {
        path,
        previous_content,
        was_active,
        info: None,
    })
}

pub(crate) async fn rollback_rule_profile_content(backup: &SavedRuleContentBackup) {
    if let Err(err) = fs::write(&backup.path, backup.previous_content.as_bytes()).await {
        logging!(
            error,
            Type::Config,
            "failed to roll back rule profile {}: {err:#}",
            backup.path.display()
        );
    }
}

pub(crate) async fn delete_rule_profile(uid: &str) -> Result<bool> {
    if find_builtin_rule_preset(uid).is_some() {
        bail!("cannot delete a built-in rule preset");
    }

    let _guard = RULE_PROFILES_LOCK.lock().await;
    let mut store = read_store().await;
    let idx = store
        .items
        .iter()
        .position(|item| item.uid == uid)
        .ok_or_else(|| anyhow::anyhow!("rule profile \"{uid}\" not found"))?;
    let removed = store.items.remove(idx);
    let was_active = store.current.as_deref() == Some(uid);
    if was_active {
        store.current = None;
    }
    write_store(&store).await?;

    if let Ok(path) = rule_profile_file_path(&removed.file)
        && path.exists()
        && let Err(err) = fs::remove_file(&path).await
    {
        logging!(
            warn,
            Type::Config,
            "failed to remove rule profile file {}: {err:#}",
            path.display()
        );
    }

    Ok(was_active)
}
