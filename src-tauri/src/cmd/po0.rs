use super::{CmdResult, WithErrorCode as _};
use crate::config::po0::{self, Po0EntryInput};
use crate::core::{
    CoreManager, handle,
    po0::{Po0EntryStatus, Po0Manager, Po0StateView},
};
use clash_verge_logging::{Type, logging};

async fn refresh_core_for_bypass_change() {
    match CoreManager::global().update_config_forced().await {
        Ok(outcome) if outcome.is_valid() => {
            handle::Handle::refresh_clash();
        }
        Ok(outcome) => {
            logging!(
                warn,
                Type::Cmd,
                "[PO0] Config validation failed while refreshing direct bypass rules: {outcome}"
            );
        }
        Err(err) => {
            logging!(warn, Type::Cmd, "[PO0] Failed to refresh direct bypass rules: {err:#}");
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn get_po0_state() -> CmdResult<Po0StateView> {
    Ok(Po0Manager::global().get_state().await)
}

#[tauri::command]
#[specta::specta]
pub async fn update_po0_settings(auto_confirm_enabled: bool, confirm_interval_seconds: u64) -> CmdResult<Po0StateView> {
    po0::update_po0_settings(auto_confirm_enabled, confirm_interval_seconds)
        .await
        .with_error_code("PO0_SETTINGS_UPDATE_FAILED")?;
    Po0Manager::global().notify_config_changed();
    Ok(Po0Manager::global().get_state().await)
}

#[tauri::command]
#[specta::specta]
pub async fn upsert_po0_entry(entry: Po0EntryInput) -> CmdResult<Po0StateView> {
    let (_, hosts_changed) = po0::upsert_po0_entry(entry)
        .await
        .with_error_code("PO0_ENTRY_SAVE_FAILED")?;
    if hosts_changed {
        refresh_core_for_bypass_change().await;
    }
    Po0Manager::global().notify_config_changed();
    Ok(Po0Manager::global().get_state().await)
}

#[tauri::command]
#[specta::specta]
pub async fn delete_po0_entry(uid: String) -> CmdResult<Po0StateView> {
    let (_, hosts_changed) = po0::delete_po0_entry(&uid)
        .await
        .with_error_code("PO0_ENTRY_DELETE_FAILED")?;
    Po0Manager::global().prune_status(&uid);
    if hosts_changed {
        refresh_core_for_bypass_change().await;
    }
    Po0Manager::global().notify_config_changed();
    Ok(Po0Manager::global().get_state().await)
}

#[tauri::command]
#[specta::specta]
pub async fn check_po0_entry(uid: String) -> CmdResult<Po0EntryStatus> {
    Po0Manager::global()
        .check_entry_by_uid(&uid)
        .await
        .with_error_code("PO0_CHECK_FAILED")
}

#[tauri::command]
#[specta::specta]
pub async fn whitelist_po0_entry(uid: String, force_add: Option<bool>) -> CmdResult<Po0EntryStatus> {
    Po0Manager::global()
        .whitelist_entry_by_uid(&uid, force_add.unwrap_or(true))
        .await
        .with_error_code("PO0_WHITELIST_FAILED")
}

#[tauri::command]
#[specta::specta]
pub async fn confirm_active_po0_entries() -> CmdResult<Po0StateView> {
    Ok(Po0Manager::global().confirm_active_entries(false).await)
}
