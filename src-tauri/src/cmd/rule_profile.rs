use super::{CmdResult, WithErrorCode as _, coded_error};
use crate::cmd::validate::{ValidationNoticeTarget, handle_validation_notice};
use crate::config::{
    profiles::PROFILE_WRITE_LOCK,
    rule_profiles::{self, RuleProfileInfo, RuleProfilesState},
};
use crate::core::{CoreManager, handle, validate::ValidationOutcome};
use clash_verge_logging::{Type, logging};

async fn apply_runtime_rule_change() -> anyhow::Result<ValidationOutcome> {
    CoreManager::global().update_config_forced().await
}

#[tauri::command]
#[specta::specta]
pub async fn get_rule_profiles() -> CmdResult<RuleProfilesState> {
    Ok(rule_profiles::get_rule_profiles_state().await)
}

#[tauri::command]
#[specta::specta]
pub async fn select_rule_profile(uid: Option<String>) -> CmdResult<ValidationOutcome> {
    let _write_guard = PROFILE_WRITE_LOCK.lock().await;
    let previous = rule_profiles::set_current_rule_profile(uid)
        .await
        .with_error_code("RULE_PROFILE_SELECT_FAILED")?;

    match apply_runtime_rule_change().await {
        Ok(outcome) if outcome.is_valid() => {
            handle::Handle::refresh_clash();
            Ok(outcome)
        }
        Ok(outcome) => {
            if let Err(err) = rule_profiles::restore_current_rule_profile(previous).await {
                logging!(error, Type::Cmd, "failed to restore rule profile selection: {err:#}");
            }
            if !matches!(outcome, ValidationOutcome::Busy) {
                handle_validation_notice(&outcome, ValidationNoticeTarget::Runtime, "规则配置");
            }
            Ok(outcome)
        }
        Err(err) => {
            if let Err(restore_err) = rule_profiles::restore_current_rule_profile(previous).await {
                logging!(
                    error,
                    Type::Cmd,
                    "failed to restore rule profile selection: {restore_err:#}"
                );
            }
            Err(coded_error("RULE_PROFILE_SELECT_FAILED", format!("{err:#}")))
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn create_rule_profile(name: String, desc: Option<String>, content: String) -> CmdResult<RuleProfileInfo> {
    rule_profiles::create_local_rule_profile(name, desc, content)
        .await
        .with_error_code("RULE_PROFILE_CREATE_FAILED")
}

#[tauri::command]
#[specta::specta]
pub async fn import_rule_profile(
    url: String,
    name: Option<String>,
    desc: Option<String>,
    use_clash_proxy: Option<bool>,
) -> CmdResult<RuleProfileInfo> {
    rule_profiles::import_remote_rule_profile(url, name, desc, use_clash_proxy.unwrap_or(false))
        .await
        .with_error_code("RULE_PROFILE_IMPORT_FAILED")
}

#[tauri::command]
#[specta::specta]
pub async fn update_rule_profile(uid: String, use_clash_proxy: Option<bool>) -> CmdResult<RuleProfileInfo> {
    let _write_guard = PROFILE_WRITE_LOCK.lock().await;
    let backup = rule_profiles::update_remote_rule_profile(&uid, use_clash_proxy.unwrap_or(false))
        .await
        .with_error_code("RULE_PROFILE_UPDATE_FAILED")?;

    if backup.was_active {
        match apply_runtime_rule_change().await {
            Ok(outcome) if outcome.is_valid() => {
                handle::Handle::refresh_clash();
            }
            Ok(outcome) => {
                rule_profiles::rollback_rule_profile_content(&backup).await;
                if !matches!(outcome, ValidationOutcome::Busy) {
                    handle_validation_notice(&outcome, ValidationNoticeTarget::Runtime, "规则配置");
                }
                return Err(coded_error("RULE_PROFILE_UPDATE_FAILED", outcome));
            }
            Err(err) => {
                rule_profiles::rollback_rule_profile_content(&backup).await;
                return Err(coded_error("RULE_PROFILE_UPDATE_FAILED", format!("{err:#}")));
            }
        }
    }

    backup
        .info
        .ok_or_else(|| coded_error("RULE_PROFILE_UPDATE_FAILED", "rule profile disappeared during update"))
}

#[tauri::command]
#[specta::specta]
pub async fn read_rule_profile_content(uid: String) -> CmdResult<String> {
    rule_profiles::read_rule_profile_content(&uid)
        .await
        .with_error_code("RULE_PROFILE_READ_FAILED")
}

#[tauri::command]
#[specta::specta]
pub async fn save_rule_profile_content(uid: String, content: String) -> CmdResult<ValidationOutcome> {
    let _write_guard = PROFILE_WRITE_LOCK.lock().await;
    let backup = rule_profiles::write_rule_profile_content(&uid, &content)
        .await
        .with_error_code("RULE_PROFILE_SAVE_FAILED")?;

    if !backup.was_active {
        return Ok(ValidationOutcome::Valid);
    }

    match apply_runtime_rule_change().await {
        Ok(outcome) if outcome.is_valid() => {
            handle::Handle::refresh_clash();
            Ok(outcome)
        }
        Ok(outcome) => {
            rule_profiles::rollback_rule_profile_content(&backup).await;
            if !matches!(outcome, ValidationOutcome::Busy) {
                handle_validation_notice(&outcome, ValidationNoticeTarget::Runtime, "规则配置");
            }
            Ok(outcome)
        }
        Err(err) => {
            rule_profiles::rollback_rule_profile_content(&backup).await;
            Err(coded_error("RULE_PROFILE_SAVE_FAILED", format!("{err:#}")))
        }
    }
}

#[tauri::command]
#[specta::specta]
pub async fn delete_rule_profile(uid: String) -> CmdResult<ValidationOutcome> {
    let _write_guard = PROFILE_WRITE_LOCK.lock().await;
    let was_active = rule_profiles::delete_rule_profile(&uid)
        .await
        .with_error_code("RULE_PROFILE_DELETE_FAILED")?;

    if !was_active {
        return Ok(ValidationOutcome::Valid);
    }

    match apply_runtime_rule_change().await {
        Ok(outcome) if outcome.is_valid() => {
            handle::Handle::refresh_clash();
            Ok(outcome)
        }
        Ok(outcome) => {
            if !matches!(outcome, ValidationOutcome::Busy) {
                handle_validation_notice(&outcome, ValidationNoticeTarget::Runtime, "规则配置");
            }
            Ok(outcome)
        }
        Err(err) => Err(coded_error("RULE_PROFILE_DELETE_FAILED", format!("{err:#}"))),
    }
}
