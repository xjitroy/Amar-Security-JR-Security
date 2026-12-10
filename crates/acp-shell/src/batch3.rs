//! Typed Shizuku command specs and parsers for Batch 3:
//! runtime permissions, AppOps, app manager (freeze/uninstall/force-stop), and network policy.

use crate::{
    validate_package_name, validate_safe_token, validate_user_id, PrivilegedOpCode,
    ShellCommandSpec, ShellError,
};
use std::collections::HashMap;

const DEFAULT_TIMEOUT_MS: u64 = 10_000;

pub fn build_permission_grant_op(
    pkg: &str,
    user_id: i32,
    permission: &str,
    grant: bool,
) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    validate_safe_token(permission)?;
    Ok(ShellCommandSpec {
        op: if grant {
            PrivilegedOpCode::GrantRuntimePermission
        } else {
            PrivilegedOpCode::RevokeRuntimePermission
        },
        args: vec![
            if grant { "grant" } else { "revoke" }.into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
            permission.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn build_force_stop_op(pkg: &str, user_id: i32) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::ForceStopPackage,
        args: vec![
            "force-stop".into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn build_set_enabled_op(
    pkg: &str,
    user_id: i32,
    enable: bool,
) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::SetPackageEnabledState,
        args: vec![
            if enable { "enable" } else { "disable-user" }.into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn build_uninstall_user_op(pkg: &str, user_id: i32) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::UninstallPackageForUser,
        args: vec![
            "uninstall".into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn build_install_existing_op(pkg: &str, user_id: i32) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::InstallExistingPackageForUser,
        args: vec![
            "install-existing".into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn build_clear_data_op(pkg: &str, user_id: i32) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::ClearPackageData,
        args: vec![
            "clear".into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn build_read_netpolicy_uid_op(uid: i32) -> Result<ShellCommandSpec, ShellError> {
    if uid < 0 {
        return Err(ShellError::InvalidUserId(uid));
    }
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::ReadNetPolicy,
        args: vec!["netpolicy".into(), "get".into(), "uid-policy".into(), uid.to_string()],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn build_set_netpolicy_metered_op(uid: i32, restrict_metered: bool) -> Result<ShellCommandSpec, ShellError> {
    if uid < 0 {
        return Err(ShellError::InvalidUserId(uid));
    }
    let op_verb = if restrict_metered { "add" } else { "remove" };
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::SetNetPolicyUid,
        args: vec![
            "netpolicy".into(),
            op_verb.into(),
            "restrict-background-blacklist".into(),
            uid.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn build_set_data_saver_whitelist_op(uid: i32, allow: bool) -> Result<ShellCommandSpec, ShellError> {
    if uid < 0 {
        return Err(ShellError::InvalidUserId(uid));
    }
    let op_verb = if allow { "add" } else { "remove" };
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::SetNetPolicyUid,
        args: vec![
            "netpolicy".into(),
            op_verb.into(),
            "restrict-background-whitelist".into(),
            uid.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

/// Parses full `cmd appops get --user <u> <pkg>` into `op_name -> mode`.
pub fn parse_all_appops(stdout: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let clean = trimmed.strip_prefix("Uid mode:").map(str::trim).unwrap_or(trimmed);
        if let Some((op, rest)) = clean.split_once(':') {
            let op_name = op.trim();
            if op_name.chars().all(|c| c.is_ascii_uppercase() || c == '_') && !op_name.is_empty() {
                if let Some(mode) = rest
                    .trim()
                    .split(|c: char| c.is_whitespace() || c == ';')
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    map.insert(op_name.to_string(), mode.to_lowercase());
                }
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiple_appops_lines_and_builds_netpolicy() {
        let stdout = "Uid mode: CAMERA: ignore; time=+1m\nRUN_ANY_IN_BACKGROUND: allow\nSYSTEM_ALERT_WINDOW: default\n";
        let ops = parse_all_appops(stdout);
        assert_eq!(ops.get("CAMERA").map(String::as_str), Some("ignore"));
        assert_eq!(ops.get("RUN_ANY_IN_BACKGROUND").map(String::as_str), Some("allow"));
        assert_eq!(ops.get("SYSTEM_ALERT_WINDOW").map(String::as_str), Some("default"));

        let np = build_set_netpolicy_metered_op(10123, true).unwrap();
        assert_eq!(np.args, vec!["netpolicy", "add", "restrict-background-blacklist", "10123"]);
    }
}
