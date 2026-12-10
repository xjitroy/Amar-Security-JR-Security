//! Typed Shizuku command specification builders (allowlisted op codes + validated arg arrays).

use crate::{validate_package_name, validate_safe_token, validate_user_id, PrivilegedOpCode, ShellCommandSpec, ShellError};
use acp_core::{BgMode, NtMode};

const DEFAULT_TIMEOUT_MS: u64 = 10_000;

pub fn probe_deviceidle_whitelist() -> ShellCommandSpec {
    ShellCommandSpec {
        op: PrivilegedOpCode::ReadDeviceIdleWhitelist,
        args: vec!["deviceidle".into(), "whitelist".into()],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    }
}

pub fn read_appops(pkg: &str, user_id: i32) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::ReadAppOps,
        args: vec![
            "appops".into(),
            "get".into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn set_appop_mode(
    pkg: &str,
    user_id: i32,
    op_name: &str,
    mode: &str,
) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    validate_safe_token(op_name)?;
    if !matches!(mode, "allow" | "ignore" | "deny" | "default" | "foreground") {
        return Err(ShellError::InvalidArg(mode.to_string()));
    }
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::SetAppOpMode,
        args: vec![
            "appops".into(),
            "set".into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
            op_name.to_string(),
            mode.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn set_deviceidle_whitelist(pkg: &str, add: bool) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    let prefix = if add { "+" } else { "-" };
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::SetDeviceIdleWhitelist,
        args: vec![
            "deviceidle".into(),
            "whitelist".into(),
            format!("{prefix}{pkg}"),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn read_standby_bucket(pkg: &str, user_id: i32) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::ReadStandbyBucket,
        args: vec![
            "get-standby-bucket".into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

pub fn set_standby_bucket(
    pkg: &str,
    user_id: i32,
    bucket: &str,
) -> Result<ShellCommandSpec, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    if !matches!(bucket, "active" | "working_set" | "frequent" | "rare" | "restricted") {
        return Err(ShellError::InvalidArg(bucket.to_string()));
    }
    Ok(ShellCommandSpec {
        op: PrivilegedOpCode::SetStandbyBucket,
        args: vec![
            "set-standby-bucket".into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
            bucket.to_string(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    })
}

/// Builds the ordered list of typed Shizuku specs for setting Background mode.
pub fn build_background_mode_ops(
    pkg: &str,
    user_id: i32,
    target: BgMode,
) -> Result<Vec<ShellCommandSpec>, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    match target {
        BgMode::Keep => Ok(vec![]),
        BgMode::Allow => Ok(vec![
            set_appop_mode(pkg, user_id, "RUN_ANY_IN_BACKGROUND", "allow")?,
            set_deviceidle_whitelist(pkg, true)?,
            set_standby_bucket(pkg, user_id, "active")?,
        ]),
        BgMode::Smart => Ok(vec![
            set_appop_mode(pkg, user_id, "RUN_ANY_IN_BACKGROUND", "default")?,
            set_deviceidle_whitelist(pkg, false)?,
            set_standby_bucket(pkg, user_id, "working_set")?,
        ]),
        BgMode::Restricted => Ok(vec![
            set_appop_mode(pkg, user_id, "RUN_ANY_IN_BACKGROUND", "ignore")?,
            set_deviceidle_whitelist(pkg, false)?,
            set_standby_bucket(pkg, user_id, "restricted")?,
        ]),
    }
}

/// Builds a typed permission op for Notification control (API 33+ POST_NOTIFICATIONS only).
pub fn build_notification_ops(
    pkg: &str,
    user_id: i32,
    target: NtMode,
    sdk_int: i32,
    post_notifications_declared: bool,
) -> Result<Vec<ShellCommandSpec>, ShellError> {
    validate_package_name(pkg)?;
    validate_user_id(user_id)?;
    if target == NtMode::Keep {
        return Ok(vec![]);
    }
    if sdk_int < 33 || !post_notifications_declared {
        return Err(ShellError::UnsupportedOperation(
            "POST_NOTIFICATIONS runtime toggle requires API 33+ and declared permission; use native Settings fallback".into(),
        ));
    }
    let op = match target {
        NtMode::On => PrivilegedOpCode::GrantRuntimePermission,
        NtMode::Off => PrivilegedOpCode::RevokeRuntimePermission,
        NtMode::Keep => unreachable!(),
    };
    let verb = match target {
        NtMode::On => "grant",
        NtMode::Off => "revoke",
        NtMode::Keep => unreachable!(),
    };
    Ok(vec![ShellCommandSpec {
        op,
        args: vec![
            verb.into(),
            "--user".into(),
            user_id.to_string(),
            pkg.to_string(),
            "android.permission.POST_NOTIFICATIONS".into(),
        ],
        timeout_ms: DEFAULT_TIMEOUT_MS,
    }])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_typed_bg_ops_for_all_three_modes() {
        let allow = build_background_mode_ops("com.whatsapp", 0, BgMode::Allow).unwrap();
        assert_eq!(allow.len(), 3);
        assert_eq!(allow[0].args.last().unwrap(), "allow");
        assert_eq!(allow[1].args.last().unwrap(), "+com.whatsapp");

        let restricted = build_background_mode_ops("com.facebook.orca", 0, BgMode::Restricted).unwrap();
        assert_eq!(restricted[0].args.last().unwrap(), "ignore");
        assert_eq!(restricted[1].args.last().unwrap(), "-com.facebook.orca");
        assert_eq!(restricted[2].args.last().unwrap(), "restricted");
    }

    #[test]
    fn notification_ops_reject_pre_api33_or_undeclared() {
        assert!(build_notification_ops("com.example.a", 0, NtMode::Off, 32, true).is_err());
        assert!(build_notification_ops("com.example.a", 0, NtMode::Off, 36, false).is_err());
        let ops = build_notification_ops("com.example.a", 0, NtMode::Off, 36, true).unwrap();
        assert_eq!(ops[0].args[0], "revoke");
        assert_eq!(ops[0].args[4], "android.permission.POST_NOTIFICATIONS");
    }
}
