//! Typed Shizuku command specification and output parsers.
//! Enforces strict allowlisted op codes and validated argument arrays (no arbitrary shell).

pub mod batch3;
pub mod ops;
pub mod parser;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ShellError {
    #[error("invalid package name: {0}")]
    InvalidPackageName(String),
    #[error("invalid user id: {0}")]
    InvalidUserId(i32),
    #[error("invalid argument: {0}")]
    InvalidArg(String),
    #[error("unsupported operation: {0}")]
    UnsupportedOperation(String),
}

/// Typed privileged operations supported by UserService `IPrivilegedOps`.
/// Never accepts arbitrary shell commands or `sh -c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrivilegedOpCode {
    ProbeCapabilities,
    ReadAppOps,
    SetAppOpMode,
    ReadDeviceIdleWhitelist,
    SetDeviceIdleWhitelist,
    ReadStandbyBucket,
    SetStandbyBucket,
    GrantRuntimePermission,
    RevokeRuntimePermission,
    ReadPackageList,
    ForceStopPackage,
    SetPackageEnabledState,
    UninstallPackageForUser,
    InstallExistingPackageForUser,
    ClearPackageData,
    DumpSysService,
    ReadNetPolicy,
    SetNetPolicyUid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellCommandSpec {
    pub op: PrivilegedOpCode,
    pub args: Vec<String>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

/// Validates an Android package name strictly: `[a-zA-Z0-9_]+(\.[a-zA-Z0-9_]+)+`.
pub fn validate_package_name(pkg: &str) -> Result<(), ShellError> {
    if pkg.is_empty() || pkg.len() > 255 || !pkg.contains('.') {
        return Err(ShellError::InvalidPackageName(pkg.to_string()));
    }
    for segment in pkg.split('.') {
        if segment.is_empty()
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(ShellError::InvalidPackageName(pkg.to_string()));
        }
    }
    Ok(())
}

/// Validates an identifier token such as an AppOp name or permission token.
pub fn validate_safe_token(token: &str) -> Result<(), ShellError> {
    if token.is_empty()
        || token.len() > 128
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':'))
    {
        return Err(ShellError::InvalidArg(token.to_string()));
    }
    Ok(())
}

pub fn validate_user_id(user_id: i32) -> Result<(), ShellError> {
    if !(0..=9999).contains(&user_id) {
        return Err(ShellError::InvalidUserId(user_id));
    }
    Ok(())
}

pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_shell_injection_in_package_names_and_tokens() {
        assert!(validate_package_name("com.whatsapp").is_ok());
        assert!(validate_package_name("com.example.app_1").is_ok());
        assert!(validate_package_name("com.whatsapp;rm -rf /").is_err());
        assert!(validate_package_name("$(whoami).pkg").is_err());
        assert!(validate_package_name("singleword").is_err());
        assert!(validate_package_name("").is_err());
        assert!(validate_safe_token("RUN_ANY_IN_BACKGROUND").is_ok());
        assert!(validate_safe_token("OP;id").is_err());
    }

    #[test]
    fn validates_user_ids() {
        assert!(validate_user_id(0).is_ok());
        assert!(validate_user_id(10).is_ok());
        assert!(validate_user_id(-1).is_err());
    }
}
