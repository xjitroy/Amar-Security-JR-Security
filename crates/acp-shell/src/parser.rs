//! Defensive parsers for Android `appops`, `deviceidle`, `standby-bucket`, and `pm` output.

use acp_core::BgMode;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedBgState {
    pub run_any_in_background: Option<String>,
    pub deviceidle_whitelisted: bool,
    pub standby_bucket: Option<String>,
    pub derived_bg_mode: Option<BgMode>,
}

/// Parses `cmd appops get --user <u > <pkg>` output for `RUN_ANY_IN_BACKGROUND`.
pub fn parse_appop_mode(stdout: &str, op_name: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(op_name) {
            if let Some(colon_pos) = rest.find(':') {
                let after = rest[colon_pos + 1..].trim();
                let mode = after
                    .split(|c: char| c.is_whitespace() || c == ';')
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                return Some(mode.to_lowercase());
            }
        }
    }
    if stdout.contains("No operations.") {
        return Some("default".to_string());
    }
    None
}

/// Parses `cmd deviceidle whitelist` output into a set of whitelisted package names.
/// Lines typically look like: `system,com.android.providers.downloads,1000` or `user,com.whatsapp,10123`.
pub fn parse_deviceidle_whitelist(stdout: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').collect();
        if parts.len() >= 2 && parts[1].contains('.') {
            set.insert(parts[1].trim().to_string());
        }
    }
    set
}

/// Parses `am get-standby-bucket --user <u> <pkg>` numeric or named bucket.
pub fn parse_standby_bucket(stdout: &str) -> Option<String> {
    let token = stdout.split_whitespace().last()?.trim();
    let mapped = match token {
        "5" | "exempted" => "exempted",
        "10" | "active" => "active",
        "20" | "working_set" => "working_set",
        "30" | "frequent" => "frequent",
        "40" | "rare" => "rare",
        "45" | "restricted" => "restricted",
        "50" | "never" => "never",
        other if !other.is_empty() => return Some(other.to_lowercase()),
        _ => return None,
    };
    Some(mapped.to_string())
}

/// Derives effective `BgMode` from independent readbacks without guessing.
pub fn derive_bg_state(
    appops_stdout: Option<&str>,
    whitelist_stdout: Option<&str>,
    bucket_stdout: Option<&str>,
    pkg: &str,
) -> ParsedBgState {
    let run_any = appops_stdout.and_then(|s| parse_appop_mode(s, "RUN_ANY_IN_BACKGROUND"));
    let whitelisted = whitelist_stdout
        .map(|s| parse_deviceidle_whitelist(s).contains(pkg))
        .unwrap_or(false);
    let bucket = bucket_stdout.and_then(parse_standby_bucket);

    let derived = match (run_any.as_deref(), whitelisted) {
        (Some("ignore" | "deny"), false) => Some(BgMode::Restricted),
        (Some("allow"), true) => Some(BgMode::Allow),
        (Some("default" | "allow"), false) => Some(BgMode::Smart),
        (_, true) => Some(BgMode::Allow),
        _ => None,
    };

    ParsedBgState {
        run_any_in_background: run_any,
        deviceidle_whitelisted: whitelisted,
        standby_bucket: bucket,
        derived_bg_mode: derived,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_appops_whitelist_and_bucket() {
        let appops = "Uid mode: COARSE_LOCATION: ignore\nRUN_ANY_IN_BACKGROUND: ignore; time=+2m10s ago\n";
        let wl = "system-excidle,com.android.shell,2000\nuser,com.whatsapp,10234\n";
        let bucket = "45\n";

        let st = derive_bg_state(Some(appops), Some(wl), Some(bucket), "com.facebook.orca");
        assert_eq!(st.run_any_in_background.as_deref(), Some("ignore"));
        assert!(!st.deviceidle_whitelisted);
        assert_eq!(st.standby_bucket.as_deref(), Some("restricted"));
        assert_eq!(st.derived_bg_mode, Some(BgMode::Restricted));

        let wa = derive_bg_state(Some("No operations.\n"), Some(wl), Some("10"), "com.whatsapp");
        assert!(wa.deviceidle_whitelisted);
        assert_eq!(wa.derived_bg_mode, Some(BgMode::Allow));
    }
}
