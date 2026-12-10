//! Defensive parsers for Android dumpsys power/process/job/alarm diagnostics (F042-F053).
//! Marks missing/redacted fields as None rather than inventing zeros.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppPowerSample {
    pub package_name: String,
    pub uid: Option<i32>,
    pub estimated_mah: Option<f32>,
    pub cpu_time_ms: Option<u64>,
    pub wakelock_ms: Option<u64>,
    pub scheduled_jobs: u32,
    pub wakeup_alarms: u32,
    pub standby_bucket: Option<String>,
    pub active_services: u32,
    pub rss_kb: Option<u64>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PowerDiagnosticsReport {
    pub samples: Vec<AppPowerSample>,
    pub screen_on_time_ms: Option<u64>,
    pub measurement_window: String,
    pub source_note: String,
    pub observed_at_ms: i64,
}

/// Parses `dumpsys batterystats --checkin` or summary lines defensively for estimated mAh per UID/pkg.
pub fn parse_batterystats_estimates(stdout: &str) -> HashMap<i32, f32> {
    let mut uid_mah: HashMap<i32, f32> = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        // Match lines like "Uid u0a123: 14.2 ( cpu=..." or "Uid 10123: 5.10 ..."
        if let Some(rest) = trimmed.strip_prefix("Uid ") {
            if let Some((uid_part, val_part)) = rest.split_once(':') {
                let uid = parse_android_uid_token(uid_part.trim());
                let mah = val_part
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<f32>().ok());
                if let (Some(u), Some(m)) = (uid, mah) {
                    uid_mah.insert(u, m);
                }
            }
        }
    }
    uid_mah
}

/// Counts scheduled jobs per package from `dumpsys jobscheduler` output.
pub fn parse_jobscheduler_counts(stdout: &str) -> HashMap<String, u32> {
    let mut counts: HashMap<String, u32> = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("JOB #") {
            // Example: "JOB #u0a123/42: 1234abcd com.example.app/.SyncJob"
            if let Some(pkg) = trimmed
                .split_whitespace()
                .find(|tok| tok.contains('/') && tok.contains('.'))
                .and_then(|tok| tok.split('/').next())
            {
                *counts.entry(pkg.to_string()).or_insert(0) += 1;
            }
        }
    }
    counts
}

/// Counts wakeup alarms per package from `dumpsys alarm` output.
pub fn parse_alarm_counts(stdout: &str) -> HashMap<String, u32> {
    let mut counts: HashMap<String, u32> = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.contains("RTC_WAKEUP") || trimmed.contains("ELAPSED_REALTIME_WAKEUP") {
            for token in trimmed.split_whitespace() {
                if token.contains('.') && !token.starts_with("android.") {
                    let clean = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '_');
                    if clean.contains('.') {
                        *counts.entry(clean.to_string()).or_insert(0) += 1;
                        break;
                    }
                }
            }
        }
    }
    counts
}

/// Parses `dumpsys meminfo` summary lines (`123,456K: com.example.app (pid 1234)`).
pub fn parse_meminfo_rss_kb(stdout: &str) -> HashMap<String, u64> {
    let mut mem: HashMap<String, u64> = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((kb_part, rest)) = trimmed.split_once("K:") {
            let digits: String = kb_part.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(kb) = digits.parse::<u64>() {
                if let Some(pkg) = rest
                    .split_whitespace()
                    .next()
                    .map(|s| s.split(':').next().unwrap_or(s))
                {
                    if pkg.contains('.') {
                        *mem.entry(pkg.to_string()).or_insert(0) += kb;
                    }
                }
            }
        }
    }
    mem
}

fn parse_android_uid_token(tok: &str) -> Option<i32> {
    if let Ok(v) = tok.parse::<i32>() {
        return Some(v);
    }
    // u0a123 => 10123
    if let Some(idx) = tok.find('a') {
        if let Ok(app_id) = tok[idx + 1..].parse::<i32>() {
            return Some(10_000 + app_id);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_batterystats_jobs_alarms_and_meminfo_defensively() {
        let bstats = "  Uid u0a120: 18.45 ( cpu=10s )\n  Uid 1000: 4.10\n";
        let mah = parse_batterystats_estimates(bstats);
        assert_eq!(mah.get(&10120).copied(), Some(18.45));
        assert_eq!(mah.get(&1000).copied(), Some(4.10));

        let jobs = "JOB #u0a120/1: abcd com.example.app/.Worker\nJOB #u0a120/2: ef01 com.example.app/.Sync\n";
        assert_eq!(parse_jobscheduler_counts(jobs).get("com.example.app"), Some(&2));

        let alarms = "RTC_WAKEUP #0: Alarm{123 type 0 origWhen 1000 com.example.app}\n";
        assert_eq!(parse_alarm_counts(alarms).get("com.example.app"), Some(&1));

        let mem = "  84,210K: com.example.app (pid 4421 / activities)\n";
        assert_eq!(parse_meminfo_rss_kb(mem).get("com.example.app"), Some(&84210));
    }
}
