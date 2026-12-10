//! SQLite persistence layer using bundled rusqlite.
//! Stores inventory snapshots, capabilities, transaction journals, user overrides, and snapshots.

use acp_backup::ConfigSnapshot;
use acp_core::automation::AutomationRule;
use acp_core::inventory::AppInventoryView;
use acp_core::transaction::{
    ChangeOutcome, JournalItem, RollbackStatus, TransactionJournal, TransactionStatus,
};
use acp_core::{AppKey, CapabilityRecord, CapabilityStatus};
use acp_net::{FirewallRule, FlowMetadata};
use acp_power::dumpsys::AppPowerSample;
use acp_power::PowerProfileConfig;
use rusqlite::{params, Connection};
use std::path::Path;
use thiserror::Error;

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CURRENT_SCHEMA_VERSION: i32 = 5;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub struct AcpDatabase {
    conn: Connection,
}

impl AcpDatabase {
    pub fn open_in_memory() -> Result<Self, DbError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    pub fn open_path(path: impl AsRef<Path>) -> Result<Self, DbError> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, DbError> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS schema_migrations (
                 version INTEGER PRIMARY KEY,
                 applied_at INTEGER NOT NULL
             );",
        )?;
        let existing: Option<i32> = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r.get(0))
            .ok()
            .flatten();
        let current = existing.unwrap_or(0);
        if current < 1 {
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, strftime('%s','now'))",
                [],
            )?;
        }
        if current < 2 {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS app_inventory (
                     user_id INTEGER NOT NULL,
                     package_name TEXT NOT NULL,
                     signing_digest TEXT NOT NULL,
                     system_origin TEXT NOT NULL,
                     system_class TEXT NOT NULL,
                     evidence TEXT NOT NULL,
                     payload_json TEXT NOT NULL,
                     updated_at_ms INTEGER NOT NULL,
                     PRIMARY KEY (user_id, package_name)
                 );
                 CREATE TABLE IF NOT EXISTS user_overrides (
                     user_id INTEGER NOT NULL,
                     package_name TEXT NOT NULL,
                     signing_digest TEXT NOT NULL,
                     user_protected INTEGER NOT NULL DEFAULT 0,
                     system_inclusion_approved INTEGER NOT NULL DEFAULT 0,
                     updated_at_ms INTEGER NOT NULL,
                     PRIMARY KEY (user_id, package_name, signing_digest)
                 );
                 CREATE TABLE IF NOT EXISTS capabilities (
                     device_fingerprint TEXT NOT NULL,
                     api_level INTEGER NOT NULL,
                     user_id INTEGER NOT NULL,
                     backend TEXT NOT NULL,
                     operation TEXT NOT NULL,
                     status TEXT NOT NULL,
                     reason TEXT NOT NULL,
                     evidence_time_ms INTEGER NOT NULL,
                     PRIMARY KEY (device_fingerprint, api_level, user_id, backend, operation)
                 );
                 CREATE TABLE IF NOT EXISTS transaction_journals (
                     plan_id TEXT PRIMARY KEY,
                     scope_label TEXT NOT NULL,
                     status TEXT NOT NULL,
                     created_at_ms INTEGER NOT NULL,
                     approved_at_ms INTEGER,
                     completed_at_ms INTEGER,
                     system_inclusion_approved INTEGER NOT NULL DEFAULT 0
                 );
                 CREATE TABLE IF NOT EXISTS journal_items (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     plan_id TEXT NOT NULL REFERENCES transaction_journals(plan_id) ON DELETE CASCADE,
                     user_id INTEGER NOT NULL,
                     package_name TEXT NOT NULL,
                     signing_digest TEXT NOT NULL,
                     field TEXT NOT NULL,
                     before_val TEXT NOT NULL,
                     intended_val TEXT NOT NULL,
                     actual_val TEXT,
                     outcome TEXT NOT NULL,
                     error_code TEXT,
                     rollback_status TEXT NOT NULL
                 );
                 INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, strftime('%s','now'));",
            )?;
        }
        if current < 3 {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS power_profiles (
                     id TEXT PRIMARY KEY,
                     name TEXT NOT NULL,
                     config_json TEXT NOT NULL,
                     updated_at_ms INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS power_samples (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     package_name TEXT NOT NULL,
                     uid INTEGER,
                     estimated_mah REAL,
                     scheduled_jobs INTEGER NOT NULL DEFAULT 0,
                     wakeup_alarms INTEGER NOT NULL DEFAULT 0,
                     rss_kb INTEGER,
                     observed_at_ms INTEGER NOT NULL
                 );
                 INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (3, strftime('%s','now'));",
            )?;
        }
        if current < 4 {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS firewall_rules (
                     id TEXT PRIMARY KEY,
                     uid INTEGER,
                     endpoint TEXT,
                     action TEXT NOT NULL,
                     temporary_until_ms INTEGER
                 );
                 CREATE TABLE IF NOT EXISTS flow_metadata (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     uid INTEGER,
                     attribution TEXT NOT NULL,
                     protocol TEXT NOT NULL,
                     dst_ip TEXT NOT NULL,
                     dst_port INTEGER NOT NULL,
                     hostname TEXT,
                     tx_bytes INTEGER NOT NULL,
                     rx_bytes INTEGER NOT NULL,
                     observed_at_ms INTEGER NOT NULL
                 );
                 INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (4, strftime('%s','now'));",
            )?;
        }
        if current < 5 {
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS snapshots (
                     id TEXT PRIMARY KEY,
                     label TEXT NOT NULL,
                     created_at_ms INTEGER NOT NULL,
                     source TEXT NOT NULL,
                     payload_json TEXT NOT NULL,
                     digest_sha256 TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS automation_rules (
                     id TEXT PRIMARY KEY,
                     name TEXT NOT NULL,
                     enabled INTEGER NOT NULL DEFAULT 1,
                     rule_json TEXT NOT NULL
                 );
                 INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (5, strftime('%s','now'));",
            )?;
        }
        Ok(Self { conn })
    }

    pub fn schema_version(&self) -> Result<i32, DbError> {
        let v: i32 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?;
        Ok(v)
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn replace_inventory(
        &mut self,
        user_id: i32,
        items: &[AppInventoryView],
        now_ms: i64,
    ) -> Result<(), DbError> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM app_inventory WHERE user_id = ?1", [user_id])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO app_inventory (user_id, package_name, signing_digest, system_origin, system_class, evidence, payload_json, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for item in items {
                let origin = serde_json::to_string(&item.system_origin)?;
                let class = serde_json::to_string(&item.system_class)?;
                let payload = serde_json::to_string(item)?;
                stmt.execute(params![
                    item.key.user_id,
                    item.key.package_name,
                    item.key.signing_digest,
                    origin,
                    class,
                    item.evidence,
                    payload,
                    now_ms
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_inventory(&self, user_id: i32) -> Result<Vec<AppInventoryView>, DbError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM app_inventory WHERE user_id = ?1")?;
        let rows = stmt.query_map([user_id], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row?;
            out.push(serde_json::from_str(&json)?);
        }
        Ok(out)
    }

    pub fn upsert_user_override(
        &self,
        key: &AppKey,
        user_protected: bool,
        system_inclusion_approved: bool,
        now_ms: i64,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT INTO user_overrides (user_id, package_name, signing_digest, user_protected, system_inclusion_approved, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(user_id, package_name, signing_digest) DO UPDATE SET
                 user_protected = excluded.user_protected,
                 system_inclusion_approved = excluded.system_inclusion_approved,
                 updated_at_ms = excluded.updated_at_ms",
            params![
                key.user_id,
                key.package_name,
                key.signing_digest,
                user_protected as i32,
                system_inclusion_approved as i32,
                now_ms
            ],
        )?;
        Ok(())
    }

    pub fn get_user_override(&self, key: &AppKey) -> Result<(bool, bool), DbError> {
        let res = self.conn.query_row(
            "SELECT user_protected, system_inclusion_approved FROM user_overrides
             WHERE user_id = ?1 AND package_name = ?2 AND signing_digest = ?3",
            params![key.user_id, key.package_name, key.signing_digest],
            |r| Ok((r.get::<_, i32>(0)? != 0, r.get::<_, i32>(1)? != 0)),
        );
        match res {
            Ok(v) => Ok(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok((false, false)),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save_capabilities(&mut self, caps: &[CapabilityRecord]) -> Result<(), DbError> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO capabilities (device_fingerprint, api_level, user_id, backend, operation, status, reason, evidence_time_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(device_fingerprint, api_level, user_id, backend, operation) DO UPDATE SET
                     status = excluded.status,
                     reason = excluded.reason,
                     evidence_time_ms = excluded.evidence_time_ms",
            )?;
            for c in caps {
                let status = serde_json::to_string(&c.status)?;
                stmt.execute(params![
                    c.device_fingerprint,
                    c.api_level,
                    c.user_id,
                    c.backend,
                    c.operation,
                    status,
                    c.reason,
                    c.evidence_time_ms
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_capabilities(
        &self,
        device_fingerprint: &str,
        user_id: i32,
    ) -> Result<Vec<CapabilityRecord>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT device_fingerprint, api_level, user_id, backend, operation, status, reason, evidence_time_ms
             FROM capabilities WHERE device_fingerprint = ?1 AND user_id = ?2",
        )?;
        let rows = stmt.query_map(params![device_fingerprint, user_id], |r| {
            let status_str: String = r.get(5)?;
            let status: CapabilityStatus =
                serde_json::from_str(&status_str).unwrap_or(CapabilityStatus::Untested);
            Ok(CapabilityRecord {
                device_fingerprint: r.get(0)?,
                api_level: r.get(1)?,
                user_id: r.get(2)?,
                backend: r.get(3)?,
                operation: r.get(4)?,
                status,
                reason: r.get(6)?,
                evidence_time_ms: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn insert_journal(&mut self, journal: &TransactionJournal) -> Result<(), DbError> {
        let tx = self.conn.transaction()?;
        let status_str = serde_json::to_string(&journal.status)?;
        tx.execute(
            "INSERT INTO transaction_journals (plan_id, scope_label, status, created_at_ms, approved_at_ms, completed_at_ms, system_inclusion_approved)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                journal.plan_id,
                journal.scope_label,
                status_str,
                journal.created_at_ms,
                journal.approved_at_ms,
                journal.completed_at_ms,
                journal.system_inclusion_approved as i32
            ],
        )?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO journal_items (plan_id, user_id, package_name, signing_digest, field, before_val, intended_val, actual_val, outcome, error_code, rollback_status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            for item in &journal.items {
                stmt.execute(params![
                    journal.plan_id,
                    item.key.user_id,
                    item.key.package_name,
                    item.key.signing_digest,
                    item.field,
                    item.before,
                    item.intended,
                    item.actual,
                    serde_json::to_string(&item.outcome)?,
                    item.error_code,
                    serde_json::to_string(&item.rollback_status)?
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn update_journal_item(
        &self,
        plan_id: &str,
        key: &AppKey,
        field: &str,
        actual: Option<&str>,
        outcome: ChangeOutcome,
        error_code: Option<&str>,
        rollback_status: Option<RollbackStatus>,
    ) -> Result<(), DbError> {
        if let Some(rb) = rollback_status {
            self.conn.execute(
                "UPDATE journal_items SET actual_val = COALESCE(?1, actual_val), outcome = ?2, error_code = ?3, rollback_status = ?4
                 WHERE plan_id = ?5 AND user_id = ?6 AND package_name = ?7 AND signing_digest = ?8 AND field = ?9",
                params![
                    actual,
                    serde_json::to_string(&outcome)?,
                    error_code,
                    serde_json::to_string(&rb)?,
                    plan_id,
                    key.user_id,
                    key.package_name,
                    key.signing_digest,
                    field
                ],
            )?;
        } else {
            self.conn.execute(
                "UPDATE journal_items SET actual_val = ?1, outcome = ?2, error_code = ?3
                 WHERE plan_id = ?4 AND user_id = ?5 AND package_name = ?6 AND signing_digest = ?7 AND field = ?8",
                params![
                    actual,
                    serde_json::to_string(&outcome)?,
                    error_code,
                    plan_id,
                    key.user_id,
                    key.package_name,
                    key.signing_digest,
                    field
                ],
            )?;
        }
        Ok(())
    }

    pub fn finish_journal(
        &self,
        plan_id: &str,
        status: TransactionStatus,
        completed_at_ms: i64,
    ) -> Result<(), DbError> {
        self.conn.execute(
            "UPDATE transaction_journals SET status = ?1, completed_at_ms = ?2 WHERE plan_id = ?3",
            params![serde_json::to_string(&status)?, completed_at_ms, plan_id],
        )?;
        Ok(())
    }

    pub fn mark_interrupted_journals(&self) -> Result<usize, DbError> {
        let executing = serde_json::to_string(&TransactionStatus::Executing)?;
        let interrupted = serde_json::to_string(&TransactionStatus::Interrupted)?;
        let count = self.conn.execute(
            "UPDATE transaction_journals SET status = ?1 WHERE status = ?2",
            params![interrupted, executing],
        )?;
        Ok(count)
    }

    pub fn list_journals(&self, limit: usize) -> Result<Vec<TransactionJournal>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT plan_id, scope_label, status, created_at_ms, approved_at_ms, completed_at_ms, system_inclusion_approved
             FROM transaction_journals ORDER BY created_at_ms DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |r| {
            let status_str: String = r.get(2)?;
            let status: TransactionStatus =
                serde_json::from_str(&status_str).unwrap_or(TransactionStatus::unknown_fallback());
            Ok(TransactionJournal {
                plan_id: r.get(0)?,
                scope_label: r.get(1)?,
                status,
                created_at_ms: r.get(3)?,
                approved_at_ms: r.get(4)?,
                completed_at_ms: r.get(5)?,
                system_inclusion_approved: r.get::<_, i32>(6)? != 0,
                items: Vec::new(),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let mut j = row?;
            j.items = self.load_journal_items(&j.plan_id)?;
            out.push(j);
        }
        Ok(out)
    }

    pub fn load_journal(&self, plan_id: &str) -> Result<Option<TransactionJournal>, DbError> {
        let res = self.conn.query_row(
            "SELECT plan_id, scope_label, status, created_at_ms, approved_at_ms, completed_at_ms, system_inclusion_approved
             FROM transaction_journals WHERE plan_id = ?1",
            [plan_id],
            |r| {
                let status_str: String = r.get(2)?;
                let status: TransactionStatus =
                    serde_json::from_str(&status_str).unwrap_or(TransactionStatus::Interrupted);
                Ok(TransactionJournal {
                    plan_id: r.get(0)?,
                    scope_label: r.get(1)?,
                    status,
                    created_at_ms: r.get(3)?,
                    approved_at_ms: r.get(4)?,
                    completed_at_ms: r.get(5)?,
                    system_inclusion_approved: r.get::<_, i32>(6)? != 0,
                    items: Vec::new(),
                })
            },
        );
        match res {
            Ok(mut j) => {
                j.items = self.load_journal_items(plan_id)?;
                Ok(Some(j))
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn load_journal_items(&self, plan_id: &str) -> Result<Vec<JournalItem>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, plan_id, user_id, package_name, signing_digest, field, before_val, intended_val, actual_val, outcome, error_code, rollback_status
             FROM journal_items WHERE plan_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([plan_id], |r| {
            let outcome_str: String = r.get(9)?;
            let rb_str: String = r.get(11)?;
            Ok(JournalItem {
                id: r.get(0)?,
                plan_id: r.get(1)?,
                key: AppKey {
                    user_id: r.get(2)?,
                    package_name: r.get(3)?,
                    signing_digest: r.get(4)?,
                },
                field: r.get(5)?,
                before: r.get(6)?,
                intended: r.get(7)?,
                actual: r.get(8)?,
                outcome: serde_json::from_str(&outcome_str).unwrap_or(ChangeOutcome::Unknown),
                error_code: r.get(10)?,
                rollback_status: serde_json::from_str(&rb_str)
                    .unwrap_or(RollbackStatus::NotAttempted),
            })
        })?;
        let mut items = Vec::new();
        for r in rows {
            items.push(r?);
        }
        Ok(items)
    }

    pub fn save_power_profile(
        &self,
        profile: &PowerProfileConfig,
        updated_at_ms: i64,
    ) -> Result<(), DbError> {
        let id = serde_json::to_string(&profile.id)?;
        let config_json = serde_json::to_string(profile)?;
        self.conn.execute(
            "INSERT INTO power_profiles (id, name, config_json, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 config_json = excluded.config_json,
                 updated_at_ms = excluded.updated_at_ms",
            params![id, profile.name, config_json, updated_at_ms],
        )?;
        Ok(())
    }

    pub fn list_power_profiles(&self) -> Result<Vec<PowerProfileConfig>, DbError> {
        let mut stmt = self
            .conn
            .prepare("SELECT config_json FROM power_profiles ORDER BY updated_at_ms DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn insert_power_samples(
        &mut self,
        samples: &[AppPowerSample],
        observed_at_ms: i64,
    ) -> Result<(), DbError> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO power_samples (package_name, uid, estimated_mah, scheduled_jobs, wakeup_alarms, rss_kb, observed_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for s in samples {
                stmt.execute(params![
                    s.package_name,
                    s.uid,
                    s.estimated_mah.map(|v| v as f64),
                    s.scheduled_jobs,
                    s.wakeup_alarms,
                    s.rss_kb.map(|v| v as i64),
                    observed_at_ms
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_firewall_rule(&self, rule: &FirewallRule) -> Result<(), DbError> {
        let action_str = serde_json::to_string(&rule.action)?;
        self.conn.execute(
            "INSERT INTO firewall_rules (id, uid, endpoint, action, temporary_until_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                 uid = excluded.uid,
                 endpoint = excluded.endpoint,
                 action = excluded.action,
                 temporary_until_ms = excluded.temporary_until_ms",
            params![
                rule.id,
                rule.uid,
                rule.endpoint,
                action_str,
                rule.temporary_until_ms
            ],
        )?;
        Ok(())
    }

    pub fn delete_firewall_rule(&self, id: &str) -> Result<(), DbError> {
        self.conn.execute("DELETE FROM firewall_rules WHERE id = ?1", [id])?;
        Ok(())
    }

    pub fn list_firewall_rules(&self) -> Result<Vec<FirewallRule>, DbError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, uid, endpoint, action, temporary_until_ms FROM firewall_rules")?;
        let rows = stmt.query_map([], |r| {
            let act_str: String = r.get(3)?;
            Ok(FirewallRule {
                id: r.get(0)?,
                uid: r.get(1)?,
                endpoint: r.get(2)?,
                action: serde_json::from_str(&act_str).unwrap_or(acp_net::FirewallAction::MonitorOnly),
                temporary_until_ms: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn insert_flow_metadata_batch(&mut self, flows: &[FlowMetadata]) -> Result<(), DbError> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO flow_metadata (uid, attribution, protocol, dst_ip, dst_port, hostname, tx_bytes, rx_bytes, observed_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for f in flows {
                stmt.execute(params![
                    f.uid,
                    serde_json::to_string(&f.attribution)?,
                    serde_json::to_string(&f.protocol)?,
                    f.dst_ip,
                    f.dst_port as i64,
                    f.hostname,
                    f.tx_bytes as i64,
                    f.rx_bytes as i64,
                    f.last_seen_ms
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn purge_old_metadata(&self, older_than_ms: i64) -> Result<usize, DbError> {
        let n1 = self
            .conn
            .execute("DELETE FROM flow_metadata WHERE observed_at_ms < ?1", [older_than_ms])?;
        let n2 = self
            .conn
            .execute("DELETE FROM power_samples WHERE observed_at_ms < ?1", [older_than_ms])?;
        Ok(n1 + n2)
    }

    pub fn save_snapshot(&self, snap: &ConfigSnapshot) -> Result<(), DbError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO snapshots (id, label, created_at_ms, source, payload_json, digest_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                snap.id,
                snap.label,
                snap.created_at_ms,
                snap.source,
                snap.payload_json,
                snap.digest_sha256
            ],
        )?;
        Ok(())
    }

    pub fn list_snapshots(&self, limit: usize) -> Result<Vec<ConfigSnapshot>, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, label, created_at_ms, source, payload_json, digest_sha256
             FROM snapshots ORDER BY created_at_ms DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |r| {
            Ok(ConfigSnapshot {
                id: r.get(0)?,
                label: r.get(1)?,
                created_at_ms: r.get(2)?,
                source: r.get(3)?,
                payload_json: r.get(4)?,
                digest_sha256: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn load_snapshot(&self, id: &str) -> Result<Option<ConfigSnapshot>, DbError> {
        let res = self.conn.query_row(
            "SELECT id, label, created_at_ms, source, payload_json, digest_sha256 FROM snapshots WHERE id = ?1",
            [id],
            |r| {
                Ok(ConfigSnapshot {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    created_at_ms: r.get(2)?,
                    source: r.get(3)?,
                    payload_json: r.get(4)?,
                    digest_sha256: r.get(5)?,
                })
            },
        );
        match res {
            Ok(s) => Ok(Some(s)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save_automation_rule(&self, rule: &AutomationRule) -> Result<(), DbError> {
        let json = serde_json::to_string(rule)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO automation_rules (id, name, enabled, rule_json) VALUES (?1, ?2, ?3, ?4)",
            params![rule.id, rule.name, rule.enabled as i32, json],
        )?;
        Ok(())
    }

    pub fn list_automation_rules(&self) -> Result<Vec<AutomationRule>, DbError> {
        let mut stmt = self.conn.prepare("SELECT rule_json FROM automation_rules")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    pub fn delete_automation_rule(&self, id: &str) -> Result<(), DbError> {
        self.conn.execute("DELETE FROM automation_rules WHERE id = ?1", [id])?;
        Ok(())
    }
}

trait FallbackStatus {
    fn unknown_fallback() -> Self;
}
impl FallbackStatus for TransactionStatus {
    fn unknown_fallback() -> Self {
        TransactionStatus::Interrupted
    }
}

pub fn crate_version() -> &'static str {
    CRATE_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use acp_core::{BgMode, NtMode, SystemClass, SystemOrigin};

    #[test]
    fn migrates_and_persists_inventory_and_journals() {
        let mut db = AcpDatabase::open_in_memory().expect("open db");
        assert_eq!(db.schema_version().expect("version"), CURRENT_SCHEMA_VERSION);

        let key = AppKey {
            user_id: 0,
            package_name: "com.example.demo".to_string(),
            signing_digest: "sha".to_string(),
        };
        let app = AppInventoryView {
            key: key.clone(),
            uid: 10123,
            label: "Demo".to_string(),
            version_name: "1.0".to_string(),
            version_code: 1,
            target_sdk: 35,
            system_origin: SystemOrigin::User,
            system_class: SystemClass::User,
            hard_protected: false,
            protection_reasons: vec![],
            scope_verified: true,
            shared_uid_peers: vec![],
            system_inclusion_approved: false,
            is_enabled: true,
            has_launcher_activity: true,
            bg_mode: Some(BgMode::Smart),
            nt_mode: Some(NtMode::On),
            bg_capability: CapabilityStatus::Supported,
            nt_capability: CapabilityStatus::Supported,
            last_update_time_ms: 100,
            install_source: None,
            evidence: "user".to_string(),
        };
        db.replace_inventory(0, &[app], 500).unwrap();
        assert_eq!(db.load_inventory(0).unwrap().len(), 1);

        let journal = TransactionJournal {
            plan_id: "plan-1".to_string(),
            scope_label: "1 app".to_string(),
            status: TransactionStatus::Executing,
            created_at_ms: 100,
            approved_at_ms: Some(101),
            completed_at_ms: None,
            system_inclusion_approved: false,
            items: vec![JournalItem {
                id: 0,
                plan_id: "plan-1".to_string(),
                key: key.clone(),
                field: "background".to_string(),
                before: "SMART".to_string(),
                intended: "RESTRICTED".to_string(),
                actual: None,
                outcome: ChangeOutcome::Pending,
                error_code: None,
                rollback_status: RollbackStatus::NotAttempted,
            }],
        };
        db.insert_journal(&journal).unwrap();
        assert_eq!(db.mark_interrupted_journals().unwrap(), 1);
        let loaded = db.load_journal("plan-1").unwrap().unwrap();
        assert_eq!(loaded.status, TransactionStatus::Interrupted);
        assert_eq!(loaded.items.len(), 1);
    }
}
