use super::{trust_state, WorkerProfile};
use crate::{
    convert::{check, enum_text, int, parse_enum, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
};
use pmev_contract::{edge_v2::TrustState, pm_v1::is_valid_worker_id};
use rusqlite::{params, OptionalExtension};

impl Store {
    /// Add a worker or update its profile. Reputation and quarantine are untouched, so
    /// registering again cannot clear them. An ID stays with its member.
    pub fn register_worker(&self, profile: WorkerProfile, now_ms: u64) -> Result<TrustState> {
        self.register_worker_with_version(profile, None, now_ms)
    }

    /// Add a worker or update its profile together with its self-reported `client_version`.
    /// Passing `None` preserves any previously recorded version.
    pub fn register_worker_with_version(
        &self,
        profile: WorkerProfile,
        client_version: Option<&str>,
        now_ms: u64,
    ) -> Result<TrustState> {
        let text =
            |value: &str| (1..=128).contains(&value.len()) && !value.contains(char::is_control);
        let version_ok =
            |value: &str| (1..=64).contains(&value.len()) && !value.contains(char::is_control);
        check(is_valid_worker_id(&profile.worker_id), "invalid worker_id")?;
        check(text(&profile.member_id), "invalid member_id")?;
        check(
            profile.display_name.as_deref().is_none_or(text),
            "invalid display_name",
        )?;
        check(text(&profile.isp_region_tag), "invalid isp_region_tag")?;
        check(
            profile.iroh_node_id.as_deref().is_none_or(text),
            "invalid iroh_node_id",
        )?;
        check(
            client_version.is_none_or(version_ok),
            "invalid client_version",
        )?;
        let client_version = client_version.map(str::to_owned);
        let now = int(now_ms)?;
        self.write(Durability::Normal, move |conn, _| {
            let changed = conn
                .prepare_cached(
                    "INSERT INTO workers (worker_id, member_id, display_name, memory_tier,
                        total_ram_mb, sandbox_cap_ram_mb, zram_cap_mb, cpu_logical_cores, nat_type,
                        uplink_kbps, isp_region_tag, iroh_node_id, last_seen_at_ms, client_version)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                     ON CONFLICT (worker_id) DO UPDATE SET display_name = excluded.display_name,
                        memory_tier = excluded.memory_tier, total_ram_mb = excluded.total_ram_mb,
                        sandbox_cap_ram_mb = excluded.sandbox_cap_ram_mb,
                        zram_cap_mb = excluded.zram_cap_mb,
                        cpu_logical_cores = excluded.cpu_logical_cores,
                        nat_type = excluded.nat_type, uplink_kbps = excluded.uplink_kbps,
                        isp_region_tag = excluded.isp_region_tag,
                        iroh_node_id = excluded.iroh_node_id,
                        last_seen_at_ms = excluded.last_seen_at_ms,
                        client_version = COALESCE(excluded.client_version, workers.client_version)
                     WHERE workers.member_id = excluded.member_id",
                )?
                .execute(params![
                    profile.worker_id,
                    profile.member_id,
                    profile.display_name,
                    profile.memory_tier.as_u8(),
                    profile.total_ram_mb,
                    profile.sandbox_cap_ram_mb,
                    profile.zram_cap_mb,
                    profile.cpu_logical_cores,
                    enum_text(&profile.nat_type)?,
                    profile.uplink_kbps,
                    profile.isp_region_tag,
                    profile.iroh_node_id,
                    now,
                    client_version,
                ])?;
            if changed == 0 {
                return Err(StoreError::WorkerConflict);
            }
            trust_state(conn, &profile.worker_id)
        })
    }

    /// Note that a worker is alive. Returns its trust state.
    pub fn touch_worker(&self, worker_id: &str, now_ms: u64) -> Result<TrustState> {
        let now = int(now_ms)?;
        let worker_id = worker_id.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            conn.prepare_cached(
                "UPDATE workers SET last_seen_at_ms = ?2
                 WHERE worker_id = ?1 AND last_seen_at_ms <> ?2",
            )?
            .execute(params![worker_id, now])?;
            trust_state(conn, &worker_id)
        })
    }

    /// Heartbeat fast-path: checks live `trust_state` and `last_seen_at_ms` through the
    /// lock-free `ReaderPool` first, skipping the `WriterLoop` transaction whenever the
    /// worker was already touched within `min_interval_ms`. Always reflects immediate
    /// `TrustState::Quarantined` transitions with zero staleness.
    pub fn touch_worker_throttled(
        &self,
        worker_id: &str,
        now_ms: u64,
        min_interval_ms: u64,
    ) -> Result<TrustState> {
        self.touch_worker_with_version(worker_id, None, now_ms, min_interval_ms)
    }

    /// Heartbeat fast-path with self-reported `client_version`: skips the write transaction
    /// while `last_seen_at_ms` is within `min_interval_ms` AND `client_version` has not
    /// changed; bypasses throttling immediately when a worker reports a new version (e.g.
    /// right after self-upgrade).
    pub fn touch_worker_with_version(
        &self,
        worker_id: &str,
        client_version: Option<&str>,
        now_ms: u64,
        min_interval_ms: u64,
    ) -> Result<TrustState> {
        let version_ok =
            |value: &str| (1..=64).contains(&value.len()) && !value.contains(char::is_control);
        check(
            client_version.is_none_or(version_ok),
            "invalid client_version",
        )?;
        let now = int(now_ms)?;
        let seen: Option<(String, i64, Option<String>)> = self.read_single(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT trust_state, last_seen_at_ms, client_version FROM workers WHERE worker_id = ?1",
                )?
                .query_row([worker_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .optional()?)
        })?;
        let Some((state_text, last_seen_raw, stored_version)) = seen else {
            return Err(StoreError::UnknownWorker);
        };
        let state: TrustState = parse_enum(state_text)?;
        let last_seen = uint(last_seen_raw);
        let version_changed =
            client_version.is_some() && stored_version.as_deref() != client_version;
        if state == TrustState::Quarantined
            || (!version_changed
                && now_ms >= last_seen
                && now_ms.saturating_sub(last_seen) < min_interval_ms)
        {
            return Ok(state);
        }
        let worker_id = worker_id.to_owned();
        let client_version = client_version.map(str::to_owned);
        self.write(Durability::Normal, move |conn, _| {
            conn.prepare_cached(
                "UPDATE workers
                 SET last_seen_at_ms = ?2,
                     client_version = COALESCE(?3, client_version)
                 WHERE worker_id = ?1
                   AND (last_seen_at_ms <> ?2
                        OR (?3 IS NOT NULL AND (client_version IS NULL OR client_version <> ?3)))",
            )?
            .execute(params![worker_id, now, client_version])?;
            trust_state(conn, &worker_id)
        })
    }
}
