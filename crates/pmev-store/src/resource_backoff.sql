-- Two actual trusted runs are required. A later signed verdict ends their
-- streak in the same write transaction, independently of the UTC ordering.
(CASE WHEN :window = 0 OR j.canary_kind IS NOT NULL OR j.first_started_at_ms IS NOT NULL
        OR j.created_at_ms <= :now - :window OR j.job_id <= :aged_through
        OR (SELECT value FROM meta WHERE key = {key}) < 0
    THEN 1 ELSE NOT EXISTS (
    WITH history AS NOT MATERIALIZED (
        SELECT h.* FROM jobs h INDEXED BY idx_jobs_claim_resource_history
        WHERE {scope}
          AND h.updated_at_ms > :now - :window
    )
    SELECT 1 FROM history h
    JOIN job_leases l ON l.job_id = h.job_id
    LEFT JOIN meta m ON m.key = 'resource_streak:' || h.job_id
    WHERE h.outcome = 'infra_fault' AND h.failure_class = 'resource_limit'
      AND (
        -- Only the center's own unbroken settlements may be ahead of UTC.
        (m.value = coalesce((SELECT value FROM meta WHERE key = {key}), 0)
         AND h.signed_payload IS NOT NULL AND h.signed_mac IS NOT NULL)
        OR (m.value IS NULL AND h.updated_at_ms <= :now
            AND NOT EXISTS (SELECT 1 FROM meta WHERE key = {key})
            AND NOT EXISTS (
            -- An unmarked pre-upgrade run follows the original time order.
            SELECT 1 FROM history v
            JOIN job_leases w ON w.lease_id = v.winner_lease_id AND w.job_id = v.job_id
            WHERE v.outcome IN ('passed', 'failed') AND v.updated_at_ms <= :now
              AND (v.updated_at_ms, v.job_id) > (h.updated_at_ms, h.job_id)
        ))
      )
      AND h.timeout_secs >= j.timeout_secs
      AND (h.run_budget_ms IS NULL OR h.run_budget_ms >= j.run_budget_ms)
      AND l.trusted = 1 AND l.started_at_ms IS NOT NULL
      AND l.released_at_ms > :now - :window
      AND l.reported_outcome = 'infra_fault'
      AND l.reported_failure_class = 'resource_limit'
      AND l.lease_state IN ('submitted', 'faulted', 'oom_escalated')
      AND l.worker_tier >= :worker_tier AND l.memory_cap_mb >= :memory_cap
      AND (l.claim_resource_profile = :profile OR (
          -- Mixed fleet: only the reporting edge worker also waits
          -- after the center confirmed its failure on another build.
          -- Count the trusted winner once, never the edge lease.
          l.lease_id = h.winner_lease_id
          AND substr(l.claim_resource_profile, 1, 32) = substr(:profile, 1, 32)
          AND EXISTS (
              SELECT 1 FROM job_leases e
              WHERE e.job_id = h.job_id AND e.epoch < l.epoch
                AND (:worker IS NULL OR e.worker_id = :worker)
                AND e.trusted = 0 AND e.started_at_ms IS NOT NULL
                AND e.released_at_ms > :now - :window
                AND e.lease_state IN ('faulted', 'oom_escalated')
                AND e.reported_failure_class = 'resource_limit'
                AND e.claim_resource_profile = :profile
                AND e.worker_tier >= :worker_tier AND e.memory_cap_mb >= :memory_cap
          )
      ))
      AND EXISTS (SELECT 1 FROM job_leases w WHERE w.lease_id = h.winner_lease_id
                  AND w.job_id = h.job_id AND w.trusted = 1
                  AND w.reported_failure_class = 'resource_limit')
    -- The second matching lease may belong to the same job.
    LIMIT 1 OFFSET 1
 ) END)
