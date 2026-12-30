-- Delay a fresh formal job only after two actual trusted runs. A later
-- definitive verdict breaks the streak. Never borrow a verdict or attempt.
(:window = 0 OR j.canary_kind IS NOT NULL OR j.first_started_at_ms IS NOT NULL
 OR j.created_at_ms <= :now - :window
 OR NOT (
    SELECT count(*) = 2 AND min(limited) = 1 FROM (
        SELECT CASE WHEN h.outcome = 'infra_fault' THEN 1 ELSE 0 END AS limited
        FROM jobs h INDEXED BY idx_jobs_claim_resource_history
        JOIN job_leases l ON l.job_id = h.job_id
        WHERE SUBSTR(h.content_sha256, 1, 16) = SUBSTR(j.content_sha256, 1, 16)
          AND h.content_sha256 = j.content_sha256
          AND h.state = 'completed' AND h.canary_kind IS NULL
          AND (h.failure_class = 'resource_limit' OR h.outcome IN ('passed', 'failed'))
          AND h.updated_at_ms > :now - :window AND h.updated_at_ms <= :now
          AND h.lane_id = j.lane_id AND h.project_id = j.project_id
          AND h.bench_id = j.bench_id AND h.manifest_version = j.manifest_version
          AND h.environment_id = j.environment_id AND h.capability = j.capability
          AND h.verification_mode = j.verification_mode AND h.allow_sorry = j.allow_sorry
          AND h.required_closure_id = j.required_closure_id
          AND h.escalation_allowed = j.escalation_allowed
          AND (
            (h.outcome IN ('passed', 'failed') AND l.lease_id = h.winner_lease_id)
            OR (h.outcome = 'infra_fault' AND h.failure_class = 'resource_limit'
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
                            AND w.trusted = 1 AND w.reported_failure_class = 'resource_limit'))
          )
        ORDER BY h.updated_at_ms DESC, h.job_id DESC LIMIT 2
    )
 ))
