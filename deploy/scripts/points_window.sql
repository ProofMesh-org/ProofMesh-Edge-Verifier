-- psql -X -qAt -v ON_ERROR_STOP=1 -v start_ms=... -f points_window.sql
-- Export from a trusted Points snapshot. Keep identities and ledger IDs private.
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL TIME ZONE 'UTC';
SET LOCAL statement_timeout = '60s';
SET LOCAL search_path = pg_catalog, pg_temp;

WITH win AS (
    SELECT *, to_char(window_start, 'YYYY-MM-DD"T"HH24:MI:SS') AS iso,
           to_char(window_start, 'YYYYMMDD"T"HH24MI') AS compact
    FROM pm_points.compute_windows WHERE window_start = to_timestamp(:'start_ms'::bigint / 1000)
      AND window_start + interval '30 minutes' <= current_timestamp
), workers AS (
    SELECT w.*, r AS receipt, r->>'worker_id' AS id, r->>'user_id' AS uid,
           'uptime:' || (r->>'worker_id') || ':' || iso || '+00:00' AS target,
           'pmev:win:' || compact || ':' || (r->>'worker_id') AS direct_key
    FROM win w, jsonb_array_elements(w.roster) r
), expected AS (
    -- In the stored roster Points serializes Decimal values as strings.
    -- Both senders in this incident submitted numbers, with the same order.
    SELECT jsonb_agg(receipt || jsonb_build_object(
        'uptime_ratio', (receipt->>'uptime_ratio')::numeric,
        'verified_jobs_weighted', (receipt->>'verified_jobs_weighted')::numeric
    ) ORDER BY id COLLATE "C") AS body FROM workers
), accounting AS (
    -- Check pending recipients too. A new member may have neither a balance
    -- nor a ledger yet. An absent balance with past credits is not equivalent.
    SELECT members.uid AS user_id,
           CASE WHEN b.user_id IS NULL THEN count(c.ledger_id) = 0
                ELSE b.total_score = coalesce(sum(c.awarded_score), 0)
                  AND b.compute_score = coalesce(sum(c.awarded_score)
                      FILTER (WHERE c.pool_id = 'compute_pool'), 0)
                  AND b.total_score = b.compute_score + b.solve_score
           END AS balanced
    FROM (SELECT DISTINCT uid FROM workers) members
    LEFT JOIN pm_points.member_balances b ON b.user_id = members.uid
    LEFT JOIN pm_points.credit_ledger c ON c.user_id = members.uid
    GROUP BY members.uid, b.user_id, b.total_score, b.compute_score, b.solve_score
), evidence AS (
    SELECT w.id, c.ledger_id, c.idempotency_key, c.user_id, c.member_login,
           c.awarded_score, c.target_key, c.policy_id, c.pool_id,
           original.response AS award,
           original.request_payload #- '{evidence,workers}' AS original,
           original.request_payload #> '{evidence,workers}' = e.body AS original_roster,
           direct.response AS attempt,
           direct.request_payload #- '{evidence,workers}' AS direct,
           direct.request_payload #> '{evidence,workers}' = e.body AS direct_roster,
           a.balanced,
           NOT EXISTS(SELECT FROM pm_points.credit_ledger rev WHERE rev.reverses_ledger_id=c.ledger_id)
             AS unreversed,
           (SELECT count(*)=1 AND bool_and(p.pool_id='compute_pool'
                AND p.delta = -c.awarded_score AND p.policy_id=c.policy_id)
            FROM pm_points.pool_ledger p WHERE p.ref_claim_id=c.ledger_id
                AND p.reason_kind='CLAIM_DISBURSE') AS debited
    FROM workers w CROSS JOIN expected e
    LEFT JOIN pm_points.credit_ledger c ON c.target_key=w.target AND c.claim_type='VERIFIER_UPTIME_30M'
    LEFT JOIN pm_points.claim_decisions original ON original.idempotency_key=c.idempotency_key
    LEFT JOIN pm_points.claim_decisions direct ON direct.idempotency_key=w.direct_key
    LEFT JOIN accounting a ON a.user_id=w.uid
)
SELECT jsonb_build_object(
    'database', current_database(), 'start_ms', (extract(epoch FROM w.window_start)*1000)::bigint,
    'budget', w.budget, 'reserved', w.reserved, 'roster', w.roster,
    'pool_balanced', p.reserved=(SELECT sum(reserved) FROM pm_points.compute_windows)
        AND p.available_balance=(SELECT balance_after FROM pm_points.pool_ledger
            WHERE pool_id='compute_pool' ORDER BY entry_id DESC LIMIT 1),
    'rows', (SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id COLLATE "C") FROM evidence e)
) FROM win w CROSS JOIN pm_points.pools p WHERE p.pool_id='compute_pool';
COMMIT;
