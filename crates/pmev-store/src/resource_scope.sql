SUBSTR(h.content_sha256, 1, 16) = SUBSTR(j.content_sha256, 1, 16)
  AND h.content_sha256 = j.content_sha256
  AND h.state = 'completed' AND h.canary_kind IS NULL
  AND (h.failure_class = 'resource_limit' OR h.outcome IN ('passed', 'failed'))
  AND h.lane_id = j.lane_id AND h.project_id = j.project_id
  AND h.bench_id = j.bench_id AND h.manifest_version = j.manifest_version
  AND h.environment_id = j.environment_id AND h.capability = j.capability
  AND h.verification_mode = j.verification_mode AND h.allow_sorry = j.allow_sorry
  AND h.required_closure_id = j.required_closure_id
  AND h.escalation_allowed = j.escalation_allowed
