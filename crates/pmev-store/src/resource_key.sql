'resource_reset:' || json_array(
    j.content_sha256, j.lane_id, j.project_id, j.bench_id, j.manifest_version,
    j.environment_id, j.capability, j.verification_mode, j.allow_sorry,
    j.required_closure_id, j.escalation_allowed
)
