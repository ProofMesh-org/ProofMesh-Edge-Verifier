-- Optional v7 extension. A withdrawn generation is a persistent tombstone.
CREATE TABLE formal_permits (
    worker_id TEXT NOT NULL REFERENCES workers(worker_id),
    generation INTEGER NOT NULL CHECK(generation > 0),
    permit_id TEXT NOT NULL UNIQUE,
    member_id TEXT NOT NULL COLLATE NOCASE,
    scope TEXT NOT NULL,
    environment_id TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms > 0),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1)),
    PRIMARY KEY(worker_id, generation)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX idx_formal_active_grant ON formal_permits(worker_id) WHERE revoked = 0;

CREATE TABLE formal_progress (
    permit_id TEXT NOT NULL REFERENCES formal_permits(permit_id),
    client_version TEXT NOT NULL,
    positive INTEGER NOT NULL DEFAULT 0 CHECK(positive IN (0,1)),
    negative INTEGER NOT NULL DEFAULT 0 CHECK(negative BETWEEN 0 AND positive),
    failed INTEGER NOT NULL DEFAULT 0 CHECK(failed BETWEEN 0 AND 4294967295),
    caught INTEGER NOT NULL DEFAULT 0 CHECK(caught BETWEEN 0 AND 4294967295),
    approved INTEGER NOT NULL DEFAULT 0 CHECK(approved BETWEEN 0 AND 4294967295),
    audit_due INTEGER NOT NULL DEFAULT 1 CHECK(audit_due IN (0,1)),
    PRIMARY KEY (permit_id,client_version)
) STRICT, WITHOUT ROWID;

CREATE TABLE formal_leases (
    lease_id TEXT PRIMARY KEY REFERENCES job_leases(lease_id) ON DELETE CASCADE,
    permit_id TEXT NOT NULL REFERENCES formal_permits(permit_id),
    client_version TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK(purpose IN ('work','audit','probe')),
    FOREIGN KEY(permit_id,client_version) REFERENCES formal_progress(permit_id,client_version)
) STRICT, WITHOUT ROWID;

-- Decisions also cover the independent center's replacement lease.
CREATE TABLE formal_decisions (
    lease_id TEXT PRIMARY KEY REFERENCES job_leases(lease_id) ON DELETE CASCADE,
    digest TEXT CHECK(digest IS NULL OR length(digest)=64),
    decision_id TEXT UNIQUE,
    denied INTEGER NOT NULL DEFAULT 0 CHECK(denied IN (0,1) AND (NOT denied OR decision_id IS NULL))
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_formal_pending ON formal_decisions(lease_id)
    WHERE decision_id IS NULL AND NOT denied;
INSERT INTO meta VALUES ('formal_extension_version',1);
