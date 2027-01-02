#!/usr/bin/env python3
"""Offline Phase-2 checks. No uploads, service credentials or live databases.

Use coverage with independently pinned fleet and build evidence. Rehearse uses
a trusted local pmev-delta-audit binary and two closed PMEV snapshots. Check
requires both. PASS is offline evidence only. Exit 2 for incomplete coverage,
1 for any input or audit failure. Use each command's --help for the schema.
"""

import argparse
import collections
import hashlib
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path

ONLINE_MS = 120_000  # pmev-server/src/internal_api.rs, includes probing nodes
MAX_ROSTER = 100_000
MAX_BUILDS = 1024
IDENTIFIER = re.compile(r"[a-zA-Z0-9._:-]{1,128}")
HASH = re.compile(r"[0-9a-f]{64}")


class Hold(ValueError):
    """Only fixed codes are suitable for logs."""


def require(condition, reason):
    if not condition:
        raise Hold(reason)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate_field")
    return obj


def reject_constant(_):
    raise Hold("nonfinite_number")


def decode(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)


def exact(obj, *keys):
    require(type(obj) is dict and obj.keys() == set(keys), "invalid_fields")


def digest(value):
    return isinstance(value, str) and HASH.fullmatch(value) and value != "0" * 64


def millis(value):
    return type(value) is int and 0 < value < 2**63


def unchanged(first, current):
    # Some filesystems record multiple writes in one timestamp tick.
    return (os.path.samestat(first, current) and stat.S_ISREG(current.st_mode)
            and current.st_nlink == 1 and first.st_size == current.st_size
            and first.st_ctime_ns == current.st_ctime_ns and first.st_mtime_ns == current.st_mtime_ns)


@contextmanager
def regular(path):
    """Open each component without following links. Never block on a FIFO."""
    require(os.name == "posix" and ".." not in path.parts, "unsafe_path")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    directory = os.open(path.anchor or ".", flags | os.O_DIRECTORY)
    try:
        for part in path.parent.parts:
            if part == path.anchor:
                continue
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "not_regular")
        with os.fdopen(os.open(path.name, flags, dir_fd=directory), "rb") as stream:
            opened = os.fstat(stream.fileno())
            require(unchanged(info, opened), "changed_file")
            yield stream
            current = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            require(unchanged(info, current), "changed_file")
    finally:
        os.close(directory)


def bounded(path, limit):
    with regular(path) as file:
        data = file.read(limit + 1)
        require(0 < len(data) <= limit, "input_size")
        return data


def evidence(path, expected, limit):
    data = bounded(path, limit)
    require(digest(expected) and hashlib.sha256(data).hexdigest() == expected, "unapproved_input")
    return decode(data)


def worker_id(value):
    return isinstance(value, str) and IDENTIFIER.fullmatch(value) and value not in (".", "..")


def coverage(args):
    """Count workers, never infer support from versions, slot counts or missing rows."""
    inventory = evidence(args.inventory, args.inventory_sha256, 32 << 20)
    proof_set = evidence(args.proofs, args.proofs_sha256, 2 << 20)
    exact(inventory, "schema", "fleet", "captured_at_ms", "complete", "total_workers", "workers")
    exact(proof_set, "schema", "fleet", "builds")
    require(inventory["schema"] == "pmev-worker-inventory-v1"
            and proof_set["schema"] == "pmev-build-proofs-v1", "unknown_schema")
    require(IDENTIFIER.fullmatch(args.fleet)
            and inventory["fleet"] == proof_set["fleet"] == args.fleet, "fleet_mismatch")
    rows, builds = inventory["workers"], proof_set["builds"]
    require(inventory["complete"] is True and type(rows) is list and len(rows) <= MAX_ROSTER
            and type(inventory["total_workers"]) is int
            and inventory["total_workers"] == len(rows), "incomplete_inventory")
    require(type(builds) is list and len(builds) <= MAX_BUILDS, "invalid_build_list")
    captured = inventory["captured_at_ms"]
    require(millis(captured), "invalid_capture_time")
    proofs = {}
    for record in builds:
        exact(record, "build_sha256", "ltoc_v1", "ltoc_v2", "tested_at_ms", "expires_at_ms", "revoked")
        key = record["build_sha256"]
        require(digest(key) and key not in proofs, "invalid_or_duplicate_build")
        require(all(type(record[k]) is bool for k in ("ltoc_v1", "ltoc_v2", "revoked"))
                and millis(record["tested_at_ms"]) and millis(record["expires_at_ms"])
                and record["tested_at_ms"] < record["expires_at_ms"], "invalid_proof")
        proofs[key] = record
    seen = set()
    counts = collections.Counter()
    for row in rows:
        exact(row, "worker_id", "last_seen_ms", "build_sha256")
        worker, last, build = row["worker_id"], row["last_seen_ms"], row["build_sha256"]
        require(worker_id(worker) and worker not in seen, "invalid_or_duplicate_worker")
        seen.add(worker)
        require(millis(last) and last <= captured, "invalid_heartbeat")
        require(build is None or digest(build), "invalid_build_hash")
        if captured - last <= ONLINE_MS:
            counts[build] += 1
    require(len(counts) <= MAX_BUILDS + 1, "too_many_builds")
    # Sample time last. A long pack audit must not make a stale fleet appear current.
    now = time.time_ns() // 1_000_000
    require(0 <= now - captured <= ONLINE_MS, "stale_or_future_inventory")
    groups = []
    covered = 0
    for build, count in sorted(counts.items(), key=lambda item: item[0] or ""):
        proof = proofs.get(build)
        if build is None:
            reason = "missing_digest"
        elif proof is None:
            reason = "unknown_build"
        elif proof["revoked"]:
            reason = "revoked"
        elif not proof["tested_at_ms"] <= captured <= now < proof["expires_at_ms"]:
            reason = "out_of_window"
        elif not (proof["ltoc_v1"] and proof["ltoc_v2"]):
            reason = "not_dual_stack"
        else:
            reason = "covered"
            covered += count
        groups.append(dict(build_sha256=build, workers=count, reason=reason))
    online = sum(counts.values())
    return dict(coverage_ok=online > 0 and covered == online, online=online,
                covered=covered, offline=len(rows) - online, missing=online - covered,
                basis_points=covered * 10_000 // online if online else None, builds=groups,
                captured_at_ms=captured, evaluated_at_ms=now,
                inventory_sha256=args.inventory_sha256, proofs_sha256=args.proofs_sha256)


def no_side_files(path):
    return not any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal"))


@contextmanager
def snapshot(path):
    """Only use standalone, closed SQLite backups. Never run migrations or recover a WAL."""
    require(no_side_files(path), "live_snapshot")
    with regular(path) as stream:
        uri = path.absolute().as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            require(os.path.samestat(path.stat(), os.fstat(stream.fileno())), "changed_file")
            require(db.execute("PRAGMA application_id").fetchone() == (0x504D4556,)
                    and db.execute("PRAGMA user_version").fetchone() == (7,), "unsupported_store")
            for table in ("jobs", "job_leases"):
                require(db.execute("SELECT type FROM sqlite_schema WHERE name=?", (table,)).fetchone()
                        == ("table",), "invalid_store")
            require(db.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",), "corrupt_store")
            db.row_factory = sqlite3.Row
            yield db
        require(no_side_files(path), "live_snapshot")


# Mirror Store::job_status visibility and compare the stored status and request
# bindings across a quiescent drill. The HMAC secret is never an input.
REQUEST_IDS = ("request_id", "project_id", "bench_id", "manifest_version", "work_id",
               "delivery_id", "capability", "environment_id")
VISIBLE = "canary_kind IS NULL AND capability <> 'lean4:dag-module'"
STATUS = f"""
SELECT lane_id, {", ".join(REQUEST_IDS)}, schema_version, work_version, content_sha256,
       request_envelope, payload_sha256, state, authoritative_attempts, outcome, failure_class,
       detail, winner_worker_id, signed_payload, signed_mac, signed_kid,
       created_at_ms, first_started_at_ms, last_epoch,
       (SELECT l.submission_reply FROM job_leases l
        WHERE l.job_id=jobs.job_id AND l.epoch=jobs.last_epoch) AS last_reply
FROM jobs WHERE {VISIBLE}
"""


def validate_job(row):
    # work_version is the bit pattern of a u64 stored as a SQLite signed integer.
    require(isinstance(row["request_envelope"], str), "invalid_job_binding")
    request = decode(row["request_envelope"].encode())
    exact(request, *REQUEST_IDS, "schema_version", "work_version", "content_sha256")
    require(isinstance(row["lane_id"], str) and row["lane_id"]
            and type(request["schema_version"]) is int
            and request["schema_version"] == row["schema_version"] == 1
            and type(request["work_version"]) is int
            and 0 < request["work_version"] == (row["work_version"] & (2**64 - 1))
            and all(isinstance(request[k], str) and IDENTIFIER.fullmatch(request[k])
                    and request[k] == row[k] for k in REQUEST_IDS)
            and digest(row["content_sha256"]) and request["content_sha256"] == row["content_sha256"]
            and digest(row["payload_sha256"]), "invalid_job_binding")
    require(row["state"] in ("queued", "leased", "verifying_central", "awaiting_quorum",
                             "completed", "exhausted")
            and 0 <= row["authoritative_attempts"] < 2**32, "invalid_job_state")
    if row["state"] == "completed":
        if row["capability"] == "lean4:l1-draft":
            require(row["signed_payload"] is None and row["signed_mac"] is None
                    and worker_id(row["winner_worker_id"])
                    and row["outcome"] in ("passed", "failed", "infra_fault"), "invalid_draft")
        else:
            require(all(isinstance(row[k], str) and row[k] for k in ("signed_payload", "signed_mac")),
                    "missing_receipt")


def old_jobs(before, after):
    require(not before.samefile(after), "same_snapshot")
    checked = 0
    with snapshot(before) as old, snapshot(after) as restored:
        previous = None
        for row in old.execute(STATUS + " ORDER BY lane_id, request_id"):
            validate_job(row)
            key = row["lane_id"], row["request_id"]
            require(key != previous, "duplicate_job")
            previous = key
            found = restored.execute(STATUS + " AND lane_id=? AND request_id=? LIMIT 2",
                                     key).fetchall()
            require(found == [row], "old_job_missing_or_changed")
            checked += 1
    require(checked > 0, "no_visible_jobs")
    return checked


def verify(args):
    require(digest(args.fingerprint), "invalid_fingerprint")
    command = [args.auditor.absolute(), "verify", args.fingerprint, args.root,
               args.v1, args.base, args.target, args.deltas]
    run = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, env={}, timeout=3600, check=False)
    require(run.returncode == 0, "release_verification")
    report = decode(run.stdout)
    exact(report, "pinned", "fingerprint", "v1_epoch", "base_epoch", "target_epoch",
          "v1_files", "packs", "delta_groups", "patch_bytes")
    positive = ("base_epoch", "target_epoch", "v1_files", "packs", "delta_groups", "patch_bytes")
    require(report["pinned"] is True and report["fingerprint"] == args.fingerprint
            and all(type(report[k]) is int and 0 < report[k] < 2**64 for k in positive)
            and type(report["v1_epoch"]) is int and 0 <= report["v1_epoch"] < report["target_epoch"]
            and report["base_epoch"] < report["target_epoch"] and report["packs"] >= 3,
            "invalid_audit_result")
    return report


def rehearse(args):
    """Switch only a scratch index. Both real job snapshots are read-only."""
    def indexes():
        try:
            return [bounded(p / "packs.tsv", 512 * 1024) for p in (args.v1, args.base, args.target)]
        except FileNotFoundError:
            raise Hold("missing_release_index") from None

    original = indexes()
    report = verify(args)
    require(indexes() == original, "changed_indexes")
    with tempfile.TemporaryDirectory(prefix="pmev-phase2-") as scratch:
        active = Path(scratch) / "packs.tsv"
        pending = Path(scratch) / "next"
        for index in [*original, original[0]]:
            with pending.open("xb") as out:
                out.write(index)
                out.flush()
                os.fsync(out.fileno())
            os.replace(pending, active)
            require(active.read_bytes() == index, "index_switch")
        require(active.read_bytes() == bounded(args.v1 / "packs.tsv", 512 * 1024), "rollback_index")
        jobs = old_jobs(args.before, args.after)
    require(verify(args) == report and indexes() == original, "changed_release")
    return dict(verified=report, rollback_ok=True, old_jobs=jobs)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate argument")
        setattr(namespace, self.dest, values)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # No paths, supplied values or invalid option names on stderr.
        self.exit(1, 'Invalid arguments. See --help.\n')


COVERAGE = """
Get both SHA-256 pins independently, never from the copy under test. Supply
complete UTF-8 JSON objects for the same fleet. Reject duplicates and extra
fields. All times are positive Unix milliseconds. IDs use [A-Za-z0-9._:-]
(1..128). Each build_sha256 is a lowercase SHA-256 of the worker binary.

--inventory: schema="pmev-worker-inventory-v1", fleet, captured_at_ms,
  complete=true, total_workers, workers=[{worker_id, last_seen_ms,
  build_sha256}]. Use null for a missing digest. Include ALL workers.
  Capture age and online heartbeat window are each at most 120 seconds.
--proofs: schema="pmev-build-proofs-v1", fleet, builds=[{build_sha256,
  ltoc_v1, ltoc_v2, tested_at_ms, expires_at_ms, revoked}]. Use Boolean
  capabilities from controlled tests. Self-reported versions are insufficient.
Only nonempty 100% online coverage passes. basis_points uses floor division.
"""
REHEARSE = """
Use a trusted local --auditor (pmev-delta-audit) and an independently approved
--fingerprint from inspect on the original release. --root is a trusted
current signed root. --v1, --base and --target contain complete packs.tsv
releases. --deltas contains only the signed updates from base to target.
Keep inputs sealed, with no links. Set TMPDIR outside the source directories.
Only the scratch index is switched v1 -> base -> target -> v1. --before and
--after must be separate, closed PMEV v7 SQLite backups from a quiescent drill.
Checks visible job status by lane + request, including identical receipt bytes.
Does not authenticate HMACs, start a server, contact workers or publish.
"""


def main(argv=None):
    parser = Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="mode", required=True)
    for command in ("coverage", "rehearse", "check"):
        help_text = COVERAGE if command != "rehearse" else ""
        if command != "coverage":
            help_text += REHEARSE
        sub = commands.add_parser(command, description=help_text, allow_abbrev=False,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
        if command != "rehearse":
            sub.add_argument("--fleet", required=True, action=Once)
            for name in ("inventory", "proofs"):
                sub.add_argument("--" + name, required=True, action=Once, type=Path)
                sub.add_argument("--" + name + "-sha256", required=True, action=Once)
        if command != "coverage":
            for name in ("auditor", "root", "v1", "base", "target", "deltas", "before", "after"):
                sub.add_argument("--" + name, required=True, action=Once, type=Path)
            sub.add_argument("--fingerprint", required=True, action=Once)
    args = parser.parse_args(argv)
    try:
        result = dict(mode=args.mode, offline_only=True)
        if args.mode != "coverage":
            result.update(rehearse(args))
        if args.mode != "rehearse":
            result.update(coverage(args))
        ok = result.get("coverage_ok", True)
        result["result"] = "PASS" if ok else "HOLD"
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0 if ok else 2
    except Hold as exc:
        reason = str(exc)
    except (ValueError, OSError, TypeError, OverflowError, sqlite3.Error, RecursionError,
            subprocess.SubprocessError):
        reason = "invalid_input"
    print(json.dumps(dict(result="HOLD", offline_only=True, reason=reason)), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
