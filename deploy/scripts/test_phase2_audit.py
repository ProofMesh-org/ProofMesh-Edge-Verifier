"""Offline-only fixtures. No production workers, keys, jobs or service calls."""
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import phase2_audit as audit


NOW = 2_000_000
BUILD = hashlib.sha256(b"isolated dual-stack worker").hexdigest()
OTHER = hashlib.sha256(b"isolated older worker").hexdigest()
PIN = "a" * 64
REPORT = dict(pinned=True, fingerprint=PIN, v1_epoch=0, base_epoch=1, target_epoch=2,
              v1_files=5, packs=3, delta_groups=2, patch_bytes=1945)


def roster(now):
    return dict(schema="pmev-worker-inventory-v1", fleet="lab", complete=True, total_workers=1,
                captured_at_ms=now, workers=[dict(worker_id="private-node", last_seen_ms=now,
                                                 build_sha256=BUILD)])


def proofs(now):
    return dict(schema="pmev-build-proofs-v1", fleet="lab", builds=[
        dict(build_sha256=BUILD, tested_at_ms=now - 100, expires_at_ms=now + 60_000,
             ltoc_v1=True, ltoc_v2=True, revoked=False)])


def inputs(folder, inventory, evidence):
    args = ["--fleet", "lab"]
    for name, data in (("inventory", inventory), ("proofs", evidence)):
        path = folder / name
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        path.write_bytes(raw)
        args.extend(["--" + name, str(path), "--" + name + "-sha256", hashlib.sha256(raw).hexdigest()])
    return args


def add_job(db, lane, capability="lean4:l1", *, canary=None, state="queued", change=None):
    request = dict(schema_version=1, request_id="old-id", project_id="demo", bench_id="bench",
                   manifest_version="1", work_id="work", work_version=2**64 - 1, delivery_id="unit",
                   capability=capability, environment_id="env", content_sha256="f" * 64)
    if change:
        request.update(change)
    complete = state == "completed"
    signed = complete and capability != "lean4:l1-draft"
    return db.execute("""
        INSERT INTO jobs(lane_id,request_id,project_id,bench_id,manifest_version,work_id,
                         work_version,delivery_id,capability,environment_id,content_sha256,
                         request_envelope,payload_format,payload_sha256,payload_path,
                         required_closure_id,minhash_a1,minhash_a2,minhash_a3,preferred_tier,
                         state,canary_kind,created_at_ms,updated_at_ms,last_epoch,authoritative_attempts,
                         winner_worker_id,outcome,signed_payload,signed_mac)
        VALUES(?,'old-id','demo','bench','1','work',-1,'unit',?,'env',?,?,1,?,'blob',
               'closure',0,0,0,1,?,?,10,30,?,?,?,?,?,?)
    """, (lane, capability, "f" * 64, json.dumps(request), "e" * 64, state, canary,
          int(complete), int(complete), "private-node" if complete else None,
          "passed" if complete else None, "receipt-sample" if signed else None,
          "opaque-test-mac" if signed else None)).lastrowid


def seed(path):
    """Run the repository's v1..v7 DDL. Signed fields are opaque test values."""
    schema = Path(__file__).resolve().parents[2] / "crates/pmev-store/src"
    with closing(sqlite3.connect(path)) as db:
        for sql in [schema / "schema.sql", *sorted(schema.glob("00[2-7]_*.sql"))]:
            db.executescript(sql.read_text(encoding="utf-8"))
        db.executescript("PRAGMA application_id=0x504D4556; PRAGMA user_version=7;")
        add_job(db, "formal-pending")
        job = add_job(db, "formal-done", state="completed")
        add_job(db, "draft", "lean4:l1-draft", state="completed")
        add_job(db, "private", canary="canary")
        add_job(db, "internal", "lean4:dag-module")
        db.execute("""
            INSERT INTO job_leases(lease_id,job_id,worker_id,member_id,ip_prefix_16,
                                   worker_tier,memory_cap_mb,epoch,attempt_no,lease_state,
                                   submission_reply,acquired_at_ms,expires_at_ms,released_at_ms)
            VALUES('lease-0000000000000001',?,'private-node','other','local',1,128,1,1,
                   'submitted','{"metrics":{"lean_ms":23}}',12,50,30)
        """, (job,))
        db.commit()


class AuditCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name).resolve()
        self.inventory = roster(NOW)
        self.proofs = proofs(NOW)

    def evidence(self):
        return inputs(self.folder, self.inventory, self.proofs)

    def invoke(self, args, code=0, now=NOW):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stderr(err), redirect_stdout(out), patch.object(
                audit.time, "time_ns", return_value=now * 1_000_000):
            actual = audit.main(args)
        self.assertEqual(actual, code, err.getvalue() + out.getvalue())
        self.assertFalse((out if code == 1 else err).getvalue())
        log = (err if code == 1 else out).getvalue()
        for private in ("private-node", "old-id", str(self.folder), "receipt-sample", "opaque-test-mac"):
            self.assertNotIn(private, log)
        result = json.loads(log)
        self.assertIs(result["offline_only"], True)
        self.assertEqual(result["result"], "HOLD" if code else "PASS")
        return result


class CoverageTest(AuditCase):
    def cover(self, code=0, now=NOW):
        return self.invoke(["coverage", *self.evidence()], code, now)

    def extra_worker(self, build, age=0):
        self.inventory["total_workers"] += 1
        self.inventory["workers"].append(dict(worker_id=f"fixture-{self.inventory['total_workers']}",
                                               last_seen_ms=NOW - age, build_sha256=build))

    def test_group_by_build_and_include_boundary_heartbeat(self):
        self.extra_worker(BUILD, audit.ONLINE_MS)
        self.extra_worker(None, audit.ONLINE_MS + 1)
        data = self.cover()
        self.assertEqual((data["online"], data["covered"], data["offline"], data["basis_points"]),
                         (2, 2, 1, 10000))
        self.assertEqual(data["builds"], [dict(build_sha256=BUILD, reason="covered", workers=2)])
        self.assertEqual(data["inventory_sha256"], hashlib.sha256((self.folder / "inventory").read_bytes()).hexdigest())

    def test_missing_unknown_and_unsupported_are_denominator_members(self):
        self.extra_worker(None)
        self.extra_worker(OTHER)
        self.extra_worker("d" * 64, audit.ONLINE_MS)
        self.proofs["builds"].append(dict(self.proofs["builds"][0], build_sha256=OTHER, ltoc_v2=False))
        out = self.cover(2)
        self.assertEqual((out["online"], out["missing"], out["basis_points"]), (4, 3, 2500))
        self.assertEqual({group["reason"] for group in out["builds"]},
                         {"covered", "not_dual_stack", "missing_digest", "unknown_build"})

    def test_partial_coverage_does_not_round_up(self):
        for _ in range(20_000):
            self.extra_worker(BUILD)
        self.extra_worker(None)
        self.assertEqual(self.cover(2)["basis_points"], 9999)

    def test_empty_or_wholly_offline_never_qualifies(self):
        self.inventory["workers"][0]["last_seen_ms"] -= audit.ONLINE_MS + 1
        self.assertIsNone(self.cover(2)["basis_points"])
        self.inventory.update(workers=[], total_workers=0)
        self.assertFalse(self.cover(2)["coverage_ok"])

    def test_proof_lifetime_revocation_and_both_versions(self):
        for change, reason in [({"revoked": True}, "revoked"), ({"ltoc_v1": False}, "not_dual_stack"),
                               ({"ltoc_v2": False}, "not_dual_stack"),
                               ({"tested_at_ms": NOW + 1}, "out_of_window"),
                               ({"expires_at_ms": NOW}, "out_of_window")]:
            with self.subTest(change=change):
                self.proofs = proofs(NOW)
                self.proofs["builds"][0].update(change)
                self.assertEqual(self.cover(2)["builds"][0]["reason"], reason)
        self.proofs = proofs(NOW)
        self.assertEqual(self.cover(2, NOW + 60_000)["builds"][0]["reason"], "out_of_window")

    def test_fleet_complete_counts_times_and_types_fail_closed(self):
        for change in ({"complete": 1}, {"complete": False}, {"total_workers": True},
                       {"total_workers": 2}, {"fleet": "wrong"}, {"schema": "old"},
                       {"captured_at_ms": 1.5}, {"page": 2}):
            with self.subTest(change=change):
                self.inventory = dict(roster(NOW), **change)
                self.cover(1)
        self.inventory = roster(NOW)
        self.cover(1, NOW - 1)
        self.cover(1, NOW + audit.ONLINE_MS + 1)
        for change in ({"last_seen_ms": NOW + 1}, {"last_seen_ms": True}, {"worker_id": ".."},
                       {"build_sha256": BUILD.upper()}, {"build_sha256": "0" * 64},
                       {"client_version": "latest"}):
            self.inventory = roster(NOW)
            self.inventory["workers"][0].update(change)
            self.cover(1)

    def test_duplicate_ids_builds_and_nonboolean_proof(self):
        self.inventory["workers"] *= 2
        self.inventory["total_workers"] = 2
        self.cover(1)
        self.inventory = roster(NOW)
        self.proofs["builds"] *= 2
        self.cover(1)
        for change in ({"ltoc_v1": 1}, {"revoked": "false"}, {"expires_at_ms": NOW - 101}):
            self.proofs = proofs(NOW)
            self.proofs["builds"][0].update(change)
            self.cover(1)
        self.proofs = dict(proofs(NOW), fleet="wrong")
        self.cover(1)

    def test_ambiguous_arguments_do_not_override_expected_evidence(self):
        for option in ("--inventory-sha256", "--inventory-sha", "--fleet"):
            err = io.StringIO()
            with self.assertRaises(SystemExit) as failure, redirect_stderr(err):
                audit.main(["coverage", *self.evidence(), option, "private-node"])
            self.assertEqual(failure.exception.code, 1)
            self.assertNotIn("private-node", err.getvalue())

    def test_pins_truncation_and_strict_decoding(self):
        args = ["coverage", *self.evidence()]
        for name in ("inventory", "proofs"):
            path = self.folder / name
            path.write_bytes(path.read_bytes() + b" ")
            self.assertEqual(self.invoke(args, 1)["reason"], "unapproved_input")
            self.evidence()
        for raw in (b'{"x":1,"x":2}', b'{"n":NaN}', b'{"x":', b'\xff', b''):
            self.invoke(["coverage", *inputs(self.folder, raw, self.proofs)], 1)

    def test_non_regular_or_changed_files_and_input_size(self):
        args = ["coverage", *self.evidence()]
        path = self.folder / "inventory"
        real = path.rename(self.folder / "original")
        path.symlink_to(real)
        self.invoke(args, 1)
        path.unlink()
        os.mkfifo(path)
        self.invoke(args, 1)
        path.unlink()
        os.link(real, path)
        self.invoke(args, 1)
        path.unlink()
        alias = self.folder / "alias"
        alias.symlink_to(self.folder, target_is_directory=True)
        with self.assertRaises(OSError):
            audit.bounded(alias / real.name, 4096)
        with self.assertRaisesRegex(audit.Hold, "input_size"):
            audit.bounded(real, 1)
        with self.assertRaisesRegex(audit.Hold, "changed_file"):
            with audit.regular(real):
                real.write_bytes(b"new")


class RollbackTest(AuditCase):
    def setUp(self):
        super().setUp()
        self.before = self.folder / "before ?#.sqlite"
        self.after = self.folder / "after.sqlite"
        seed(self.before)
        shutil.copyfile(self.before, self.after)
        self.args = ["--fingerprint", PIN, "--before", str(self.before), "--after", str(self.after)]
        for name in ("root", "auditor", "v1", "base", "target", "deltas"):
            path = self.folder / name
            self.args.extend(["--" + name, str(path)])
            if name in ("v1", "base", "target"):
                path.mkdir()
                (path / "packs.tsv").write_bytes(name.encode())

    def edit(self, sql, path=None):
        with closing(sqlite3.connect(path or self.after)) as db:
            db.executescript(sql)

    def test_old_jobs_survive_across_lanes_and_extra_jobs_are_allowed(self):
        with closing(sqlite3.connect(self.after)) as db:
            add_job(db, "later")
            db.execute("DELETE FROM jobs WHERE lane_id IN ('private','internal')")
            db.commit()
        original = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (self.before, self.after)}
        self.assertEqual(audit.old_jobs(self.before, self.after), 3)
        for path, expected in original.items():
            self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), expected)
            self.assertTrue(audit.no_side_files(path))

    def test_lost_old_job_same_request_another_lane_and_changed_status(self):
        for sql in ("DELETE FROM jobs WHERE lane_id='formal-pending'",
                    "UPDATE jobs SET state='exhausted' WHERE lane_id='formal-pending'",
                    "UPDATE jobs SET project_id='changed' WHERE lane_id='formal-pending'",
                    "UPDATE job_leases SET submission_reply=NULL",
                    "DROP TRIGGER jobs_terminal_is_immutable; "
                    "UPDATE jobs SET signed_mac='other' WHERE lane_id='formal-done'"):
            with self.subTest(sql=sql):
                shutil.copyfile(self.before, self.after)
                self.edit(sql)
                with self.assertRaisesRegex(audit.Hold, "old_job_missing_or_changed"):
                    audit.old_jobs(self.before, self.after)

    def test_invalid_request_cannot_pass_by_being_identical(self):
        for change in ({"project_id": "other"}, {"unknown": True}, {"schema_version": True},
                       {"work_version": 1}, {"work_version": False}):
            with closing(sqlite3.connect(self.before)) as db:
                db.execute("DELETE FROM jobs")
                add_job(db, "invalid", change=change)
                db.commit()
            shutil.copyfile(self.before, self.after)
            with self.assertRaises(audit.Hold):
                audit.old_jobs(self.before, self.after)

    def test_neither_live_nor_empty_nor_same_file_is_a_drill(self):
        with self.assertRaisesRegex(audit.Hold, "same_snapshot"):
            audit.old_jobs(self.before, self.before)
        for suffix in ("-wal", "-shm", "-journal"):
            side = Path(str(self.after) + suffix)
            side.touch()
            with self.assertRaisesRegex(audit.Hold, "live_snapshot"):
                audit.old_jobs(self.before, self.after)
            side.unlink()
        self.edit("DELETE FROM jobs WHERE canary_kind IS NULL AND capability <> 'lean4:dag-module'",
                  self.before)
        with self.assertRaisesRegex(audit.Hold, "no_visible_jobs"):
            audit.old_jobs(self.before, self.after)
        for statement in ("PRAGMA user_version=8", "PRAGMA application_id=123"):
            self.edit(statement)
            with self.assertRaisesRegex(audit.Hold, "unsupported_store"):
                audit.old_jobs(self.before, self.after)

    @staticmethod
    def reply(data=REPORT, code=0):
        return subprocess.CompletedProcess([], code, json.dumps(data).encode())

    def test_switch_restore_and_check_both_sides(self):
        transitions = []
        replace = os.replace

        def switch(src, dest):
            replace(src, dest)
            transitions.append((dest, dest.read_bytes()))

        with patch.object(audit.subprocess, "run", return_value=self.reply()) as runner, \
                patch.object(audit.os, "replace", side_effect=switch):
            result = self.invoke(["check", *self.args, *self.evidence()])
        self.assertEqual(runner.call_count, 2)
        for call in runner.call_args_list:
            self.assertEqual(call.args[0][1:3], ["verify", PIN])
            self.assertEqual(call.kwargs["env"], {})
            self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual([v for _, v in transitions], [b"v1", b"base", b"target", b"v1"])
        self.assertTrue(all(not d.parent.exists() for d, _ in transitions))
        self.assertTrue(result["rollback_ok"] and result["coverage_ok"])
        self.assertEqual(result["old_jobs"], 3)

    def test_good_packs_never_override_missing_capability_or_old_jobs(self):
        self.inventory["workers"][0]["build_sha256"] = None
        with patch.object(audit.subprocess, "run", return_value=self.reply()):
            data = self.invoke(["check", *self.args, *self.evidence()], 2)
            self.assertTrue(data["rollback_ok"])
            self.assertEqual(data["missing"], 1)
            self.edit("DELETE FROM jobs WHERE lane_id='formal-done'")
            data = self.invoke(["rehearse", *self.args], 1)
            self.assertEqual(data["reason"], "old_job_missing_or_changed")

    def test_invalid_rust_output_and_failed_second_verification(self):
        for response in (self.reply(code=1), self.reply(dict(REPORT, pinned=False)),
                         self.reply(dict(REPORT, fingerprint=OTHER)), self.reply(dict(REPORT, packs=True)),
                         self.reply(dict(REPORT, target_epoch=1)), self.reply(dict(REPORT, delta_groups=0)),
                         subprocess.CompletedProcess([], 0, b"bad private-node")):
            with patch.object(audit.subprocess, "run", return_value=response):
                self.invoke(["rehearse", *self.args], 1)
        for last in (self.reply(code=1), self.reply(dict(REPORT, patch_bytes=42)),
                     subprocess.TimeoutExpired("private-node", 1)):
            with patch.object(audit.subprocess, "run", side_effect=[self.reply(), last]):
                self.invoke(["rehearse", *self.args], 1)

    def test_missing_intermediate_index_stops_before_switch(self):
        (self.folder / "base" / "packs.tsv").unlink()
        with patch.object(audit.os, "replace") as switch:
            self.assertEqual(self.invoke(["rehearse", *self.args], 1)["reason"], "missing_release_index")
            switch.assert_not_called()

    def test_changed_index_or_interrupted_rollback_is_cleaned_up(self):
        def change(*args, **kwargs):
            (self.folder / "target" / "packs.tsv").write_bytes(b"changed")
            return self.reply()

        with patch.object(audit.subprocess, "run", side_effect=change):
            data = self.invoke(["rehearse", *self.args], 1)
            self.assertEqual(data["reason"], "changed_indexes")
        with patch.object(audit.subprocess, "run", return_value=self.reply()), \
                patch.object(audit.os, "replace", side_effect=OSError("private-node")) as switch:
            self.invoke(["rehearse", *self.args], 1)
            self.assertFalse(switch.call_args.args[0].parent.exists())


if __name__ == "__main__":
    unittest.main()
