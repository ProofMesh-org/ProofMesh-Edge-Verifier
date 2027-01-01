"""Offline #108 replay with the PMEV schema and synthetic Points export rows."""

import io
import json
import re
import sqlite3
import sys
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import points_handoff


START = 1_798_597_800_000
NEXT = START + 1_800_000
ISO = "2026-12-30T02:30:00"
WORKERS = [
    # worker, member, heartbeat slots, weight, environmental faults, share
    ("a1", "alice", 120, 2, 0, 56.66),
    ("a2", "alice", 108, 0, 0, 10.00),
    ("b", "bob", 120, 1, 0, 33.33),
    ("c", "carol", 120, 8, 1, 0),
]


def claim(worker, member, direct=False):
    start = ISO + ("+00:00" if direct else "Z")
    prefix = "20261230T0230" if direct else start
    return dict(idempotency_key=f"pmev:win:{prefix}:{worker}", user_id=member,
                member_login=member, claim_type="VERIFIER_UPTIME_30M", difficulty="normal",
                target_key=f"uptime:{worker}:{start}",
                evidence=dict(window_start=start, worker_id=worker))


def export(paid=("a1", "a2", "b"), workers=WORKERS):
    rows, roster = [], []
    outstanding = 0
    for worker, member, slots, weight, faults, share in workers:
        roster.append(dict(worker_id=worker, user_id=member, member_login=member,
                           uptime_ratio=str(slots / 120), verified_jobs_weighted=str(weight),
                           sandbox_ok=True, lcas_warm=True, env_fault_count=faults,
                           timeout_reject_count=0))
        row = dict(id=worker, ledger_id=None, idempotency_key=None, user_id=None,
                   member_login=None, awarded_score=None, target_key=None,
                   policy_id=None, pool_id=None, award=None, original=None,
                   original_roster=None, direct=None, direct_roster=None, attempt=None,
                   balanced=True, unreversed=True, debited=False)
        if worker in paid:
            original = claim(worker, member)
            key = original["idempotency_key"]
            ledger = "led_" + f"{len(rows) + 1:032x}"
            row.update(ledger_id=ledger, idempotency_key=key, user_id=member,
                       member_login=member, awarded_score=share,
                       target_key=f"uptime:{worker}:{ISO}+00:00",
                       policy_id="verifier_slice_v1", pool_id="compute_pool",
                       original=original, original_roster=True, balanced=True, debited=True,
                       award=dict(idempotency_key=key, user_id=member, granted=True,
                                  decision_code="GRANTED_REALTIME", awarded_score=share,
                                  ledger_event_id=ledger))
        else:
            outstanding += share
        if worker == "a1":
            direct = claim(worker, member, direct=True)
            row.update(direct=direct, direct_roster=True,
                       attempt=dict(idempotency_key=direct["idempotency_key"], user_id=member,
                                    granted=False, decision_code="REJECTED_TARGET_ALREADY_SETTLED",
                                    awarded_score=0, ledger_event_id=None))
        rows.append(row)
    return dict(database="synthetic", start_ms=START, budget=100, reserved=round(outstanding, 2),
                roster=roster, pool_balanced=True, rows=rows)


def read_state(path):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        cursor = db.execute("SELECT start_ms, next_worker FROM uptime_cursor").fetchone()
        workers = db.execute("SELECT * FROM uptime_workers ORDER BY start_ms, worker_id").fetchall()
    return cursor, workers


class HandoffTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.snapshot = root / "snapshot.sqlite3"
        self.evidence = root / "window.json"
        self.stage = root / "stage"
        source = Path(__file__).resolve().parents[2] / "crates/pmev-store/src/uptime.rs"
        schema = re.search(r'tx.execute_batch\(\s*"(CREATE TABLE .*?)",',
                           source.read_text("utf-8"), re.S)
        self.assertIsNotNone(schema)
        with closing(sqlite3.connect(self.snapshot)) as db, db:
            db.executescript("PRAGMA application_id=0x504D4556; PRAGMA user_version=7;" + schema[1])
            db.execute("INSERT INTO uptime_cursor VALUES(1, ?, 'a1')", (START,))
            for start in (START, NEXT):
                for worker, member, slots, weight, faults, _ in WORKERS:
                    db.execute("INSERT INTO uptime_workers VALUES(?,?,?,?,?,1,1,?,0,?)",
                               (start, worker, member, (1 << 60) - 1, (1 << (slots - 60)) - 1,
                                faults, weight))

    def check(self, data, stage=None, *, inspect=False):
        self.evidence.write_text(json.dumps(data), encoding="utf-8")
        before = self.snapshot.read_bytes()
        try:
            return points_handoff.run(self.snapshot, self.evidence, stage, inspect=inspect)
        finally:
            self.assertEqual(self.snapshot.read_bytes(), before)

    def test_only_acknowledge_contiguous_paid_prefix(self):
        for count, next_worker in ((1, "a2"), (2, "b"), (3, "c")):
            with self.subTest(count=count):
                stage = self.stage.with_name(f"stage-{count}")
                data = export(paid=["a1", "a2", "b"][:count])
                dry = self.check(data)
                self.assertEqual((dry["confirmed"], dry["remaining"]), (count, 4 - count))
                self.assertFalse(stage.exists())
                self.check(data, stage)
                cursor, workers = read_state(stage / "pmev.sqlite3")
                self.assertEqual(cursor, (START, next_worker))
                # Retain a1 and a2 for the full roster, including when only c is left.
                self.assertEqual(workers, read_state(self.snapshot)[1])

    def test_last_paid_worker_closes_only_the_confirmed_window(self):
        with closing(sqlite3.connect(self.snapshot)) as db, db:
            db.execute("DELETE FROM uptime_workers WHERE worker_id='c' AND start_ms=?", (START,))
        inspection = self.check(export(workers=WORKERS[:3]), inspect=True)["inspection"]
        self.assertIsNone(inspection["resume_row"])
        self.assertEqual(inspection["awaiting_decision_rows"], [])
        self.assertEqual(inspection["credited_after_gap_rows"], [])
        report = self.check(export(workers=WORKERS[:3]), self.stage)
        self.assertEqual((report["confirmed"], report["remaining"]), (3, 0))
        cursor, workers = read_state(self.stage / "pmev.sqlite3")
        self.assertEqual(cursor, (NEXT, None))
        self.assertEqual(workers, [r for r in read_state(self.snapshot)[1] if r[0] == NEXT])

    def test_gap_is_not_skipped_even_if_a_later_worker_was_paid(self):
        report = self.check(export(paid=("a1", "b")), self.stage)
        self.assertEqual((report["confirmed"], report["remaining"]), (1, 3))
        self.assertEqual(read_state(self.stage / "pmev.sqlite3")[0], (START, "a2"))

    def test_inspect_distinguishes_credits_beyond_a_gap_without_exposing_identifiers(self):
        summary = dict(start_ms=START, confirmed=1, remaining=3, staged=False)
        for paid, credited, pending, later in (
                (("a1",), [1], [2, 3, 4], []),
                (("a1", "b"), [1, 3], [2, 4], [3])):
            with self.subTest(paid=paid):
                self.assertEqual(self.check(export(paid)), summary)
                before = self.snapshot.read_bytes(), self.evidence.read_bytes()
                args = ["handoff", str(self.snapshot), str(self.evidence), "--inspect"]
                out, err = io.StringIO(), io.StringIO()
                with patch.object(sys, "argv", args), redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(points_handoff.main(), 0)
                self.assertEqual(err.getvalue(), "")
                self.assertEqual(json.loads(out.getvalue()), dict(summary, inspection=dict(
                    cursor_row=1, resume_row=2, credited_rows=credited, rejected_rows=[],
                    awaiting_decision_rows=pending, credited_after_gap_rows=later)))
                self.assertEqual((self.snapshot.read_bytes(), self.evidence.read_bytes()), before)
                self.assertFalse(self.stage.exists())

    def test_inspect_separates_completed_rejections_from_pending_decisions(self):
        # Put the unhealthy worker before b, already rejected when b reports a duplicate.
        workers = WORKERS[:2] + [("a3", *WORKERS[3][1:]), WORKERS[2]]
        with closing(sqlite3.connect(self.snapshot)) as db, db:
            db.execute("UPDATE uptime_workers SET worker_id='a3' WHERE worker_id='c'")
            db.execute("UPDATE uptime_cursor SET next_worker='b'")
        data = export(workers=workers)
        for i, code in ((2, "REJECTED_ENV_FAULT_IN_WINDOW"), (3, points_handoff.DUPLICATE)):
            worker, member = workers[i][:2]
            request = claim(worker, member, direct=True)
            response = dict(data["rows"][0]["attempt"], user_id=member, decision_code=code,
                            idempotency_key=request["idempotency_key"])
            data["rows"][i].update(direct=request, direct_roster=True, attempt=response)
        self.assertEqual(self.check(data, inspect=True)["inspection"], dict(
            cursor_row=4, resume_row=None, credited_rows=[1, 2, 4], rejected_rows=[3],
            awaiting_decision_rows=[], credited_after_gap_rows=[]))

    def test_inspect_never_stages_or_reports_partial_results(self):
        with self.assertRaisesRegex(points_handoff.Hold, "read-only"):
            self.check(export(), self.stage, inspect=True)
        args = ["handoff", str(self.snapshot), str(self.evidence), "--inspect"]
        both = args + ["--stage", str(self.stage)]
        with patch.object(sys, "argv", both), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                points_handoff.main()
            self.assertEqual(error.exception.code, 2)
        self.assertFalse(self.stage.exists())
        data = export()
        data["rows"][-1]["balanced"] = False
        self.evidence.write_text(json.dumps(data), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", args), redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(points_handoff.main(), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(err.getvalue(),
                         "HOLD: unverified pending worker. Do not use any staged copy.\n")

    def test_recheck_at_next_conflict_after_earlier_recovery(self):
        # Recovery acknowledged a1. Direct delivery now pays a2, then stalls at b.
        self.check(export(paid=("a1", "b")), self.stage)
        self.snapshot = self.stage / "pmev.sqlite3"
        with closing(sqlite3.connect(self.snapshot)) as db, db:
            db.execute("UPDATE uptime_cursor SET next_worker='b'")
        self.stage = self.stage.with_name("stage-again")
        data = export()
        first, second, third, _ = data["rows"]
        direct = claim("a2", "alice", direct=True)
        award = dict(second["award"], idempotency_key=direct["idempotency_key"])
        second.update(direct=direct, direct_roster=True, attempt=award, original=direct,
                      award=award, idempotency_key=direct["idempotency_key"])
        blocked = claim("b", "bob", direct=True)
        third.update(direct=blocked, direct_roster=True,
                     attempt=dict(first["attempt"], user_id="bob",
                                  idempotency_key=blocked["idempotency_key"]))
        report = self.check(data, self.stage)
        self.assertEqual((report["confirmed"], report["remaining"]), (1, 1))
        self.assertEqual(read_state(self.stage / "pmev.sqlite3")[0], (START, "c"))

    def test_dont_read_partial_snapshot_or_unsealed_window(self):
        wal = Path(str(self.snapshot) + "-wal")
        wal.touch()
        with self.assertRaises(ValueError):
            self.check(export(), self.stage)
        wal.unlink()
        with closing(sqlite3.connect(self.snapshot)) as db, db:
            db.execute("UPDATE uptime_cursor SET next_worker=NULL")
        with self.assertRaises(ValueError):
            self.check(export(), self.stage)
        self.assertFalse(self.stage.exists())

    def test_no_overwrite(self):
        self.stage.mkdir()
        existing = self.stage / "pmev.sqlite3"
        existing.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            self.check(export(), self.stage)
        self.assertEqual(existing.read_bytes(), b"keep")

    def test_conflicting_evidence_never_stages(self):
        for path, value in (
            (("start_ms",), NEXT), (("reserved",), 1), (("pool_balanced",), False),
            (("roster", 2, "user_id"), "alice"), (("roster", 3, "env_fault_count"), 0),
            (("rows", 0, "attempt", "decision_code"), "REJECTED_WINDOW_ROSTER_MISMATCH"),
            (("rows", 0, "direct_roster"), False), (("rows", 0, "attempt"), None),
            (("rows", 0, "direct", "user_id"), "bob"),
            (("rows", 1, "unreversed"), False), (("rows", 1, "debited"), False),
            (("rows", 1, "balanced"), False), (("rows", 1, "original_roster"), False),
            (("rows", 1, "award", "ledger_event_id"), "not-the-original"),
            (("rows", 1, "original", "evidence", "worker_id"), "a1"),
            (("rows", 2, "user_id"), "alice"), (("rows", 2, "awarded_score"), 33.34),
        ):
            with self.subTest(path=path):
                data = export()
                entry = data
                for field in path[:-1]:
                    entry = entry[field]
                entry[path[-1]] = value
                with self.assertRaises(ValueError):
                    self.check(data, self.stage)
                self.assertFalse(self.stage.exists())

    def test_rejection_alone_is_not_a_receipt(self):
        with self.assertRaises(ValueError):
            self.check(export(paid=()), self.stage)
        self.assertFalse(self.stage.exists())

    def test_pending_worker_must_reconcile_before_any_progress(self):
        for field, value in (("balanced", False), ("balanced", None),
                             ("debited", True), ("unreversed", False)):
            with self.subTest(field=field, value=value):
                data = export(paid=("a1",))
                data["rows"][2][field] = value
                with self.assertRaisesRegex(points_handoff.Hold, "pending worker"):
                    self.check(data, self.stage)
                self.assertFalse(self.stage.exists())

    def test_invalid_points_weight_on_ineligible_worker_is_not_ignored(self):
        with closing(sqlite3.connect(self.snapshot)) as db, db:
            db.execute("UPDATE uptime_workers SET weight=100000000 "
                       "WHERE start_ms=? AND worker_id='c'", (START,))
        data = export()
        data["roster"][3]["verified_jobs_weighted"] = "100000000"
        with self.assertRaisesRegex(points_handoff.Hold, "bad local row"):
            self.check(data, self.stage)
        self.assertFalse(self.stage.exists())

    def test_cli_explains_hold_without_revealing_ledger(self):
        data = export()
        data["rows"][1]["debited"] = False
        self.evidence.write_text(json.dumps(data), encoding="utf-8")
        args = ["handoff", str(self.snapshot), str(self.evidence), "--stage", str(self.stage)]
        errors = io.StringIO()
        with patch.object(sys, "argv", args), redirect_stderr(errors):
            self.assertEqual(points_handoff.main(), 2)
        self.assertEqual(errors.getvalue(), "HOLD: unverified credit. Do not use any staged copy.\n")
        self.assertFalse(self.stage.exists())

    def test_recompute_shares_even_when_totals_match(self):
        data = export()
        # Reallocate a cent between two devices on the same account.
        for row, score in zip(data["rows"], (56.65, 10.01)):
            row["awarded_score"] = row["award"]["awarded_score"] = score
        with self.assertRaises(ValueError):
            self.check(data, self.stage)
        self.assertFalse(self.stage.exists())


if __name__ == "__main__":
    unittest.main()
