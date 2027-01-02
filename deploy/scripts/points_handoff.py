#!/usr/bin/env python3
"""Compare stopped PMEV and Points snapshots. Only stage a NEW copy, never a live fix."""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime, timezone
from decimal import Decimal, ROUND_DOWN
from pathlib import Path

WINDOW = 1_800_000
DUPLICATE = "REJECTED_TARGET_ALREADY_SETTLED"


class Hold(ValueError):
    """Only static diagnostic text may be printed, never member or ledger data."""


def check(condition, why):
    if not condition:
        raise Hold(why)


def read_window(db):
    check(db.execute("PRAGMA application_id").fetchone() == (0x504D4556,)
          and db.execute("PRAGMA user_version").fetchone() == (7,), "unsupported store")
    check(not db.execute("SELECT 1 FROM sqlite_schema WHERE type='trigger' "
                         "AND tbl_name IN ('uptime_cursor','uptime_workers')").fetchone(),
          "unexpected triggers")
    (start, cursor), = db.execute("SELECT start_ms,next_worker FROM uptime_cursor WHERE singleton=1")
    check(cursor and start >= 0 and start % WINDOW == 0, "unsealed or invalid cursor")
    roster = []
    for worker, user, lo, hi, box, warm, env, timeout, weight in db.execute("""
        SELECT worker_id,member_id,slots_lo,slots_hi,sandbox_ok,lcas_warm,env_faults,timeouts,weight
        FROM uptime_workers WHERE start_ms=? ORDER BY worker_id LIMIT 2001
    """, (start,)):
        check(worker and user and 0 <= lo < 2**60 and 0 <= hi < 2**60
              and box in (0, 1) and warm in (0, 1)
              and all(0 <= v < 2**32 for v in (env, timeout))
              # Points WorkerReceipt permits 12 digits with 4 decimal places.
              and 0 <= weight < 10**8, "bad local row")
        count = lo.bit_count() + hi.bit_count()
        # Decimal fields as stored by Points WorkerReceipt.model_dump(mode="json").
        roster.append(dict(worker_id=worker, user_id=user, member_login=user,
                           uptime_ratio=str(count / 120), env_fault_count=env,
                           timeout_reject_count=timeout, verified_jobs_weighted=str(weight),
                           sandbox_ok=bool(count and box), lcas_warm=bool(count and warm)))
    check(1 <= len(roster) <= 2000, "bad roster length")
    return start, [r["worker_id"] for r in roster].index(cursor), roster


def rejection(row):
    if row["env_fault_count"]:
        return "REJECTED_ENV_FAULT_IN_WINDOW"
    if row["timeout_reject_count"]:
        return "REJECTED_TIMEOUT_IN_WINDOW"
    if (not row["sandbox_ok"] or not row["lcas_warm"]
            or Decimal(row["uptime_ratio"]) < Decimal("0.9")):
        return "REJECTED_VERIFIER_HEALTH"
    return None


def shares(roster, budget):
    # Mirror verifier_slice_v1. Never use today's pool refill setting.
    eligible = [w for w in roster if rejection(w) is None]
    weight = sum(int(w["verified_jobs_weighted"]) for w in eligible)
    result = {}
    for w in eligible:
        work = budget * Decimal("0.70") * int(w["verified_jobs_weighted"]) / weight if weight else 0
        share = budget * Decimal("0.30") / len(eligible) + work
        result[w["worker_id"]] = share.quantize(Decimal("0.01"), rounding=ROUND_DOWN)
    return result


def verify_pair(request, response, key, stamp, worker, code, score, ledger):
    uid, wid = worker["user_id"], worker["worker_id"]
    check(request == dict(idempotency_key=key, user_id=uid, member_login=uid,
                          claim_type="VERIFIER_UPTIME_30M", difficulty="normal",
                          target_key=f"uptime:{wid}:{stamp}",
                          evidence=dict(window_start=stamp, worker_id=wid)), "claim mismatch")
    check(response["idempotency_key"] == key and response["user_id"] == uid
          and response["granted"] is (ledger is not None)
          and response["decision_code"] == code and response["ledger_event_id"] == ledger
          and type(response["awarded_score"]) in (int, Decimal)
          and response["awarded_score"] == score, "decision mismatch")


def reconcile(start, index, roster, report):
    check(isinstance(report["database"], str) and report["database"].strip()
          and report["start_ms"] == start and report["pool_balanced"] is True,
          "wrong window or pool out of balance")
    check(json.dumps(report["roster"], sort_keys=True) == json.dumps(roster, sort_keys=True)
          and len(report["rows"]) == len(roster), "roster mismatch")
    check(all(type(report[k]) in (int, Decimal) for k in ("budget", "reserved"))
          and 0 < report["budget"] < 10**16, "bad window budget")
    moment = datetime.fromtimestamp(start // 1000, timezone.utc)
    iso = moment.isoformat()
    compact = moment.strftime("%Y%m%dT%H%M")
    amounts = shares(roster, Decimal(report["budget"]))
    total = Decimal(0)
    seen = set()
    end = index
    for i, (w, row) in enumerate(zip(roster, report["rows"], strict=True)):
        wid, uid = w["worker_id"], w["user_id"]
        check(row["id"] == wid, "wrong worker order")
        amount = amounts.get(wid, Decimal(0))
        ledger = row["ledger_id"]
        direct = f"pmev:win:{compact}:{wid}"
        if ledger is not None:
            check(isinstance(ledger, str) and ledger.strip() and ledger not in seen and amount > 0
                  and row["user_id"] == row["member_login"] == uid
                  and row["pool_id"] == "compute_pool" and row["policy_id"] == "verifier_slice_v1"
                  and row["target_key"] == f"uptime:{wid}:{iso}"
                  and type(row["awarded_score"]) in (int, Decimal) and row["awarded_score"] == amount
                  and all(row[k] is True for k in ("original_roster", "balanced", "unreversed",
                                                    "debited")), "unverified credit")
            stamp = row["original"]["evidence"]["window_start"]
            key = row["idempotency_key"]
            check(stamp in (iso, iso.replace("+00:00", "Z"))
                  and (key == f"pmev:win:{stamp}:{wid}"
                       or (i < index and key == direct and stamp == iso)), "unknown payer")
            verify_pair(row["original"], row["award"], key, stamp, w,
                        "GRANTED_REALTIME", amount, ledger)
            seen.add(ledger)
            total += amount
            if i == end:
                end += 1
        else:
            check(row["balanced"] is True and row["unreversed"] is True
                  and row["debited"] is False, "unverified pending worker")
            check(all(row[k] is None for k in (
                "original", "award", "original_roster", "awarded_score", "user_id",
                "member_login", "idempotency_key", "target_key", "policy_id", "pool_id")),
                  "orphan award")
            check(i != index and (i > index or amount == 0), "missing payment")
        # The stopped worker must have a recorded duplicate, not a 409 or a roster error.
        if row["attempt"] is None:
            check(row["direct"] is None and row["direct_roster"] is None and i != index
                  and (i > index or (ledger and row["idempotency_key"] != direct)),
                  "missing decision")
        else:
            check(i <= index and row["direct_roster"] is True, "unexpected direct claim")
            if ledger and row["idempotency_key"] == direct:
                verify_pair(row["direct"], row["attempt"], direct, iso, w,
                            "GRANTED_REALTIME", amount, ledger)
            else:
                code = DUPLICATE if ledger else (rejection(w) or "REJECTED_ZERO_AWARD")
                verify_pair(row["direct"], row["attempt"], direct, iso, w, code, 0, None)
    check(report["reserved"] == sum(amounts.values()) - total, "reservation mismatch")
    return end


def stage_copy(db, stage, start, index, roster, end):
    # Refuse pre-existing destinations. No mode writes back to the source.
    stage.mkdir(mode=0o700)
    with closing(sqlite3.connect(stage / "pmev.sqlite3")) as staged:
        db.backup(staged)
        staged.execute("PRAGMA trusted_schema=OFF")
        with staged:
            staged.execute("BEGIN IMMEDIATE")
            check(read_window(staged) == (start, index, roster), "changed source")
            # Same compare-and-advance invariant as Store::acknowledge_uptime.
            for i in range(index, end):
                next_id = roster[i + 1]["worker_id"] if i + 1 < len(roster) else None
                updated = staged.execute("""
                    UPDATE uptime_cursor SET start_ms=?,next_worker=?
                    WHERE singleton=1 AND start_ms=? AND next_worker=?
                """, (start if next_id else start + WINDOW, next_id, start, roster[i]["worker_id"]))
                check(updated.rowcount == 1, "changed cursor")
                if not next_id:
                    deleted = staged.execute("DELETE FROM uptime_workers WHERE start_ms=?", (start,))
                    check(deleted.rowcount == len(roster), "changed roster")
            check(staged.execute("PRAGMA quick_check").fetchall() == [("ok",)], "bad copy")


def unique_keys(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "duplicate fields")
    return obj


def reject_constant(_):
    raise Hold("non-finite JSON")


def inspect_rows(rows, index, end):
    """Return one-based positions in the verified export, never identifiers or scores."""
    credited, rejected, pending = [], [], []
    for number, row in enumerate(rows, 1):
        # A duplicate rejection can coexist with the original credit.
        if row["ledger_id"] is not None:
            credited.append(number)
        elif row["attempt"] is not None:
            rejected.append(number)
        else:
            pending.append(number)
    return dict(cursor_row=index + 1, resume_row=end + 1 if end < len(rows) else None,
                credited_rows=credited, rejected_rows=rejected, awaiting_decision_rows=pending,
                credited_after_gap_rows=[number for number in credited if number > end])


def run(snapshot, evidence, stage=None, *, inspect=False):
    check(not inspect or stage is None, "inspection is read-only")
    path = snapshot.resolve(strict=True)
    check(not any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-journal", "-shm")),
          "need a standalone offline snapshot")
    report = json.loads(evidence.read_text(encoding="utf-8"), parse_float=Decimal,
                        object_pairs_hook=unique_keys, parse_constant=reject_constant)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        start, index, roster = read_window(db)
        end = reconcile(start, index, roster, report)
        if stage is not None:
            stage_copy(db, stage, start, index, roster, end)
    result = dict(start_ms=start, confirmed=end - index, remaining=len(roster) - end,
                  staged=stage is not None)
    if inspect:
        result["inspection"] = inspect_rows(report["rows"], index, end)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("evidence", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stage", type=Path, help="new directory for a separate rehearsal copy")
    mode.add_argument("--inspect", action="store_true",
                      help="show verified credit and decision status by export row (read-only)")
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.snapshot, args.evidence, args.stage, inspect=args.inspect)))
    except Hold as error:
        print(f"HOLD: {error}. Do not use any staged copy.", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, ArithmeticError, RecursionError):
        print("HOLD: no approved copy. Check snapshots and settlement evidence.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
