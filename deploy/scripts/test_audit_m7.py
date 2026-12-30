# @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
"""Synthetic journal checks against the actual schema shipped by pmev-server."""

import io
import re
import sqlite3
import sys
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import audit_m7


class AuditTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.file = self.state / "shadow.db"
        source = Path(__file__).resolve().parents[2] / "crates/pmev-server/src/shadow/journal.rs"
        schema = re.search(r'const SCHEMA: &str = "(.*?)";', source.read_text("utf-8"), re.S)
        self.assertIsNotNone(schema)
        self.update(schema[1] + """
            INSERT INTO submissions VALUES
              (1,'L1','private-id','/v1/enqueue-lean',200,'enqueued',200,'enqueued',
                'match','acknowledged',0),
              (2,'L1','private-id','/v1/enqueue-lean',200,'replayed',200,'enqueued',
                'expected','enqueued_or_replayed',1);
            INSERT INTO jobs(lane,request_id,request_sha256,capability,followed,
                             primary_verdict,candidate_verdict,class,kind,deadline_ms,at_ms)
            VALUES('L1','private-id','sample','lean4:l1',1,'passed','passed','match','verdict',2,0);
        """)

    def update(self, sql):
        with closing(sqlite3.connect(self.file)) as db:
            db.executescript(sql)

    def run_cli(self, *args):
        out = io.StringIO()
        with patch.object(sys, "argv", ["audit_m7", str(self.state), *args]), \
                redirect_stdout(out), redirect_stderr(out):
            try:
                code = audit_m7.main()
            except SystemExit as exc:
                code = exc.code
        self.assertNotIn("private-id", out.getvalue())
        return code

    def test_replay_counts_once_and_is_read_only(self):
        before = self.file.read_bytes()
        self.assertEqual(self.run_cli("--lane", "L1=2,1", "--minimum", "1"), 0)
        self.assertEqual(self.file.read_bytes(), before)
        self.assertEqual(self.run_cli("--lane", "L1=2,1"), 1)

    def test_external_count_and_lane_mismatches(self):
        for lane in ("L1=1,1", "L1=2,2", "OTHER=2,1"):
            self.assertEqual(self.run_cli("--lane", lane, "--minimum", "1"), 1)
        self.assertEqual(self.run_cli("--lane", "L1=2,1", "--lane", "L1=2,1"), 2)
        self.assertEqual(self.run_cli("--lane", "L1=1,2"), 2)

    def test_no_false_pass(self):
        for sql in [
            "UPDATE lost SET count=1",
            "UPDATE jobs SET class=NULL,kind=NULL",
            "UPDATE submissions SET class='inconclusive'",
            "UPDATE submissions SET class='divergence'",
            "UPDATE submissions SET class='match',kind='refused'",
            "UPDATE submissions SET request_id='unmatched-id'",
            "UPDATE jobs SET class='divergence',candidate_verdict='rejected'",
            "UPDATE jobs SET primary_verdict='fault:timeout',candidate_verdict='fault:timeout'",
            "UPDATE jobs SET class='expected',kind='primary_undecided'",
        ]:
            with self.subTest(sql=sql):
                before = self.file.read_bytes()
                self.update(sql)
                self.assertEqual(self.run_cli("--lane", "L1=2,1", "--minimum", "1"), 1)
                self.file.write_bytes(before)

    def test_missing_journal_is_not_created(self):
        self.state = self.state / "missing"
        self.assertEqual(self.run_cli("--lane", "L1=2,1"), 2)
        self.assertFalse((self.state / "shadow.db").exists())


if __name__ == "__main__":
    unittest.main()
