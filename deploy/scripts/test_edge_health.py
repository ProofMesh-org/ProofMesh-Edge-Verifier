#!/usr/bin/env python3
"""Offline tests for the operator tool. Local HTTP servers use synthetic tokens."""

import contextlib
import io
import json
import os
import re
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import edge_health as health


@contextlib.contextmanager
def listener(body, status=200):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.path, self.headers.get_all("Authorization")))
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "/never-follow")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield str(server.server_port), calls
        finally:
            server.shutdown()
            thread.join()


class EdgeHealthTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def invoke(self, *args, env=None, expected=0):
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env or {}, clear=True):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    rc = health.main(list(map(str, args)))
                except SystemExit as exc:
                    rc = exc.code
        self.assertEqual(rc, expected, err.getvalue())
        if expected == 0:
            self.assertEqual(err.getvalue(), "")
            return out.getvalue()
        self.assertEqual(out.getvalue(), "")
        return err.getvalue()

    def write(self, name, data):
        path = self.root / name
        path.write_text(data, encoding="utf-8")
        return path

    def test_demo_is_offline_and_html_stands_alone(self):
        output = self.root / "report.html"
        with patch.object(health.http.client, "HTTPConnection", side_effect=AssertionError):
            text = self.invoke("--demo", "--html", output)
        self.assertIn("DEMO", text)
        self.assertIn("no_formal_origins", text)
        html = output.read_text("utf-8")
        self.assertIn("default-src 'none'", html)
        self.assertIn("Draft traffic cannot seed stock", html)
        self.assertNotIn("<script", html)
        self.assertNotIn("http://", html)
        self.assertIn("already exists", self.invoke("--demo", "--html", output, expected=2))
        self.assertEqual(output.read_text("utf-8"), html)

    def test_loopback_paths_and_independent_credentials(self):
        stats, metrics = health.demo()
        env = {"PM_VERIFY_SUBMIT_TOKEN": "a" * 32, "PM_VERIFY_ADMIN_TOKEN": "b" * 32,
               "HTTP_PROXY": "http://127.0.0.1:1"}
        with listener(stats.encode()) as (sp, stats_calls), listener(metrics.encode()) as (mp, admin_calls):
            text = self.invoke("--stats-port", sp, "--admin-port", mp, "--json", env=env)
        self.assertEqual(stats_calls, [("/v1/stats", ["Bearer " + "a" * 32])])
        self.assertEqual(admin_calls, [("/metrics", ["Bearer " + "b" * 32])])
        self.assertNotIn("a" * 32, text)
        self.assertNotIn("b" * 32, text)
        obj = json.loads(text)
        self.assertEqual(obj["source"], "LOOPBACK")
        self.assertEqual(obj["host"]["draft_workers"], 4)
        self.assertEqual(obj["host"]["idle_slots"], 2)
        self.assertEqual(obj["admin"]["seen_120s"], 5)
        self.assertEqual(obj["sample"]["idle"], 3)
        self.assertEqual(obj["admin"]["r2_upload_tickets_total"], 14)
        self.assertEqual(obj["admin"]["r2_uploads_staged_total"], 12)

    def test_bad_credentials_and_redirects_cannot_leak(self):
        marker = "pmt_" + "s" * 42
        with listener(marker.encode(), 302) as (port, calls):
            for value in ("", marker, "\n" + "x" * 48, "short"):
                err = self.invoke("--stats-port", port, env={"PM_VERIFY_SUBMIT_TOKEN": value}, expected=2)
                self.assertNotIn(marker, err)
            self.assertEqual(calls, [])
            err = self.invoke("--stats-port", port, env={"PM_VERIFY_SUBMIT_TOKEN": "a" * 32}, expected=2)
            self.assertEqual(len(calls), 1)
            self.assertIn("HTTP 302", err)
            self.assertNotIn(marker, err)
            self.assertNotIn("a" * 32, err)
        for args in [("--admin-token", marker), ("--lane", marker), ("--stats-port", marker)]:
            self.assertNotIn(marker, self.invoke(*args, expected=2))

    def test_source_modes_and_limits(self):
        with patch.object(health.http.client, "HTTPConnection", side_effect=AssertionError):
            for args in [(), ("--stats-port", -1), ("--admin-port", 65536),
                         ("--stats-port", 8791, "--admin-port", 8791),
                         ("--admin-port", 9791, "--stats", "capture"),
                         ("--demo", "--admin-port", 9791), ("--demo", "--previous", "prior")]:
                self.invoke(*args, expected=2)
        stats = '{"online_workers":0}'.ljust(health.STATS_LIMIT)
        path = self.write("stats.json", stats)
        self.invoke("--stats", path)
        self.write("stats.json", stats + " ")
        self.assertIn("size limit", self.invoke("--stats", path, expected=2))
        for bad in ["[]", "null", "{}", '{"error":"sensitive"}', '{"workers":[0],"online_workers":1}',
                    '{"online_workers":-1}', '{"draft_workers":true}', '{"online_workers":"sensitive"}']:
            self.write("stats.json", bad)
            self.assertNotIn("sensitive", self.invoke("--stats", path, expected=2))

    def test_details_are_a_sample_not_a_trust_decision(self):
        path = self.write("stats.json", json.dumps({
            "online_workers": 401, "draft_workers": 0, "total_workers": 500,
            "trusted_workers": 401, "workers": [
                {"status": "PROBING", "worker_version": "pmev-1.2.3", "active_jobs": 0},
                {"status": "ONLINE", "worker_version": "0.1.2", "active_jobs": 2},
                {"status": "OFFLINE", "worker_version": "0.0.0", "active_jobs": 0},
                {"status": "QUARANTINED", "active_jobs": 0},
            ],
        }))
        report = json.loads(self.invoke("--stats", path, "--json"))
        self.assertEqual(report["host"]["online_workers"], 401)
        self.assertEqual(report["host"]["draft_workers"], 0)
        self.assertEqual(report["admin"], {})
        self.assertNotIn("trusted_workers", report["host"])
        self.assertEqual(report["sample"], {
            "rows": 4, "truncated": True, "recent": 2, "probing": 1, "idle": 1,
            "versions": {"1.2.3": 1, "0.1.2": 1},
        })
        host, sample = health.parse_stats('{"online_workers":4,"workers":[{"status":"ONLINE"}]}')
        self.assertIsNone(sample["idle"])
        self.assertIsNone(host["draft_workers"])

    def test_probing_explanation_is_visible_without_changing_counts_or_alerts(self):
        # A saved PROBING row can still have a formal probation slot.
        worker = {
            "status": "PROBING", "last_seen": 1600000000, "active_jobs": 0,
            "formal_probation": True, "available_probation_slots": 1, "capacity_reason": "ok",
        }
        metrics = self.write("metrics", 'pmev_workers_online{tier="1",trust="probation"} 2\n')
        for name, stats, probing, partial in [
            ("metrics", None, None, None),
            ("legacy", {"total_workers": 2}, None, None),
            ("empty", {"total_workers": 0, "workers": []}, 0, False),
            ("clipped", {"total_workers": 2, "workers": []}, 0, True),
            ("formal", {"total_workers": 2, "workers": [worker]}, 1, True),
        ]:
            with self.subTest(source=name):
                args = ["--metrics", metrics] if stats is None else [
                    "--stats", self.write(name + ".json", json.dumps(stats))
                ]
                output = self.root / (name + ".html")
                text = self.invoke(*args, "--html", output)
                html = output.read_text("utf-8")
                self.assertNotRegex(text, r"(?m)^!")
                self.assertNotIn('class="warning"', html)
                shown = "n/a" if probing is None else str(probing)
                for view in (text, re.sub(r"<[^>]+>", " ", html)):
                    self.assertRegex(view, rf"\bPROBING(?:=|\s+){shown}\b")
                    # The counter label alone is not an explanation.
                    self.assertGreaterEqual(view.count("PROBING"), 2)
                    words = view.lower()
                    self.assertRegex(words, r"\bprobation\w*\b")
                    # The unrelated "Stale roots" gauge must not satisfy this check.
                    self.assertRegex(words, r"\b(stale|outdated|old)\b(?! roots)")
                    self.assertRegex(words, r"\b(fresh|resample|refresh|again)\b")
                    self.assertIn("heartbeat", words)
                    self.assertIn("cannot tell", words)
                    for concept in ("offline", "retested", "formal jobs"):
                        self.assertIn(concept, words)

                raw = self.invoke(*args, "--json")
                self.assertNotIn("PROBING", raw)
                report = json.loads(raw)
                self.assertEqual(set(report), {
                    "generated_utc", "source", "lane", "host", "sample", "admin", "delta", "reset_detected",
                })
                self.assertEqual(list(health.alerts(report)), [])
                if probing is None:
                    self.assertEqual(report["sample"], {})
                else:
                    self.assertEqual(report["sample"]["probing"], probing)
                    self.assertIs(report["sample"]["truncated"], partial)

    def test_no_identifiers_raw_reasons_or_arbitrary_version_text(self):
        payload = 'pmt_secret</dd><script>alert(1)</script>'
        stats = self.write("stats.json", json.dumps({
            "online_workers": 1, "token": payload,
            "workers": [{"status": "ONLINE", "display_name": payload, "member_id": payload,
                         "worker_id": payload, "worker_version": payload}],
        }))
        metrics = self.write("metrics", f'pmev_canary_stock_status{{lane="L1",reason="{payload}"}} 1')
        html = self.root / "report.html"
        args = ["--stats", stats, "--metrics", metrics]
        report = self.invoke(*args, "--json", "--html", html)
        for output in (report, html.read_text("utf-8"), self.invoke(*args)):
            self.assertNotIn("pmt_", output)
            self.assertNotIn("<script>", output)
            self.assertIn("unknown", output)
        obj = json.loads(report)
        obj["generated_utc"] = "<script>"
        self.assertIn("&lt;script&gt;", health.render_html(obj))

    def test_lane_scoping_zero_and_missing_signals(self):
        metrics = health.parse_metrics("""
# TYPE pmev_workers_online gauge
# TYPE pmev_http_requests_total counter
pmev_canaries_ready{lane="L1"} 3
pmev_canaries_ready{lane="L2"} 0
pmev_canary_stock_status{lane="L1",reason="ready"} 1
pmev_canary_stock_status{lane="L2",reason="unsupported_lane"} 1
pmev_http_requests_total{listener="L2",endpoint="status",status="503"} 42
pmev_http_requests_total{listener="edge",endpoint="claim",status="403"} 7
""", "L2")
        self.assertEqual(metrics["seen_120s"], 0)
        self.assertEqual(metrics["edge_5xx_total"], 0)
        self.assertEqual(metrics["edge_4xx_total"], 7)
        self.assertEqual(metrics["stock"], "unsupported_lane")
        self.assertEqual(metrics["canaries_ready"], 0)
        self.assertNotIn("r2_packs_enabled", metrics)
        for bad in ("", "pmev_r2_upload_bytes_total -1", "pmev_leases_reaped_total 2\n" * 2):
            with self.assertRaises(health.InputError):
                health.parse_metrics(bad, "L1")

    def test_rollout_keeps_unknown_versions_in_the_sample(self):
        obj = json.loads(self.invoke("--demo", "--target-version", "0.2.1", "--json"))
        self.assertEqual(obj["sample"]["matching_target"], 3)
        self.assertEqual(obj["sample"]["recent"], 5)
        self.assertEqual(obj["sample"]["versions"]["unknown"], 1)
        self.assertIn("Target 0.2.1=3 / 5", self.invoke("--demo", "--target-version", "pmev-0.2.1"))
        self.invoke("--demo", "--target-version", "v0.2.1+fake", expected=2)
        metrics = self.write("metrics", """
pmev_central_review_attached{environment="internal1"} 0
pmev_central_review_attached{environment="internal2"} 1
pmev_workers_online{tier="1",trust="active"} 19999
pmev_workers_online{tier="2",trust="quarantined"} 1
""")
        text = self.invoke("--metrics", metrics)
        self.assertIn("Seen in 120s 20000+", text)
        self.assertIn("Review attached / envs=1 / 2", text)
        self.assertIn("waiting for its central reviewer", text)
        self.assertNotIn("internal1", text)

    def test_failed_database_is_visible_even_without_stats(self):
        metrics = self.write("metrics", "pmev_database_damaged 1\npmev_kernel_disagreements_total 3")
        html = self.root / "failed.html"
        text = self.invoke("--metrics", metrics, "--html", html)
        self.assertIn("Seen in 120s n/a", text)
        for view in (text, html.read_text("utf-8")):
            self.assertIn("stopped accepting work", view)
            self.assertIn("Kernel disagreements recorded", view)

    def test_deltas_require_baseline_and_detect_reset(self):
        metrics = self.write("metrics", "pmev_leases_reaped_total 5\npmev_r2_upload_errors_total 2\n")
        first = self.invoke("--metrics", metrics, "--json")
        self.assertEqual(json.loads(first)["delta"], {})
        prior = self.write("prior.json", first)
        self.write("metrics", "pmev_leases_reaped_total 8\npmev_r2_upload_errors_total 2\n")
        args = ["--metrics", metrics, "--previous", prior]
        report = json.loads(self.invoke(*args, "--json"))
        self.assertEqual(report["delta"], {"leases_reaped_total": 3, "r2_upload_errors_total": 0})
        self.assertIn("8 (+3)", self.invoke(*args))
        self.write("metrics", "pmev_leases_reaped_total 8\npmev_r2_upload_errors_total 0\n")
        report = json.loads(self.invoke(*args, "--json"))
        self.assertEqual(report["delta"], {})
        self.assertTrue(report["reset_detected"])
        self.invoke(*args, "--lane", "L2", expected=2)


if __name__ == "__main__":
    unittest.main()
