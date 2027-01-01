#!/usr/bin/env python3
"""Read-only ProofMesh Edge snapshot. See docs/EDGE_HEALTH.md for field semantics."""

import argparse
import http.client
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path

LANES = ("L1", "L1_GLUE", "AXIOMS", "L2", "BUILD_L1", "BUILD_L2", "CERTIFICATE")
STATS_LIMIT = 262_143
METRICS_LIMIT = 1_048_576
HOST_FIELDS = (
    "total_workers", "online_workers", "draft_workers", "quarantined_workers",
    "queued_draft_jobs", "queued_trusted_jobs", "leased_jobs", "busy_slots", "total_slots",
)
GAUGES = (
    "database_damaged", "trust_root_version", "outdated_trust_root_nodes",
    "certificates_waiting", "jobs_isolated", "r2_packs_enabled", "r2_uploads_enabled",
)
LANE_GAUGES = ("canary_checker_attached", "canaries_ready")
COUNTERS = (
    "leases_reaped_total", "canaries_caught_total", "canaries_false_pass_total",
    "canaries_void_total", "quarantine_callbacks_failed_total", "kernel_disagreements_total",
    "r2_pack_grants_total", "r2_upload_tickets_total", "r2_uploads_staged_total",
    "r2_upload_errors_total", "r2_upload_bytes_total",
)
STOCK = {
    "unsupported_lane": "This lane does not run formal canaries.",
    "checker_unavailable": "Check the central checker and its environment.",
    "pending": "Waiting for the checker to refresh stock.",
    "no_formal_origins": "No matching signed formal passes. Draft traffic cannot seed stock.",
    "ineligible_origins": "Matching formal sources are ineligible for mutation.",
    "baseline_unconfirmed": "The checker could not confirm the original proof.",
    "mutation_unconfirmed": "No mutation was confirmed as a failing proof.",
    "duplicate_or_rejected": "No new canary was accepted into stock.",
    "random_unavailable": "Check operating system randomness on the server.",
    "store_error": "Check the server store and refill logs.",
    "depleted": "Stock was assigned. Check the next refill.",
    "ready": "Stock is available for formal dispatch.",
}


class InputError(Exception):
    """Only fixed, non-sensitive diagnostics may reach the console."""


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes rejected values, including accidental credentials.
        super().error("invalid arguments, see --help")


def read_bounded(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise InputError("input exceeds the size limit")
    return data.decode("utf-8-sig")


def read_file(path, limit):
    with path.open("rb") as stream:
        return read_bounded(stream, limit)


def fetch(port, path, variable, limit):
    # Direct loopback socket, fixed GET paths. No proxy, redirects or URL credentials.
    token = os.environ.get(variable, "")
    if not re.fullmatch(r"[!-~]{32,}", token) or token.startswith("pmt_"):
        raise InputError(f"missing or invalid {variable}")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + token})
        with conn.getresponse() as response:
            if response.status != 200:
                raise InputError(f"{path} returned HTTP {response.status}")
            if response.length is not None and response.length > limit:
                raise InputError(f"{path} exceeds the size limit")
            text = read_bounded(response, limit)
            if response.length:
                raise InputError(f"incomplete {path} response")
            return text
    finally:
        conn.close()


def count(value):
    if value is not None and (type(value) is not int or not 0 <= value < 2**64):
        raise InputError("invalid nonnegative count")
    return value


def version(raw):
    # Workers self-report a free-form string. Keep only short numeric releases.
    if isinstance(raw, str) and re.fullmatch(r"(?:pmev-)?[0-9]{1,6}(?:\.[0-9]{1,6}){2}", raw):
        return raw.removeprefix("pmev-")
    return None


def parse_stats(text, target=None):
    obj = json.loads(text)
    if not isinstance(obj, dict) or not any(obj.get(k) is not None for k in HOST_FIELDS):
        raise InputError("expected a /v1/stats object")
    host = {k: count(obj.get(k)) for k in HOST_FIELDS}
    # Store::host_stats adds one slot per owned ready worker without a visible job.
    busy, total = host["busy_slots"], host["total_slots"]
    host["idle_slots"] = total - busy if None not in (busy, total) and total >= busy else None
    if "workers" not in obj:
        return host, {}
    rows = obj["workers"]
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise InputError("invalid worker sample")
    # Rows can be truncated twice. Never reconstruct Host or fleet totals from them.
    recent = [w for w in rows if w.get("status") in ("ONLINE", "PROBING")]
    jobs = [count(w.get("active_jobs")) for w in recent]
    releases = Counter(version(w.get("worker_version")) or "unknown" for w in recent)
    sample = {
        "rows": len(rows), "recent": len(recent),
        "truncated": len(rows) < host["total_workers"] if host["total_workers"] is not None else None,
        "probing": sum(w["status"] == "PROBING" for w in recent),
        "idle": jobs.count(0) if None not in jobs else None,
        "versions": dict(releases.most_common()),
    }
    if target:
        sample.update(target_version=target, matching_target=releases[target])
    return host, sample


def parse_metrics(text, lane):
    """Read only the bounded integer families emitted by pmev-server /metrics."""
    keys = {"pmev_" + k: k for k in GAUGES + COUNTERS}
    keys.update({f'pmev_{k}{{lane="{lane}"}}': k for k in LANE_GAUGES})
    metrics = {}
    seen = set()
    for line in text.splitlines():
        if line == "# TYPE pmev_workers_online gauge":
            metrics.setdefault("seen_120s", 0)
            metrics.setdefault("probation_120s", 0)
        if line == "# TYPE pmev_http_requests_total counter":
            for field in ("edge_requests_total", "edge_4xx_total", "edge_5xx_total"):
                metrics.setdefault(field, 0)
        if line == "# TYPE pmev_central_review_attached gauge":
            metrics.setdefault("review_environments", 0)
            metrics.setdefault("review_attached", 0)
        if not line.startswith("pmev_"):
            continue
        name, _, raw = line.rpartition(" ")
        if name not in keys and not name.startswith((
            "pmev_workers_online{", "pmev_http_requests_total{", "pmev_central_review_attached{",
            f'pmev_canary_stock_status{{lane="{lane}",',
        )):
            continue
        if name in seen or not re.fullmatch("[0-9]{1,20}", raw):
            raise InputError("duplicate or invalid metric")
        seen.add(name)
        value = count(int(raw))
        if name in keys:
            metrics[keys[name]] = value
        elif name.startswith("pmev_central_review_attached{"):
            if value > 1:
                raise InputError("invalid central review state")
            metrics["review_environments"] = metrics.get("review_environments", 0) + 1
            metrics["review_attached"] = metrics.get("review_attached", 0) + value
        elif name.startswith("pmev_workers_online{"):
            worker = re.fullmatch(
                r'pmev_workers_online\{tier="[1-4]",trust="(probation|active|high_trust|quarantined)"\}', name
            )
            if not worker:
                raise InputError("unexpected worker metric")
            metrics["seen_120s"] = metrics.get("seen_120s", 0) + value
            if worker[1] == "probation":
                metrics["probation_120s"] = metrics.get("probation_120s", 0) + value
        elif name.startswith("pmev_http_requests_total{"):
            edge = re.fullmatch(
                r'pmev_http_requests_total\{listener="edge",endpoint="[a-z0-9_]+",status="([0-9])[0-9]{2}"\}',
                name,
            )
            if edge:
                metrics["edge_requests_total"] = metrics.get("edge_requests_total", 0) + value
                if edge[1] in ("4", "5"):
                    key = f"edge_{edge[1]}xx_total"
                    metrics[key] = metrics.get(key, 0) + value
        elif value == 1:
            reason = re.search(r',reason="([a-z_]+)"\}$', name)
            if "stock" in metrics:
                raise InputError("ambiguous canary stock status")
            metrics["stock"] = reason[1] if reason and reason[1] in STOCK else None
    if not metrics:
        raise InputError("no recognized pmev-server metrics")
    if "seen_120s" in metrics:
        metrics["seen_capped"] = metrics["seen_120s"] == 20_000
    return metrics


def changes(current, previous):
    # A decreasing counter suggests a reset. Do not mix process lifetimes.
    deltas = {}
    for key, value in current.items():
        if key.endswith("_total") and count(previous.get(key)) is not None:
            if value < previous[key]:
                return {}, True
            deltas[key] = value - previous[key]
    return deltas, False


def demo():
    stats = {
        "total_workers": 7, "online_workers": 4, "draft_workers": 4, "quarantined_workers": 0,
        "queued_draft_jobs": 3, "queued_trusted_jobs": 0, "leased_jobs": 2,
        "busy_slots": 2, "total_slots": 4,
        "workers": [
            {"status": "ONLINE", "active_jobs": 1, "worker_version": "pmev-0.2.1"},
            {"status": "ONLINE", "active_jobs": 1, "worker_version": "pmev-0.2.1"},
            {"status": "ONLINE", "active_jobs": 0, "worker_version": "pmev-0.2.1"},
            {"status": "ONLINE", "active_jobs": 0, "worker_version": "pmev-0.2.0"},
            {"status": "PROBING", "active_jobs": 0}, {"status": "OFFLINE"},
        ],
    }
    metrics = """# TYPE pmev_workers_online gauge
pmev_workers_online{tier="1",trust="probation"} 1
pmev_workers_online{tier="2",trust="active"} 4
# TYPE pmev_http_requests_total counter
pmev_http_requests_total{listener="edge",endpoint="claim",status="200"} 240
pmev_http_requests_total{listener="edge",endpoint="renew",status="503"} 1
pmev_canary_checker_attached{lane="L1"} 1
pmev_canaries_ready{lane="L1"} 0
pmev_canary_stock_status{lane="L1",reason="no_formal_origins"} 1
pmev_database_damaged 0
pmev_central_review_attached{environment="demo"} 1
pmev_trust_root_version 3
pmev_outdated_trust_root_nodes 1
pmev_certificates_waiting 0
pmev_jobs_isolated 0
pmev_leases_reaped_total 2
pmev_canaries_caught_total 0
pmev_canaries_false_pass_total 0
pmev_canaries_void_total 0
pmev_quarantine_callbacks_failed_total 0
pmev_kernel_disagreements_total 0
pmev_r2_packs_enabled 1
pmev_r2_uploads_enabled 1
pmev_r2_pack_grants_total 92
pmev_r2_upload_tickets_total 14
pmev_r2_uploads_staged_total 12
pmev_r2_upload_errors_total 1
pmev_r2_upload_bytes_total 2850304
"""
    return json.dumps(stats), metrics


def snapshot(args):
    stats = metrics = None
    if args.demo:
        stats, metrics = demo()
        source = "DEMO"
    elif args.stats_port or args.admin_port:
        source = "LOOPBACK"
        if args.stats_port:
            stats = fetch(args.stats_port, "/v1/stats", "PM_VERIFY_SUBMIT_TOKEN", STATS_LIMIT)
        if args.admin_port:
            metrics = fetch(args.admin_port, "/metrics", "PM_VERIFY_ADMIN_TOKEN", METRICS_LIMIT)
    else:
        source = "FILES"
        if args.stats:
            stats = read_file(args.stats, STATS_LIMIT)
        if args.metrics:
            metrics = read_file(args.metrics, METRICS_LIMIT)
    host, sample = parse_stats(stats, version(args.target_version)) if stats is not None else ({}, {})
    admin = parse_metrics(metrics, args.lane) if metrics is not None else {}
    delta, reset = {}, False
    if args.previous:
        prior = json.loads(read_file(args.previous, METRICS_LIMIT))
        if (not isinstance(prior, dict) or prior.get("lane") != args.lane
                or prior.get("source") not in ("LOOPBACK", "FILES")
                or not isinstance(prior.get("admin"), dict)):
            raise InputError("expected a previous non-demo JSON report for this lane")
        delta, reset = changes(admin, prior["admin"])
        if not reset and not delta:
            raise InputError("reports have no shared counters")
    return {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
        "source": source, "lane": args.lane, "host": host, "sample": sample, "admin": admin,
        "delta": delta, "reset_detected": reset,
    }


def display(value):
    return "n/a" if value is None else str(value)


SNAPSHOT_HINT = (
    "Built marks report generation. Saved snapshots may be stale. "
    "Stats and metrics may have different sample times."
)
PROBING_HINT = (
    "PROBING counts workers on probation with recent contact but no draft offer at sampling. "
    "Even a zero count applies only to this sample. "
    "This status alone cannot tell you whether a worker is offline, being retested or eligible for formal jobs. "
    "Take a fresh /v1/stats sample and check the last successful heartbeat."
)


def report_parts(report):
    host, sample, admin = report["host"], report["sample"], report["admin"]
    delta = report["delta"]

    def number(table, key):
        n = display(table.get(key))
        return f"{n} (+{delta[key]})" if key in delta else n

    def flag(key):
        return {1: "on", 0: "off"}.get(admin.get(key), "n/a")

    lane = report["lane"]
    seen = number(admin, "seen_120s")
    if admin.get("seen_capped"):
        seen += "+"
    heads = [
        ("Seen in 120s", seen, "All lanes, all states"),
        ("Host draft pool", number(host, "draft_workers"), "Host-reported workers"),
        ("Formal canaries", number(admin, "canaries_ready"), f"{lane} in stock"),
        ("Leases reaped*", number(admin, "leases_reaped_total"), "Includes job deadlines"),
    ]
    releases = list(sample.get("versions", {}).items())
    versions = [f"{v} x {n}" for v, n in releases[:4]]
    if len(releases) > 4:
        versions.append(f"other x {sum(n for _, n in releases[4:])}")
    target = []
    if "target_version" in sample:
        target.append((f'Target {sample["target_version"]}', f'{sample["matching_target"]} / {sample["recent"]}'))
    sample_label = "Worker sample (partial)" if sample.get("truncated") else "Worker sample"
    sections = [
        (f"{lane} dispatch", [
            ("Host online", number(host, "online_workers")),
            ("Quarantined, 24h", number(host, "quarantined_workers")),
            ("Draft queue", number(host, "queued_draft_jobs")),
            ("Formal queue", number(host, "queued_trusted_jobs")),
            ("Leased jobs", number(host, "leased_jobs")),
            ("Busy / total slots", f'{number(host, "busy_slots")} / {number(host, "total_slots")}'),
            ("Host idle slots", number(host, "idle_slots")),
        ], "Draft pool size alone cannot establish per-job eligibility or formal trust."),
        (sample_label, [
            ("Rows / 24h workers", f'{number(sample, "rows")} / {number(host, "total_workers")}'),
            ("Online or probing", number(sample, "recent")),
            ("PROBING", number(sample, "probing")),
            ("No visible jobs", number(sample, "idle")),
            *target,
            ("Reported versions", "\n".join(versions) or "n/a"),
        ], "Rows may be truncated. Job and version counts cover online or probing rows only. " + PROBING_HINT),
        (f"{lane} canary stock", [
            ("Checker", flag("canary_checker_attached")),
            ("Refill status", display(admin.get("stock"))),
            ("Caught*", number(admin, "canaries_caught_total")),
            ("False passes*", number(admin, "canaries_false_pass_total")),
            ("Voided*", number(admin, "canaries_void_total")),
        ], STOCK.get(admin.get("stock"), "No refill status reported. Drafts cannot seed formal canaries.")),
        ("R2 transfers", [
            ("Packs to workers", flag("r2_packs_enabled")),
            ("Signed pack grants*", number(admin, "r2_pack_grants_total")),
            ("Proofs from workers", flag("r2_uploads_enabled")),
            ("Tickets* / staged*", f'{number(admin, "r2_upload_tickets_total")} / {number(admin, "r2_uploads_staged_total")}'),
            ("Encoded bytes*", number(admin, "r2_upload_bytes_total")),
        ], "A grant does not confirm download. Staging does not confirm verification."),
        ("Server health", [
            ("Database damage", {0: "no", 1: "yes"}.get(admin.get("database_damaged"), "n/a")),
            ("Review attached / envs", f'{number(admin, "review_attached")} / {number(admin, "review_environments")}'),
            ("Pack root version", number(admin, "trust_root_version")),
            ("Stale roots, 5 min", number(admin, "outdated_trust_root_nodes")),
            ("Pending certificates", number(admin, "certificates_waiting")),
            ("Isolated jobs", number(admin, "jobs_isolated")),
        ], "Root version 0 means no pack root is configured."),
        ("Failures", [
            ("Edge HTTP 4xx*", number(admin, "edge_4xx_total")),
            ("Edge HTTP 5xx*", number(admin, "edge_5xx_total")),
            ("R2 upload errors*", number(admin, "r2_upload_errors_total")),
            ("Quarantine callbacks failed*", number(admin, "quarantine_callbacks_failed_total")),
            ("Kernel disagreements*", number(admin, "kernel_disagreements_total")),
        ], "Request and callback failures count attempts, including retries."),
    ]
    interval = "Use --previous with a prior JSON report for changes."
    if report["reset_detected"]:
        interval = "Counter decreased. Changes suppressed across possible server restart."
    elif delta:
        interval = "(+N) shows changes since the previous report."
    return heads, sections, f"* Server-wide totals since start. {interval} n/a means unavailable."


def alerts(report):
    admin = report["admin"]
    if admin.get("database_damaged") == 1:
        yield "Database damage reported. The center has stopped accepting work."
    if admin.get("kernel_disagreements_total"):
        yield "Kernel disagreements recorded since startup. Inspect the central review logs."
    if admin.get("review_attached", 0) < admin.get("review_environments", 0):
        yield "At least one environment is waiting for its central reviewer."


def render_text(report):
    heads, sections, foot = report_parts(report)
    lines = [f'ProofMesh Edge   {report["lane"]}   {report["source"]}   built {report["generated_utc"]}']
    lines.append(SNAPSHOT_HINT)
    lines.extend(f"! {text}" for text in alerts(report))
    lines.append("  |  ".join(f"{label} {value}" for label, value, _ in heads))
    for title, rows, _ in sections:
        lines.append(f"{title}   " + "  ".join(f"{k}={v}" for k, v in rows).replace("\n", ", "))
    lines += [STOCK.get(report["admin"].get("stock"), "No refill status reported."),
              "Seen covers all lanes and states. Host counts do not prove job eligibility. Worker rows may be truncated.",
              PROBING_HINT, foot]
    return "\n".join(lines)


def render_html(report):
    heads, sections, foot = report_parts(report)
    warnings = "".join(f'<p class="warning">{escape(text)}</p>' for text in alerts(report))
    tiles = "".join(
        f"<div>{escape(label)}<strong>{escape(value)}</strong><small>{escape(hint)}</small></div>"
        for label, value, hint in heads
    )
    panels = []
    for title, rows, hint in sections:
        details = "".join(
            f"<dt>{escape(k)}</dt><dd>{escape(v).replace('_', '_<wbr>')}</dd>" for k, v in rows
        )
        panels.append(f"<section><h2>{escape(title)}</h2><dl>{details}</dl><p>{escape(hint)}</p></section>")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>ProofMesh Edge | {escape(report["lane"])}</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#f1f4f6;color:#182e3d;font:15px/1.45 system-ui,sans-serif}}
main{{width:min(1180px,94%);margin:3vw auto}}header{{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px}}
h1,h2,p,dl{{margin:0}}h1{{font-size:clamp(24px,3vw,36px);letter-spacing:-.045em}}h2{{font-size:18px}}
header span{{color:#086757;background:#d6eee8;padding:4px 10px;border-radius:6px;font-weight:650}}
aside,article{{display:grid;gap:14px;margin:16px 0}}aside{{grid-template-columns:repeat(4,minmax(0,1fr));background:#123346;color:white;border-radius:14px;padding:22px}}
strong,dd,time{{font-family:ui-monospace,Consolas,monospace;overflow-wrap:anywhere}}strong{{display:block;color:#9bf2d9;font-size:clamp(23px,3.1vw,38px)}}
small{{color:#c0d4de}}article{{grid-template-columns:repeat(auto-fit,minmax(min(100%,327px),1fr))}}
section{{background:white;border:1px solid #d4dfe5;border-radius:12px;padding:18px;display:flex;flex-direction:column}}
dl{{display:grid;grid-template-columns:1fr minmax(0,45%);margin:10px 0 14px;flex:1}}
dt,dd{{margin:0;padding:6px 0;border-bottom:1px solid #edf0f4}}dd{{text-align:right;font-weight:600;white-space:pre-line}}
p,footer,time{{font-size:13px;color:#49606e}}footer{{padding-bottom:20px}}
.warning{{background:#fff0d4;border-left:4px solid #bd6915;color:#713511;padding:10px;margin-top:10px;font-size:15px}}
@media(max-width:740px){{aside{{grid-template-columns:1fr 1fr;padding:16px}}section{{padding:15px}}}}
@media print{{section,aside{{break-inside:avoid}}aside,strong,small{{color:black}}}}
</style></head>
<body><main><header><h1>ProofMesh Edge</h1><span>{escape(report["source"])} / {escape(report["lane"])}</span>
<time>Built {escape(report["generated_utc"])}</time></header>
<p>{escape(SNAPSHOT_HINT)}</p>{warnings}<aside>{tiles}</aside>
<article>{''.join(panels)}</article><footer>{escape(foot)}</footer></main></body></html>"""


def main(argv=None):
    parser = SafeParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--demo", action="store_true", help="use synthetic data, no credentials or network")
    parser.add_argument("--stats", type=Path, help="saved /v1/stats JSON")
    parser.add_argument("--metrics", type=Path, help="saved /metrics Prometheus text")
    parser.add_argument("--stats-port", type=int, help="127.0.0.1 port for /v1/stats, e.g. 8791")
    parser.add_argument("--admin-port", type=int, help="127.0.0.1 port for /metrics, e.g. 9791")
    parser.add_argument("--lane", choices=LANES, default="L1", help="canary lane corresponding to the stats input")
    parser.add_argument("--target-version", help="count sampled workers reporting release X.Y.Z")
    parser.add_argument("--previous", type=Path, help="previous --json output from this server")
    parser.add_argument("--json", action="store_true", help="print a sanitized JSON report")
    parser.add_argument("--html", type=Path, help="create a new offline HTML report")
    args = parser.parse_args(argv)
    ports = [p for p in (args.stats_port, args.admin_port) if p is not None]
    try:
        if sum([args.demo, bool(ports), bool(args.stats or args.metrics)]) != 1:
            raise InputError("select --demo, local ports or saved files")
        if args.demo and (args.lane != "L1" or args.previous):
            raise InputError("--demo is an isolated L1 snapshot")
        if args.target_version is not None and not version(args.target_version):
            raise InputError("target version must be X.Y.Z")
        if args.target_version and not (args.demo or args.stats or args.stats_port):
            raise InputError("--target-version needs worker stats")
        if any(not 1 <= p <= 65535 for p in ports) or len(set(ports)) != len(ports):
            raise InputError("use distinct loopback ports in 1..65535")
        if len(ports) == 2 and os.getenv("PM_VERIFY_SUBMIT_TOKEN") == os.getenv("PM_VERIFY_ADMIN_TOKEN"):
            raise InputError("set distinct submit and admin tokens")
        report = snapshot(args)
        if args.html:
            with args.html.open("x", encoding="utf-8") as out:
                out.write(render_html(report))
        print(json.dumps(report) if args.json else render_text(report))
        return 0
    except InputError as exc:
        print(f"edge_health: {exc}", file=sys.stderr)
    except FileExistsError:
        print("edge_health: HTML output already exists", file=sys.stderr)
    except (ValueError, RecursionError, OSError, http.client.HTTPException):
        print("edge_health: invalid input, file error or loopback request failed", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
