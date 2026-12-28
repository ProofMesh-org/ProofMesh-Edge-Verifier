"""A four-goal Lean pilot. Print the plan by default. Network use is opt-in."""
import argparse
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import sys
import time
from pathlib import Path


GOALS = {
    "pairStep": ((), "(n : Nat) : (n + 1) * (n + 2) = n * (n + 1) + 2 * (n + 1)"),
    "tripleStep": ((), "(n : Nat) : (n + 1) * (n + 2) * (n + 3) = n * (n + 1) * (n + 2) + 3 * ((n + 1) * (n + 2))"),
    "pairEven": (("pairStep",), "(n : Nat) : 2 ∣ n * (n + 1)"),
    "sixDividesThreeConsecutive": (("tripleStep", "pairEven"), "(n : Nat) : 6 ∣ n * (n + 1) * (n + 2)"),
}
ROOT = "sixDividesThreeConsecutive"


class PilotError(ValueError):
    """A diagnostic that may be printed without showing response bodies or secrets."""


class Unpassed(PilotError):
    """A correctly authenticated receipt that cannot unlock a descendant."""


def require(condition, reason):
    if not condition:
        raise PilotError(reason)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def packets(code, run_id, environment):
    """Bundle proved ancestors in source order. Freeze statements outside the proof text."""
    require(re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", run_id), "invalid run id")
    parts = re.split(r"\n(?=theorem )", code.strip())
    require(len(parts) == len(GOALS), "missing or extra declaration")
    closures, fragments, names, result = {}, {}, {}, {}
    for (goal, (parents, statement)), fragment in zip(GOALS.items(), parts):
        signature = f"theorem {goal} {statement}"
        require(fragment.startswith(signature + " := by\n"), f"statement changed: {goal}")
        # This reader accepts only this fixture's layout. Lean and the center check the proof.
        require(all(not line or line.startswith(" ") for line in fragment.splitlines()[1:]),
                f"unexpected top-level text: {goal}")
        require(all(p in closures for p in parents), f"invalid graph: {goal}")
        closures[goal] = {goal}.union(*(closures[p] for p in parents))
        fragments[goal] = fragment.rstrip()
        names[goal] = signature
        ordered = [p for p in GOALS if p in closures[goal]]
        source = "\n\n".join(fragments[p] for p in ordered) + "\n"
        identity = sha(f"consecutive-v1/{run_id}/{goal}")
        request = {
            "schema_version": 1, "request_id": "vj_pilot_" + identity[:20],
            "project_id": "pilot-consecutive", "bench_id": "lean4-proof",
            "manifest_version": "0.1.0", "work_id": "pilot-" + goal.lower(),
            "work_version": 1, "delivery_id": "sub_" + identity[20:36],
            "capability": "lean4:l1", "environment_id": environment,
            "content_sha256": sha(source),
        }
        result[goal] = {
            "request": request, "source": source, "signatures": [names[p] for p in ordered],
            "allowed_imports": [], "target_module": None, "allow_sorry": False,
        }
    require(closures[ROOT] == set(GOALS), "incomplete root")
    return result


def verify(view, request, key, kid):
    require(view.get("state") == "completed" and isinstance(view.get("signed"), dict),
            "no signed result")
    require(view.get("request") == request and view.get("draft_result") is None,
            "status does not match the submitted goal")
    signed = view["signed"]
    require(isinstance(signed.get("payload"), str) and isinstance(signed.get("mac"), str)
            and re.fullmatch(r"[0-9a-f]{64}", signed["mac"]), "invalid signed result")
    payload = signed["payload"].encode()
    expected = hmac.digest(key, b"pm-verifier-v1\n" + payload, "sha256").hex()
    require(signed.get("kid") == kid and hmac.compare_digest(expected, signed["mac"]), "bad receipt")
    receipt = json.loads(payload)
    require(isinstance(receipt, dict) and
            json.dumps(receipt, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode() == payload,
            "noncanonical receipt")
    fields = {"lease_id", "worker_id", "epoch", "attempt", "outcome", "failure_class", "trusted", "detail"}
    require(receipt.keys() == request.keys() | fields, "receipt fields differ")
    require(all(type(receipt[k]) is type(v) and receipt[k] == v for k, v in request.items()),
            "receipt does not match the submitted goal")
    require(type(receipt["attempt"]) is int and type(view.get("attempts")) is int
            and receipt["attempt"] == view["attempts"] and 0 < receipt["attempt"] < 2**32,
            "stale receipt")
    require(type(receipt["epoch"]) is int and 0 < receipt["epoch"] < 2**64
            and isinstance(receipt["lease_id"], str) and re.fullmatch(r"lease-[0-9a-f]{16}", receipt["lease_id"])
            and receipt["lease_id"] != "lease-0000000000000000", "invalid lease")
    require(isinstance(receipt["worker_id"], str) and receipt["worker_id"] not in (".", "..")
            and re.fullmatch(r"[a-zA-Z0-9_:.\-]{1,128}", receipt["worker_id"]), "invalid worker")
    detail = receipt["detail"]
    require(detail is None or (isinstance(detail, str) and len(detail.encode()) <= 4096), "invalid detail")
    if not (receipt["trusted"] is True and receipt["outcome"] == "passed"
            and receipt["failure_class"] is None):
        raise Unpassed("goal did not pass")
    return {"attempts": view["attempts"], "receipt_sha256": hashlib.sha256(payload).hexdigest()}


class Center:
    """Run on the pilot center. Never copy the submission or receipt secrets into reports."""
    def __init__(self, env):
        host, port = env["PM_VERIFY_BIND"].rsplit(":", 1)
        self.host, self.port = host.strip("[]"), int(port)
        ip = ipaddress.ip_address(self.host)
        require(ip.is_private and not ip.is_unspecified, "use a local or private center address")
        self.token = env["PM_VERIFY_SUBMIT_TOKEN"]
        self.key = env["PM_VERIFY_RECEIPT_KEY"].encode()
        self.kid = env.get("PM_VERIFY_RECEIPT_KEY_ID")
        self.environment = env["PM_VERIFY_ENVIRONMENT"]
        require(self.key and self.token and self.environment, "incomplete pilot configuration")

    def post(self, path, body):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=15)
        try:
            conn.request("POST", path, json.dumps(body, ensure_ascii=False).encode(),
                         {"Content-Type": "application/json", "Authorization": "Bearer " + self.token})
            resp = conn.getresponse()
            require(resp.status == 200, f"{path} HTTP {resp.status}")
            data = resp.read(262144)
            require(len(data) < 262144, "oversized response")
            value = json.loads(data)
            require(isinstance(value, dict), "unexpected center response")
            return value
        finally:
            conn.close()

    def run_goal(self, job, wait):
        request = job["request"]
        start = time.monotonic()
        ack = self.post("/v1/enqueue-lean", job)
        require(ack.get("request_id") == request["request_id"]
                and ack.get("status") in ("enqueued", "replayed"), "unexpected enqueue response")
        while time.monotonic() - start < wait:
            view = self.post("/v1/status", {"request_id": request["request_id"]})
            if view["state"] in ("completed", "exhausted"):
                return dict(verify(view, request, self.key, self.kid), enqueue=ack["status"])
            require(view["state"] in ("queued", "leased") and view.get("request") == request
                    and view.get("signed") is None, "unexpected job status")
            time.sleep(1)
        raise PilotError("polling timed out, resume with the same run id")


def reuse_unchanged(plan, previous, center):
    """Reconstruct previous IDs with today's source, then check the center's original request."""
    selected = plan.copy()
    for goal, job in previous.items():
        request = job["request"]
        require(job["source"] == plan[goal]["source"], "comparison must use the current source")
        view = center.post("/v1/status", {"request_id": request["request_id"]})
        if view.get("request") == request:
            verify(view, request, center.key, center.kid)
            selected[goal] = job
    return selected


def run(plan, center, wait=120):
    passed = set()
    for goal, job in plan.items():
        parents = GOALS[goal][0]
        require(set(parents) <= passed, "dependency not verified")
        req = job["request"]
        info = {"goal": goal, "parents": parents, "request_id": req["request_id"],
                "content_sha256": req["content_sha256"]}
        print(json.dumps(dict(info, state="submitting" if center else "planned")), flush=True)
        if center:
            checked = center.run_goal(job, wait)
            print(json.dumps(dict(info, **checked, state="verified")), flush=True)
        passed.add(goal)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--submit", action="store_true")
    parser.add_argument("--env-file", type=Path)
    parser.add_argument("--run-id")
    parser.add_argument("--reuse-from", help="previous complete run with all four request IDs")
    parser.add_argument("--wait", type=int, default=120)
    args = parser.parse_args()
    if args.reuse_from is not None and (not args.submit or args.reuse_from == args.run_id):
        parser.error("--reuse-from needs --submit and a distinct --run-id")
    center = None
    if args.submit:
        if not args.run_id or not args.env_file or not 1 <= args.wait <= 1800:
            parser.error("submission requires --env-file, --run-id and a 1 to 1800 second timeout")
        env = dict(s.split("=", 1) for s in args.env_file.read_text(encoding="utf8").splitlines()
                   if s and not s.startswith("#") and "=" in s)
        center = Center(env)
    code = Path(__file__).with_name("Consecutive.lean").read_text(encoding="utf8")
    plan = packets(code, args.run_id or "preview", center.environment if center else "lean436")
    if args.reuse_from is not None:
        previous = packets(code, args.reuse_from, center.environment)
        plan = reuse_unchanged(plan, previous, center)
    run(plan, center, args.wait)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, http.client.HTTPException, KeyError, TypeError) as exc:
        print("Pilot stopped:", str(exc) if isinstance(exc, PilotError) else type(exc).__name__,
              file=sys.stderr)
        sys.exit(1)
