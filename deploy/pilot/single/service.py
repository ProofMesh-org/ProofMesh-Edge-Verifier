"""One immutable Lean problem, served to a small trusted group."""
import copy
import fcntl
import hmac
import http.client
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "consecutive"))
from run import Center, PilotError, Unpassed, sha, verify


class Conflict(Exception):
    pass


def check(condition):
    if not condition:
        raise ValueError("invalid input")


def signature(goal):
    name, statement = goal["name"], goal["statement"]
    check(isinstance(name, str) and re.fullmatch("[A-Za-z][A-Za-z0-9_]{0,47}", name))
    check(isinstance(statement, str) and 0 < len(statement) <= 2048
          and len(statement.splitlines()) == 1 and ":=" not in statement)
    return f"theorem {name} {statement}"


def plan(root, body):
    parts = body["parts"]
    check(isinstance(parts, list) and len(parts) <= 32)
    goals, closures = {}, {}
    for item in parts + [dict(root, parents=body["parents"])]:
        check(isinstance(item, dict) and set(item) == {"name", "statement", "parents"})
        signature(item)
        name, parents = item["name"], item["parents"]
        check(name.lower() not in {k.lower() for k in goals} and isinstance(parents, list)
              and len(set(parents)) == len(parents) and all(p in goals for p in parents))
        closures[name] = {name}.union(*(closures[p] for p in parents))
        goals[name] = dict(item, state="draft")
    check(closures[root["name"]] == set(goals))
    return goals


def packet(goals, name, proof, instance, environment):
    needed = {name}
    for key in reversed(goals):
        if key in needed:
            needed.update(goals[key]["parents"])
    signatures, fragments = [], []
    for key, goal in goals.items():
        if key not in needed:
            continue
        if key != name and goal["state"] != "passed":
            raise Conflict("unverified prerequisite")
        tactics = proof if key == name else goal["proof"]
        signatures.append(signature(goal))
        fragments.append(signatures[-1] + " := by\n" +
                         "\n".join("  " + line for line in tactics.splitlines()))
    source = "\n\n".join(fragments) + "\n"
    check(len(source.encode()) <= 128000)
    digest = sha(source)
    uid = sha(f"single-v1/{environment}/{instance}/{name}/{digest}/{goals[name].get('revision', 0)}")
    request = dict(schema_version=1, request_id="vj_single_" + uid[:24],
                   project_id="single-" + instance, bench_id="lean4-proof",
                   manifest_version="0.1.0", work_id="goal-" + name.lower(),
                   work_version=1, delivery_id="sub_" + uid[24:40],
                   capability="lean4:l1", environment_id=environment, content_sha256=digest)
    return dict(request=request, source=source, signatures=signatures,
                allowed_imports=[], target_module=None, allow_sorry=False)


class Problem:
    def __init__(self, root, instance, file, center):
        check(set(root) == {"name", "statement"})
        signature(root)
        check(re.fullmatch("[a-z0-9-]{1,32}", instance))
        self.file, self.center = file, center
        self.lock = file.with_suffix(".lock").open("a")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.config = dict(root=root, instance=instance, environment=center.environment)
        self.goals = {}
        if file.exists():
            data = json.loads(file.read_bytes())
            check(data["config"] == self.config)
            self.goals = data["goals"]
        else:
            self.save({})

    def save(self, goals):
        tmp = self.file.with_suffix(".tmp")
        tmp.write_text(json.dumps(dict(config=self.config, goals=goals)))
        tmp.replace(self.file)
        self.goals = goals

    def apply(self, path, body):
        goals = copy.deepcopy(self.goals)
        if path == "/split":
            if goals:
                raise Conflict("already split")
            goals = plan(self.config["root"], body)
        elif path == "/publish":
            if not goals or any(g["state"] != "draft" for g in goals.values()):
                raise Conflict("no draft")
            for goal in goals.values():
                goal["state"] = "open"
        elif path == "/solve":
            name, proof = body["name"], body["proof"]
            check(isinstance(proof, str) and proof.strip() and len(proof) <= 16000)
            goal = goals[name]
            if goal["state"] not in ("open", "failed", "infra_fault"):
                raise Conflict("goal unavailable")
            check(sum(len(g.get("proof", "").encode()) for g in goals.values() if g is not goal)
                  + len(proof.encode()) <= 128000)
            job = packet(goals, name, proof.rstrip(), self.config["instance"], self.center.environment)
            ack = self.center.post("/v1/enqueue-lean", job)
            if (ack.get("request_id") != job["request"]["request_id"]
                    or ack.get("status") not in ("enqueued", "replayed")):
                raise PilotError("bad acknowledgement")
            goal.update(state="pending", proof=proof.rstrip(), request=job["request"])
        elif path == "/status":
            for goal in goals.values():
                if goal["state"] == "pending":
                    self.refresh(goal)
        else:
            raise LookupError
        if goals != self.goals:
            self.save(goals)
        return dict(**self.config, goals=goals)

    def refresh(self, goal):
        req = goal["request"]
        view = self.center.post("/v1/status", {"request_id": req["request_id"]})
        if view.get("request") != req:
            raise PilotError("mismatched status")
        if view.get("state") in ("queued", "leased") and view.get("signed") is None:
            return
        if view.get("state") == "exhausted" and view.get("signed") is None:
            outcome = "infra_fault"
        else:
            try:
                result = verify(view, req, self.center.key, self.center.kid)
            except Unpassed:
                receipt = json.loads(view["signed"]["payload"])
                outcome = receipt["outcome"]
                if outcome not in ("failed", "infra_fault", "not_run"):
                    raise
            else:
                goal.update(state="passed", **result)
                return
        goal.update(state="failed" if outcome == "failed" else "infra_fault",
                    revision=goal.get("revision", 0) + 1)


class Handler(BaseHTTPRequestHandler):
    timeout = 5

    def reply(self, status, data):
        raw = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.dispatch(("/status",))

    def do_POST(self):
        self.dispatch(("/split", "/publish", "/solve"))

    def dispatch(self, routes):
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(),
                                   self.server.auth):
            return self.reply(401, {"error": "unauthorized"})
        if self.path not in routes:
            return self.reply(404, {"error": "unknown route"})
        try:
            size = int(self.headers.get("Content-Length", 0))
            check(0 <= size <= 65536 and "Transfer-Encoding" not in self.headers)
            body = json.loads(self.rfile.read(size)) if size else {}
            check(isinstance(body, dict))
            data = self.server.problem.apply(self.path, body)
        except Conflict as err:
            return self.reply(409, {"error": str(err)})
        except (PilotError, OSError, http.client.HTTPException):
            return self.reply(503, {"error": "storage or PMEV unavailable, retry"})
        except (KeyError, TypeError, ValueError, RecursionError):
            return self.reply(400, {"error": "invalid input"})
        self.reply(200, data)


def serve(problem, token, host="127.0.0.1", port=8725):
    check(len(token) >= 24 and token.isascii() and not any(c.isspace() for c in token))
    server = HTTPServer((host, port), Handler)
    server.auth = ("Bearer " + token).encode()
    server.problem = problem
    return server


if __name__ == "__main__":
    os.umask(0o077)
    problem = Problem(json.loads(Path(os.environ["PROBLEM"]).read_bytes()),
                      os.environ["INSTANCE"], Path(os.environ["STATE"]), Center(os.environ))
    serve(problem, os.environ["SERVICE_TOKEN"], port=int(os.getenv("PORT", 8725))).serve_forever()
