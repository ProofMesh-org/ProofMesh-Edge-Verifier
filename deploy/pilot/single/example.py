import json
import os
import sys
import time
from pathlib import Path
from urllib.request import Request, urlopen

from service import packet, plan
from run import ROOT, GOALS

root = dict(name=ROOT, statement=GOALS[ROOT][1])
split = dict(parts=[dict(name=k, statement=s, parents=list(p))
                    for k, (p, s) in GOALS.items() if k != ROOT], parents=list(GOALS[ROOT][0]))
code = (Path(__file__).resolve().parents[1] / "consecutive/Consecutive.lean").read_text()
proofs = {k: "\n".join(line[2:] for line in part.splitlines()[1:])
          for k, part in zip(GOALS, code.strip().split("\n\n"))}


def jobs():
    goals = plan(root, split)
    for name, proof in proofs.items():
        yield packet(goals, name, proof, "demo", "lean436-mathlib")
        goals[name].update(state="passed", proof=proof)


def call(path, body=None):
    req = Request("http://127.0.0.1:" + os.getenv("PORT", "8725") + path,
                  data=json.dumps(body).encode() if body is not None else None,
                  headers={"Authorization": "Bearer " + os.environ["SERVICE_TOKEN"],
                           "Content-Type": "application/json"})
    with urlopen(req, timeout=40) as response:
        return json.load(response)


def demo():
    state = call("/status")
    assert state["root"] == root
    if not state["goals"]:
        state = call("/split", split)
    if state["goals"][ROOT]["state"] == "draft":
        state = call("/publish", {})
    for name, proof in proofs.items():
        if state["goals"][name]["state"] == "open":
            state = call("/solve", dict(name=name, proof=proof))
        deadline = time.monotonic() + 180
        while state["goals"][name]["state"] == "pending" and time.monotonic() < deadline:
            time.sleep(1)
            state = call("/status")
        goal = state["goals"][name]
        print(name, goal["state"], goal.get("request", {}).get("request_id"),
              goal.get("receipt_sha256"), flush=True)
        if goal["state"] != "passed":
            sys.exit(1)


if __name__ == "__main__":
    if sys.argv[1:] == ["root"]:
        print(json.dumps(root, ensure_ascii=False))
    elif sys.argv[1:] == ["jobs"]:
        print(json.dumps(list(jobs())))
    else:
        demo()
