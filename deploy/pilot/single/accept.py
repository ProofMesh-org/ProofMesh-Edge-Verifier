"""Loopback queue for the fixed example. Only PMEV in fixture.rs signs results."""
import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError

import example

jobs = list(example.jobs())
paths = Path(os.environ["FIXTURE_DIR"])
requests = {job["request"]["request_id"]: i for i, job in enumerate(jobs)}
corrupt = False


class Queue(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.headers["Authorization"] == "Bearer " + token
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/v1/enqueue-lean":
            i = requests[data["request"]["request_id"]]
            assert data == jobs[i]
            tmp = paths / "job.tmp"
            tmp.write_text(json.dumps(jobs[i]))
            tmp.replace(paths / f"job-{i}.json")
            result = dict(status="enqueued", request_id=data["request"]["request_id"])
        else:
            assert self.path == "/v1/status"
            i = requests[data["request_id"]]
            file = paths / f"{i}.json"
            result = dict(request=jobs[i]["request"], state="queued", signed=None)
            if file.exists():
                signed = json.loads(file.read_bytes())
                if corrupt:
                    signed["mac"] = "0" * 64
                result.update(state="completed", signed=signed, attempts=1)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(result).encode())

    def log_message(self, *args):
        pass


def expect(code, path, body=None):
    try:
        example.call(path, body)
    except HTTPError as err:
        assert err.code == code, err
    else:
        raise AssertionError(path)


token = secrets.token_hex(24)
queue = HTTPServer(("127.0.0.1", 0), Queue)
threading.Thread(target=queue.serve_forever, daemon=True).start()
os.environ.update(SERVICE_TOKEN=token, INSTANCE="demo", PORT="18725",
                  PM_VERIFY_BIND="127.0.0.1:" + str(queue.server_port),
                  PM_VERIFY_ENVIRONMENT="lean436-mathlib", PM_VERIFY_SUBMIT_TOKEN=token,
                  PM_VERIFY_RECEIPT_KEY="0123456789abcdef" * 2)
keys = ["INSTANCE", "PORT", "SERVICE_TOKEN", "PM_VERIFY_BIND", "PM_VERIFY_ENVIRONMENT",
        "PM_VERIFY_SUBMIT_TOKEN", "PM_VERIFY_RECEIPT_KEY", "PROBLEM", "STATE"]
with tempfile.TemporaryDirectory() as directory:
    file = Path(directory) / "root.json"
    file.write_text(json.dumps(example.root))
    file.chmod(0o444)
    os.environ.update(PROBLEM=str(file), STATE=directory + "/state.json")
    if os.getenv("TEST_IMAGE"):
        os.environ.update(PROBLEM="/root.json", STATE="/data/state.json")
        command = ["docker", "run", "--rm", "--pull=never", "--network=host",
                   "--read-only", "--tmpfs", "/data:uid=65532,gid=65532",
                   "-v", f"{file}:/root.json:ro", "--name", "pm-check-" + secrets.token_hex(5)]
        name = command[-1]
        command += [arg for key in keys for arg in ("-e", key)] + [os.environ["TEST_IMAGE"]]
    else:
        command = ["python3", "-IB", "service.py"]
    proc = subprocess.Popen(command)
    try:
        os.environ["SERVICE_TOKEN"] = "bad"
        for _ in range(120):
            assert proc.poll() is None
            try:
                expect(401, "/status")
                break
            except OSError:
                time.sleep(.2)
        else:
            raise RuntimeError("service unavailable")
        os.environ["SERVICE_TOKEN"] = token
        expect(400, "/split", dict(parts=[], parents=["missing"]))
        example.call("/split", example.split)
        example.call("/publish", {})
        expect(409, "/solve", dict(name=example.ROOT, proof="rfl"))
        example.call("/solve", dict(name="pairStep", proof=example.proofs["pairStep"]))
        deadline = time.monotonic() + 240
        while not (paths / "0.json").exists():
            if time.monotonic() > deadline:
                raise TimeoutError("no receipt")
            time.sleep(.25)
        corrupt = True
        expect(503, "/status")
        corrupt = False
        example.demo()
        assert example.call("/status")["goals"][example.ROOT]["state"] == "passed"
    finally:
        if os.getenv("TEST_IMAGE"):
            subprocess.run(["docker", "stop", "-t", "1", name])
        else:
            proc.terminate()
        proc.wait()
