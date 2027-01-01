"""Offline Windows-only bridge between two Rust test harnesses. No worker CLI.

Run with the workspace's cached Cargo dependencies. The sender uses a loopback-only
fixture. The test packet contains the public sample, its source digest and the
actual submitted metadata. Nothing is sent to a running PMEV installation.
"""
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys

WORKSPACE = Path(__file__).resolve().parents[3]
SENDER = "lean_engine::tests::home_orders::formal_http_delivery_for_center_replay"
RECEIVER = "final_review::tests::home_orders::review_exact_loopback_upload"


def case(package, target, name, env, ignored=False):
    command = ["cargo", "test", "--offline", "--locked", "-p", package, *target, "--",
               "--exact", "--test-threads=1", "--show-output", name]
    if ignored:
        command.append("--ignored")
    run = subprocess.run(command, cwd=WORKSPACE, env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, timeout=600, check=False)
    output = run.stdout.decode("utf-8", "replace")
    if run.returncode or "test result: ok. 1 passed; 0 failed; 0 ignored;" not in output:
        for line in output.splitlines()[-28:]:
            if "ORDER_HANDOFF_V1:" not in line:
                print(line[:300], file=sys.stderr)
        raise SystemExit(f"failed or missing test: {name}")
    return output


def main():
    if sys.platform != "win32":
        raise SystemExit("Windows test harness required")
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(
        ("PMEV_", "PM_", "PROOFMESH_", "PMT_", "LEAN_", "AWS_", "R2_"))}
    env.update(CARGO_NET_OFFLINE="true", NO_PROXY="127.0.0.1,localhost,::1")
    output = case("pmev-worker", ["--bin", "pmev-worker"], SENDER, env)
    packets = re.findall(r"(?m)^ORDER_HANDOFF_V1:([0-9a-f]{64}:[0-9a-f]+:[0-9a-f]+)\r?$", output)
    if len(packets) != 1 or len(packets[0]) > 32000:
        raise SystemExit("missing, oversized or ambiguous test handoff")
    packet = packets[0]
    digest, meta, proof = packet.split(":")
    proof = bytes.fromhex(proof)
    proof_id = sha256(proof).hexdigest()
    print("PASS one local claim, start, modelled compile/export and HTTP delivery")
    print(f"source {digest}; metadata {len(bytes.fromhex(meta))} bytes")
    print(f"certificate {proof_id}; {len(proof)} bytes")
    env["PMEV_TEST_ONLY_HOME_PACKET"] = packet
    reviewed = case("pmev-arbiter", ["--lib"], RECEIVER, env, ignored=True)
    expected = f"ORDER_REVIEW_V1:{proof_id}:accepted_and_refused"
    if reviewed.splitlines().count(expected) != 1:
        raise SystemExit("missing matching center decision")
    print("PASS identical certificate reached the actual final review decision logic")
    print("PASS simulated accepting and rejecting replay responses produced different verdicts")
    print("No real Lean, kernel, Windows job, worker executable or online center was started.")


if __name__ == "__main__":
    main()
