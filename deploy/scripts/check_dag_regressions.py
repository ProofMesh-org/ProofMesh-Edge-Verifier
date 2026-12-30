#!/usr/bin/env python3
# @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
"""Run the seven R20 regression groups against locked, offline Rust targets.

The arbiter reads real exported kproof fixtures. This suite does not launch
Lean, an external kernel, or a production center. Run the real DAG separately.
"""

import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Each pair is (Cargo package and target, exact libtest name). Keep fixtures
# and dispatch tests separate so failure in one layer cannot mask the other.
ARBITER = ("pmev-arbiter", "--lib")
SCHEDULER = ("pmev-scheduler", "--test", "dag_l2")
DRIVER = ("pmev-server", "--test", "dag_driver")
SERVER = ("pmev-server", "--lib")
WORKER = ("pmev-worker", "--bin", "pmev-worker")
STORE = ("pmev-store", "--test", "store")
PACK = ("pmev-cas", "--features", "publisher", "--bin", "pmev-pack")
HTTP = ("pmev-server", "--test", "edge_api")

CASES = {
    "same name, different theorem type": [
        (ARBITER, "dag_closure::tests::refuses_a_seal_with_another_type_than_the_theorem"),
    ],
    "modified definition body": [
        (ARBITER, "dag_closure::tests::refuses_other_definitions_under_the_same_name"),
        (ARBITER, "statement_lock::tests::refuses_a_changed_definition_behind_an_unchanged_statement"),
        (SCHEDULER, "validation::the_root_seal_covers_every_statement_and_definition"),
        (DRIVER, "closure_review_rechecks_each_upstream_against_the_dispatched_order"),
    ],
    "missing real dependency": [
        (ARBITER, "dag_closure::tests::refuses_incomplete_and_cyclic_graphs"),
        (SCHEDULER, "sealing::forged_dependencies_are_refused"),
        (WORKER, "lean_engine::tests::dag_requires_the_exact_external_import_before_start"),
    ],
    "replaced .olean.private sidecar": [
        (SERVER, "dag_driver::dispatch::tests::a_swapped_private_sidecar_invalidates_the_artifact"),
        (SERVER, "edge_api::extensions::tests::signed_release_missing_required_sidecars_never_replaces_the_journal"),
        (WORKER, "lean_engine::tests::dag_dependencies_fail_closed_before_the_target"),
    ],
    "leftover seal or extra axiom": [
        (ARBITER, "dag_closure::tests::refuses_seals_that_no_module_proves"),
        (ARBITER, "dag_closure::tests::assembling_refuses_axioms_and_contradictions"),
        (ARBITER, "dag_closure::tests::the_lock_refuses_wrong_modules_that_fit_together"),
    ],
    "late replay after lease expiry": [
        (STORE, "fencing::an_expired_lease_cannot_disturb_its_successor"),
        (WORKER, "loop_runner::tests::stale_dag_execution_discards_its_certificate_before_redispatch"),
    ],
    "mixed pack generations": [
        (PACK, "tests::renamed_packs_and_mixed_epochs_are_refused"),
        (SERVER, "edge_api::extensions::tests::validates_full_binding_and_rejects_base_or_mixed_release"),
        (SERVER, "edge_api::extensions::tests::activation_pins_lease_and_survives_interruption_restart_and_rollback"),
        (HTTP, "extensions::hot_registration_between_claims_preserves_first_lease"),
    ],
}


def check_output(output, names):
    """An empty filter match, a duplicate pass or an ignored test must fail."""
    lines = output.decode("utf-8", errors="replace").replace("\x00", "").splitlines()
    executed = Counter()
    counts, summaries = [], []
    for line in lines:
        run = re.fullmatch(r"running (\d+) tests?", line)
        if run:
            counts.append(int(run[1]))
        case = re.fullmatch(r"test ([\w:]+) \.\.\. ok", line)
        if case:
            executed[case[1]] += 1
        summary = re.match(
            r"test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out",
            line,
        )
        if summary:
            summaries.append(int(summary[1]))
    missing = [name for name in names if executed[name] != 1]
    valid = counts == summaries == [len(names)] and executed == Counter(names)
    return valid, missing


def run_target(target, names):
    cmd = [
        "cargo", "test", "--locked", "--offline", "--color", "never", "-p", *target,
        "--", "--exact", "--format", "pretty", "--test-threads=1", *names,
    ]
    label = " ".join(target)
    print(f"Checking {label} ({len(names)} tests)", flush=True)
    try:
        run = subprocess.run(
            cmd, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=False,
        )
    except OSError:
        print(f"FAIL {label} (could not launch cargo)")
        return False
    valid, missing = check_output(run.stdout, names)
    if run.returncode or not valid:
        print(f"FAIL {label} (exit {run.returncode}, unverified target)")
        for name in missing:
            print(f"  expected one pass for {name}")
        return False
    return True


def main():
    targets = defaultdict(list)
    if len(CASES) != 7 or not all(CASES.values()):
        sys.exit("R20 requires seven non-empty groups")
    for cases in CASES.values():
        for target, name in cases:
            if name in targets[target]:
                sys.exit("R20 has a duplicate test entry")
            targets[target].append(name)
    # Fail the whole target if any selected case fails or the summary is absent.
    verified = {target for target, names in targets.items() if run_target(target, names)}
    passed = 0
    for number, (label, cases) in enumerate(CASES.items(), 1):
        ok = all(target in verified for target, _ in cases)
        passed += int(ok)
        print(f"R20.{number} {'PASS' if ok else 'UNVERIFIED'} {label} ({len(cases)} tests)")
    total = sum(map(len, targets.values()))
    count = sum(len(targets[target]) for target in verified)
    print(f"R20 verified {passed}/7 groups, {count}/{total} named tests")
    return int(passed != 7)


if __name__ == "__main__":
    sys.exit(main())
