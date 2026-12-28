#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
root=$(git rev-parse --show-toplevel)
export FIXTURE_DIR=$(mktemp -d)
trap 'rm -rf "$FIXTURE_DIR"' EXIT
export PMEV_MATHLIB_PATH="$PMEV_TOOLCHAIN/lib/lean"
export PMEV_REPLAY="$root/tools/kproof-export/.lake/build/bin/kproof-replay"
export PMEV_KPROOF_EXPORT="$root/tools/kproof-export/.lake/build/bin/kproof-export"
export CARGO_TARGET_DIR="$root/target"
git -C "$root" archive HEAD | tar -xf - -C "$FIXTURE_DIR"
cat fixture.rs >> "$FIXTURE_DIR/crates/pmev-arbiter/src/final_review/tests/mathlib.rs"
cargo test --locked --manifest-path "$FIXTURE_DIR/Cargo.toml" -p pmev-arbiter --lib single_problem_fixture --no-run
cargo test --locked --manifest-path "$FIXTURE_DIR/Cargo.toml" -p pmev-arbiter --lib single_problem_fixture -- --ignored --nocapture &
review=$!
trap 'kill "$review" 2>/dev/null || true; rm -rf "$FIXTURE_DIR"' EXIT
python3 -B accept.py
wait "$review"
