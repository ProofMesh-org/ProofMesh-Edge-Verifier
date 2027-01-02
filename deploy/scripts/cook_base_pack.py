#!/usr/bin/env python3
"""Cook compiled Lean libraries into a relocated base pack directory.

Every module keeps all parts that the official Lean 4.36 importer opens: .olean,
.olean.server, .olean.private, .ir.sig and .ir. A module without its .olean.private cannot be
imported normally, and leanchecker accepts it without checking any proof, so an incomplete
module stops the cook. Only .ilean, .c and Lake bookkeeping files are dropped.

Output:
  OUT/lib/lean/...    relocated files; use this directory as LEAN_PATH
  OUT/slots.txt       address table; pass OUT as --previous to the next cook to keep addresses
  OUT/manifest.json   path, size and SHA-256 of every file
  OUT/packs.draft/... with --packer: .lcas/.obao packs of the relocated files, listed in packs.tsv,
                      and unsigned .ltoc.draft manifests, which every worker rejects

The order is fixed: relocate, pack, sign. The signed manifest records the final addresses.
Releases are signed offline by separate key holders; see deploy/release/BASE_PACKS.md. For local
tests, --key signs at once and writes OUT/packs instead. This script never opens the key files.

The default pack format stays v1. For offline dual-stack trials, --codec s4 or
--codec s11 asks the packer to try grouped compression. Groups may fall back to v1
encoding. Keep serving the old v1 release until the whole fleet supports v2.

When workers load Lean's libraries separately, pass the matching lib/lean directory
with --reserve-lib. Its files keep their original addresses and are not added to OUT.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Order matters: later parts hold pointers into earlier ones.
OLEAN_PARTS = (".olean", ".olean.server", ".olean.private")
IR_PARTS = (".ir.sig", ".ir")
PACK_CODECS = ("off", "s4", "s11")
HEADER_LEN = 88


class CookError(Exception):
    pass


def toolchain(olean: Path) -> tuple[str, str]:
    """Lean version and git hash from an olean header."""
    with olean.open("rb") as file:
        header = file.read(HEADER_LEN)
    if len(header) != HEADER_LEN or header[:5] != b"olean":
        raise CookError(f"{olean}: not an olean file")
    fields = (header[7:40], header[40:80])
    version, githash = (f.rstrip(b"\0").decode("ascii", "replace") for f in fields)
    return version, githash


def discover(libs: list[Path], only: list[str]) -> tuple[list[tuple[str, str, list[Path], list[str]]], tuple[str, str]]:
    """Return (kind, slot name, inputs, relative outputs) per group, and the toolchain."""
    groups = []
    owner: dict[str, Path] = {}
    versions: dict[tuple[str, str], Path] = {}
    for lib in libs:
        if not lib.is_dir():
            raise CookError(f"{lib}: not a directory")
        stems: dict[str, set[str]] = {}
        for folder, dirs, files in os.walk(lib):
            dirs.sort()
            base = Path(folder).relative_to(lib).as_posix()
            for name in files:
                # Longest suffix first, so that X.olean.private is not a part of module "X.olean".
                for suffix in sorted(OLEAN_PARTS + IR_PARTS, key=len, reverse=True):
                    if name.endswith(suffix):
                        stem = name.removesuffix(suffix)
                        stem = stem if base == "." else f"{base}/{stem}"
                        stems.setdefault(stem, set()).add(suffix)
                        break
        for stem, present in sorted(stems.items()):
            if only and stem.split("/")[0] not in only:
                continue
            if any(ord(c) < 32 for c in stem):
                raise CookError(f"{lib}: control character in {stem!r}")
            if ".olean" not in present:
                raise CookError(f"{lib}/{stem}: {sorted(present)} without .olean")
            if stem in owner:
                raise CookError(f"module {stem} is in both {owner[stem]} and {lib}")
            owner[stem] = lib
            versions.setdefault(toolchain(lib / f"{stem}.olean"), lib / f"{stem}.olean")
            for kind, suffixes in (("olean", OLEAN_PARTS), ("ir", IR_PARTS)):
                parts = [f"{stem}{s}" for s in suffixes if s in present]
                # The relocator compares the olean part count with the isModule flag.
                if kind == "ir" and len(parts) == 1:
                    raise CookError(f"{lib}/{stem}: .ir and .ir.sig must come together")
                if parts:
                    groups.append((kind, f"{stem}.{kind}", [lib / p for p in parts], parts))
    if not groups:
        raise CookError("no modules found")
    if len(versions) != 1:
        raise CookError(f"mixed toolchains: {[(v, str(p)) for v, p in versions.items()]}")
    return groups, next(iter(versions))


def describe(root: Path, relative: str) -> dict:
    path = root / relative
    with path.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    return {"path": relative, "bytes": path.stat().st_size, "sha256": digest}


def resolve_slots_path(path: Path) -> Path:
    slots = path / "slots.txt" if path.is_dir() else path
    if not slots.is_file():
        raise CookError(f"{slots}: slots file not found")
    return slots


def cook(libs: list[Path], out: Path, relocator: Path, previous: Path | None = None,
         only: list[str] | None = None, jobs: int = 4,
         reserve: list[Path] | None = None, reserve_libs: list[Path] | None = None) -> dict:
    if out.exists():
        raise CookError(f"{out} already exists")
    groups, (version, githash) = discover(libs, only or [])
    reserved_slots = [resolve_slots_path(path) for path in (reserve or [])]
    previous_slots = resolve_slots_path(previous) if previous else None
    staging = out.with_name(out.name + ".partial")
    staging.mkdir(parents=True)  # fails if another cook is using it
    try:
        lines = []
        for kind, name, inputs, outputs in groups:
            pairs = (str(p) for i, o in zip(inputs, outputs) for p in (i, staging / "lib/lean" / o))
            lines.append("\t".join((kind, name, *pairs)) + "\n")
        command = [str(relocator)]
        for slots_path in reserved_slots:
            command.extend(["--reserve-slots", str(slots_path)])
        for lib in reserve_libs or []:
            command.extend(["--reserve-lib", str(lib)])
        command.extend([str(jobs), str(staging / "slots.txt")])
        if previous_slots:
            command.append(str(previous_slots))
        run = subprocess.run(command, input="".join(lines).encode(), capture_output=True)
        if run.returncode != 0:
            raise CookError(f"relocator failed: {run.stderr.decode(errors='replace').strip()}")
        names = sorted(["slots.txt"] + [f"lib/lean/{o}" for g in groups for o in g[3]])
        with ThreadPoolExecutor(jobs) as pool:
            files = list(pool.map(lambda name: describe(staging, name), names))
        manifest = {
            "schema": "pmev-base-pack-v1",
            "lean_version": version,
            "lean_githash": githash,
            "files": files,
        }
        text = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True) + "\n"
        (staging / "manifest.json").write_bytes(text.encode())
        staging.rename(out)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return manifest


def pack(cooked: Path, packer: Path, keys: list[Path], epoch: int, level: int | None = None,
         raw_limit: int = 176 << 20, jobs: int = 4, prefix: str | None = None, *,
         codec: str = "off") -> Path:
    """Pack the files of an earlier cook() into cooked/packs.draft, or cooked/packs if signed here."""
    if codec not in PACK_CODECS:
        raise CookError("unknown pack codec")
    if codec != "off" and epoch <= 0:
        raise CookError("OleanZ requires a positive epoch")
    if level is None:
        level = 19 if codec == "off" else 4
    lib = cooked / "lib/lean"
    groups, (version, _) = discover([lib], [])
    modules: dict[str, list[str]] = {}
    for _, name, inputs, _ in groups:
        stem = name.rpartition(".")[0]
        if "." in stem:
            raise CookError(f"module path {stem!r} contains a dot and has no unambiguous name")
        modules.setdefault(stem.replace("/", "."), []).extend(map(str, inputs))
    lines = ["\t".join((name, *files)) + "\n" for name, files in modules.items()]
    out, staging = cooked / ("packs" if keys else "packs.draft"), cooked / "packs.partial"
    if out.exists():
        raise CookError(f"{out} already exists")
    staging.mkdir()
    pack_prefix = prefix or f"base-e{epoch}"
    try:
        # Leave the legacy command byte-for-byte unchanged, even for older packers.
        mode = [] if codec == "off" else ["--codec", codec]
        command = [str(packer), "build", *mode, str(staging), pack_prefix,
                   f"leanprover/lean4:v{version}", str(epoch), str(level), str(raw_limit),
                   str(jobs), *map(str, keys)]
        run = subprocess.run(command, input="".join(lines).encode(), capture_output=True)
        if run.returncode != 0:
            raise CookError(f"packer failed: {run.stderr.decode(errors='replace').strip()}")
        staging.rename(out)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return out


def nonempty_path(value: str) -> Path:
    if value == "":  # Path("") would silently select the current directory.
        raise argparse.ArgumentTypeError("path must not be empty")
    return Path(value)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lib", type=Path, action="append", required=True,
                        help="library root such as .../lib/lean; repeatable")
    parser.add_argument("--out", type=Path, required=True, help="new directory to create")
    parser.add_argument("--relocator", type=Path, required=True, help="pmev-relocate executable")
    parser.add_argument("--previous", type=Path, help="earlier output or slots.txt whose addresses are kept")
    parser.add_argument("--reserve", type=Path, action="append", default=[],
                        help="cooked directory or slots.txt whose address slots stay reserved (for extension packs); repeatable")
    parser.add_argument("--reserve-lib", type=nonempty_path, action="append", default=[],
                        help="lib/lean directory loaded separately by workers; avoid its addresses without packing it; repeatable")
    parser.add_argument("--only", action="append", help="top-level module name to include; repeatable")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--packer", type=Path, help="pmev-pack executable; also build packs")
    parser.add_argument("--pack-prefix", help="pack_id prefix passed to pmev-pack (default: base-e<epoch>)")
    parser.add_argument("--raw-limit", type=int, default=176 << 20,
                        help="max uncompressed bytes per pack (default: 176 MiB)")
    parser.add_argument("--key", type=Path, action="append", default=[],
                        help="LOCAL TESTS ONLY: Ed25519 seed file to sign with at once; repeatable. "
                             "Real releases are signed offline by separate key holders")
    parser.add_argument("--epoch", type=int, help="snapshot number written into the packs")
    parser.add_argument("--codec", choices=PACK_CODECS, action="append",
                        help="offline pack codec (default: off/v1, s4 and s11 require a positive epoch)")
    parser.add_argument("--level", type=int,
                        help="zstd level (default: 19 for v1, 4 for OleanZ, S11 deltas need 1 to 9)")
    args = parser.parse_args()
    if args.packer and (args.epoch is None or args.epoch < 0):
        parser.error("--packer needs a nonnegative --epoch")
    if args.codec and len(args.codec) > 1:
        parser.error("specify --codec only once")
    codec = args.codec[0] if args.codec else "off"
    if args.codec and not args.packer:
        parser.error("--codec needs --packer")
    if codec != "off" and args.epoch == 0:
        parser.error("--codec s4 and s11 need a positive --epoch")
    if args.key and not args.packer:
        parser.error("--key needs --packer")
    if args.raw_limit <= 0:
        parser.error("--raw-limit must be positive")
    try:
        jobs = max(1, args.jobs)
        manifest = cook(args.lib, args.out, args.relocator, args.previous, args.only, jobs,
                        reserve=args.reserve, reserve_libs=args.reserve_lib)
        packs = args.packer and pack(
            args.out, args.packer, args.key, args.epoch, args.level,
            raw_limit=args.raw_limit, jobs=jobs, prefix=args.pack_prefix, codec=codec,
        )
    except (CookError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    total = sum(f["bytes"] for f in manifest["files"])
    print(f"{args.out}: {len(manifest['files'])} files, {total} bytes, Lean {manifest['lean_version']}")
    if packs and args.key:
        print(f"{packs}: signed with local test keys, do not publish")
    elif packs:
        print(f"{packs}: NOT SIGNED, workers will reject these packs. "
              "Next: sign offline and merge, see deploy/release/BASE_PACKS.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
