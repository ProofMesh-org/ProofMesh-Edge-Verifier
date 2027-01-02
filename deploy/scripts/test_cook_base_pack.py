#!/usr/bin/env python3
r"""End-to-end tests of cook_base_pack.py against the official Lean toolchain.

  PMEV_LEAN_HOME=<lean 4.36.0 root> PMEV_RELOCATE=<pmev-relocate> PMEV_PACK=<pmev-pack> \
    python test_cook_base_pack.py

pmev-pack needs `--features publisher`. The pack test is skipped without it.
"""

import io
import os
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cook_base_pack import CookError, cook, main, pack
from without_core import without_core

LEAN_HOME = os.environ.get("PMEV_LEAN_HOME")
RELOCATE = os.environ.get("PMEV_RELOCATE")
PACK = os.environ.get("PMEV_PACK")
EXE = ".exe" if os.name == "nt" else ""

MODULE = """module
public theorem A.comm (a b : Nat) : a + b = b + a := by omega
public def A.big : Nat := 123456789012345678901234567890
"""
LEGACY = "theorem L.comm (a b : Nat) : a + b = b + a := by omega\n"
USER = """import A
import L
example : A.big = 123456789012345678901234567890 := rfl
theorem U.t (a b : Nat) : a + b = b + a := (A.comm a b).trans (L.comm b a |>.symm ▸ rfl)
#print axioms U.t
#print A.comm
"""
# Adds "1 = 2" with the proof True.intro, bypassing the kernel.
FORGE = """module
public import Lean
public meta section
open Lean Elab Command
elab "forge" : command => liftCoreM do
  let ty := mkApp3 (mkConst ``Eq [Level.one]) (mkConst ``Nat) (mkRawNatLit 1) (mkRawNatLit 2)
  withOptions (debug.skipKernelTC.set · true) do
    addDecl (.thmDecl { name := `B.forged, levelParams := [], type := ty, value := mkConst ``True.intro })
end
"""
FORGED = """module
public import Lean
meta import F
public section
forge
end
"""


@unittest.skipUnless(sys.platform == "linux", "Linux process limits")
class CoreLimitTest(unittest.TestCase):
    def test_child_limits_survive_exec_without_changing_the_test_runner(self):
        import resource

        before = resource.getrlimit(resource.RLIMIT_CORE)
        probe = [
            sys.executable, "-IS", "-c",
            "import resource; print(*resource.getrlimit(resource.RLIMIT_CORE)); "
            "print(open('/proc/self/coredump_filter').read().strip()); raise SystemExit(17)",
        ]
        for hard_zero in (False, True):
            with self.subTest(hard_zero=hard_zero):
                command = without_core(probe)
                if hard_zero:
                    command = [
                        sys.executable, "-IS", "-c",
                        "import os, resource, sys; resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); "
                        "os.execv(sys.argv[1], sys.argv[1:])",
                        *command,
                    ]
                run = subprocess.run(command, capture_output=True, text=True)
                self.assertEqual(run.returncode, 17, run.stderr)
                cap = 0 if hard_zero or before[1] == 0 else 1
                self.assertEqual(run.stdout.splitlines(), [f"{cap} {cap}", "00000000"])
                self.assertEqual(resource.getrlimit(resource.RLIMIT_CORE), before)


class ReserveLibCliTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.argv = ["cook_base_pack.py", "--lib", folder.name, "--out", str(self.dir / "out"),
                     "--relocator", "pmev-relocate"]

    def test_empty_reserve_lib_stops_before_cook_or_pack(self):
        valid = ["--reserve-lib", str(self.dir)]
        for args in (["--reserve-lib", ""], ["--reserve-lib="],
                     [*valid, "--reserve-lib", ""], ["--reserve-lib=", *valid]):
            with self.subTest(args=args):
                argv = [*self.argv, "--packer", "pmev-pack", "--epoch", "7", *args]
                with (patch.object(sys, "argv", argv), patch.object(sys, "stderr", io.StringIO()) as err,
                      patch("cook_base_pack.cook") as cook_mock, patch("cook_base_pack.pack") as pack_mock,
                      self.assertRaises(SystemExit) as exit_code):
                    main()
                self.assertEqual(exit_code.exception.code, 2)
                self.assertIn("--reserve-lib", err.getvalue().splitlines()[-1])
                cook_mock.assert_not_called()
                pack_mock.assert_not_called()
                self.assertEqual(list(self.dir.iterdir()), [])

    def test_explicit_dot_is_a_valid_reserve_lib(self):
        argv = [*self.argv, "--reserve-lib", ".", "--reserve-lib", str(self.dir)]
        manifest = {"files": [], "lean_version": "4.36.0"}
        with (patch.object(sys, "argv", argv), patch.object(sys, "stdout", io.StringIO()),
              patch("cook_base_pack.cook", return_value=manifest) as cook_mock):
            self.assertEqual(main(), 0)
        cook_mock.assert_called_once()
        self.assertEqual(cook_mock.call_args.kwargs["reserve_libs"], [Path("."), self.dir])


class CodecCliTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.argv = ["cook_base_pack.py", "--lib", folder.name, "--out", folder.name,
                     "--relocator", "pmev-relocate"]

    def test_invalid_codec_options_fail_before_relocation(self):
        for options in (["--codec", "s4"], ["--codec", "unknown"],
                        ["--packer", "pack", "--epoch", "0", "--codec", "s11"],
                        ["--packer", "pack", "--epoch", "1", "--codec", "s4", "--codec", "off"]):
            with (self.subTest(options=options), patch.object(sys, "argv", self.argv + options),
                  patch.object(sys, "stderr", io.StringIO()), patch("cook_base_pack.cook") as cook_mock):
                with self.assertRaises(SystemExit) as error:
                    main()
                self.assertEqual(error.exception.code, 2)
                cook_mock.assert_not_called()

    def test_default_v1_and_explicit_grouped_packer_arguments(self):
        cases = [
            ([], 0, [], 19),
            (["--codec", "off", "--level", "3"], 0, [], 3),
            (["--codec", "s4"], 7, ["--codec", "s4"], 4),
            (["--codec", "s11"], 8, ["--codec", "s11"], 4),
            (["--codec", "s11", "--level", "9"], 9, ["--codec", "s11"], 9),
        ]
        for options, epoch, flags, level in cases:
            argv = [*self.argv, "--packer", "pack", "--epoch", str(epoch), *options]
            with (self.subTest(options=options), patch.object(sys, "argv", argv),
                  patch.object(sys, "stdout", io.StringIO()),
                  patch("cook_base_pack.cook", return_value={"files": [], "lean_version": "4.36.0"}),
                  patch("cook_base_pack.discover", return_value=([], ("4.36.0", "test"))),
                  patch("cook_base_pack.subprocess.run") as run):
                run.return_value.returncode = 0
                self.assertEqual(main(), 0)
                self.assertEqual(run.call_args.args[0], [
                    "pack", "build", *flags, str(self.dir / "packs.partial"),
                    f"base-e{epoch}", "leanprover/lean4:v4.36.0", str(epoch), str(level),
                    str(176 << 20), "4",
                ])
                (self.dir / "packs.draft").rmdir()

    def test_rejected_grouped_build_does_not_leave_a_release(self):
        with (patch("cook_base_pack.discover", return_value=([], ("4.36.0", "test"))),
              patch("cook_base_pack.subprocess.run") as run):
            run.return_value = subprocess.CompletedProcess([], 1, stderr=b"unsupported codec")
            with self.assertRaisesRegex(CookError, "unsupported codec"):
                pack(self.dir, Path("pack"), [], epoch=1, codec="s11")
        self.assertEqual(list(self.dir.iterdir()), [])


@unittest.skipUnless(LEAN_HOME and RELOCATE, "set PMEV_LEAN_HOME and PMEV_RELOCATE")
class CookTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        self.lib = self.dir / "lib"
        self.lib.mkdir()

    def tool(self, name: str, *args: str, path: Path) -> subprocess.CompletedProcess:
        bin = Path(LEAN_HOME) / "bin"
        # leanchecker looks up lean on PATH.
        env = os.environ | {"LEAN_PATH": str(path), "PATH": f"{bin}{os.pathsep}{os.environ['PATH']}"}
        command = [str(bin / (name + EXE)), *args]
        return subprocess.run(without_core(command), cwd=self.dir, env=env, capture_output=True,
                              text=True, encoding="utf-8")

    def compile(self, name: str, text: str) -> None:
        source = self.dir / f"{name}.lean"
        source.write_text(text, encoding="utf-8", newline="\n")
        run = self.tool("lean", "-o", str(self.lib / f"{name}.olean"), str(source), path=self.lib)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def cook(self, out: str, **options) -> Path:
        cook([self.lib], self.dir / out, Path(RELOCATE), **options)
        return self.dir / out

    def use(self, path: Path) -> str:
        (self.dir / "U.lean").write_text(USER, encoding="utf-8", newline="\n")
        run = self.tool("lean", "U.lean", path=path)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        return run.stdout

    def check_modules(self, path: Path, *modules: str) -> None:
        # Lean 4.36 can crash replaying a module and its import concurrently,
        # even on the original files. Keep the joint import in use() above.
        for module in modules:
            with self.subTest(module=module):
                run = self.tool("leanchecker", module, path=path)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_official_lean_loads_cooked_modules(self):
        self.compile("A", MODULE)
        self.compile("L", LEGACY)
        out = self.cook("one")
        cooked = out / "lib/lean"
        self.assertEqual(self.use(cooked), self.use(self.lib))
        self.check_modules(cooked, "A", "L")
        for olean in cooked.rglob("*.olean*"):
            (base,) = struct.unpack("<Q", olean.read_bytes()[80:88])
            self.assertTrue(0x10_0000_0000 <= base < 0x70_0000_0000, hex(base))
            self.assertNotEqual(olean.read_bytes(), (self.lib / olean.name).read_bytes())

        # Same input, same bytes.
        again = self.cook("two")
        self.assertEqual((out / "manifest.json").read_bytes(), (again / "manifest.json").read_bytes())
        # A new module leaves existing files untouched.
        self.compile("Big", MODULE.replace("A.", "Big.") + "public def Big.s := " + repr("x" * 200_000).replace("'", '"'))
        grown = self.cook("three", previous=out)
        for name in ("A.olean", "A.olean.private", "A.ir", "L.olean"):
            self.assertEqual((grown / "lib/lean" / name).read_bytes(), (cooked / name).read_bytes(), name)

    def test_reserve_keeps_extension_slots_disjoint_from_base(self):
        self.compile("A", MODULE)
        self.compile("L", LEGACY)
        base_out = self.cook("base", only=["A"])
        ext_out = self.cook("ext", only=["L"], reserve=[base_out])

        base_lines = (base_out / "slots.txt").read_text().splitlines()[1:]
        ext_lines = (ext_out / "slots.txt").read_text().splitlines()[1:]
        self.assertTrue(all(line.endswith(" L.olean") for line in ext_lines), ext_lines)

        def parse_slots(lines):
            return [(int(b, 16), int(b, 16) + int(s, 16)) for b, s, _ in (l.split(" ", 2) for l in lines)]

        base_ranges = parse_slots(base_lines)
        ext_ranges = parse_slots(ext_lines)
        for b0, b1 in base_ranges:
            for e0, e1 in ext_ranges:
                self.assertTrue(b1 <= e0 or e1 <= b0, f"overlap: {hex(b0)}..{hex(b1)} vs {hex(e0)}..{hex(e1)}")

        # Official Lean loads both cooked trees together on LEAN_PATH.
        combined_path = f"{ext_out / 'lib/lean'}{os.pathsep}{base_out / 'lib/lean'}"
        (self.dir / "U.lean").write_text(USER, encoding="utf-8", newline="\n")
        run = self.tool("lean", "U.lean", path=Path(combined_path))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, self.use(self.lib))

        # Passing slots.txt directly also works, and colliding with a reserved module is rejected.
        ext_out2 = self.cook("ext2", only=["L"], reserve=[base_out / "slots.txt"])
        self.assertEqual((ext_out2 / "slots.txt").read_bytes(), (ext_out / "slots.txt").read_bytes())
        with self.assertRaisesRegex(CookError, r"DuplicateName|duplicate group"):
            self.cook("conflict", only=["A"], reserve=[base_out])

    def test_reserve_lib_avoids_resident_files_without_repacking_them(self):
        # Independently cooking equal-size modules puts them at the same base. The
        # worker also imports local toolchain files which have no slots.txt.
        for name in ("B", "C", "D", "L"):
            self.compile(name, LEGACY.replace("L.", f"{name}."))
        base = self.cook("base", only=["B"])
        first = self.cook("first", only=["C"], reserve=[base])
        second = self.cook("second", only=["D"], reserve=[base, first])
        old = self.cook("old", only=["L"], reserve=[base])

        def address(out, name):
            data = (out / "lib/lean" / f"{name}.olean").read_bytes()
            return struct.unpack_from("<Q", data, 80)[0]

        self.assertEqual(address(old, "L"), address(first, "C"))
        fixed = self.dir / "fixed"
        command = [
            sys.executable, str(Path(__file__).with_name("cook_base_pack.py")),
            "--lib", str(self.lib), "--only", "L", "--out", str(fixed),
            "--relocator", RELOCATE, "--reserve", str(base),
            "--reserve-lib", str(first / "lib/lean"), "--reserve-lib", str(second / "lib/lean"),
        ]
        run = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn(address(fixed, "L"),
                         {address(base, "B"), address(first, "C"), address(second, "D")})
        self.assertEqual([f.name for f in (fixed / "lib/lean").iterdir()], ["L.olean"])
        self.assertEqual([line.split()[2] for line in (fixed / "slots.txt").read_text().splitlines()[1:]],
                         ["L.olean"])
        self.check_modules(fixed / "lib/lean", "L")
        again = self.cook("again", only=["L"], previous=fixed, reserve=[base],
                          reserve_libs=[second / "lib/lean", first / "lib/lean"])
        self.assertEqual((fixed / "manifest.json").read_bytes(), (again / "manifest.json").read_bytes())

    def test_bad_resident_path_stops_cook(self):
        self.compile("L", LEGACY)
        with self.assertRaises(CookError):
            self.cook("bad", reserve_libs=[self.dir / "missing"])
        self.assertFalse((self.dir / "bad").exists() or (self.dir / "bad.partial").exists())

    @unittest.skipUnless(PACK, "set PMEV_PACK")
    def test_signed_packs_unpack_to_loadable_modules(self):
        self.compile("L", LEGACY)
        self.compile("Z", MODULE.replace("A.", "Z."))
        # A sorts before its import Z, so only import order puts Z first.
        self.compile("A", MODULE.replace("module\n", "module\npublic import Z\n"))
        cooked = self.cook("one")
        seeds, public = [], []
        for index in range(3):  # test keys, never used elsewhere
            seeds.append(self.dir / f"key{index}")
            seeds[-1].write_text(secrets.token_hex(32) + "\n")
            run = subprocess.run([PACK, "public", str(seeds[-1])], capture_output=True, text=True, check=True)
            public.append(run.stdout.strip())

        packs = pack(cooked, Path(PACK), seeds[:2], epoch=7, level=3, raw_limit=1)
        rows = [line.split("\t") for line in (packs / "packs.tsv").read_text().splitlines()]
        self.assertEqual([row[0] for row in rows], ["base-e7-0000", "base-e7-0001", "base-e7-0002"])
        tables = [(packs / f"{row[0]}.ltoc").read_bytes() for row in rows]
        self.assertTrue(all(toc.startswith(b"PMLTOC\x00\x01") for toc in tables))
        order = [next(m for m in b"ALZ" if bytes((1, 0, m)) in table) for table in tables]
        self.assertEqual(bytes(order), b"ZAL")

        def unpack(out: str, threshold: int, keys: list[str]) -> subprocess.CompletedProcess:
            command = [PACK, "unpack", str(packs), str(self.dir / out), str(threshold), *keys]
            return subprocess.run(command, capture_output=True, text=True, encoding="utf-8")

        run = unpack("good", 2, public)
        self.assertEqual(run.returncode, 0, run.stderr)
        files = lambda root: {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        self.assertEqual(files(self.dir / "good"), files(cooked / "lib/lean"))
        self.assertEqual(self.use(self.dir / "good"), self.use(self.lib))
        self.check_modules(self.dir / "good", "A", "L", "Z")

        # Two signatures do not reach a threshold of three, and a foreign key counts for nothing.
        for out, threshold, keys in (("few", 3, public), ("foreign", 1, public[2:])):
            run = unpack(out, threshold, keys)
            self.assertNotEqual(run.returncode, 0)
            self.assertIn("valid trusted signatures", run.stderr)
        for suffix in (".lcas", ".obao", ".ltoc"):
            target = packs / f"{rows[1][0]}{suffix}"
            good = target.read_bytes()
            at = len(good) // 2
            target.write_bytes(good[:at] + bytes((good[at] ^ 1,)) + good[at + 1:])
            self.assertNotEqual(unpack(f"bad{suffix}", 2, public).returncode, 0, suffix)
            self.assertFalse((self.dir / f"bad{suffix}" / "A.olean").exists(), suffix)
            target.write_bytes(good)

    @unittest.skipUnless(PACK, "set PMEV_PACK")
    def test_explicit_grouped_packs_preserve_official_lean_artifacts(self):
        self.compile("A", MODULE + "".join(f"public def A.n{i} := {i}\n" for i in range(80)))
        self.compile("L", LEGACY)
        seeds, public = [], []
        for i in range(2):
            seed = self.dir / f"test-seed{i}"
            seed.write_bytes(os.urandom(32).hex().encode())
            seeds.append(seed)
            public.append(subprocess.check_output([PACK, "public", seed], text=True).strip())
        for codec in ("s4", "s11"):
            with self.subTest(codec=codec):
                cooked = self.cook(codec)
                packs = pack(cooked, Path(PACK), seeds, epoch=1, codec=codec)
                toc = (packs / "base-e1-0000.ltoc").read_bytes()
                self.assertTrue(toc.startswith(b"PMLTOC\x00\x02"))
                restored = self.dir / f"unpacked-{codec}"
                subprocess.run([PACK, "unpack", packs, restored, "2", *public],
                               capture_output=True, check=True)
                lib = cooked / "lib/lean"
                self.assertTrue((restored / "A.olean.private").is_file())
                self.assertEqual(sorted(p.name for p in restored.iterdir()), sorted(p.name for p in lib.iterdir()))
                for src in lib.iterdir():
                    self.assertEqual((restored / src.name).read_bytes(), src.read_bytes(), src.name)
                self.assertEqual(self.use(restored), self.use(self.lib))
                self.check_modules(restored, "A", "L")

    @unittest.skipUnless(PACK, "set PMEV_PACK")
    def test_drafts_become_usable_only_after_enough_separate_signatures(self):
        self.compile("L", LEGACY)
        script = Path(__file__).with_name("cook_base_pack.py")
        run = subprocess.run([sys.executable, str(script), "--lib", str(self.lib), "--out", str(self.dir / "out"),
                              "--relocator", RELOCATE, "--packer", PACK, "--epoch", "7", "--level", "3"],
                             capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("NOT SIGNED", run.stdout.splitlines()[-1])
        self.assertFalse((self.dir / "out/packs").exists())
        drafts = self.dir / "out/packs.draft"
        name = "base-e7-0000.ltoc"
        self.assertEqual({p.name for p in drafts.iterdir()},
                         {"packs.tsv", "base-e7-0000.lcas", "base-e7-0000.obao", name + ".draft"})

        def tool(*args, code: int = 0) -> subprocess.CompletedProcess:
            run = subprocess.run([PACK, *map(str, args)], capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(run.returncode, code, run.stdout + run.stderr)
            return run

        keys = [self.dir / f"key{index}" for index in range(3)]
        for key in keys:
            key.write_text(f"pmev-release-key-v1\n{secrets.token_hex(32)}\n")
        public = [tool("public", key).stdout.strip() for key in keys]
        tool("root", self.dir / "root1.draft", 1, 2, 2, *(f"base={key}" for key in public))
        for index in (0, 1):
            tool("sign", "--yes", keys[index], self.dir / f"r{index}", self.dir / "root1.draft")
        tool("merge", self.dir, "-", self.dir / "r0", self.dir / "r1")
        root = self.dir / "root1"

        shown = tool("show", drafts).stdout
        row = (drafts / "packs.tsv").read_text().split("\t")
        for text in (name, row[1], row[3], "signed by  nobody", "combined BLAKE3"):
            self.assertIn(text, shown)
        for index in (0, 2):
            tool("sign", "--yes", keys[index], self.dir / f"p{index}", drafts)

        def unpack(toc: Path, out: str, code: int) -> str:
            # What a worker does with this manifest, whatever the file was called.
            packs = self.dir / f"{out}.packs"
            shutil.copytree(drafts, packs)
            shutil.copyfile(toc, packs / name)
            return tool("unpack", packs, self.dir / out, 2, *public, code=code).stderr

        self.assertIn("valid trusted signatures", unpack(drafts / f"{name}.draft", "none", 1))
        self.assertIn("valid trusted signatures", unpack(self.dir / "p0" / f"{name}.part", "one", 1))
        for parts in (["p0"], ["p0", "p0"]):
            tool("merge", self.dir / "release", root, *(self.dir / part for part in parts), code=1)
            self.assertFalse((self.dir / "release").exists())
        merged = tool("merge", self.dir / "release", root, self.dir / "p0", self.dir / "p2").stdout
        self.assertEqual(merged.splitlines()[-1], shown.splitlines()[-1])
        signed, draft = (self.dir / "release" / name).read_bytes(), (drafts / f"{name}.draft").read_bytes()
        # Signing only adds two 96-byte signatures; the manifest itself keeps every byte.
        self.assertEqual(len(signed), len(draft) + 2 * 96)
        body = tool("message", self.dir / "before", drafts / f"{name}.draft") and (self.dir / "before").read_bytes()
        tool("message", self.dir / "after", self.dir / "release" / name)
        self.assertEqual((self.dir / "after").read_bytes(), body)
        unpack(self.dir / "release" / name, "good", 0)
        self.assertEqual((self.dir / "good/L.olean").read_bytes(), (self.dir / "out/lib/lean/L.olean").read_bytes())

    def test_stripped_module_hides_a_forged_proof(self):
        """Why sidecars are mandatory: records the behaviour of the official tools."""
        self.compile("F", FORGE)
        self.compile("B", FORGED)
        full = self.tool("leanchecker", "B", path=self.lib)
        self.assertNotEqual(full.returncode, 0)
        self.assertIn("declaration type mismatch, 'B.forged'", full.stderr)

        sidecars = [self.lib / "B.olean.server", self.lib / "B.olean.private"]
        for sidecar in sidecars:
            sidecar.unlink()
        stripped = self.tool("leanchecker", "B", path=self.lib)
        self.assertEqual(stripped.returncode, 0, "leanchecker now notices missing parts; update the docs")
        (self.dir / "V.lean").write_text("import B\n", encoding="utf-8")
        imported = self.tool("lean", "V.lean", path=self.lib)
        self.assertNotEqual(imported.returncode, 0)
        self.assertIn("B.olean.", imported.stdout + imported.stderr)
        # Our own guard.
        with self.assertRaisesRegex(CookError, "a module needs .olean, .olean.server and .olean.private"):
            self.cook("bad")
        self.assertFalse((self.dir / "bad").exists() or (self.dir / "bad.partial").exists())

    def test_rejects_corrupt_and_inconsistent_trees(self):
        self.compile("L", LEGACY)
        good = (self.lib / "L.olean").read_bytes()
        broken = bytearray(good)
        broken[88:96] = struct.pack("<Q", 0x10)  # root pointer outside the file
        (self.lib / "L.olean").write_bytes(broken)
        with self.assertRaisesRegex(CookError, "invalid pointer"):
            self.cook("bad")
        broken = bytearray(good)
        broken[40] ^= 1
        (self.lib / "L.olean").write_bytes(good)
        (self.lib / "M.olean").write_bytes(broken)
        with self.assertRaisesRegex(CookError, "mixed toolchains"):
            self.cook("bad")
        (self.lib / "M.olean").unlink()
        (self.lib / "M.olean.private").write_bytes(good)
        with self.assertRaisesRegex(CookError, "without .olean"):
            self.cook("bad")


if __name__ == "__main__":
    unittest.main()
