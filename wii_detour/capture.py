#!/usr/bin/env python3
"""Sandboxed in-process detour capture runner for MWCC Wii/1.1, Wii/1.0a, and GC/3.0a5.2.

Runs a detoured mwcceppc.exe inside the hardened `mwcc-wii-capture:latest`
Docker container (no GDB, no host wibo), backfills passive `mw.mangle` link
names into `ra.before`/`ra.after`, and optionally runs `mwcc-tools call
oracle.analyze` or verifies bit-identical object output against the stock
compiler.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
MWCC_TOOLS_ROOT = HERE.parent
MWCC_TOOLS_BIN = MWCC_TOOLS_ROOT / "target" / "release" / "mwcc-tools"
DETOUR_ROOT = MWCC_TOOLS_ROOT / "build" / "detour"

DOCKER_IMAGE = "mwcc-wii-capture:latest"
DOCKER_PLATFORM = "linux/arm64"

COMPILER_MAP = {
    "Wii/1.1": DETOUR_ROOT / "Wii_1_1" / "mwcceppc.exe",
    "Wii/1.0a": DETOUR_ROOT / "Wii_1_0a" / "mwcceppc.exe",
    "GC/3.0a5.2": DETOUR_ROOT / "GC_3_0a5_2" / "mwcceppc.exe",
}

MWCC_RULES = frozenset({"mwcc", "mwcc_sjis", "mwcc_extab", "mwcc_sjis_extab"})


def backfill_mangled_names(raw_trace: str) -> str:
    """Replace uncached `link=` values in ra.before/ra.after/inl.can using passive mw.mangle lines."""
    mangled_by_obj: dict[str, str] = {}
    lines = raw_trace.splitlines()
    for ln in lines:
        if ln.startswith("mw.mangle "):
            parts = dict(tok.split("=", 1) for tok in ln.split()[1:] if "=" in tok)
            link = parts.get("link")
            if link:
                if "obj" in parts:
                    mangled_by_obj[parts["obj"]] = link
                if "raw_obj" in parts:
                    mangled_by_obj[parts["raw_obj"]] = link

    out: list[str] = []
    for ln in lines:
        if ln.startswith(("ra.before ", "ra.after ", "inl.can ")):
            toks = ln.split()
            obj_val = None
            for t in toks[1:]:
                if t.startswith("obj="):
                    obj_val = t[4:]
            if obj_val and obj_val in mangled_by_obj:
                new_link = mangled_by_obj[obj_val]
                toks = [f"link={new_link}" if t.startswith("link=") else t for t in toks]
                ln = " ".join(toks)
        out.append(ln)
    return "\n".join(out) + ("\n" if out else "")


def parse_xenoblade_ninja_unit(repo_root: Path, unit: str) -> tuple[str, Path, list[str]]:
    """Extract (compiler_version, src_rel_path, cflags) for a unit from build.ninja."""
    ninja_path = repo_root / "build.ninja"
    if not ninja_path.exists():
        raise RuntimeError(f"build.ninja not found in {repo_root}")

    # Normalize unit to match build/<ver>/src/<unit>.o
    unit_clean = unit.removesuffix(".o")
    text = re.sub(r"\$\r?\n[ \t]*", "", ninja_path.read_text(errors="replace"))
    lines = text.splitlines()

    # Collect top-level variables (mw_version defaults, cflags_base, etc.)
    global_vars: dict[str, str] = {}
    for ln in lines:
        if ln and not ln[0].isspace() and " = " in ln and not ln.startswith(("rule ", "build ", "default ")):
            k, v = ln.split(" = ", 1)
            global_vars[k.strip()] = v.strip()

    def expand(val: str, local: dict[str, str]) -> str:
        def repl(m: re.Match[str]) -> str:
            name = m.group(1) or m.group(2)
            return local.get(name, global_vars.get(name, m.group(0)))

        for _ in range(5):
            nxt = re.sub(r"\$\{([^}]+)\}|\$([A-Za-z0-9_]+)", repl, val)
            if nxt == val:
                break
            val = nxt
        return val

    # Find matching build edge(s) and fail on ambiguity
    matches: list[tuple[str, str, Path, list[str]]] = []
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("build ") and ": " in ln:
            head, rest = ln[6:].split(": ", 1)
            out_target = head.strip()
            parts = rest.split()
            rule = parts[0] if parts else ""
            if rule in MWCC_RULES and (
                out_target.endswith(f"/{unit_clean}.o") or out_target == f"{unit_clean}.o"
            ):
                src_rel = parts[1]
                local_vars: dict[str, str] = {}
                j = i + 1
                while j < len(lines) and (lines[j].startswith("  ") or lines[j].startswith("\t")):
                    kv = lines[j].strip()
                    if " = " in kv:
                        k, v = kv.split(" = ", 1)
                        local_vars[k.strip()] = v.strip()
                    j += 1
                mw_ver = expand(local_vars.get("mw_version", global_vars.get("mw_version", "Wii/1.1")), local_vars)
                cflags_str = expand(local_vars.get("cflags", ""), local_vars)
                cflags = shlex.split(cflags_str)
                filtered: list[str] = []
                skip_next = False
                for tok in cflags:
                    if skip_next:
                        skip_next = False
                        continue
                    if tok in ("-MD", "-MMD"):
                        continue
                    if tok in ("-MF", "-o"):
                        skip_next = True
                        continue
                    if tok == "-c":
                        continue
                    filtered.append(tok)
                matches.append((out_target, mw_ver, Path(src_rel), filtered))
        i += 1
    if not matches:
        raise RuntimeError(f"Unit {unit!r} not found in {ninja_path}")
    if len(matches) > 1:
        targets = ", ".join(m[0] for m in matches[:5])
        raise RuntimeError(f"Unit {unit!r} matched {len(matches)} targets ({targets}); pass a more specific path")
    _, mw_ver, src_path, filtered = matches[0]
    return mw_ver, src_path, filtered


def run_docker_compile(
    exe_host: Path,
    workspace_host: Path,
    out_dir_host: Path,
    src_in_container: str,
    out_obj_name: str,
    cflags: list[str],
    trace_file_name: str | None = None,
    trace_schedule: bool = False,
    timeout: int = 120,
) -> tuple[subprocess.CompletedProcess[str], float]:
    cname = f"mwcc-detour-{uuid.uuid4().hex[:12]}"
    cmd = [
        "docker", "run", "--rm", "--pull", "never",
        "--name", cname,
        "--platform", DOCKER_PLATFORM,
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "64",
        "--memory", "512m",
        "--cpus", "1",
        "-w", "/workspace",
        "-v", f"{exe_host.resolve()}:/comp/mwcceppc.exe:ro",
        "-v", f"{workspace_host.resolve()}:/workspace:ro",
        "-v", f"{out_dir_host.resolve()}:/out:rw",
    ]
    if trace_file_name:
        cmd += ["-e", f"MWCC_ORACLE_TRACE_FILE=/out/{trace_file_name}"]
    if trace_schedule:
        cmd += ["-e", "MWCC_ORACLE_SCHEDULE=1"]
    cmd += [
        DOCKER_IMAGE,
        "qemu-i386", "/usr/local/bin/wibo", "/comp/mwcceppc.exe",
        *cflags,
        "-c", src_in_container,
        "-o", f"/out/{out_obj_name}",
    ]
    t0 = time.monotonic()
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", cname], capture_output=True, text=True)
        raise
    return res, time.monotonic() - t0


def main() -> int:
    ap = argparse.ArgumentParser(description="Capture MWCC regalloc traces via in-process PE detour in Docker.")
    ap.add_argument("--project", type=Path, default=Path("/Users/ahmed/projects/xenoblade"),
                    help="Project root containing build.ninja and build/compilers/ (default: xenoblade)")
    ap.add_argument("--unit", help="Unit path from build.ninja (e.g. kyoshin/cf/CtrlAct)")
    ap.add_argument("--compiler", choices=sorted(COMPILER_MAP.keys()),
                    help="Override compiler version (required if --source is used without --unit)")
    ap.add_argument("--source", type=Path, help="Standalone source file path (instead of --unit)")
    ap.add_argument("--cflags", default="-O4,p -proc gekko", help="Flags when using --source")
    ap.add_argument("--out-trace", type=Path, required=True, help="Output .trace file path")
    ap.add_argument("--out-obj", type=Path, help="Optional path to save compiled .o")
    ap.add_argument("--out-snapshots", type=Path, help="Optional dir to write mwcc-coloring-snapshot-v1 JSONs + manifest.json")
    ap.add_argument("--schedule", action="store_true", help="Enable per-block instruction scheduling trace (sc.*)")
    ap.add_argument("--analyze", action="store_true", help="Run mwcc-tools call oracle.analyze and print JSON")
    ap.add_argument("--function", help="Filter oracle.analyze to a single function/link name")
    ap.add_argument("--verify-parity", action="store_true",
                    help="Also compile with stock mwcceppc.exe and assert bit-identical .o")
    ap.add_argument("--timeout", type=int, default=120, help="Per-compile Docker timeout in seconds (default: 120)")
    args = ap.parse_args()

    if args.unit:
        mw_ver, src_rel, cflags = parse_xenoblade_ninja_unit(args.project, args.unit)
        if args.compiler:
            mw_ver = args.compiler
        workspace = args.project
        src_in_container = f"/workspace/{src_rel.as_posix()}"
    elif args.source:
        if not args.compiler:
            ap.error("--compiler is required when using --source")
        mw_ver = args.compiler
        workspace = args.source.resolve().parent
        src_in_container = f"/workspace/{args.source.resolve().name}"
        cflags = shlex.split(args.cflags)
    else:
        ap.error("Specify either --unit or --source")

    if mw_ver not in COMPILER_MAP:
        raise RuntimeError(f"Unsupported compiler {mw_ver!r}; supported: {sorted(COMPILER_MAP)}")

    detour_exe = COMPILER_MAP[mw_ver]
    stock_exe = args.project / "build" / "compilers" / mw_ver / "mwcceppc.exe"
    if not detour_exe.exists():
        raise RuntimeError(f"Detoured compiler not found at {detour_exe}; run patch_pe.py first")

    with tempfile.TemporaryDirectory(prefix="mwcc_detour_") as td:
        td_path = Path(td)
        res, dt = run_docker_compile(
            detour_exe, workspace, td_path, src_in_container, "detour.o", cflags, "raw.trace",
            trace_schedule=args.schedule, timeout=args.timeout,
        )
        if res.returncode != 0:
            sys.stderr.write(f"Detoured compile failed ({mw_ver}, rc={res.returncode}):\n{res.stderr}\n{res.stdout}\n")
            return res.returncode

        raw_trace = (td_path / "raw.trace").read_text(errors="replace") if (td_path / "raw.trace").exists() else ""
        clean_trace = backfill_mangled_names(raw_trace)
        args.out_trace.parent.mkdir(parents=True, exist_ok=True)
        args.out_trace.write_text(clean_trace)

        det_bytes = (td_path / "detour.o").read_bytes()
        if args.out_obj:
            args.out_obj.parent.mkdir(parents=True, exist_ok=True)
            args.out_obj.write_bytes(det_bytes)

        parity_msg = ""
        if args.verify_parity:
            r_stock, dt_stock = run_docker_compile(
                stock_exe, workspace, td_path, src_in_container, "stock.o", cflags, None,
                timeout=args.timeout,
            )
            if r_stock.returncode != 0:
                sys.stderr.write(f"Stock compile failed (rc={r_stock.returncode}):\n{r_stock.stderr}\n")
                return r_stock.returncode
            h_det = hashlib.sha256(det_bytes).hexdigest()
            h_stk = hashlib.sha256((td_path / "stock.o").read_bytes()).hexdigest()
            if h_det != h_stk:
                sys.stderr.write(f"PARITY MISMATCH: detour={h_det} stock={h_stk}\n")
                return 2
            parity_msg = f" parity=EXACT (stock={dt_stock:.2f}s)"

        sys.stderr.write(
            f"[{mw_ver}] captured {len(clean_trace.splitlines())} trace lines in {dt:.2f}s -> {args.out_trace}{parity_msg}\n"
        )

    if args.out_snapshots:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from to_snapshot import write_snapshot_dir
        write_snapshot_dir(args.out_trace, args.out_snapshots, compiler=mw_ver, target_symbol=args.function)

    if args.analyze:
        cmd = [str(MWCC_TOOLS_BIN), "call", "oracle.analyze", f"trace_path={args.out_trace}"]
        if args.function:
            cmd.append(f"function={args.function}")
        an = subprocess.run(cmd, capture_output=True, text=True)
        if an.returncode != 0:
            sys.stderr.write(f"oracle.analyze failed (rc={an.returncode}):\n{an.stderr}\n")
            return an.returncode
        print(an.stdout, end="")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
