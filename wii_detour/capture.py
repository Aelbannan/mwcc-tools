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


# Wii/1.1's select hook reports the class's *reserved/used* register row
# (e.g. GPR 0x2006 = r1, r2, r13), but `oracle.analyze` reads `mask=` as the
# colours select may take: the volatile pool plus the callee-saved registers
# already claimed (mwcc-wii-1.1 tools/coloring_model.py INITIAL_COLORS).
_WII_VOLATILE_POOL = {
    4: (1 << 0) | sum(1 << r for r in range(3, 13)),  # GPR: r0, r3..r12
    3: (1 << 14) - 1,                                  # FPR: f0..f13
    1: 0b11100011,                                     # CR: cr0, cr1, cr5..cr7
}
_WII_SAVED_BITS = {
    4: 0xFFFFC000,  # r14 .. r31
    3: 0xFFFFC000,  # f14 .. f31
    1: 0b00011100,  # cr2 .. cr4
}


def normalize_select_masks(raw_trace: str) -> str:
    out = []
    for ln in raw_trace.splitlines():
        if ln.startswith("ra.select "):
            parts = ln.split(" ")
            cls = None
            for p in parts:
                if p.startswith("cls="):
                    cls = int(p[4:])
            if cls in _WII_VOLATILE_POOL:
                pool = _WII_VOLATILE_POOL[cls]
                for i, p in enumerate(parts):
                    if p.startswith("mask=") or p.startswith("after="):
                        key, val = p.split("=", 1)
                        m = int(val, 16)
                        parts[i] = f"{key}={pool | (m & _WII_SAVED_BITS[cls]):x}"
                ln = " ".join(parts)
        elif ln.startswith("ra.node "):
            # Wii node flags: 0x02 marks an active node (GC uses it for a
            # removed one); 0x04 is coalesced on both.  Clear 0x02 so the
            # GC simplify replay keeps active nodes.
            ln = re.sub(r" flags=([0-9a-fA-F]+)",
                        lambda m: f" flags={int(m.group(1), 16) & ~0x2:x}", ln, count=1)
        out.append(ln)
    return "\n".join(out) + ("\n" if raw_trace.endswith("\n") else "")


# Wii/1.1 PCode names.  mwcc-wii-1.1's pcode-opcodes.json starts at GC's
# BFLR (opcode 9): its record i names opcode i + 9 (checked against decoded
# operands: lbz 21, lwz 34, addi 63, cmpi 82, lfs 143, stfs 151, psq_l 410,
# psq_st 414, ps_muls0 444).  Opcodes 0..8 are the GC branch heads.
_WII_OPCODE_JSON = Path("/Users/ahmed/projects/mwcc-wii-1.1/build/WII_1_1/pcode-opcodes.json")
_WII_OPCODE_SHIFT = 9
_WII_BRANCH_HEADS = ["b", "bl", "bc", "bclr", "bcctr", "bt", "btlr", "btctr", "bf"]


_RC1_PCODEINFO = Path(__file__).resolve().parent.parent / "gc2" / "include" / "compiler" / "PCodeInfo.h"


def _rc1_opcode_numbers() -> dict[str, int]:
    numbers: dict[str, int] = {}
    try:
        text = _RC1_PCODEINFO.read_text()
    except OSError:
        return numbers
    for m in re.finditer(r"^\s*PC_(\w+) = (\d+)", text, re.M):
        numbers.setdefault(m.group(1).lower(), int(m.group(2)))
    return numbers


def _wii_opcode_names() -> dict[int, str]:
    names = dict(enumerate(_WII_BRANCH_HEADS))
    try:
        table = json.loads(_WII_OPCODE_JSON.read_text())["opcodes"]
    except (OSError, ValueError, KeyError):
        return names
    for rec in table:
        names[rec["opcode"] + _WII_OPCODE_SHIFT] = rec["mnemonic"].lower()
    return names


def resolve_wii_pcode(raw_trace: str) -> str:
    """Fill ra.block succ= from the hook's edge lists, renumber opcodes into
    Wii/1.0RC1's table and prepend pc.opcode names.

    Wii CFG edges do not store their target: the hook prints each block's
    successor edge ids (sedge=) and its predecessor edges as edge:source
    (pedge=).  An edge in block T's predecessor list targets T.
    """
    lines = raw_trace.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        ln = lines[i]
        if not ln.startswith(("ra.before ", "ra.after ")):
            out.append(ln)
            i += 1
            continue
        j = i
        while j < len(lines) and lines[j] != "ra.end":
            j += 1
        chunk = lines[i:j]
        target: dict[str, str] = {}
        for c in chunk:
            if c.startswith("ra.block "):
                f = dict(t.split("=", 1) for t in c.split()[1:] if "=" in t)
                for item in filter(None, f.get("pedge", "").split(",")):
                    target[item.split(":", 1)[0]] = f["p"]
        # Inlined header code carries its own file: keep the lines of the
        # function's dominant file only (realize maps them into its body).
        files: dict[str, int] = {}
        for c in chunk:
            m = re.search(r" lfile=(\w+)", c) if c.startswith("ra.i ") else None
            if m:
                files[m.group(1)] = files.get(m.group(1), 0) + 1
        home = max(files, key=files.get) if files else None
        # The function's statement marks (ra.pass name=stmt) precede its ra.before: apply the same rule.
        if ln.startswith("ra.before ") and home is not None:
            k = len(out) - 1
            while k >= 0 and out[k] != "ra.end":
                if out[k].startswith("ra.pass "):
                    m = re.search(r" lfile=(\w+)", out[k])
                    if m and m.group(1) != home:
                        out[k] = re.sub(r" line=-?\d+", " line=0", out[k], count=1)
                k -= 1
        for c in chunk:
            if c.startswith("ra.i "):
                m = re.search(r" lfile=(\w+)", c)
                if m and m.group(1) != home:
                    c = re.sub(r" line=-?\d+", " line=0", c, count=1)
            elif c.startswith("ra.block ") and " sedge=" in c:
                f = dict(t.split("=", 1) for t in c.split()[1:] if "=" in t)
                succ = [target[e] for e in filter(None, f.get("sedge", "").split(",")) if e in target]
                c = re.sub(r" succ=\S*", "", c) + " succ=" + "".join(s + "," for s in succ)
            out.append(c)
        i = j
    # mwcc-tools names opcodes by compiler version and has no Wii/1.1 table;
    # Wii/1.0RC1's (gc2 PCodeInfo.h) holds every Gekko/Broadway mnemonic under
    # other numbers.  Renumber each instruction into it by mnemonic, keeping
    # the compiler's own number as wop=, so the trace loads as Wii_1_0RC1.
    names = _wii_opcode_names()
    rc1 = _rc1_opcode_numbers()
    seen: dict[int, str] = {}

    def renumber(m: re.Match[str]) -> str:
        op = int(m.group(1))
        name = names.get(op)
        new = rc1.get(name) if name else None
        if new is None:
            return m.group(0)
        seen[new] = name
        return f" op={new} wop={op}"

    out = [re.sub(r" op=(\d+)", renumber, ln, count=1) if ln.startswith(("ra.i ", "sc.i ")) else ln
           for ln in out]
    header = [f"pc.opcode op={op} rank=0 name={name}" for op, name in sorted(seen.items())]
    return "\n".join(header + out) + ("\n" if raw_trace.endswith("\n") else "")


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
    force_order: str | None = None,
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
    if force_order:
        cmd += ["-e", f"MWCC_ORACLE_FORCE_ORDER={force_order}"]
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


def force_why(args: argparse.Namespace, mw_ver: str, capture) -> int:
    """trace.why's select order for the function forced into a second capture, and trace.check's verdict on it."""
    python_dir = HERE.parent / "python"
    if str(python_dir) not in sys.path:
        sys.path.insert(0, str(python_dir))
    from mwcc_tools import Engine, Trace

    prefix = args.out_trace.with_suffix("")
    forced = prefix.parent / (prefix.name + ".forced.trace")
    with Engine(binary=str(MWCC_TOOLS_BIN)) as engine:
        base = Trace(engine, load=str(prefix), version="Wii_1_0RC1", function=args.function)
        why = base.why(args.function, class_=args.reg_class, text=True)
        print("\n".join(why.get("text", [])))
        found = why["result"]
        if not found.get("wrong"):
            print("nothing wrong: no order to force")
            return 0
        if not found.get("feasible"):
            print("no select order gives the target (GRAPH): nothing to force")
            return 3
        # No parity on the forced pass: a reordered object differs from the stock compile by design.
        rc = capture(forced, found["force"], verify_parity=False)
        if rc:
            return rc
        checked = Trace(engine, load=str(forced.with_suffix("")), version="Wii_1_0RC1", function=args.function)
        result = checked.check(args.function, class_=args.reg_class, text=True)
        print("\n".join(result.get("text", [])))
        return 0 if result["result"].get("exact") else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Capture MWCC regalloc traces via in-process PE detour in Docker.")
    ap.add_argument("--project", type=Path, default=Path("/Users/ahmed/projects/xenoblade"),
                    help="Project root containing build.ninja and build/compilers/ (default: xenoblade)")
    ap.add_argument("--unit", help="Unit path from build.ninja (e.g. kyoshin/cf/CtrlAct)")
    ap.add_argument("--compiler", choices=sorted(COMPILER_MAP.keys()),
                    help="Override compiler version (required if --source is used without --unit)")
    ap.add_argument("--detour-exe", type=Path,
                    help="Detoured compiler to run instead of build/detour/<version>/mwcceppc.exe (e.g. a test build)")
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
    ap.add_argument("--force-order",
                    help="Wii/1.1: colour in a forced select order (trace.why's `force`: 'LINK CLASS ROUND v,v,...', "
                         "entries separated by ';'); the trace records it as ra.force")
    ap.add_argument("--force-why", action="store_true",
                    help="Wii/1.1, with --unit and --function: capture, take trace.why's order for the function, "
                         "capture again with it forced (OUT.forced.trace) and print trace.check's verdict")
    ap.add_argument("--class", dest="reg_class", default="GPR", help="Register class for --force-why (default GPR)")
    args = ap.parse_args()
    if args.force_why and not (args.unit and args.function):
        ap.error("--force-why needs --unit and --function")
    if args.force_why and args.force_order:
        ap.error("--force-why computes the order itself; drop --force-order")
    if args.force_why and args.out_trace.suffix != ".trace":
        ap.error("--force-why needs an --out-trace ending in .trace (it loads OUT and OUT.forced as saved traces)")
    if args.force_why and (args.analyze or args.out_snapshots):
        ap.error("--force-why prints trace.why and trace.check; run --analyze/--out-snapshots separately")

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

    detour_exe = args.detour_exe or COMPILER_MAP[mw_ver]
    stock_exe = args.project / "build" / "compilers" / mw_ver / "mwcceppc.exe"
    if not detour_exe.exists():
        raise RuntimeError(f"Detoured compiler not found at {detour_exe}; run patch_pe.py first")

    if (args.force_why or args.force_order) and mw_ver != "Wii/1.1":
        ap.error("forced orders need the Wii/1.1 detour")

    def capture(out_trace: Path, force_order: str | None, verify_parity: bool = args.verify_parity) -> int:
        with tempfile.TemporaryDirectory(prefix="mwcc_detour_") as td:
            td_path = Path(td)
            res, dt = run_docker_compile(
                detour_exe, workspace, td_path, src_in_container, "detour.o", cflags, "raw.trace",
                trace_schedule=args.schedule, timeout=args.timeout, force_order=force_order,
            )
            if res.returncode != 0:
                sys.stderr.write(f"Detoured compile failed ({mw_ver}, rc={res.returncode}):\n{res.stderr}\n{res.stdout}\n")
                return res.returncode

            raw_trace = (td_path / "raw.trace").read_text(errors="replace") if (td_path / "raw.trace").exists() else ""
            clean_trace = backfill_mangled_names(raw_trace)
            if mw_ver == "Wii/1.1":  # register pools, node flags and opcode table are Wii/1.1's
                clean_trace = resolve_wii_pcode(normalize_select_masks(clean_trace))
            out_trace.parent.mkdir(parents=True, exist_ok=True)
            out_trace.write_text(clean_trace)

            det_bytes = (td_path / "detour.o").read_bytes()
            if args.out_obj and out_trace == args.out_trace:
                args.out_obj.parent.mkdir(parents=True, exist_ok=True)
                args.out_obj.write_bytes(det_bytes)
            if args.unit and out_trace.suffix == ".trace":
                # A saved trace trace.load can open: PREFIX.trace/.o/.source/.manifest.json.
                prefix = out_trace.with_suffix("")

                def sibling(ext: str) -> Path:  # PREFIX + ext (PREFIX may itself hold a dot: OUT.forced)
                    return prefix.parent / (prefix.name + ext)

                sibling(".o").write_bytes(det_bytes)
                src_text = (args.project / src_rel).read_text(errors="replace")
                sibling(".source").write_text(src_text)
                unit_clean = args.unit.removesuffix(".o")
                asm = sorted(args.project.glob(f"build/*/asm/{unit_clean}.s"))
                compilation = {
                    "version": "Wii_1_0RC1" if mw_ver == "Wii/1.1" else mw_ver.replace("/", "_").replace(".", "_"),
                    "compiler": mw_ver,
                    "source": str((args.project / src_rel).resolve()),
                    "object_sha256": hashlib.sha256(det_bytes).hexdigest(),
                    "source_sha256": hashlib.sha256(src_text.encode()).hexdigest(),
                }
                if asm:
                    compilation["target_asm"] = str(asm[0].resolve())
                sibling(".manifest.json").write_text(json.dumps(
                    {"format_version": 1, "compilation": compilation,
                     "trace_sha256": hashlib.sha256(clean_trace.encode()).hexdigest()}, indent=1))

            parity_msg = ""
            if verify_parity:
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
                f"[{mw_ver}] captured {len(clean_trace.splitlines())} trace lines in {dt:.2f}s -> {out_trace}{parity_msg}\n"
            )
        return 0

    rc = capture(args.out_trace, args.force_order)
    if rc:
        return rc

    if args.force_why:
        return force_why(args, mw_ver, capture)

    if args.out_snapshots:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        from to_snapshot import write_snapshot_dir
        write_snapshot_dir(args.out_trace, args.out_snapshots, compiler=mw_ver, target_symbol=args.function)

    if args.analyze:
        cmd = [str(MWCC_TOOLS_BIN), "call", "oracle.analyze", f"trace_path={args.out_trace}"]
        if mw_ver == "Wii/1.1":
            cmd.append("version=Wii_1_0RC1")  # opcode numbering, see resolve_wii_pcode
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
