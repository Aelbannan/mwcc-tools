#!/usr/bin/env python3
"""Convert a wii_detour .trace file into mwcc-coloring-snapshot-v1 JSON + manifest.json.

Compatible with:
- ~/projects/mwcc-wii-1.1/tools/allocator_snapshot.py (validate_coloring_snapshot)
- ~/projects/mwcc-wii-1.1/tools/coloring_model.py (exact coloring replay)
- tools/coop/regalloc_capture.py & regalloc_explain.py
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

WII_CLASS_NAMES = {
    0: "spr",
    1: "crfield",
    2: "vr",
    3: "fpr",
    4: "gpr",
}

COMPILER_INFO = {
    "Wii/1.1": (
        "WII/1.1",
        "14f99570099c6ddee35759d7f9f668ee014c460758f89e0cdf2a51f8f4d8fbe5",
        0x005B9120,
        0x005B8F57,
        0x00739A20,
    ),
    "Wii/1.0a": (
        "WII/1.0A",
        "edc130f6843d61f1374d071c820bcc5bf20acb7cc50733bd95bb189636214e54",
        0x005B42A0,
        0x005B40D7,
        0x00724560,
    ),
    "GC/3.0a5.2": (
        "GC/3.0A5.2",
        "bfa9fd1794736e0aaa937ad8786956b2bc5cd7fddcc6fe20af45798812e1918d",
        0x005970E0,
        0x00596F27,
        0x006EBF00,
    ),
}


def _kv(tokens: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in tokens:
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def _coalescing_groups(parents: list[int]) -> list[dict]:
    members_by_root: dict[int, list[int]] = {}
    for register in range(len(parents)):
        root = register
        seen: set[int] = set()
        while True:
            if root < 0 or root >= len(parents):
                break
            parent = parents[root]
            if parent == root or parent < 0:
                break
            if root in seen:
                break
            seen.add(root)
            root = parent
        members_by_root.setdefault(root, []).append(register)
    return [
        {"root": root, "members": members}
        for root, members in sorted(members_by_root.items())
        if len(members) > 1
    ]


def parse_trace_to_snapshots(
    trace_text: str,
    *,
    compiler: str = "Wii/1.1",
    capture_classes: tuple[str, ...] = ("gpr", "fpr", "vr"),
    target_symbol: str | None = None,
) -> tuple[dict, list[tuple[str, dict]]]:
    """Parse a wii_detour .trace into (manifest_dict, [(filename, snapshot_dict), ...])."""
    comp_name, comp_sha, pc_before, pc_after, coal_addr = COMPILER_INFO[compiler]
    lines = trace_text.splitlines()

    # Collect passive mangled names first (both canonical obj= and optional raw_obj=)
    mangled_by_obj: dict[str, str] = {}
    for ln in lines:
        if ln.startswith("mw.mangle "):
            kv = _kv(ln.split()[1:])
            link = kv.get("link")
            if link:
                if "obj" in kv:
                    mangled_by_obj[kv["obj"].lower()] = link
                if "raw_obj" in kv:
                    mangled_by_obj[kv["raw_obj"].lower()] = link

    manifest_entries: list[dict] = []
    files_to_write: list[tuple[str, dict]] = []

    fn_idx = 0
    cur_fn: dict | None = None
    cur_attempts: dict[str, int] = {}
    cur_round: dict | None = None

    def flush_round(ok_val: int, select_map: dict[int, tuple[int, int]]) -> None:
        nonlocal cur_round
        if cur_fn is None or cur_round is None:
            cur_round = None
            return
        r = cur_round
        cur_round = None

        cls_id = r["cls"]
        cls_name = WII_CLASS_NAMES.get(cls_id)
        if cls_name not in capture_classes:
            return

        bound = r["start"]
        count = r["count"]
        use_bytes: list[int] = r["use_bytes"][:bound]
        available_colors = sum(1 for b in use_bytes if b == 0)
        vol_all: list[int] = r["vol"]
        claim_all: list[int] = r["claim"]
        save_cursor: int = r["cursor"]
        initial_volatile = [reg for reg in vol_all if reg < bound and use_bytes[reg] == 0]
        claim_colors = [
            reg for reg in claim_all[max(save_cursor, 0) :] if reg < bound and use_bytes[reg] == 0
        ]

        # Build full node list [0..count), reconstructing symmetric edges on physical regs [0..bound)
        vnodes: dict[int, dict] = r["vnodes"]
        ptr_to_vreg: dict[int, int] = {n["ptr"]: v for v, n in vnodes.items()}

        phys_neighbors: dict[int, list[int]] = {p: [] for p in range(bound)}
        for v, n in vnodes.items():
            for nb in n["neighbors"]:
                if 0 <= nb < bound:
                    phys_neighbors[nb].append(v)

        nodes_before: list[dict] = []
        for p in range(bound):
            nbs = phys_neighbors[p]
            nodes_before.append(
                {
                    "address": f"0x{0:08x}",
                    "next": 0,
                    "object": "0x00000000",
                    "spill_cost": 0,
                    "virtual_register": p,
                    "degree": len(nbs),
                    "post_simplify_degree": len(nbs),
                    "physical_register": p,
                    "flags": 0,
                    "sort_key": 0,
                    "neighbors": nbs,
                }
            )
        for v in range(bound, count):
            n = vnodes.get(v)
            if n is None:
                nodes_before.append(
                    {
                        "address": "0x00000000",
                        "next": 0,
                        "object": "0x00000000",
                        "spill_cost": 0,
                        "virtual_register": v,
                        "degree": 0,
                        "post_simplify_degree": 0,
                        "physical_register": -1,
                        "flags": 0,
                        "sort_key": 0,
                        "neighbors": [],
                    }
                )
                continue
            entry = {
                "address": f"0x{n['ptr']:08x}",
                "next": 0,
                "object": f"0x{n['obj']:08x}",
                "spill_cost": n["cost"],
                "virtual_register": v,
                "degree": n["deg"],
                "post_simplify_degree": n["pdeg"],
                "physical_register": n["color"],
                "flags": n["flags"],
                "sort_key": 0,
                "neighbors": n["neighbors"],
            }
            if n.get("oname"):
                entry["object_name"] = n["oname"]
            nodes_before.append(entry)

        simplify_order = [ptr_to_vreg[p] for p in r["order_ptrs"] if p in ptr_to_vreg]

        coalesced = list(range(count))
        for v, par in r["coal_pairs"]:
            if 0 <= v < count:
                coalesced[v] = par

        attempt = cur_attempts.get(cls_name, 0) + 1
        cur_attempts[cls_name] = attempt

        ident = cur_fn["function_identity"]
        before_snap = {
            "format": "mwcc-coloring-snapshot-v1",
            "compiler": comp_name,
            "target_sha256": comp_sha,
            "program_counter": f"0x{pc_before:08x}",
            "register_class": cls_name,
            "wii_register_class": cls_id,
            "bound": bound,
            "register_count": count,
            "available_colors": available_colors,
            "initial_volatile_colors": initial_volatile,
            "claim_colors": claim_colors,
            "save_cursor": save_cursor,
            "gpr_subrange_option": bool(r["gpr_sub"]),
            "coalesced_registers_address": f"0x{coal_addr:08x}",
            "coalesced_registers": coalesced,
            "coalescing_groups": _coalescing_groups(coalesced),
            "simplify_order": simplify_order,
            "nodes": nodes_before,
            "capture_index": cur_fn["capture_index"],
            "function_identity": ident,
            "attempt": attempt,
            "phase": "before",
        }

        # Build after nodes
        nodes_after: list[dict] = []
        for nb in nodes_before:
            v = nb["virtual_register"]
            if v >= bound and v in vnodes and vnodes[v]["ptr"] in select_map:
                phys, flg_after = select_map[vnodes[v]["ptr"]]
            else:
                phys = nb["physical_register"]
                flg_after = nb["flags"]
            nodes_after.append(
                {
                    **nb,
                    "physical_register": phys,
                    "flags_after": flg_after,
                    "spilled": bool(flg_after & 1),
                }
            )

        after_snap = {
            **before_snap,
            "program_counter": f"0x{pc_after:08x}",
            "phase": "after",
            "select_succeeded": bool(ok_val),
            "nodes": nodes_after,
        }

        idx = cur_fn["capture_index"]
        before_name = f"coloring-{idx:04d}-{cls_name}-{attempt:02d}-before.json"
        after_name = f"coloring-{idx:04d}-{cls_name}-{attempt:02d}-after.json"
        files_to_write.append((before_name, before_snap))
        files_to_write.append((after_name, after_snap))

        cur_fn["snapshots"].append(
            {
                "register_class": cls_name,
                "attempt": attempt,
                "before": before_name,
                "after": after_name,
                "select_succeeded": bool(ok_val),
                "nodes": len(nodes_before),
                "simplify_len": len(simplify_order),
                "capture_ms": 0.0,
            }
        )

    for ln in lines:
        if ln.startswith("ra.before "):
            kv = _kv(ln.split()[1:])
            fn_idx += 1
            obj_hex = kv.get("obj", "0").lower()
            base_name = kv.get("function", "?")
            link_name = mangled_by_obj.get(obj_hex, kv.get("link", base_name))
            ident = {
                "function_object": f"0x{int(obj_hex, 16):08x}" if obj_hex else "0x00000000",
                "canonical_object": f"0x{int(obj_hex, 16):08x}" if obj_hex else "0x00000000",
                "alias_objects": [],
                "kind": None,
                "name_record": None,
                "mangled_name": link_name,
                "base_name": base_name,
                "namespaces": [],
                "name": link_name,
                "status": "detour_observed",
            }
            matched = (
                target_symbol is None
                or target_symbol in (link_name, base_name)
                or (base_name and target_symbol.startswith(base_name + "__"))
            )
            cur_fn = {
                "capture_index": fn_idx,
                "captured": matched,
                "function_identity": ident,
                "snapshots": [],
            }
            manifest_entries.append(cur_fn)
            cur_attempts = {}
            cur_round = None

        elif ln.startswith("ra.after "):
            cur_fn = None
            cur_round = None

        elif ln.startswith("ra.graph ") and cur_fn is not None and cur_fn["captured"]:
            kv = _kv(ln.split()[1:])
            cur_round = {
                "cls": int(kv["cls"]),
                "k": int(kv["k"]),
                "start": int(kv["start"]),
                "count": int(kv["count"]),
                "use_bytes": [0] * 32,
                "vol": [],
                "claim": [],
                "cursor": 0,
                "gpr_sub": 0,
                "coal_pairs": [],
                "vnodes": {},
                "order_ptrs": [],
            }

        elif ln.startswith("mw.pool ") and cur_round is not None:
            kv = _kv(ln.split()[1:])
            cur_round["cursor"] = int(kv.get("cursor", "0"))
            cur_round["gpr_sub"] = int(kv.get("gpr_sub", "0"))
            use_hex = kv.get("use", "")
            if len(use_hex) == 64:
                cur_round["use_bytes"] = [int(use_hex[i : i + 2], 16) for i in range(0, 64, 2)]
            vol_s = kv.get("vol", "")
            cur_round["vol"] = [int(x) for x in vol_s.split(",") if x]
            claim_s = kv.get("claim", "")
            cur_round["claim"] = [int(x) for x in claim_s.split(",") if x]
            coal_s = kv.get("coal", "")
            pairs = []
            for item in coal_s.split(","):
                if ":" in item:
                    a, b = item.split(":", 1)
                    pairs.append((int(a), int(b)))
            cur_round["coal_pairs"] = pairs

        elif ln.startswith("ra.node ") and cur_round is not None:
            kv = _kv(ln.split()[1:])
            v = int(kv["v"])
            n_str = kv.get("n", "")
            nbs = [int(x) for x in n_str.split(",") if x]
            cur_round["vnodes"][v] = {
                "ptr": int(kv["p"], 16),
                "deg": int(kv["deg"]),
                "pdeg": int(kv.get("pdeg", kv["deg"])),
                "flags": int(kv["flags"], 16),
                "color": int(kv["color"]),
                "cost": int(kv.get("cost", "0")),
                "obj": int(kv.get("obj", "0"), 16),
                "oname": kv.get("oname"),
                "neighbors": nbs,
            }

        elif ln.startswith("ra.order ") and cur_round is not None:
            kv = _kv(ln.split()[1:])
            v_str = kv.get("v", "")
            ptrs = []
            for item in v_str.split(","):
                if ":" in item:
                    p_hex, _ = item.split(":", 1)
                    ptrs.append(int(p_hex, 16))
            cur_round["order_ptrs"] = ptrs

        elif ln.startswith("ra.select ") and cur_round is not None:
            kv = _kv(ln.split()[1:])
            ok_val = int(kv.get("ok", "0"))
            sel_map: dict[int, tuple[int, int]] = {}
            for item in kv.get("v", "").split(","):
                parts = item.split(":")
                if len(parts) == 3:
                    sel_map[int(parts[0], 16)] = (int(parts[1]), int(parts[2], 16))
            flush_round(ok_val, sel_map)

    manifest = {
        "format": "mwcc-wii-capture-manifest-v1",
        "compiler": comp_name,
        "target_sha256": comp_sha,
        "target_symbol": target_symbol,
        "capture_classes": sorted(capture_classes),
        "total_functions_seen": fn_idx,
        "captured_functions": sum(1 for e in manifest_entries if e["captured"]),
        "elapsed_seconds": 0.0,
        "functions": manifest_entries,
    }
    return manifest, files_to_write


def write_snapshot_dir(
    trace_path: Path,
    out_dir: Path,
    *,
    compiler: str = "Wii/1.1",
    capture_classes: tuple[str, ...] = ("gpr", "fpr", "vr"),
    target_symbol: str | None = None,
) -> dict:
    manifest, files = parse_trace_to_snapshots(
        trace_path.read_text(encoding="utf-8", errors="replace"),
        compiler=compiler,
        capture_classes=capture_classes,
        target_symbol=target_symbol,
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    for stale in out_dir.glob("coloring-*.json"):
        stale.unlink(missing_ok=True)
    for fname, snap in files:
        (out_dir / fname).write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert a wii_detour .trace into mwcc-coloring-snapshot-v1 JSONs.")
    ap.add_argument("trace", type=Path, help="Input .trace file")
    ap.add_argument("out_dir", type=Path, help="Output directory for manifest.json and coloring-*.json")
    ap.add_argument("--compiler", default="Wii/1.1", choices=sorted(COMPILER_INFO.keys()))
    ap.add_argument("--classes", default="gpr,fpr,vr")
    ap.add_argument("--symbol", default=None)
    args = ap.parse_args()

    classes = tuple(c.strip() for c in args.classes.split(",") if c.strip())
    manifest = write_snapshot_dir(
        args.trace, args.out_dir, compiler=args.compiler, capture_classes=classes, target_symbol=args.symbol
    )
    print(
        f"Wrote {manifest['captured_functions']}/{manifest['total_functions_seen']} functions to {args.out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
