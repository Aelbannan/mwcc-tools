#!/usr/bin/env python3
"""PE detour patcher for MWCC Wii/1.1, Wii/1.0a, and GC/3.0a5.2.

Compiles hook.c into a freestanding 32-bit x86 ELF object, links its SHF_ALLOC
sections into an appended RWX `.hook` PE section on a *copy* of mwcceppc.exe,
and redirects 10 call sites (3 outer coloring driver calls, 1 SelectColors
call, 2 passive CMangler_GetName helper calls, 1 StackFrame_Coordinate call,
1 Sched_ScheduleBlock call, 1 CInline_CanExpand call, and 1 CInline_EstimateCost
call).

Never modifies the original compiler executable in place.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOOK_C = HERE / "hook.c"
HOOK_O = HERE / "hook.o"


@dataclass(frozen=True)
class CompilerProfile:
    name: str
    compiler_id: int
    sha256: str
    # KERNEL32 IAT slot VAs
    iat_get_env_strings: int
    iat_free_env_strings: int
    iat_create_file: int
    iat_write_file: int
    iat_set_file_ptr: int
    iat_close_handle: int
    iat_get_std_handle: int
    # Original function VAs and their call sites to redirect
    orig_outer_driver: int
    outer_driver_call_sites: tuple[int, ...]
    orig_select_colors: int
    select_colors_call_site: int
    orig_mangle_34: int
    mangle_34_call_site: int
    orig_mangle_0: int
    mangle_0_call_site: int
    orig_stack_frame: int
    stack_frame_call_site: int
    orig_schedule_block: int
    schedule_block_call_site: int
    orig_inline_can: int
    inline_can_call_site: int
    orig_inline_cost: int
    inline_cost_call_site: int
    # Regalloc global VAs
    addr_active_class: int
    addr_class_bounds: int
    addr_nextvirt: int
    addr_ig_nodes: int
    addr_coalesce_parent: int
    addr_use_bytes: int
    addr_vol_table: int
    addr_vol_count: int
    addr_claim_table: int
    addr_claim_count: int
    addr_save_cursor: int
    addr_snap_use_bytes: int
    addr_snap_save_cursor: int
    addr_gpr_subrange: int
    # StackFrame layout & locals global VAs
    addr_fr_size: int
    addr_fr_above: int
    addr_fr_outgoing: int
    addr_fr_linkage: int
    addr_fr_locals: int
    addr_locals_list: int
    # Inliner global VAs
    addr_inline_threshold: int
    # IGNode layout
    node_stride: int
    off_first_edge: int
    # PCode block-list head (0 = no ra.block/ra.i records)
    addr_block_list: int = 0
    # Backend pass call sites logged as `ra.pass`: (call site VA, expected callee VA, pass name). Names with `?`
    # are inferred from the call sequence (gc2 GlobalOptimizer.c) and file anchors, not confirmed.
    pass_sites: tuple[tuple[int, int, str], ...] = ()


PROFILES: dict[str, CompilerProfile] = {
    "14f99570099c6ddee35759d7f9f668ee014c460758f89e0cdf2a51f8f4d8fbe5": CompilerProfile(
        name="Wii/1.1",
        compiler_id=1,
        sha256="14f99570099c6ddee35759d7f9f668ee014c460758f89e0cdf2a51f8f4d8fbe5",
        iat_get_env_strings=0x0071D2AC,
        iat_free_env_strings=0x0071D2B0,
        iat_create_file=0x0071D300,
        iat_write_file=0x0071D2F8,
        iat_set_file_ptr=0x0071D2F4,
        iat_close_handle=0x0071D2C4,
        iat_get_std_handle=0x0071D284,
        orig_outer_driver=0x005B8E20,
        outer_driver_call_sites=(0x0046C9DA, 0x004C1C37, 0x004C1E39),
        orig_select_colors=0x005B9120,
        select_colors_call_site=0x005B8F52,
        orig_mangle_34=0x0056F0B0,
        mangle_34_call_site=0x0056EEB1,
        orig_mangle_0=0x0056EED0,
        mangle_0_call_site=0x0056EEC1,
        orig_stack_frame=0x005AA8E0,
        stack_frame_call_site=0x0046CADD,
        orig_schedule_block=0x005BBB10,
        schedule_block_call_site=0x005BBAF1,
        orig_inline_can=0x005622C0,
        inline_can_call_site=0x0055E34A,
        orig_inline_cost=0x005644A0,
        inline_cost_call_site=0x00562577,
        addr_active_class=0x00797480,
        addr_class_bounds=0x00773A78,
        addr_nextvirt=0x0077B834,
        addr_ig_nodes=0x0077647C,
        addr_coalesce_parent=0x00739A20,
        addr_use_bytes=0x00772AE0,
        addr_vol_table=0x00772280,
        addr_vol_count=0x007737DC,
        addr_claim_table=0x00772528,
        addr_claim_count=0x00773964,
        addr_save_cursor=0x0077B608,
        addr_snap_use_bytes=0x00731D88,
        addr_snap_save_cursor=0x00731DA8,
        addr_gpr_subrange=0x007727B9,
        addr_fr_size=0x0073014A,
        addr_fr_above=0x00730152,
        addr_fr_outgoing=0x00730208,
        addr_fr_linkage=0x0073020C,
        addr_fr_locals=0x00730200,
        addr_locals_list=0x0077B6DC,
        addr_inline_threshold=0x0072D066,
        node_stride=0x20,
        off_first_edge=0x1C,
        addr_block_list=0x0077520C,
        pass_sites=(
            (0x0046C120, 0x0059F7C0, "stmt"),
            (0x0046C960, 0x005B83F0, "globallyoptimizepcode"),
            (0x0046C988, 0x005B8960, "peepholemergeblocks"),
            (0x0046C9D0, 0x005B8DA0, "eliminatedeadpcode"),
            (0x0046CC44, 0x005BB930, "scheduleinstructions"),
            (0x0046CC56, 0x005BC790, "peepholeoptimizeforward"),
            (0x0046CC6A, 0x005B8840, "peepholeoptimizeearly"),
            (0x0046CC80, 0x005BFA60, "fn_5BFA60"),
            (0x005B840A, 0x005B8960, "peepholemergeblocks"),
            (0x005B8414, 0x005BC790, "peepholeoptimizeforward"),
            (0x005B841E, 0x00649E00, "propagatecopyinstructions"),
            (0x005B842D, 0x005B8840, "peepholeoptimizeearly"),
            (0x005B8454, 0x005B84B0, "optimizelevel4"),
            (0x005B846F, 0x005BC790, "peepholeoptimizeforward"),
            (0x005B8479, 0x00649E00, "propagatecopyinstructions"),
            (0x005B84B8, 0x005B96C0, "removecommonsubexpressions"),
            (0x005B84BE, 0x0064AC50, "propagateconstants"),
            (0x005B84C6, 0x00649E00, "propagatecopyinstructions"),
            (0x005B84D8, 0x0064A170, "propagateaddinstructions"),
            (0x005B84E0, 0x00648600, "findloopsinflowgraph"),
            (0x005B84E8, 0x0064D930, "computeusedefchains"),
            (0x005B84F8, 0x00648350, "analyzeloopsinflowgraph"),
            (0x005B8502, 0x0064F0C0, "moveloopinvariantcode"),
            (0x005B850A, 0x0064D930, "computeusedefchains"),
            (0x005B8516, 0x006518F0, "analyzeForCountableLoops"),
            (0x005B851C, 0x00652A40, "strengthreduceloops"),
            (0x005B852E, 0x00655490, "optimizeloops"),
            (0x005B853F, 0x00649E00, "propagatecopyinstructions"),
            (0x005B8547, 0x0064A170, "propagateaddinstructions"),
            (0x005B8559, 0x00649E00, "propagatecopyinstructions"),
            (0x005B8560, 0x0064AC50, "propagateconstants"),
            (0x005B856F, 0x006581E0, "deletedeadloads?"),
            (0x005B8581, 0x00649E00, "propagatecopyinstructions"),
            (0x005B8589, 0x0064A170, "propagateaddinstructions"),
            (0x005B858F, 0x00655690, "changearraytoregisters?"),
            (0x005B85AD, 0x005B8960, "peepholemergeblocks"),
            (0x005B85B7, 0x005BC790, "peepholeoptimizeforward"),
            (0x005B85C0, 0x005B96C0, "removecommonsubexpressions"),
            (0x005B85DC, 0x006582F0, "vectorarraystoregs"),
            (0x005B85E8, 0x00649E00, "propagatecopyinstructions"),
            (0x005B85F2, 0x00649E00, "propagatecopyinstructions"),
            (0x005B85FB, 0x00648600, "findloopsinflowgraph"),
            (0x005B8610, 0x0064D930, "computeusedefchains"),
            (0x005B8621, 0x00654880, "fn_654880"),
            (0x005B8637, 0x00470270, "fn_470270"),
            (0x005B8641, 0x00470270, "fn_470270"),
            (0x005B8649, 0x00649E00, "propagatecopyinstructions"),
            (0x005B865F, 0x0064D930, "computeusedefchains"),
            (0x005B8673, 0x00649E00, "propagatecopyinstructions"),
            (0x005B8690, 0x0064AC50, "propagateconstants"),
            (0x005B86A5, 0x00649E00, "propagatecopyinstructions"),
            (0x005B86B4, 0x00649E00, "propagatecopyinstructions"),
            (0x005B86C3, 0x00648350, "analyzeloopsinflowgraph"),
            (0x005B86C9, 0x0064F0C0, "moveloopinvariantcode"),
            (0x005B86D1, 0x005B96C0, "removecommonsubexpressions"),
        ),
    ),
    "edc130f6843d61f1374d071c820bcc5bf20acb7cc50733bd95bb189636214e54": CompilerProfile(
        name="Wii/1.0a",
        compiler_id=2,
        sha256="edc130f6843d61f1374d071c820bcc5bf20acb7cc50733bd95bb189636214e54",
        iat_get_env_strings=0x007092AC,
        iat_free_env_strings=0x007092B0,
        iat_create_file=0x00709300,
        iat_write_file=0x007092F8,
        iat_set_file_ptr=0x007092F4,
        iat_close_handle=0x007092C4,
        iat_get_std_handle=0x00709284,
        orig_outer_driver=0x005B3FA0,
        outer_driver_call_sites=(0x0046B17A, 0x004BFE57, 0x004C0059),
        orig_select_colors=0x005B42A0,
        select_colors_call_site=0x005B40D2,
        orig_mangle_34=0x0056A840,
        mangle_34_call_site=0x0056A646,
        orig_mangle_0=0x0056A660,
        mangle_0_call_site=0x0056A652,
        orig_stack_frame=0x005A5C10,
        stack_frame_call_site=0x0046B26D,
        orig_schedule_block=0x005B6C80,
        schedule_block_call_site=0x005B6C61,
        orig_inline_can=0x0055DCD0,
        inline_can_call_site=0x00559DCA,
        orig_inline_cost=0x0055FEA0,
        inline_cost_call_site=0x0055DF77,
        addr_active_class=0x0076C395,
        addr_class_bounds=0x007505D8,
        addr_nextvirt=0x00758348,
        addr_ig_nodes=0x00752F90,
        addr_coalesce_parent=0x00724560,
        addr_use_bytes=0x0074F658,
        addr_vol_table=0x0074EE00,
        addr_vol_count=0x00750354,
        addr_claim_table=0x0074F0A8,
        addr_claim_count=0x007504D8,
        addr_save_cursor=0x0075811C,
        addr_snap_use_bytes=0x0071D320,
        addr_snap_save_cursor=0x0071D340,
        addr_gpr_subrange=0x0074F339,
        addr_fr_size=0x0071C13A,
        addr_fr_above=0x0071C142,
        addr_fr_outgoing=0x0071C1F8,
        addr_fr_linkage=0x0071C1FC,
        addr_fr_locals=0x0071C1F0,
        addr_locals_list=0x007581F0,
        addr_inline_threshold=0x00719056,
        node_stride=0x20,
        off_first_edge=0x1C,
    ),
    "bfa9fd1794736e0aaa937ad8786956b2bc5cd7fddcc6fe20af45798812e1918d": CompilerProfile(
        name="GC/3.0a5.2",
        compiler_id=3,
        sha256="bfa9fd1794736e0aaa937ad8786956b2bc5cd7fddcc6fe20af45798812e1918d",
        iat_get_env_strings=0x006D42AC,
        iat_free_env_strings=0x006D42B0,
        iat_create_file=0x006D4300,
        iat_write_file=0x006D42F8,
        iat_set_file_ptr=0x006D42F4,
        iat_close_handle=0x006D42C4,
        iat_get_std_handle=0x006D4284,
        orig_outer_driver=0x00596DF0,
        outer_driver_call_sites=(0x004693E0, 0x004BD427, 0x004BD6A9),
        orig_select_colors=0x005970E0,
        select_colors_call_site=0x00596F22,
        orig_mangle_34=0x00556DD0,
        mangle_34_call_site=0x00556BD6,
        orig_mangle_0=0x00556BF0,
        mangle_0_call_site=0x00556BE2,
        orig_stack_frame=0x00589EB0,
        stack_frame_call_site=0x004694A2,
        orig_schedule_block=0x00599740,
        schedule_block_call_site=0x00599721,
        orig_inline_can=0x0054A670,
        inline_can_call_site=0x00546761,
        orig_inline_cost=0x0054C740,
        inline_cost_call_site=0x0054A857,
        addr_active_class=0x00726060,
        addr_class_bounds=0x00710274,
        addr_nextvirt=0x00716EA0,
        addr_ig_nodes=0x00711AFC,
        addr_coalesce_parent=0x006EBF00,
        addr_use_bytes=0x0070F2E0,
        addr_vol_table=0x0070EAC0,
        addr_vol_count=0x0071003C,
        addr_claim_table=0x0070ED68,
        addr_claim_count=0x0071019C,
        addr_save_cursor=0x00716C84,
        addr_snap_use_bytes=0x006E68D0,
        addr_snap_save_cursor=0x006E68F0,
        addr_gpr_subrange=0,
        addr_fr_size=0x006E5D72,
        addr_fr_above=0x006E5D7A,
        addr_fr_outgoing=0x006E5E30,
        addr_fr_linkage=0x006E5E34,
        addr_fr_locals=0x006E5E28,
        addr_locals_list=0x00716D50,
        addr_inline_threshold=0x006E2C96,
        node_stride=0x1E,
        off_first_edge=0x1A,
    ),
}


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def compile_hook(force: bool = False) -> Path:
    if not force and HOOK_O.exists() and HOOK_O.stat().st_mtime >= HOOK_C.stat().st_mtime:
        return HOOK_O
    fd, tmp_name = tempfile.mkstemp(prefix="hook_", suffix=".o", dir=str(HERE))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        cmd = [
            "clang",
            "--target=i386-unknown-none-elf",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-pic",
            "-fno-stack-protector",
            "-mno-sse",
            "-mstack-alignment=4",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Wno-missing-field-initializers",
            "-c",
            str(HOOK_C),
            "-o",
            str(tmp_path),
        ]
        subprocess.run(cmd, check=True)
        os.replace(tmp_path, HOOK_O)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return HOOK_O


def link_elf_flat(obj_path: Path, base_va: int) -> tuple[bytearray, int, dict[str, int]]:
    """Link a 32-bit x86 relocatable ELF into a flat image at base_va.

    Returns (raw_progbits, total_virtual_size, exported_symbol_vas).
    """
    data = obj_path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise RuntimeError(f"Not a 32-bit little-endian ELF: {obj_path}")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != 3:  # EM_386
        raise RuntimeError(f"Expected EM_386 (3) ELF, got e_machine={e_machine}")

    shoff = struct.unpack_from("<I", data, 32)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 46)
    shstr_off = struct.unpack_from("<I", data, shoff + shstrndx * shentsize + 16)[0]

    def cstr(off: int) -> str:
        return data[off : data.index(b"\x00", off)].decode("ascii", errors="replace")

    secs = []
    for i in range(shnum):
        name, stype, flags, addr, off, sz, link, info, align, entsz = struct.unpack_from(
            "<10I", data, shoff + i * shentsize
        )
        secs.append(
            {
                "idx": i,
                "name": cstr(shstr_off + name),
                "type": stype,
                "flags": flags,
                "off": off,
                "sz": sz,
                "link": link,
                "info": info,
                "align": max(align, 1),
            }
        )

    # Layout: all SHF_ALLOC PROGBITS first, then NOBITS (.bss)
    sec_va: dict[int, int] = {}
    sec_img_off: dict[int, int] = {}
    progbits = bytearray()

    for s in secs:
        if (s["flags"] & 2) and s["type"] != 8:  # SHF_ALLOC and not NOBITS
            off = align_up(len(progbits), s["align"])
            progbits.extend(b"\x00" * (off - len(progbits)))
            sec_img_off[s["idx"]] = off
            sec_va[s["idx"]] = base_va + off
            progbits.extend(data[s["off"] : s["off"] + s["sz"]])

    vsz = len(progbits)
    for s in secs:
        if (s["flags"] & 2) and s["type"] == 8:  # SHF_ALLOC NOBITS (.bss)
            vsz = align_up(vsz, s["align"])
            sec_va[s["idx"]] = base_va + vsz
            vsz += s["sz"]

    # Parse symtab
    sym_sec = next(s for s in secs if s["type"] == 2)
    str_sec = secs[sym_sec["link"]]
    syms = []
    exports: dict[str, int] = {}
    for idx in range(sym_sec["sz"] // 16):
        st_name, st_val, st_sz, st_info, st_other, st_shndx = struct.unpack_from(
            "<IIIBBH", data, sym_sec["off"] + idx * 16
        )
        sname = cstr(str_sec["off"] + st_name)
        if st_shndx == 0 and sname:
            raise RuntimeError(f"Undefined external symbol in hook.o: {sname}")
        va = sec_va[st_shndx] + st_val if st_shndx in sec_va else 0
        syms.append((sname, va, st_shndx))
        if sname and st_shndx in sec_va:
            exports[sname] = va

    # Apply SHT_REL relocations (reject unsupported SHT_RELA)
    for s in secs:
        if s["type"] == 4:  # SHT_RELA
            raise RuntimeError(f"Unsupported SHT_RELA relocation section: {s['name']}")
        if s["type"] != 9:  # SHT_REL
            continue
        target_sec = s["info"]
        if target_sec not in sec_img_off:
            continue
        t_off = sec_img_off[target_sec]
        t_va = sec_va[target_sec]
        for j in range(s["sz"] // 8):
            r_off, r_info = struct.unpack_from("<II", data, s["off"] + j * 8)
            r_sym = r_info >> 8
            r_type = r_info & 0xFF
            sym_va = syms[r_sym][1]
            patch_pos = t_off + r_off
            addend = struct.unpack_from("<i", progbits, patch_pos)[0]
            if r_type == 1:  # R_386_32
                val = (sym_va + addend) & 0xFFFFFFFF
                struct.pack_into("<I", progbits, patch_pos, val)
            elif r_type == 2:  # R_386_PC32
                pc = t_va + r_off
                val = (sym_va + addend - pc) & 0xFFFFFFFF
                struct.pack_into("<I", progbits, patch_pos, val)
            else:
                raise RuntimeError(f"Unsupported relocation type {r_type} in {s['name']}")

    return progbits, vsz, exports


def pack_config(p: CompilerProfile) -> bytes:
    return struct.pack(
        "<41I",
        0x4B4F4F48,  # magic 'HOOK'
        p.compiler_id,
        p.iat_get_env_strings,
        p.iat_free_env_strings,
        p.iat_create_file,
        p.iat_write_file,
        p.iat_set_file_ptr,
        p.iat_close_handle,
        p.iat_get_std_handle,
        p.orig_outer_driver,
        p.orig_select_colors,
        p.orig_mangle_34,
        p.orig_mangle_0,
        p.orig_stack_frame,
        p.orig_schedule_block,
        p.orig_inline_can,
        p.orig_inline_cost,
        p.addr_active_class,
        p.addr_class_bounds,
        p.addr_nextvirt,
        p.addr_ig_nodes,
        p.addr_coalesce_parent,
        p.addr_use_bytes,
        p.addr_vol_table,
        p.addr_vol_count,
        p.addr_claim_table,
        p.addr_claim_count,
        p.addr_save_cursor,
        p.addr_snap_use_bytes,
        p.addr_snap_save_cursor,
        p.addr_gpr_subrange,
        p.addr_fr_size,
        p.addr_fr_above,
        p.addr_fr_outgoing,
        p.addr_fr_linkage,
        p.addr_fr_locals,
        p.addr_locals_list,
        p.addr_inline_threshold,
        p.node_stride,
        p.off_first_edge,
        p.addr_block_list,
    )


def patch_pe(src_exe: Path, dst_exe: Path, rebuild_hook: bool = False) -> CompilerProfile:
    raw = bytearray(src_exe.read_bytes())
    sha = hashlib.sha256(raw).hexdigest()
    if sha not in PROFILES:
        raise RuntimeError(
            f"Unsupported compiler binary {src_exe} (sha256={sha}). "
            f"Expected one of: {', '.join(p.name for p in PROFILES.values())}"
        )
    prof = PROFILES[sha]

    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    sig, machine, nsec, ts, _, _, opt_sz, chars = struct.unpack_from("<4sHHIIIHH", raw, pe_off)
    if sig != b"PE\x00\x00" or machine != 0x014C:
        raise RuntimeError("Not an i386 PE executable")

    opt_off = pe_off + 24
    img_base, sec_align, file_align = struct.unpack_from("<III", raw, opt_off + 28)
    size_of_image, size_of_headers = struct.unpack_from("<II", raw, opt_off + 56)
    dll_chars = struct.unpack_from("<H", raw, opt_off + 70)[0]
    if dll_chars & 0x0040:  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
        raise RuntimeError("Target PE has DYNAMIC_BASE (ASLR) enabled; absolute hook addresses unsupported")
    sec_off = opt_off + opt_sz

    new_hdr_pos = sec_off + nsec * 40
    if new_hdr_pos + 40 > size_of_headers:
        raise RuntimeError("Insufficient PE header space for appended .hook section")
    if any(raw[new_hdr_pos : new_hdr_pos + 40]):
        raise RuntimeError("PE header slot after last section header is non-zero (possible bound import table)")

    # Locate .text section for call patching
    text_va = text_raw = text_rsz = None
    for i in range(nsec):
        name, vsz, va, rsz, fraw, _, _, _, _, _ = struct.unpack_from("<8sIIIIIIHHI", raw, sec_off + i * 40)
        if name.rstrip(b"\x00") == b".text":
            text_va = img_base + va
            text_raw = fraw
            text_rsz = rsz
            break
    if text_va is None or text_raw is None or text_rsz is None:
        raise RuntimeError("Missing .text section in target PE")

    hook_rva = align_up(size_of_image, sec_align)
    hook_va = img_base + hook_rva

    obj_path = compile_hook(force=rebuild_hook)
    progbits, hook_vsz, exports = link_elf_flat(obj_path, hook_va)

    # Patch g_cfg inside progbits
    cfg_va = exports["g_cfg"]
    cfg_off = cfg_va - hook_va
    cfg_bytes = pack_config(prof)
    if struct.unpack_from("<I", progbits, cfg_off)[0] != 0x4B4F4F48:
        raise RuntimeError("g_cfg magic mismatch in linked hook.o")
    progbits[cfg_off : cfg_off + len(cfg_bytes)] = cfg_bytes

    # Append .hook raw bytes at file_align boundary
    hook_raw_off = align_up(len(raw), file_align)
    raw.extend(b"\x00" * (hook_raw_off - len(raw)))
    hook_raw_sz = align_up(len(progbits), file_align)
    raw.extend(progbits)
    raw.extend(b"\x00" * (hook_raw_sz - len(progbits)))

    # Write new section header (RWX: CODE | INITIALIZED_DATA | EXECUTE | READ | WRITE)
    new_sec_hdr = struct.pack(
        "<8sIIIIIIHHI",
        b".hook\x00\x00\x00",
        max(hook_vsz, hook_raw_sz),
        hook_rva,
        hook_raw_sz,
        hook_raw_off,
        0,
        0,
        0,
        0,
        0xE0000060,
    )
    new_hdr_pos = sec_off + nsec * 40
    raw[new_hdr_pos : new_hdr_pos + 40] = new_sec_hdr

    # Update NumberOfSections and SizeOfImage
    new_size_of_image = align_up(hook_rva + max(hook_vsz, hook_raw_sz), sec_align)
    struct.pack_into("<H", raw, pe_off + 6, nsec + 1)
    struct.pack_into("<I", raw, opt_off + 56, new_size_of_image)
    # Zero PE checksum (optional for user-mode exes)
    struct.pack_into("<I", raw, opt_off + 64, 0)

    def patch_call(site_va: int, expected_target: int, new_target: int, label: str) -> None:
        if not (text_va <= site_va <= text_va + text_rsz - 5):
            raise RuntimeError(
                f"{label} @ 0x{site_va:08X}: outside .text [0x{text_va:08X}, 0x{text_va + text_rsz:08X})"
            )
        foff = text_raw + (site_va - text_va)
        if raw[foff] != 0xE8:
            raise RuntimeError(f"{label} @ 0x{site_va:08X}: expected 0xE8 call, got 0x{raw[foff]:02X}")
        cur_rel = struct.unpack_from("<i", raw, foff + 1)[0]
        cur_target = (site_va + 5 + cur_rel) & 0xFFFFFFFF
        if cur_target != expected_target:
            raise RuntimeError(
                f"{label} @ 0x{site_va:08X}: expected target 0x{expected_target:08X}, got 0x{cur_target:08X}"
            )
        new_rel = (new_target - (site_va + 5)) & 0xFFFFFFFF
        struct.pack_into("<I", raw, foff + 1, new_rel)

    for site in prof.outer_driver_call_sites:
        patch_call(site, prof.orig_outer_driver, exports["hook_outer_driver"], "outer_driver")
    patch_call(
        prof.select_colors_call_site,
        prof.orig_select_colors,
        exports["hook_select_colors"],
        "select_colors",
    )
    patch_call(
        prof.mangle_34_call_site,
        prof.orig_mangle_34,
        exports["hook_mangle_34"],
        "mangle_34",
    )
    patch_call(
        prof.mangle_0_call_site,
        prof.orig_mangle_0,
        exports["hook_mangle_0"],
        "mangle_0",
    )
    patch_call(
        prof.stack_frame_call_site,
        prof.orig_stack_frame,
        exports["hook_stack_frame"],
        "stack_frame",
    )
    patch_call(
        prof.schedule_block_call_site,
        prof.orig_schedule_block,
        exports["hook_schedule_block"],
        "schedule_block",
    )
    patch_call(
        prof.inline_can_call_site,
        prof.orig_inline_can,
        exports["hook_inline_can"],
        "inline_can",
    )
    patch_call(
        prof.inline_cost_call_site,
        prof.orig_inline_cost,
        exports["hook_inline_cost"],
        "inline_cost",
    )

    if prof.pass_sites:
        slot_size = 36  # struct PassSite in hook.c: orig, site, char name[28]
        table_off = exports["g_pass_sites"] - hook_va
        if struct.unpack_from("<I", progbits, table_off)[0] != 0x53534150:
            raise RuntimeError("g_pass_sites magic mismatch in linked hook.o")
        if len(prof.pass_sites) > 64:
            raise RuntimeError("more pass sites than hook.c PASS_SLOTS")
        for slot, (site, callee, name) in enumerate(prof.pass_sites):
            encoded = name.encode()[:27]
            struct.pack_into("<II28s", progbits, table_off + slot * slot_size, callee, site, encoded)
            patch_call(site, callee, exports[f"hook_pass_{slot}"], f"pass {name}")
        raw[hook_raw_off : hook_raw_off + len(progbits)] = progbits

    dst_exe.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".mwcceppc_", suffix=".tmp", dir=str(dst_exe.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        tmp_path.chmod(0o755)
        os.replace(tmp_path, dst_exe)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return prof


def main() -> int:
    ap = argparse.ArgumentParser(description="Patch a copy of MWCC mwcceppc.exe with in-process trace detours.")
    ap.add_argument("src", type=Path, help="Original mwcceppc.exe (read-only)")
    ap.add_argument("dst", type=Path, help="Output path for detoured mwcceppc.exe")
    ap.add_argument("--rebuild-hook", action="store_true", help="Force recompile of hook.c")
    args = ap.parse_args()

    if args.src.resolve() == args.dst.resolve():
        ap.error("dst must be a different path from src (never overwrite original compiler)")

    prof = patch_pe(args.src, args.dst, rebuild_hook=args.rebuild_hook)
    print(f"Patched {prof.name}: {args.src} -> {args.dst}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
