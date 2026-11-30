# `wii_detour` — In-process PE detour hooks for MWCC Wii/1.1, Wii/1.0a, and GC/3.0a5.2

This extension adds fast in-process register-allocator & symbol-mangling tracing
for the three MWCC compilers used by Xenoblade Chronicles (`Wii/1.1`, `Wii/1.0a`,
and `GC/3.0a5.2`), emitting `mwcc-tools`-compatible traces (`oracle.analyze`)
without GDB or full compiler decompilation.

## How it works

1. **`hook.c`**: Freestanding 32-bit x86 (`i386`) C payload compiled with Apple
   `clang` (`--target=i386-unknown-none-elf -ffreestanding -fno-builtin`).
   Uses the compiler's existing `KERNEL32.dll` IAT entries (`GetEnvironmentStrings`,
   `CreateFileA`, `WriteFile`, `SetFilePointer`, `FreeEnvironmentStringsA`).
   - When `MWCC_ORACLE_TRACE_FILE` is unset, hooks are a fast pass-through.
   - When set, emits `ra.before`, `ra.graph`, `mw.pool`, `ra.node`, `ra.order`,
     `ra.select`, `ra.after`, `ra.end`, and passive `mw.mangle` records.
2. **`patch_pe.py`**: Auto-detects `Wii/1.1`, `Wii/1.0a`, or `GC/3.0a5.2` by
   SHA-256, appends an RWX `.hook` PE section to a **copy** of `mwcceppc.exe`
   (never modifying the original), and redirects 8 `call rel32` sites:
   - 3 calls to the outer coloring driver (`hook_outer_driver`)
   - 1 call to `Coloring_SelectColors` (`hook_select_colors`)
   - 2 passive `CMangler_GetName` helper calls (`hook_mangle_34`, `hook_mangle_0`)
   - 1 call to `StackFrame_Coordinate` (`hook_stack_frame` → `fr.begin`/`fr.layout`/`fr.end`)
   - 1 call to `Sched_ScheduleBlock` (`hook_schedule_block` → `sc.block`/`sc.i`/`sc.after`, gated on `MWCC_ORACLE_SCHEDULE=1`)
3. **`to_snapshot.py`**: Converts `.trace` files into `mwcc-coloring-snapshot-v1`
   JSON + `manifest.json` (drop-in compatible with `mwcc-wii-1.1/tools/coloring_model.py`
   and `xenoblade/tools/coop/regalloc_capture.py`).
4. **`capture.py`**: Runs the detoured compiler inside the hardened
   `mwcc-wii-capture:latest` Docker sandbox (`--network none --read-only
   --cap-drop ALL --security-opt no-new-privileges`), backfills `mw.mangle`
   link names into `ra.before`/`ra.after`, supports `--schedule`, `--out-snapshots`,
   `--verify-parity`, and `--analyze`.

## Re-patching compilers

```sh
/Users/ahmed/projects/xenoblade/.venv/bin/python3 wii_detour/patch_pe.py \
  /Users/ahmed/projects/xenoblade/build/compilers/Wii/1.1/mwcceppc.exe \
  build/detour/Wii_1_1/mwcceppc.exe --rebuild-hook

/Users/ahmed/projects/xenoblade/.venv/bin/python3 wii_detour/patch_pe.py \
  /Users/ahmed/projects/xenoblade/build/compilers/Wii/1.0a/mwcceppc.exe \
  build/detour/Wii_1_0a/mwcceppc.exe

/Users/ahmed/projects/xenoblade/.venv/bin/python3 wii_detour/patch_pe.py \
  /Users/ahmed/projects/xenoblade/build/compilers/GC/3.0a5.2/mwcceppc.exe \
  build/detour/GC_3_0a5_2/mwcceppc.exe
```

## Capturing & analyzing a Xenoblade unit

```sh
# Auto-detects compiler (Wii/1.1, Wii/1.0a, or GC/3.0a5.2) and flags from build.ninja
/Users/ahmed/projects/xenoblade/.venv/bin/python3 wii_detour/capture.py \
  --unit kyoshin/cf/object/CfObjectPoint \
  --out-trace /tmp/CfObjectPoint.trace \
  --verify-parity \
  --analyze
```

Filter to a single function:

```sh
./target/release/mwcc-tools call oracle.analyze \
  trace_path=/tmp/CfObjectPoint.trace \
  function=CfObjectPoint
```
