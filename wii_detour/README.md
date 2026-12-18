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
     `ra.select`, `ra.after`, `ra.end`, passive `mw.mangle` and (Wii/1.1) `ra.pass` and `ra.force` records.
   - `MWCC_ORACLE_FORCE_ORDER` makes select colour in a given order (see "Forced select order").
2. **`patch_pe.py`**: Auto-detects `Wii/1.1`, `Wii/1.0a`, or `GC/3.0a5.2` by
   SHA-256, appends an RWX `.hook` PE section to a **copy** of `mwcceppc.exe`
   (never modifying the original), and redirects 8 `call rel32` sites:
   - 3 calls to the outer coloring driver (`hook_outer_driver`)
   - 1 call to `Coloring_SelectColors` (`hook_select_colors`)
   - 2 passive `CMangler_GetName` helper calls (`hook_mangle_34`, `hook_mangle_0`)
   - 1 call to `StackFrame_Coordinate` (`hook_stack_frame` → `fr.begin`/`fr.layout`/`fr.end`)
   - 1 call to `Sched_ScheduleBlock` (`hook_schedule_block` → `sc.block`/`sc.i`/`sc.after`, gated on `MWCC_ORACLE_SCHEDULE=1`)
   - Wii/1.1 only: the backend pass call sites in the profile's `pass_sites` (`hook_pass_N` thunks → `ra.pass`)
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

## Wii/1.1: PCode, colouring methods and the converter

On Wii/1.1 the hook also prints each function's PCode inside `ra.before`/`ra.after`
(`ra.block`, `ra.i` with operands, source `line=`) and real `sc.i` operands, read from the
block list at `0x0077520C` (layout in `hook.c`). `capture.py` then rewrites the raw trace so
the GC-model analyses read it correctly (Wii/1.1 only):

- `ra.select` masks become the volatile pool plus the saved registers already in use
  (GPR r0/r3–r12, FPR f0–f13, CR cr0/cr1/cr5–cr7).
- `ra.node` flag 0x02 (Wii: active) is cleared; on GC it means removed from simplify.
- CFG edges (shared 16-byte records without a target) become `succ=`.
- Lines from inlined header files are zeroed, keeping the function's own file.
- Opcodes are renumbered by mnemonic into Wii/1.0RC1's table (`wop=` keeps the
  original). mwcc-wii-1.1's `pcode-opcodes.json` is shifted: its record *i* is opcode *i*+9.

### Pass provenance (`ra.pass`, Wii/1.1)

Before each listed backend step runs, a thunk logs `ra.pass name=NAME site=HEX v=C0,C1,C2,C3,C4`, where
`v` holds the virtual register counters by class (GPR is class 4). It then jumps to the original callee with
the registers, arguments and return address untouched. The steps are each statement of code generation
(`name=stmt`, with `lfile=`/`line=`/`offset=` from the statement's source position; `capture.py` zeroes the line of a statement from another file, as for `ra.i`), `globallyoptimizepcode` and every call in
it and in `optimizelevel4`, and the CodeGen driver's peephole, scheduling and dead-code calls. The last mark,
`colorinstructions`, comes from the outer driver hook. The marks come before the function's `ra.before`, and the
parser attaches them to it (`Snapshot.passes`). A register numbered from one mark's counter up to the next one's
was created by the earlier step, and `trace.nodes` prints that as "created by …". The pass names come from the
order of calls (matched against gc2 `GlobalOptimizer.c`) and from file anchors. A name with `?` or `fn_ADDR` is
unconfirmed. On SetupDetail, codegen numbers GPRs up to 2564 and only `optimizeloops` adds more (6).

### Forced select order (`MWCC_ORACLE_FORCE_ORDER`, `ra.force`)

When `MWCC_ORACLE_FORCE_ORDER` is set (with the trace file), the select hook reorders the simplify stack
before `Coloring_SelectColors` walks it. The caller drops the head after the call, and select follows only
`node+0`. The value holds entries separated by `;`, each `NAME CLASS ROUND v,v,...`. NAME is `#SEQ`, the
function's coloring index in the compile (`ra.before seq=`), or its link name. A mangled name may not be cached
yet when the function is coloured, so `trace.why` gives `#SEQ`. Then come the class number (GPR 4), the round's index among that function's rounds of the class (0 first; a spill
makes a second one), and the vregs in select order (stack head first). The listed vregs on the stack fill the
slots they occupy in that order, and the rest stay put. `ra.force` records the outcome before `ra.order`, which
then shows the forced order. A spec longer than the hook's 32 KB buffer is not applied at all (`ra.force
error=spec_too_long` after each `ra.before`). `trace.why` gives such an entry as `force`.

```sh
.venv/bin/python3 wii_detour/capture.py --unit kyoshin/CItemBoxInfo \
  --function SetupDetail__12CItemBoxInfoFUlP9CItemDataUl --out-trace /tmp/xb/traces/sd.trace --force-why
```

`--force-why` captures the unit, runs `trace.why` on the function, captures it again with the order forced
(`OUT.forced.trace`) and prints `trace.check`'s verdict. The exit status is 0 for EXACT, 1 otherwise, and 3 when
`why` finds no order (GRAPH). `--force-order SPEC` forces a spec you give, and `--class` picks the class.
This is diagnostic only: a forced object shows what an order gives, never what the source does.

Test a patched build without touching the shared one: patch to another path and pass `--detour-exe PATH` to
`capture.py`.

A `--unit` capture writes `PREFIX.trace/.o/.source/.manifest.json` (version `Wii_1_0RC1`,
target asm from `build/*/asm`), so a `serve` session can `trace.load {"load": PREFIX}` and run
`trace.verify`, `trace.target`, `trace.search` and `trace.realize`. Realize's candidates
must be compiled with the project's own build (hexdiff); `experiment.run` has no Wii/1.1 oracle.
