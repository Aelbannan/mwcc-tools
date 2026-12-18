# What-if colouring: the `trace.*` methods

Part of the [oracle documentation](../oracle.md).

The colouring methods analyze a function whose code matches the target except that some values sit in other
registers, most often a permutation of the non-volatile registers (r14..r31, f14..f31). They replay the compiler's
colouring from the oracle's trace and search for small changes to the interference graph that give the target's
registers: a renumbering of virtual registers, a removed node, or a degree or edge change. `trace.realize` maps a
change back to source variants:

* a named local declared elsewhere;
* a temporary made a named local (`static_cast<int>(...)`, a `const` local);
* a value no longer computed into a register of its own, such as `x ? GX_TRUE : GX_FALSE` for an argument `x != 0`.

The Rust replay follows the retail GC/2.7 colouring rules and also reproduces GC/1.3.2 traces:

* **Simplification:** `allocation::simplify` in `mwcc-oracle-core`. Nodes are scanned in index order, and a node is pushed
  when its degree is below K. When none is, the cheapest spill candidate is pushed.
* **Select:** in the reverse of the push order (a later pass is coloured first; within a pass, the higher index is
  coloured first). Each node takes the lowest colour of the mask that its neighbours do not hold.
* **Claims:** when no colour is free, select claims the highest non-volatile register not used yet and adds it to the
  mask. The claimed register is predicted rather than read back from the trace.
  * The registers already used when select starts are the physical nodes an instruction names (r31 holding the frame,
    say), as neighbours in the graph.
  * The traced claims' gaps are a consistency check on that; on the traced functions they add nothing.

`trace.load` compiles a unit with the trace (through `files`, as `oracle.trace` does) and keeps it in the session;
the other methods name it by its handle (`trace:N`), which lives as long as the session. Use a `mwcc-tools serve`
session or the Python package:

```python
from mwcc_tools import Engine, Trace
with Engine(project='../echoes') as engine:
    trace = Trace(engine, unit='main/Kyoto/Particles/CElementGen', function='RenderParticles__')
    print('\n'.join(trace.verify(text=True)['text']))
    print('\n'.join(trace.search('RenderParticles__', text=True)['text']))
```

* `save: PREFIX` keeps `PREFIX.trace`, `PREFIX.o`, `PREFIX.source` (the text traced) and `PREFIX.manifest.json`.
* `load: PREFIX` (with `version`) analyzes saved inputs without compiling, checking the manifest's hashes and version
  when there is one.
* A unit is traced in process, by its version's WebAssembly oracle (GC 2.6, 2.7). For GC 1.3 and 1.3.2, trace the
  unit's source with `oracle.trace` (`source`, `flags`, `version`, `trace_path=P.trace`, `object_path=P.o`) and
  load `P`, with `target_asm`.
* `class: FPR` (`class_='FPR'` in Python) works on the floating-point registers; the default is GPR.

## The methods

### `trace.verify`

```python
with Engine(project='../echoes') as engine:
    verified = Trace(engine, unit='main/Kyoto/Particles/CElementGen').verify(text=True)
```

Replays every function (or `function`'s) and checks that the simplification gives the traced order and select the
traced colours, including the registers it claimed. `result.functions` has one row per class and colouring, and
`result.ok` is false on any disagreement. The other methods are only as good as this replay, so run it first on a
new compiler version or an unusual function. It is exact on Echoes' CElementGen (GC/2.7: 181 colourings, 102 with
claims, one after a spill round) and on Prime's CPlayer, CStateManager and CElementGen (GC/1.3.2: 716 colourings).

### `trace.target`

The target's register for each virtual register. It pairs instructions in two steps:

* our object with the PCode after the allocation, by the physical registers each instruction names;
* our object with the target's asm, by shape (the same instruction up to registers and relocations).

Each register field of ours is then traced back to the virtual register it holds, and the target's field at the same
place votes for that register.

* The asm is the one the unit's project builds, beside its target object (`build/<id>/asm/...`), or `trace.load`'s
  `target_asm`.
* `wants` overrides or completes the derived targets (`{"165": 26}`).

Checks:

* **CONFLICT:** two interfering nodes, or a node and a physical neighbour, given one register. The pairing went wrong
  somewhere, or a `wants` entry is mistaken.
* **WARNING:** a class coloured again after a spill. The spill round renumbers some registers, so the PCode after
  the allocation names a renumbered node with another node's colour. Its vote then pairs the wrong node (on
  Xenoblade's `CItemBoxInfo::SetupDetail`, ten degree-0 nodes looked wrong that were not). The renumbered nodes are
  listed and left out of the targets; `wants` puts one back. The other targets hold.
* Nodes holding non-volatile registers with no target (no field paired) are listed. Search still renumbers them.

On a matched function, every derived target equals our register.

### `trace.force`

Colours the graph as it is, with the nodes that claim each non-volatile target register reordered by that register,
highest first.

* **EXACT** means the graph can give the target's colours and only the colouring order is wrong. Search the
  numbering (and the degrees, which decide the passes).
* Otherwise no order of the claims gives the target. The graph itself must change: an edge, or a node.

### `trace.why`

Says whether the target is reachable by the colouring order alone, and if so what each wrong node needs. The
nodes without a target are held at our colour. A greedy select then colours any node whose lowest free colour is its
target, and claims the next non-volatile register for a node whose mask is full.

* **CONFLICT:** two interfering nodes given one target.
* **COALESCED:** a coalesced node whose target differs from its root's (or from the physical register it was
  coalesced into). The coalescing must differ. A coalesced node with a target gives its root that target when the
  root has none. Two coalesced nodes giving one root different targets also conflict. This uses the Wii/1.1
  detour's coalescing (`mw.pool coal=`); GC traces have none, so coalesced nodes are not checked there.
* **ORDER ONLY:** a select order gives every target, so the graph is right and only the numbering is wrong. For each
  wrong node it lists the nodes it must be coloured before: pushed after them in the same simplify pass, so
  numbered above them. `[pass N, spill candidate]` gives each node's simplify pass in our replay.
* **ORDER, ACROSS PASSES:** an order exists, but a requirement crosses simplification passes: a taker pushed in a
  later pass, or every holder of a needed colour pushed in an earlier one. Numbering cannot reorder passes, so a
  degree must change. Those nodes are listed per requirement.
* **GRAPH:** no select order gives the targets. Each stuck node lists the free colours below its target with the
  uncoloured neighbours that could block them. **BLOCKED** marks a stuck node with a free colour that no
  neighbour targets, which no order can block: an edge or a node must change.
* **WARNING:** the verdict involves nodes without a target (held at our colour). A conflict or a stuck node
  touches them, so give them targets with `wants` before trusting it.

On a feasible verdict the result also carries `force`: the order found, as a `MWCC_ORACLE_FORCE_ORDER` entry
(`#SEQ CLASS ROUND v,v,...`, or `LINK ...` for traces without `seq=`) for the Wii/1.1 detour. See `trace.check`.

### `trace.check`

Answers whether the order `why` found really gives the target in the compiler. It is a yes/no test to run before
hunting for a source shape. `capture.py --force-order '<force>'` (or `--force-why`, which runs the whole loop)
compiles the unit with the detour reordering that round's simplify stack. Select then colours in the given order;
nothing else in the compiler changes. `trace.check` on that capture compares the function's instructions with the
target's. A word must be equal unless the object relocates it, and then only the relocated field is ignored:
a bl displacement, an address half, or a small-data base register and offset. Internal branches, constants and
struct offsets are compared:

* **EXACT:** the forced order gives the target. Only the numbering differs, so look for the source that numbers
  the nodes that way. `trace.nodes` tells which step created each one.
* **DIFFERS:** the forced order does not give the target, so something besides the colouring order differs: the
  graph, another class, the scheduler or the frame. It lists the first differing instructions and the registers
  still wrong. Those come from `ra.select`, because a forced round's order is not the simplification's, so the
  replay methods do not describe it.
* **NOT FORCED:** no round was forced (no `ra.force` record): the spec's link name, class or round did not match.

`ra.force cls= round= stack= listed= present= moved=` records what the detour did. The listed nodes that are on
the stack take the slots they occupy, in the listed order, and the other nodes keep theirs. Forcing the traced
order itself gives `moved=0` and the same object byte for byte (SetupDetail).

On CItemBoxInfo::SetupDetail (Wii/1.1, 57 instructions off), `why` said ORDER ONLY and wanted locals numbered
above statement temporaries, which no declaration order can give. Forcing its order gave EXACT (0 of 6560
instructions differ), so the source must change which step creates those registers, not anything in the graph.

### `trace.nodes`

What each node is (default: the wrong nodes, or `nodes`): its variable name (Wii `ra.node oname=`), degree, spill
cost, the coalescing that merged it or into it, each defining instruction with its source line and text, the use
count, our colour and the target.

With a Wii/1.1 trace captured by the current detour (`ra.pass` records, see `wii_detour/README.md`), it also says
which step created the register:

* **locals:** numbered before the first statement: parameters, locals and inlined functions' locals and
  temporaries. gc2 `allocate_local_vregs` numbers named locals first (in the locals list order), then `@` temporaries.
* **statement at line L:** created while generating that statement (expression temporaries).
* **pass NAME:** created by an optimizer pass (`removecommonsubexpressions`, `optimizeloops`, …).
* **coloring:** created after the last mark (spill code).

`why` and `nodes` together tell which kind of source change can work. When `why` wants a local numbered above a
statement temporary, no reordering of declarations can do it. The local must instead be created later: a different
copy, coalescing or inline shape.

### `trace.search`

1. **Single changes.** Each change is tried alone, and the ones that leave fewer registers wrong are listed. A single
   exact change, such as a temporary numbered elsewhere or a coalesced argument node removed, often shows up here
   directly. The changes are:
   * each node to renumber, numbered just after each other one (or before the lowest), the nodes between shifting by
     one as they do when a declaration moves;
   * the graph edits of `kinds` (default `["drop", "degree", "unlink"]`; `[]` for a renumbering only): removing a
     coalesced node next to a wrong one, a degree one higher or lower for a node in the claims, removing (or, with `link`,
     adding) an edge between a wrong node and such a node.

   Among changes equally good, the shorter moves come first.
2. **Annealing.** A simulated annealing searches a renumbering of the nodes to renumber (the claimers, the wrong nodes
   and the untargeted non-volatile nodes), together with a set of graph edits and of the single moves that helped. It
   starts from the best single change, `restarts` times (default 10), sharing `iterations` between the runs.
   * It first minimises the registers wrong, then the claims coloured out of order.
   * Once exact, it minimises the change: each node moved out of order and each edit counts 100, then the pairs of
     nodes swapped and the nodes a move jumps.
3. **Tightening.** Each solution has moved nodes put back, swaps undone and edits removed while it stays exact. On
   the best two, groups of two or three moved nodes are also put back together, and two moves are replaced by one.

A single move is printed as `number %97 (@4275) just after %33 (useVideoFilter)`. A renumbering of several nodes is
printed lowest number first, with the moved nodes starred. Each moved node is numbered just after the one before it
in the list, and every other node keeps its order, as when the declarations move:

```
numbered, lowest first: %51 (noRota)* < %32 < %44 (i) < %45 (SORT) < %46 (sortItems) < ... < %52 (constUVs)* < ...
```

For the move above, `%97`, a temporary (`@4275`), needs a number right after the named local `useVideoFilter`.
One source hypothesis is to make it a named local declared there; recompilation must confirm the effect.
Named locals are numbered in reverse declaration order, with inner scopes
lower; the `@` and `$` temporaries come after them, then the code generation temporaries. See
[Registers](registers.md) and the `views.cse` view for what each temporary holds.

Options ([api.md](../api.md#tracesearch)): `iterations` (default 20000), `seed` (another seed can find other
solutions), `restarts`, `fixed` (nodes not to renumber, such as a value the source cannot name), `nodes` (renumber
exactly these) and `top`.

### `trace.replay`

Applies the edits given (`edits`, a list) and gives which registers change and how many stay wrong. Use it to check a
hypothesis before editing the source:

* `["order", [V, V, ...]]` (the nodes renumbered in that order: the fewest of them move, each just after the one
  before it, as their declarations would);
* `["move", V, "before"|"after", W]` (the nodes between shift by one);
* `["drop", V]`;
* `["degree", V, 1]` and `["neighbours", V, 1]`;
* `["unlink", A, B]` and `["link", A, B]`.

```python
trace.replay('RenderParticles__', [['move', 97, 'after', 33], ['degree', 35, 1]], text=True)
```

`trace.replay_many` replays many edit lists (`candidates`) on the same graph, each scored against the target.

### `trace.remap`

Pairs the virtual registers of two compiles by their PCode before the allocation, instruction by instruction with the
virtual numbers left out. Load two traces (two saved prefixes, or a unit with and without `files`) and give their
handles as `first` and `second`:

```python
from pathlib import Path
from mwcc_tools import Trace, Unit
unit = Unit(engine, 'main/Kyoto/Particles/CElementGen')
edited = Path('CElementGen.edited.cpp').read_text()
before = Trace(engine, unit, function='RenderParticles__')
after = Trace(engine, unit, function='RenderParticles__', files={unit.info['source']: edited})
remap = engine.call_one('trace.remap', first=before.handle, second=after.handle,
                        function='RenderParticles__', text=True)
```

It reports the graph difference:

* the nodes numbered out of their order (`%34 (dest) from %97`);
* the nodes on one side only (`nodes only in the first: %245`);
* the edges added and removed.

Use it to see what a source change did to the graph, and to carry `wants` or edits from one numbering to the other.

### `trace.realize`

Turns one solution's edits (`search`'s `exact` or `best`) into source variants of the traced text: `experiment.run`
candidates, each labelled `suggested` with the edit it realizes. Evaluate them like any others:

```python
found = trace.search('RenderParticlesIndirectTexture', text=True)['result']
realized = trace.realize('RenderParticlesIndirectTexture', found['exact'][0]['edits'], text=True)
rows = list(unit.experiment('runs/realize', {'list': realized['candidates']},
                            baseline={unit.info['source']: traced_text}, symbols=[link]))
```

It finds each vreg in the function's own body: its definitions and uses (the trace's instruction lines) and its
name and kind (`views.cse`'s: a local of the source, a common subexpression's temporary, another temporary).
`vregs` reports them, and `skipped` what no rewrite was found for. The rewrites, by edit:

| Edit | Rewrites |
|---|---|
| `move`, `order` of a named local (and a `move`'s anchor) | `const` added or dropped, the signedness swapped (`int` / `unsigned int`, `s32` / `u32`), both; the declaration moved beside the anchor's; the initializer split from the declaration; the local made a temporary |
| `move`, `order` of a temporary | the temporary named (`__typeof__(e) temp97 = e;`, with and without `const`), the expressions sharing most names with its CSE tree first; the declarations on its statement as for a local |
| `drop` | a local made a temporary; on a temporary's statement, `e != 0` as `e ? 1 : 0`, its locals' declarations, a part named |
| `degree +`, `neighbours +`, `link` | a use extended: the statement of its last use swapped with the next |
| `degree -`, `neighbours -`, `unlink` | the definition split (`x = a + b;` as `x = a; x += b;`), started later, or a part of it named |

`limit` (default 32) caps the candidates, taken from the edits in turn. A trace keeps the text it compiled (a
saved one in `PREFIX.source`), so the variants are of that text, not of the disk's.

The rewrites read the source as text: a variant that does not compile is reported as such by its row. Statements
are only swapped when neither has a call and they share no identifier, so the swap keeps the meaning. The other
rewrites can change it: a named temporary evaluates its call earlier, and a changed type converts differently. A
matching row is a suggestion to review, not a proof.

## Worked examples (Echoes CElementGen, GC/2.7)

Each variant below undoes one of the changes that matched `RenderParticlesIndirectTexture`.

| Variant | `target` | `search` | `remap` against the matched source |
|---|---|---|---|
| `GX_TF_RGB565, indScale != 0` | 25 wrong | single change `remove %245 (coalesced)`: exact (the fix: `indScale ? GX_TRUE : GX_FALSE`) | node only in the first: %245 |
| `void* dest` | 8 wrong | single change `number %97 (@4275) just after %33 (useVideoFilter)`: exact (the fix: `void* const dest`, a named local) | `%34 (dest) from %97` |
| `const uint bufSize` | 23 wrong | single change `number %34 (bufSize) just after %86 (@4344)`: exact (the fix: `int bufSize`) | `%97 (@4285) from %34` |

`trace.realize` of each search's exact edit, every suggestion evaluated by an experiment (about 6 s a case, most of it
the experiment):

| Variant | Suggestions | Compile | Strict-exact | Among them |
|---|---|---|---|---|
| `void* dest` | 4 | 4 | 3 | `void* const dest`; `CGraphics::GetDolphinSpareBuffer()` named, with and without `const` |
| `const uint bufSize` | 4 | 4 | 3 | `int bufSize`; `const int bufSize`; `bufSize` made a temporary |
| `indScale != 0` | 13 | 13 | 1 | `indScale ? GX_TRUE : GX_FALSE` (`? true : false` and `? 1 : 0` do not match) |

A round trip over CElementGen's strict-exact functions undid one choice per local declaration, then traced,
searched, realized and evaluated each case (5–9 s a case; the signedness cases with 4,000 iterations and 3
restarts):

| Undone | Cases | Registers differ | An edit found | A suggestion strict-exact |
|---|---|---|---|---|
| `const` added or dropped | 80 | 1 | 1 | 1 |
| signedness swapped | 48 | 11 | 11 | 8 |

Most `const` changes change nothing or do not compile. "Registers differ" counts those beyond the unchanged
source's. One restored function took a different local's type (`const uint packedColor` as `int packedColor`): it
matches, but it is not the source that was undone. Of the three misses, two need a two-edit solution (`degree` and
`move`) that no single rewrite realizes, and one is a `move` whose suggestions compile but do not match.

On `RenderParticles` (14 wrong, `force` EXACT), a renumbering-only search (`kinds: []`) finds solutions of four to
six moves. Compare seeds, and recompile to confirm one: a graph solution is not a source edit.

## Limits

* Spills are not modelled. An edit that leaves a node uncoloured is rejected, not scored.
* After a class is coloured again following a spill, `target` leaves the renumbered nodes out of the targets.
  `verify` and the replay still use the last round. Run `trace.why` before searching: when it says ORDER ONLY, a
  search that reports no solution is probably scoring a renumbered node.
* A renumbering is a hypothesis about the numbering, not about the source. `trace.realize` gives source variants
  that may realize it, and an experiment shows which do. Run `trace.remap` to see how a variant changed the graph.
* The search is randomised. When it finds nothing, try another `seed`, more `iterations`, a narrower `nodes`,
  or `kinds` with `link`.
* When `verify` is exact and no edit gives the target, the graph may come from the scheduler's order before the
  allocation. A store moved above a load whose memory cannot alias it, for example. See
  [memory order](memory-order.md).

## Native API

* Each method gives its structured `result`; `text: true` adds the report's lines. [api.md](../api.md) gives every
  parameter. Rust callers use the `colouring` module (`mwcc-trace`, re-exported by `mwcc-oracle-core`); the tests are
  `crates/mwcc-oracle-core/tests/colouring.rs` and `crates/mwcc-methods/tests/offline.rs`.
* `trace.remap`'s `result` (format 2) keeps every captured node, including instruction-invisible temporaries, the raw
  and unique adjacency, stored degrees, every operand vote and the unmatched boundary edges. Its mapping is inferred
  from instructions: an unmatched node is not proven eliminated (`indeterminate`).
* `first_round` / `second_round` pick a round of the class (zero-based; default the last), `first_snapshot` /
  `second_snapshot` the trace's `before` or `after` snapshot. For the captured `before_simplify` graphs, use
  [`provenance.compare`](graph-correspondence.md).
