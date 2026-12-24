# s2verify: a lockstep asm-vs-C verification harness for Sonic 2, built on MAME

Status: built and in use (see Status below). Branch: `s2verify` (local only; push URL disabled).
Repos: `~/s2c/mame` (emulator, this branch), `~/s2c/sonic2c` (the C game plus every tool reused by it,
§1b), `~/s2c/s2disasm` (reference, kept pristine). The C code is compiled to 68000 code and linked
into the hybrid ROM (confirmed).

## 0. Goal

Run two Genesis machines side by side in one MAME process:

* **REF**: the original game, assembled from `~/s2c/s2disasm` (bit-perfect `s2built.bin`).
* **HYB**: the work-in-progress hybrid ROM, where some functions are replaced by C.

Both machines get the same input. At function boundaries the harness compares
68k RAM, CPU registers (as each function's register contract says), VDP state and
sound-side state. On the first difference it stops. It reports the last event where
the two machines matched, the function whose execution caused the difference, and
a diff with symbol names. It runs headless and as fast as the host allows, and its
timing is deterministic.

Out of scope for this plan: writing C translations, choosing the C toolchain, and
the C-to-ROM link step. This plan defines the interface the hybrid build must meet
(§4) and provides an asm-only hybrid builder so the harness can be fully tested
before any C exists.


## Status (2026-12-21)

Built and working: phases 0-4 and part of 5. `tools/s2v_run.py --selftest` in sonic2c passes 12/12:
REF vs REF strict, two equivalent-but-retimed hybrids (focused and strict, with V_Int handler and DMA
queue slowed by thousands of cycles), and 9 mutants. Each mutant is caught at the right function with
the right kind. Runs are deterministic (identical reports, sync counts included). Speed on this M4 Pro,
headless, with both systems running: strict about 3x real time, focused about 3-4x real time.

Changes from the plan below, decided while building it:
* **Arming at reset (`arm_at` default `EntryPoint`).** Arming at the first V_Int let the two Z80s
  start at different times during boot.
* **Boot checksum.** The hybrid keeps the header's ROM end and checksum. A compensation word in the
  original image's zero padding (`$FFFFC`) keeps the boot checksum loop identical, down to the X flag.
* **Rendezvous time.** It is the max of both 68000s' and both Z80s' local times, not of the arrival
  times. A stalled CPU keeps eating cycles until the end of its timeslice.
* **Z80 bus and reset writes inside spans** are deferred in `s2v_mdsys` and applied in both systems
  at the rendezvous (IOSYNC). This is what keeps the Z80s cycle-identical when replaced code is
  slower or faster.
* **Idle points** are found automatically: a poll of a RAM variable whose short branch loops straight
  back to the poll. That finds WaitForVint and the Hint_flag wait in BuildSprites_2P. They are soft
  events: run one more iteration, then park until the interrupt.
* **Loop back-edges.** A branch back to the current function's own start, at the same SP, is a loop,
  not a call (NemDecRun).
* **Interrupt starvation in long leaf code** (decompressors) is a soft warning by default. It is
  symmetric between the two systems.
* **Config path.** The emulator reads the config from the `S2V_CONFIG` environment variable instead
  of a new emu option.
* **No generic deep compare.** Comparison is explicit (RAM, VRAM/CRAM/VSRAM/regs, VDP latches and
  interrupt state, cycle counts, Z80 PC, bus and bank) rather than a generic walk of save-state items.

Added after the first status update:
* **Checkpoints.** A MAME save state plus a serialized harness state, written every 300 frames.
  `--trace-on-fail` replays from the last checkpoint before the last good sync and traces every
  instruction and RAM/VDP write of both CPUs. The merged, source-annotated listing marks the writes
  that produced differing bytes.
* **Side-by-side layout** with a status line (IN SYNC / MISMATCH, frame, sync count).
* **Short functions (2-5 bytes)** are patched with a line-A opcode and a trampoline.
* **Z80 bus and reset writes are synchronised everywhere once armed**, not only inside replaced code.
  MAME's Z80 eats whole timeslices while its bus is requested, and the two systems see different
  timeslice boundaries. That desynced REF vs REF by one Z80 cycle after about 1700 frames in focused mode.
* **Stack.** Inside replaced code, the region from the outermost replaced function's entry SP upward is
  compared, so a corrupted caller frame is caught at once.
* **C path.** `s2v_hybrid.py` compiles C with m68k-elf-gcc (built from source into `~/s2c/.deps/m68k`),
  links it against `s2.syms.ld`, and generates register-file thunks (`struct s2_regs`). The runtime is
  `sonic2c/runtime/s2rt.S` (`s2_call`, `s2v_idle`, SR access). Headers: `include/s2/{ram,rom,sst,constants,rt}.h`.

* **Private C stack.** Thunks switch to a private stack, excluded from comparison; the run fails with
  `CSTACK` if the original game writes it after boot. First `$FFF100`-`$FFF5FF` (1280 bytes REV01 never
  uses); once C called C a dozen levels deep (the player object) that overflowed, so `s2v_mdsys` now maps
  64 KB of extra RAM at `$200000`-`$20FFFF` (the cartridge SRAM area, which Sonic 2 never enables) and
  that is the default C stack. The final C game will not need it: the register-file calling convention
  is a verification artifact.
* **Headless runs** set `SDL_VIDEODRIVER=dummy`/`SDL_AUDIODRIVER=dummy`. Without them SDL on macOS
  blanked the display even with `-video none`.

* **Call injection** (`inject` scenario lines, §6): direct calls of a function in both systems with
  random inputs, compared at the function's exit, then RAM and registers are restored. Finds bugs
  in branches gameplay does not reach (self-test `c_calcangle_zero_inject`).
* **Screenshots** (`at <frame> snap`) for finding out what a scenario is doing.
* **Routines that return past their caller** (`addq.l #4,sp`): the C version ends where the original
  frame ends and sets a flag (sr bit 14, which the 68000 does not have) that the thunk hands to
  `s2_call` (via a word at the bottom of the C stack); the C caller finishes the work.
* **No-progress watchdog**: HANG when there is no rendezvous at all for `hang_frames` (120 during an
  injected call), e.g. both systems stuck in `ErrorTrap`.

* **Zero-time C** (`zero_time_c`, default on): instructions fetched from the hybrid's new code
  (>= `$100000`) take no emulated time (`m68000_device::set_free_region`; their cycles are refunded at
  the next instruction boundary, with a cap so a runaway loop cannot freeze the scheduler).  The C is
  several times slower than the asm; without this the hybrid's slowness made the reference wait at
  every rendezvous, and with 170+ functions in C the game ran at about a third of its normal logic
  rate in the lockstep runs (scenarios no longer reached their targets).
* **Rendezvous timing (fixed lockstep lag).**  MAME cuts every CPU's timeslice at the local time of a
  CPU that stops early, and a CPU suspended with "eat cycles" jumps to the end of each timeslice it
  waits through.  So whenever the second system arrived even one cycle after the first, the first
  (and t) jumped a whole quantum; with ~130 rendezvous per frame the reference ran only ~60% of its
  solo logic frames.  The hybrid often arrived late because a free (C) instruction split by the end
  of a short timeslice lost its refund.  Now: (a) a stopped 68000 is suspended *without* eating
  cycles and keeps its local time; (b) on resume both 68000s are stalled (`add_stall_cycles`, the
  core's pending-cycles counter) to the same cycle, the first at or after max(now, both effective
  times), so they continue in lockstep; the TIME check compares total + pending cycles; (c) free
  instructions run with a 64K-cycle boost so a timeslice end cannot split them (if a suspend or timer
  aborts the slice inside one, the boost is taken back from the scheduler's count). Time queries
  during a boosted instruction see its unboosted start time; leaking the artificial budget into
  MMIO made the clock go backwards at PSG startup and prevented split-screen H-blank polling from
  observing the blanking interval. The 68k's PSG writes also rendezvous, like the Z80 bus and VDP
  register writes. Result: htz1_end
  in the hybrid reaches the results screen like REF vs REF (RunObjects 3818; REF vs REF 3710 focused,
  3819 strict), REF waits 2.4 s instead of 23 s.  `sync_credit` was removed.  `S2V_WAITSTATS=1` and
  `S2V_RDVLOG=<file>` print rendezvous timing diagnostics.

Still not done:
* The `--interactive` and `--debug` paths have not been exercised with a window.
* Deferral of 68000 YM2612 writes.

---

## 1. Key decisions (and why)

| # | Decision | Why |
|---|----------|-----|
| D1 | **One MAME process, one new driver (`s2verify`) containing two complete Genesis systems** (`:ref` and `:hyb`), each a self-contained device with its own 68000, Z80, VDP, YM2612/PSG, I/O and RAM. | Two systems in one process share one emulated timeline (D3) and can be compared by direct memory access with no IPC. MAME already supports several CPUs and screens in one driver, and its debugger can inspect both. |
| D2 | **The hybrid ROM keeps the original layout.** HYB is the original ROM with (a) the first 6 bytes of each replaced function overwritten with `jmp <C impl>` and (b) C code and data appended after the original image (≥ `$100000`, up to the 4 MB that needs no mapper). Every original label, table and data block keeps its address. | Sonic 2 keeps ROM addresses in RAM (object `mappings` pointers, animation scripts, PLC/DMA source addresses, return addresses on the stack). With an identical layout these values are bit-identical in REF and HYB, so RAM can be compared directly with no address translation. The original asm body stays in place behind the `jmp`. That gives a clean way to detect code that bypasses a replacement (§5.6). |
| D3 | **Time model: shared timeline plus rendezvous.** Both systems start at the same moment, and their VDP, Z80 and YM run on the same global MAME clock. At each sync event the CPU that arrives first is suspended until the other arrives. Both then resume at `T = max(arrival times)`. | When both machines are at sync event N, both VDPs are at the same scanline and the same pending-interrupt state, however many cycles the C code used. The faster machine just sees extra wait states. No cycle counting or reconciliation is needed. |
| D4 | **Interrupts are gated in the 68000 core.** A pending IRQ is accepted only at a sync event (or a declared idle point, §5.4), and only in both machines at the same event. | This is what you asked for. It removes divergence caused by different instruction counts. With D3, both machines see the same pending level at the same event. |
| D5 | **Sync events come from PCs, not opcodes.** An *entry* event fires when the PC reaches a known function start, however it got there (`jsr`/`bsr`, `jmp` table, `bra` tail call, exception vector). An *exit* event fires when a shadow-stack frame unwinds (SP rises above the frame's entry SP), which covers `rts`, `rte`, `addq.l #4,sp`, stack resets and tail calls. | Sonic 2 asm uses every one of these tricks. A PC- and SP-based model works the same on REF (asm) and HYB (asm calling C calling asm). |
| D6 | **Two lockstep modes.** `strict`: every function boundary is a sync event, matching your original description. `focused` (default for daily use): sync events only inside *replaced spans* (from entry to exit of a replaced function, including every function called inside it), plus one frame-boundary sync at each `V_Int` entry. Outside spans both machines run free, with natural interrupt timing. | After a rendezvous both machines run the same code from the same state at the same time, so they stay cycle-identical by construction. Rendezvous and comparison only matter where the code differs. Focused mode is far faster and keeps the original interrupt timing outside the code under test. Strict mode validates that assumption and finds problems earliest. |
| D7 | **State comparison** uses (a) dirty tracking on 68k RAM via write taps, compared at every event; (b) a full VDP compare whenever a VDP port was written since the last event; (c) a generic deep compare at frame syncs and on demand, which walks every MAME save-state item of each device in `:ref` against its `:hyb` twin (`save_manager::indexed_item`). | Per-event cost stays low. Deep compare covers internal VDP, Z80, YM and I/O state without writing code for each device. |
| D8 | **Symbol and metadata side files** are generated from the s2disasm build (asl map file plus listing). They are JSON, read by the driver with rapidjson (already in `3rdparty/`). The hybrid build adds its own side file listing replaced functions and C symbols. | Gives symbol names in reports and in the debugger, defines what a "function" is, and defines what to ignore. |
| D9 | **Scenarios are deterministic.** Input changes and optional RAM pokes are keyed to the *frame index*, defined as the number of `V_Int` entry events. They are applied to both machines inside the `V_Int` rendezvous. MAME live input is never sampled during a scenario run. | Same inputs at the same logical instant in both machines, independent of wall-clock time and throttling. |
| D10 | **All new MAME code lives in new files** (`src/mame/s2verify/*`). Tools, metadata and tests that the C game also needs live in `sonic2c` (§1b). The only edits to existing MAME code are small, opt-in hooks in the 68000 core (and possibly one accessor in the VDP). | Upstream MAME can be rebased onto easily. `megadriv.cpp` is copied into the new system device, not refactored, so upstream Genesis code stays untouched. |

---

## 1b. Repository layout

The rule: anything the C game's build, its translators, or its regression tests will keep using goes
in `sonic2c`. Only the emulator lives in `mame`. `sonic2c` treats the `s2v` binary as an external tool,
found through a gitignored `config/local.json` (`{"s2v": "~/s2c/mame/s2v", "s2disasm": "~/s2c/s2disasm"}`).

```
sonic2c/
  README.md
  config/
    s2disasm.lock.json        # pinned s2disasm commit + bit-perfect ROM SHA1; symgen refuses a mismatch
    local.json.example        # paths to s2v binary and s2disasm checkout (local.json is gitignored)
  tools/                      # Python 3, no third-party deps
    s2v_symgen.py             # s2disasm -> build/s2.syms.json, build/s2.syms.ld, build/s2.syms.asm,
                              #   and generated C headers (below)
    s2v_hybrid.py             # THE hybrid/final ROM builder: detour patcher, appended region, header fixup,
                              #   hyb.s2v.json. Takes asm replacements now, 68k ELF objects later.
    s2v_run.py                # batch runner: scenarios x ROMs, in parallel, JSON summaries, exit codes
    s2v_report.py             # pretty-print / diff reports
  meta/                       # facts about the original asm, shared by harness and translators
    functions.overrides.json  # function-table corrections found by discovery runs
    contracts.json            # per-function register in/out/preserve/CCR contracts
    idle_points.json          # extra idle points beyond the generated ones
  include/s2/                 # generated by s2v_symgen.py, committed so diffs show symbol changes
    ram.h                     # every RAM variable as an extern at its fixed address (via s2.syms.ld)
    sst.h                     # object status table struct with offsets static_assert'ed
    constants.h               # game constants (zone IDs, game modes, VRAM layout ...)
  runtime/
    s2v_idle.s                # the idle marker stub (rts) and the asm<->C register thunk macros
  src/                        # C translations (later plan)
  scenarios/                  # *.s2v regression scenarios; recorded sessions land here
  verify/selftest/            # harness self-test hybrids: equivalent-but-retimed asm copies and mutants,
                              #   with expected outcomes (expected.json)
  .claude/skills/s2verify/    # the skill (§7.2)
    SKILL.md
    references/               # config, scenario format, report fields, debugger commands, troubleshooting
  build/                      # gitignored outputs (ROMs, side files, reports)
```

`mame` (`s2verify` branch) holds the driver, the harness and the 68000 hooks, plus this plan and a
MAME-side `s2verify/README.md` with build instructions. The self-test hybrids live in `sonic2c` because
they exercise the same builder and runner the C game uses, so they double as tests of that tool chain.

---

## 2. Architecture

```
                         s2v (MAME subtarget binary)
 ┌──────────────────────────────────────────────────────────────────────────┐
 │ driver s2verify_state                                                    │
 │                                                                          │
 │  ┌──────────── :ref (s2v_mdsys_device) ───────┐   ┌──── :hyb (same) ────┐ │
 │  │ m68000 ─ 68k map ─ ROM(ref) RAM I/O VDP Z80│   │ m68000 … ROM(hyb) …│ │
 │  │   │  ▲ IRQ gate      write taps (RAM, VDP) │   │   │  ▲             │ │
 │  └───┼──┼─────────────────────────────────────┘   └───┼──┼────────────┘ │
 │      │  │ pc-hook (bitmap)                           │  │               │
 │      ▼  │                                            ▼  │               │
 │  ┌────────────────────────── s2v_harness_device ───────────────────────┐ │
 │  │ SymbolDB (s2.syms.json + hyb.s2v.json)                              │ │
 │  │ EventEngine x2 (shadow stack, span tracking, event ring buffer)     │ │
 │  │ Rendezvous (suspend/resume, timer at max(arrival))                  │ │
 │  │ IrqArbiter (gate open/close, idle points)                           │ │
 │  │ Comparator (dirty RAM, VDP, deep save-item compare, contracts)      │ │
 │  │ ScenarioPlayer / Recorder (frame-keyed pad + pokes)                 │ │
 │  │ Checkpointer (in-memory save-state ring) / Reporter (text+JSON)     │ │
 │  │ Debugger commands (s2v …) / UI status overlay                       │ │
 │  └─────────────────────────────────────────────────────────────────────┘ │
 └──────────────────────────────────────────────────────────────────────────┘

 sonic2c/tools (Python 3):
   s2v_symgen.py     s2disasm build -> s2.syms.json (+ s2.syms.ld / s2.syms.asm equates, include/s2/*.h)
   s2v_hybrid.py     ref ROM + replacements (asm now, C .o later) -> hyb ROM + hyb.s2v.json
   s2v_run.py        batch runner: N scenarios in parallel, collects JSON reports
   s2v_report.py     pretty-print / compare reports
```

---

## 3. Side files

### 3.1 `s2.syms.json` (made by `s2v_symgen.py` from the reference build)

How it is generated:
* Assemble s2disasm with the same asl flags `build.lua` uses, plus `-g MAP` (symbol map with
  line-to-address data; verify this works with the bundled `build_tools/Mac-arm/asl`). Fall back
  to parsing the `-L` listing, which has an address for every source line and keeps comments.
* Check that the output is bit-perfect (`chkbitperfect.lua`), so the side file describes the real ROM.

Contents:
```jsonc
{
  "rom_sha1": "…",                      // the harness refuses to run against a mismatched ROM
  "functions": [                        // sync-event table
    {"name":"RandomNumber","start":"0x3390","end":"0x33B6","kind":"sub",
     "labels":[{"name":"loc_33A8","addr":"0x33A8"}]},         // interior labels (bypass detection)
    {"name":"Obj01_Init","start":"…","end":"…","kind":"routine"},  // offsetTable / ObjPtr targets
    {"name":"V_Int","start":"0x408","kind":"interrupt"} ],
  "idle_points": [ {"name":"WaitForVint.loop","addr":"0x3388"} ],
  "ram": [ {"name":"Vint_runcount","addr":"0xFFFFFE0C","size":4},
           {"name":"MainCharacter","addr":"0xFFFFB000","size":64,"type":"sst"} … ],
  "structs": { "sst": [ {"name":"id","off":0,"size":1}, {"name":"x_pos","off":8,"size":4}, … ] },
  "object_ram": {"base":"0xFFFFB000","slot_size":64,"slots":…},
  "vram_regions": [ {"name":"Plane A name table","start":"0xC000","size":"0x2000"}, … ],
  "compare_ignore": [ {"name":"System stack","start":"…","end":"0xFFFFFE00","rule":"stack"} ]
}
```

How function starts are found (union of these, then manual overrides):
1. Labels with an `S U B R O U T I N E` banner (≈317) and `; End of function X` markers (≈254). These also give end addresses.
2. Targets of `jsr`, `bsr`, `jsrto`, `jmpto` and `bra`/`jmp` to labels outside the current function.
3. Entries of `offsetTable` / `offsetTableEntry` and `ObjPtr_*` (`Obj_Index`) tables. These are object and routine dispatch targets, tagged `kind:"routine"`.
4. Exception vectors (`V_Int`, `H_Int`, error traps).
5. `sonic2c/meta/functions.overrides.json` for manual fixes: add, remove, rename, or set an end address.

A **discovery run** checks the table: the REF machine runs alone in strict mode with call detection
(the previous opcode was `JSR` `$4E80–$4EBF` or `BSR` `$61xx`). It reports every dynamic call target that
is not in the table, every table entry never reached, and every function entered through an interior label.

### 3.2 Register contracts: `sonic2c/meta/contracts.json`

```jsonc
{ "default": {"in":"all","out":"all","ccr":"out"},            // strict unless relaxed
  "RandomNumber": {"in":[], "out":["d0","d1"], "preserve":["d2-d7","a0-a6"], "ccr":"none"},
  "ObjectMove":   {"in":["a0"], "out":[], "preserve":"all-but:d0,d1", "ccr":"none"} }
```
* At an **entry** event, the registers in `in` are compared. At an **exit** event, `out`, `preserve` and (if set) CCR are compared.
* The default is strict on purpose: a C replacement must reproduce every register the asm leaves behind, unless a contract records that the value is dead. Dead clobbers matter for bug-for-bug fidelity when a caller relies on them.
* A later helper (not required for v1) can propose contracts from a liveness pass over the asm.

### 3.3 Hybrid side file: `hyb.s2v.json` (made by the hybrid build)

```jsonc
{ "base_rom_sha1": "…", "hyb_rom_sha1": "…",
  "replaced": [ {"name":"RandomNumber","asm_start":"0x3390","impl":"RandomNumber_c","impl_addr":"0x100040"} ],
  "new_code_region": ["0x100000","0x13FFFF"],
  "idle_points": [ {"name":"s2v_idle","addr":"0x100000"} ],   // marker the C runtime calls in poll loops
  "symbols": [ {"name":"RandomNumber_c","addr":"0x100040","size":…}, … ] }
```

### 3.4 Run config: `-s2v_config <file.json>` (the only new MAME command-line option)

```jsonc
{ "ref_rom":"…/s2built.bin", "hyb_rom":"…/s2hyb.bin",
  "syms":"…/s2.syms.json", "hyb":"…/hyb.s2v.json", "contracts":"…/contracts.json",
  "mode":"focused", "scenario":"…/ehz1_run.s2v", "report":"out/report.json",
  "arm_at":"V_Int",                      // compare starting at this event (skips the boot checksum)
  "deep_compare_every_frames":1, "checkpoint_every_frames":600, "checkpoint_ring":16,
  "on_mismatch":"break|exit|log", "stop_after_mismatches":1 }
```
The driver loads both ROMs into plain ROM regions (`$000000–$3FFFFF`, no mapper) and checks their SHA1 values against the side files.

---

## 4. Rules the hybrid ROM must follow

1. The original image stays byte-identical except for (a) the `jmp abs.l` at each replaced function's entry and (b) the header ROM-end address and checksum.
2. Replaced functions must be at least 6 bytes long. A shorter one gets a `bra.w` to a trampoline in its own padding, or is not replaced (the builder flags this).
3. Replacement code and data live in `new_code_region`.
4. Any busy-wait loop in replacement code that waits for an interrupt or for hardware calls the `s2v_idle` stub (a single `rts`, so it costs nothing on real hardware).
5. Replacement code calls original functions at their original entry addresses, never at interior labels.
6. The build emits `hyb.s2v.json`.

`s2v_hybrid.py` implements this now for **asm replacements**. It assembles a standalone file with
asl at `org $100000`, against equates generated from `s2.syms.json`, then patches the ROM, fixes the
header and writes the side file. The C path later reuses the same patcher with an ELF from a
68k cross compiler, using the generated `s2.syms.ld` as the linker script for globals. Because this
tool is also the final game's ROM builder, it lives in `sonic2c/tools/`, and its asm-only path is
tested by the self-test suite from the start.

---

## 5. Sync semantics (precise spec)

### 5.1 Events
Each machine produces a stream of events: `ENTRY(f)`, `EXIT(f)`, `IDLE`, `IOSYNC(addr, kind)`, `FRAME` (= `ENTRY(V_Int)`).
* **ENTRY(f)**: the instruction about to execute is at `f.start` (for HYB that is the `jmp` instruction, so both machines see the same PC).
* **EXIT(f)**: at an instruction boundary, the shadow-stack top frame has `entry_sp < SP`, so it unwound. Several frames can exit at once (tail calls, `addq.l #4,sp`). They are emitted innermost first. Unwinding is also checked lazily before every ENTRY.
* Shadow-stack frames record `{func, entry_sp, entry_event_idx, caller_pc, is_replaced, in_c}`.

### 5.2 Matching
At a rendezvous both machines must present the *same event kind and function*. Otherwise the
harness reports a `SEQUENCE` mismatch, with both event streams around the point. In focused mode,
events are produced only while either machine is inside a replaced span (plus FRAME).

### 5.3 What is compared at an event
* **CPU**: PC (same function address); registers per contract; SR interrupt mask and S bit always;
  CCR per contract; SP only when HYB's shadow stack has no C frame (inside C, SP and the return
  addresses into C legitimately differ).
* **68k RAM** `$FF0000–$FFFFFF`: union of dirty 64-byte blocks from both machines since the last
  compare, then a full compare at FRAME. Ignore rules: the dead stack below the lower of the two SPs,
  plus `compare_ignore`. The live stack above SP is compared only for asm frames (phase 2 refinement).
  Note: `ObjectsManager_Init` clears part of the stack area (see the comment at `System_Stack` in
  `s2.constants.asm`), so the stack ignore must be computed from SP, not set statically.
* **VDP** (when either machine wrote `$C00000–$C0001F` since the last compare): VRAM, CRAM, VSRAM,
  registers, the command/address latch (code, address, write-pending), and IRQ pending bits. HV counters are compared as a time-alignment check.
* **Sound side**: Z80 bus-request and reset state, plus the 68k-to-Z80 mailbox bytes (the sound
  queue in Z80 RAM) as hard checks. Full Z80 RAM, Z80 registers and YM state are deep-compare items,
  hard at FRAME (soft per event, configurable).
* **Deep compare** (at FRAME, on demand, and on any mismatch to widen the report): every save item
  under `:ref:*` against the same item under `:hyb:*`, minus a small ignore list (timer bookkeeping, render scratch).

### 5.4 Interrupts
* The 68000 core gets a gate: while it is closed, `update_interrupt()` acts as if `m_int_level`
  were 0. The real pending state is kept, so opening the gate re-evaluates it. VDP acknowledge still uses the normal IACK path.
* The gate opens for exactly one instruction boundary. That is the sync event, which happens in
  both machines at the same global time thanks to D3. An interrupt taken there produces `ENTRY(V_Int)` or `ENTRY(H_Int)` in both.
* **Idle points**: a busy-wait loop that waits for an interrupt (`WaitForVint`'s
  `tst.b (Vint_routine).w / bne.s -`, the C `s2v_idle` stub) has no function boundaries, so a gated
  interrupt would never arrive and both machines would hang. An idle point is a *soft* event: its
  count is not matched. A machine at an idle point waits until the other machine is also at an idle
  point (or the other produces a hard event, which is a `SEQUENCE` mismatch). Then any pending interrupt is delivered to both.
* **Starvation detector**: if a machine executes more than about 2 frames of cycles with an
  unmasked IRQ pending and no event, the harness stops with an `IRQ_STARVATION` report: PC with
  symbol name, the loop's address range, and a hint to add an idle point.
* Focused mode: gating applies only while inside a replaced span. Outside spans, interrupts are natural.

### 5.5 I/O sync (inside spans)
Writes to the Z80 bus request/reset registers (`$A11100`, `$A11200`) and YM ports, made inside a
span, become `IOSYNC` hard events: matched in order and rendezvoused in time. This makes the Z80's
run windows identical in both machines, so the Z80 state stays bit-identical. The address list is
configurable. Reads of timing-sensitive registers inside spans (VDP status, HV counter, Z80 RAM) are
logged per span. They are not synced, but a mismatch report shows them side by side so timing
effects can be told apart from logic bugs.

### 5.6 Other HYB-only checks
* **Bypass**: HYB executes inside the original body of a replaced function at any address other
  than its entry (for example a branch to an interior label). Reported as `BYPASS`, with the source PC.
* **Stray**: HYB's PC leaves ROM and RAM in a way REF never does, a C bus error, or an illegal instruction. Reported as `CRASH`, with the last events.

### 5.7 Rendezvous mechanics (MAME)
* The PC hook runs inside the CPU's `execute_run`. When an event is due, the harness records the
  event and the CPU's `local_time()`, suspends that CPU (`suspend(SUSPEND_REASON_HALT, true)`) and calls `abort_timeslice()`.
* When both have arrived, a timer fires at `T = max(t_ref, t_hyb)`. At that point all devices of
  both systems are at time T. Its callback compares state, decides the interrupt, applies scenario
  actions (at FRAME), updates the ring buffer, then resumes both CPUs (or breaks or exits on a mismatch).
* The Z80s are never suspended by the harness. They follow the global clock and bus requests.

---

## 6. Scenarios and input

* The **controller** in each system is replaced by a harness-driven 3-button pad (6-button optional)
  that returns a shared value latched at FRAME. The TH-select protocol is emulated per system, so `ReadJoypads` works unchanged.
* **Scenario file** (`*.s2v`, line-based, symbols resolved through `s2.syms.json`):
  ```
  arm event=V_Int
  at 0      pad1 -
  at 180    pad1 START
  at 181    pad1 -
  at 400    poke.b Current_Zone 0x00    # applied to both machines at that FRAME rendezvous
  at 400    poke.b Game_Mode GameModeID_Level
  at 420..900 pad1 RIGHT
  at 650    pad1 RIGHT+C
  expect_reached RandomNumber            # fails the run if a listed replaced function was never entered
  end 5000                               # pass if no mismatch by frame 5000
  ```
* **Record mode**: play interactively (REF on screen, HYB in lockstep). The harness latches live
  input at each FRAME and writes a `.s2v` file, so a hand-played session becomes a regression test.
* **Speed**: `-nothrottle -video none -sound none` (plus the harness exiting on pass or fail). The
  emulated timeline does not depend on the host, so a scenario gives an identical result on every run.
* **Call injection** (`inject <frame> <Function> count=N per_frame=K seed=S <reg>=<val|rand[:mask]|obj>
  fill=<base>[+off]:<len>[:mask]`): at a FRAME rendezvous (both systems stopped at the `V_Int` entry,
  identical) the harness snapshots 68k RAM and registers, sets the inputs from a deterministic per-line
  RNG, pushes the sentinel return address $3FFFF0 (flagged in the boundary bitmap, $FFFF in both ROM
  images) and redirects both PCs to the function (`m68000_device::clear_boundary_skip()` after setting
  `STATE_GENPCBASE`, so the boundary hook runs for the first instruction). The function's events are
  compared as usual; when both systems reach the sentinel the exit state is compared (a synthetic EXIT
  event for a non-replaced function, which has no events in focused mode), RAM and registers are
  restored, and the next call is made or the game resumes at the saved `V_Int` PC. Injection progress
  (calls made, RNG state) is part of the checkpointed harness state, and a checkpoint taken at that
  rendezvous re-starts the injection when replayed. A watchdog reports HANG when no rendezvous happens
  for 120 frames during an injection (`hang_frames` otherwise).
* **Coverage report** for each run: entry and exit counts per replaced function, and which
  instructions of the REF asm body ran (basic-block coverage from the REF PC hook). This shows whether
  a scenario actually exercised the code that was translated.

---

## 7. Reports, debugging and UI

* **Mismatch report** (text plus `report.json`):
  * Kind (`STATE`, `REGS`, `SEQUENCE`, `IRQ_STARVATION`, `BYPASS`, `CRASH`, `TIMING`), frame number, event index, global emulated time.
  * **Last good event**: the previous rendezvous (event index, frame, kind, function) and the last full-deep-compare match.
  * **Culprit**: the innermost function on each shadow stack during the failing span (on HYB this is
    the C function, with its C symbol name), plus both full shadow stacks.
  * **Diff**: RAM differences grouped by symbol (`MainCharacter.x_vel (slot 0 +$10): ref=$0400
    hyb=$0380`), object slots decoded with SST field names, VDP registers by name, VRAM differences
    grouped by `vram_regions`, CRAM entries, registers.
  * The last K (default 256) events from each machine, and the logged timing-sensitive reads for the span.
* **Debugger** (`-debug`): on a mismatch the harness calls `debugger_break`, with both systems
  stopped at the rendezvous. New console commands, registered as in `chihiro.cpp` / `model2_m.cpp`:
  `s2v diff`, `s2v stack`, `s2v events [n]`, `s2v sym <addr>`, `s2v cmp` (force a deep compare),
  `s2v mode strict|focused`, `s2v rewind` (§7.1). The MAME debugger already lets you switch between
  `:ref:maincpu` and `:hyb:maincpu` and open memory or disassembly views of each. Symbols are
  exported to the debugger's symbol table so expressions like `bp RandomNumber` work.
* **UI**: a layout with both screens side by side and a one-line overlay: mode, frame, event index, status, last mismatch.

### 7.1 Checkpoints and rewind
Every `checkpoint_every_frames` (at a FRAME rendezvous, where both systems are quiescent) the harness
saves a full in-memory save state of the whole machine (both systems plus the harness's own state:
shadow stacks, event counters, scenario position). It keeps a ring of them. On a mismatch, `s2v rewind`
(or `"on_mismatch":"rewind_trace"` in batch mode) reloads the latest checkpoint before the failure,
re-runs deterministically to it with instruction tracing on for both CPUs, and writes `ref.trace`,
`hyb.trace` and a merged side-by-side trace of the failing span with symbol names.

### 7.2 The `s2verify` skill
`sonic2c/.claude/skills/s2verify/SKILL.md` teaches an agent (or a person) how to use the emulator day to day:
* When to use it: after translating or changing any function, or when a scenario regresses.
* Setup: build `s2v` (one command), fill in `config/local.json`, run `s2v_symgen.py`.
* The core loop: build the hybrid (`s2v_hybrid.py`), write or pick a scenario that reaches the
  function (`expect_reached`), run `s2v_run.py` in focused mode, then strict mode before calling a
  function done, and read the coverage report to confirm the asm body's branches were exercised.
* Reading a mismatch report: each kind (`STATE`, `REGS`, `SEQUENCE`, `IRQ_STARVATION`, `BYPASS`,
  `CRASH`, `TIMING`) and its usual cause and fix (for example: `REGS` on a dead register means fix the
  C code or record a contract relaxation with a justification; `SEQUENCE` usually means an inlined or
  reordered call).
* Interactive debugging: `-debug`, the `s2v …` console commands, `rewind_trace` and its merged trace.
* Recording a scenario by hand, and the scenario file format.
* Rules: never relax a contract or add an ignore region without a written reason in the JSON;
  never copy state from REF into HYB to "get past" a mismatch.

Long material (config keys, scenario grammar, report JSON fields, debugger command reference,
troubleshooting) goes in `references/` so `SKILL.md` stays short. The skill is written alongside the
features: a skeleton in phase 2, then each phase's acceptance includes updating it, and phase 5
finishes it. Its examples must be commands that actually run (checked by a small test that executes
every fenced `s2v_run.py` example against the self-test hybrids).

---

## 8. MAME implementation outline (files)

New:
* `src/mame/s2verify/s2v_mdsys.{h,cpp}`: `s2v_mdsys_device`, one Genesis system as a device. It is
  copied and adapted from `md_core_state`/`md_base_state` (`src/mame/sega/megadriv.{h,cpp}`, about
  1000 lines): the 68k and Z80 maps, Z80 bus and reset, bank register, I/O ports, the
  `sega315_5313` VDP with its scanline timer, YM2612 and PSG, RAM, and the TAS callback. NTSC USA only.
* `src/mame/s2verify/s2verify.cpp`: the driver. Two `s2v_mdsys_device`s (`ref`, `hyb`), two screens,
  a layout, the harness device, and ROMs loaded from the config. Registered in `src/mame/mame.lst`.
* `src/mame/s2verify/s2v_harness.{h,cpp}`: rendezvous, interrupt arbiter, scenario player and recorder, checkpoints, reporter, debugger commands.
* `src/mame/s2verify/s2v_events.{h,cpp}`: shadow stack, span tracking, event ring buffer.
* `src/mame/s2verify/s2v_compare.{h,cpp}`: dirty bitmap, VDP compare, deep save-item compare, contract evaluation, diff formatting.
* `src/mame/s2verify/s2v_symbols.{h,cpp}`: loads the side files (rapidjson), address-to-symbol lookup, struct decoding.
* `src/mame/s2verify/s2v_pad.{h,cpp}`: the harness-driven controller.
* `src/mame/layout/s2verify.lay`.

Edits to existing files (small and guarded):
* `src/devices/cpu/m68000/m68000.{h,cpp}`: (1) an optional instruction-boundary hook, checked by
  a branch on a bitmap pointer in the existing `m_inst_state >= S_first_instruction` block of
  `execute_run()` (one bit per word of ROM, 256 KB, plus a RAM-range test for code in RAM and a
  "hook everything" flag for discovery and tracing); (2) an interrupt gate in `update_interrupt()`,
  plus `set_irq_gate(bool)`; (3) a getter for the previous opcode (`m_ird`) for call detection. The
  cost when unused is one predictable branch per instruction. Other drivers are unaffected.
* `src/devices/video/315_5313.h`: read-only accessors for the VRAM, CRAM, VSRAM, registers and the
  command latch, unless the save-item path is fast enough (decided in phase 1).
* `src/emu/emuopts.{h,cpp}`: the `-s2v_config` option (or, to avoid touching emu: read the
  `S2V_CONFIG` environment variable; decided in phase 0).

Build: a SOURCES-limited subtarget, e.g.
`make SUBTARGET=s2v SOURCES=src/mame/s2verify/s2verify.cpp REGENIE=1 -j14`, which produces the `s2v`
binary with only the needed devices, building in minutes instead of a full MAME build. macOS
prerequisites: `brew install sdl2` (not installed now), plus `lua` (5.4) to run s2disasm's `build.lua`.

---

## 9. Milestones

Each phase ends with its acceptance tests passing. Harness tests live in `sonic2c/verify/` and
`sonic2c/scenarios/` and run with `sonic2c/tools/s2v_run.py`. Each phase commits MAME-side work to
`mame@s2verify` and reusable work to `sonic2c`.

**Phase 0: Tooling baseline (≈1–2 days)**
* Install prerequisites. Build the stock `genesis` driver as a SOURCES subtarget and confirm Sonic 2
  (`s2built.bin`) boots headless with `-nothrottle -video none`. Record the speed (emulated seconds per wall second).
* Build s2disasm and confirm it is bit-perfect. Create the `sonic2c` skeleton (§1b), `config/s2disasm.lock.json`,
  and `s2v_symgen.py`, producing `s2.syms.json`, `s2.syms.ld` and `include/s2/*.h`.
* Accept: a ROM SHA1 match, about 300+ functions with start and end addresses, every RAM label with
  a size, SST struct fields, and generated headers that compile with a host C compiler (offset `static_assert`s pass).

**Phase 1: Dual system, free running (≈3–5 days)**
* `s2v_mdsys_device` plus the `s2verify` driver. Two systems run the same ROM side by side with both screens.
* Deep save-item compare at each `V_Int` (found through the PC hook, no gating yet).
* Accept: REF and REF run 20,000 frames of attract and demo mode with zero deep-compare differences (determinism and isolation of the two systems).

**Phase 2: Event engine and strict lockstep (≈1–2 weeks)**
* 68000 hooks (PC bitmap, IRQ gate). Shadow stack, rendezvous, interrupt arbiter, idle points, starvation detector.
* Per-event comparator (dirty RAM, VDP, contracts with the default strict rules) and the first text and JSON report.
* The discovery run fixes the function table (overrides file).
* Accept: (a) REF vs REF in strict mode: zero mismatches over attract mode, and a scripted EHZ 1
  run that is bit-identical across 3 runs; (b) the event stream of REF in strict mode matches a
  separately generated MAME trace of the same run (cross-check of the shadow stack); (c) skeleton
  `s2verify` skill committed in `sonic2c` covering build, config and a REF-vs-REF run.

**Phase 3: Asm-only hybrid builder and harness self-tests (≈1 week)**
* `s2v_hybrid.py`: detour patcher, appended region, header fix-up, `hyb.s2v.json`.
* Self-test hybrids:
  * **Equivalent but slower or faster**: replace `RandomNumber`, `CalcSine`, `ObjectMove`,
    `DisplaySprite`, `AnimateSprite`, `ProcessDMAQueue` and one `Vint_*` sub-handler with copies that
    run 2–50× slower (padding loops) or use different instruction sequences. Expect **no mismatch**
    in strict and focused modes, including runs slow enough to cause lag frames. This proves D3 and D4.
  * **Mutants**: one-byte bugs in those copies (wrong immediate, inverted branch, skipped store,
    wrong VDP register value, dead-register clobber against a strict contract, wrong CCR, extra or
    missing call to a subroutine, a `stopZ80` added). Expect each one to be caught **at the right
    function and event**, with the right diff kind (`STATE`, `REGS`, `SEQUENCE`, `IOSYNC`).
  * A replaced `WaitForVint` without `s2v_idle` should give `IRQ_STARVATION`, not a hang; with `s2v_idle` it should give no mismatch.
  * A branch into an interior label of a replaced function should give `BYPASS`.
* Accept: every self-test gives the expected result, automated.

**Phase 4: Scenarios, focused mode and speed (≈1 week)**
* Scenario player and recorder, pokes, `expect_reached`, coverage report.
* Focused mode, I/O sync, deep compare at FRAME.
* Accept: phase 3's suite passes in focused mode as well. Targets: headless focused mode ≥ 10×
  real time and strict mode ≥ 1× real time on this M4 Pro (to be tuned after phase 0 measurements).
  `s2v_run.py` runs N scenarios in parallel processes, with exit codes 0 = pass, 1 = mismatch,
  2 = harness or config error, 3 = starvation or timeout.

**Phase 5: Debugging features (≈1 week)**
* Debugger commands, symbol export, side-by-side layout and overlay, checkpoint ring, `rewind_trace` with merged traces, the polished diff report (object-slot decoding, VRAM regions).
* Finish the `s2verify` skill (§7.2) and its `references/`.
* Accept: for a phase 3 mutant, the report together with the merged trace points to the faulty
  instruction in under a minute of human reading. A fresh agent session given only the skill can
  take a new mutant from "run the suite" to "named the faulty function and instruction" unaided, and
  every example command in the skill runs.

**Phase 6: C hand-off (separate plan)**
* The same patcher links a 68k ELF (C toolchain chosen in that plan) using `s2.syms.ld`. The first
  real C functions (leaf helpers such as `RandomNumber`, `CalcSine`) run through the harness.

---

## 10. Risks and open questions

| Risk | Mitigation |
|------|------------|
| A function table built by heuristics on the disassembly gets interior labels or shared tails wrong. | Discovery runs, the overrides file, and the `BYPASS` and `SEQUENCE` diagnostics. Object routine tables are explicit `kind:"routine"` entries. |
| C code reorders or merges calls (inlining) and so changes the event sequence. | Bug-for-bug policy: the C code calls the same subroutines in the same order. Per-function `inline_ok` exceptions in `contracts.json` hide named callee events for a given caller. |
| Rendezvous overhead in strict mode (perhaps 10⁵ events per emulated second). | Focused mode is the default. Rendezvous is skipped when both CPUs arrive at the same local time (common outside spans). The 64-byte dirty granularity is tunable. |
| Timing-sensitive reads inside C spans (VDP status or HV polling) differ even though the logic is equivalent. | Logged per span and shown in reports. If needed, extend I/O sync to those reads, or route polling through `s2v_idle`. |
| The Z80 drifts when bus-request windows differ. | I/O sync on `$A11100` and `$A11200` inside spans. Z80 internals are soft per event and hard at FRAME. |
| The boot checksum loop differs (the hybrid ROM is longer and its header differs). | Comparison starts at `arm_at` (the first `V_Int`). HYB keeps a valid checksum, so it never takes the checksum-error path. |
| Gating interrupts to sync events changes raster timing (H_Int water palette lines) compared with real hardware. | Same in both machines, so it does not affect verification. Only visible in strict mode inside spans. |
| Save states in MAME restore all needed state (both systems plus the harness). | Phase 5 test: checkpoint, run, rewind, re-run must reproduce event indices and hashes exactly. |
| Upstream MAME churn in the m68000 core. | Hooks are small and isolated in one commit. Rebase only when needed. |

Confirmed: replaced C code is compiled to **68000 code inside the hybrid ROM**, so HYB is a real
Genesis ROM, and the end product is a Genesis game written in C, built by the same `s2v_hybrid.py`
once every function is replaced.
