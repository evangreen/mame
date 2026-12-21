# s2verify (MAME side)

`s2verify` is a MAME driver that runs two Mega Drive systems in lockstep:

* `:ref`: the original Sonic 2 ROM (bit-perfect s2disasm build)
* `:hyb`: a hybrid ROM in which some functions jump to replacement code (asm now, C later)

It rendezvouses the two 68000s at function boundaries on one emulated timeline. It compares RAM,
VDP state and registers there, and accepts interrupts only at those points. It stops at the first
difference and writes a report. The design is in [PLAN.md](PLAN.md). Day-to-day use (building
hybrids, scenarios, the runner, reading reports) is documented in the `s2verify` skill in the
`sonic2c` repo (`sonic2c/.claude/skills/s2verify/SKILL.md`).

## Build

```sh
s2verify/build.sh          # produces ./s2v (SOURCES-limited subtarget, a few minutes from clean)
```

Requires SDL2 and python3. On this machine SDL2 2.32 was built from source into `~/s2c/.deps`
(Homebrew was not writable). This MAME's default macOS OSD is SDL3, so the build forces
`OSD=sdl` (SDL2).

## Run

The driver reads its run configuration from the JSON file named by `S2V_CONFIG`:

```sh
SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy S2V_CONFIG=/path/to/run.json \
    ./s2v s2verify -video none -sound none -nothrottle -window
```

(The SDL dummy drivers matter on macOS: without them SDL still takes over the display, as a black
fullscreen window, even with `-video none`.)

Normally you don't run it by hand: `sonic2c/tools/s2v_run.py` writes the config, runs `s2v`,
and summarises the report.

Config keys: `ref_rom`, `hyb_rom`, `syms` (s2.syms.json), `hyb` (hybrid side file), `contracts`,
`scenario`, `report`, `record`, `mode` (`focused` | `strict`), `arm_at` (default `EntryPoint`),
`on_mismatch` (`exit` | `break`), `max_frames`, `starvation_frames`, `starvation_is_error`,
`compare_z80`, `trace_events`, `ignore` (extra RAM ranges), `checkpoint_every_frames`, `checkpoint_dir`,
`checkpoint_keep`, `trace_from_sync`, `trace_dir`, `trace_max_lines`, `hang_frames` (default 600), `profile`
(profile mode: per-function statistics, coverage and RAM attribution for the reference CPU, written to that path).

Scenario directives: `at <frame>[..<frame>] pad1|pad2 <buttons>`, `at <frame> poke.b|w|l <sym> <value>`,
`at_entry <Function> [nth] poke.b|w|l <sym> <value>`, `arm event=<Function>`, `expect_reached <Function>...`, `end <frame>`.

## Code map

| File | What |
|------|------|
| `src/mame/s2verify/s2verify.cpp` | driver and harness: event tracking, rendezvous, interrupt gating, idle parking, Z80 bus write sync, comparison, scenario player and recorder, report, `s2v` debugger command |
| `src/mame/s2verify/s2v_mdsys.{h,cpp}` | one Mega Drive system as a device (adapted from `sega/megadriv.cpp`; deterministic open bus; deferrable Z80 bus/reset writes) |
| `src/mame/s2verify/s2v_symbols.{h,cpp}` | side-file loading (rapidjson), symbol lookup, contracts, run config |
| `src/devices/cpu/m68000/m68000.{h,cpp}` | opt-in instruction-boundary hook, interrupt gate, `take_irq_at_boundary()` |
| `src/devices/video/315_5313.h` | `get_verify_state()` read-only view of the VDP's internal state |

## Timing model, in one paragraph

Each reported event stops its 68000 (suspended, eating cycles). When both have stopped, a timer
fires at `t = max(local time of both 68000s and both Z80s)`. That puts both 68000s on the same
cycle and both Z80s on the same instruction boundary. The comparison runs there, then both
resume. Interrupts are gated in the 68000 core while inside replaced code (and always in strict
mode). They are taken explicitly at a rendezvous when both systems have the same pending level.
Busy-wait loops that only an interrupt can end are *idle points*: both systems park there until
the interrupt arrives. Inside replaced code, writes to the Z80 bus request and reset registers
are held and applied in both systems at the same instant, so the Z80s stay cycle-identical.
