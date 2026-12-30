// license:BSD-3-Clause
// copyright-holders:Evan Green
/*
    s2verify: symbol database, contracts and run configuration (JSON side files).
*/

#ifndef MAME_S2VERIFY_S2V_SYMBOLS_H
#define MAME_S2VERIFY_S2V_SYMBOLS_H

#pragma once

#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace s2v {

enum : u8 { FK_SUB = 0, FK_ROUTINE, FK_OBJECT, FK_INTERRUPT };

struct function_info
{
	std::string name;
	u32 start = 0;
	u32 end = 0;
	u8 kind = FK_SUB;
	int group = -1;             // functions of one group are alternate entries of one routine (index of the group's function)
	std::string group_name;
	bool replaced = false;      // replaced in the hybrid ROM (from hyb.s2v.json)
	u32 patch_len = 6;          // bytes of the original entry overwritten by the hybrid's patch
	bool body_reentry_ok = false; // replacement deliberately jumps back into the original body (wrappers)
	u32 impl_addr = 0;
	std::string impl_name;
	u32 canon_addr = 0;         // hybrid: address of the canonical C function (direct C calls enter here)
	std::string canon_name;
	s8 canon_reg_arg[15] = { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1 };  // d0-a6 -> C argument index (shim spec)
};

struct ram_var
{
	std::string name;
	u32 addr = 0;       // 24-bit (0xFFxxxx)
	u32 size = 0;
};

struct range
{
	std::string name;
	u32 start = 0;      // inclusive
	u32 end = 0;        // exclusive
	std::string rule;
};

// Register sets are 16-bit masks: bits 0-7 = d0-d7, bits 8-15 = a0-a7.
struct contract
{
	u16 in = 0xffff;
	u16 out = 0xffff;       // compared at exit (outputs and preserved registers)
	bool ccr_in = false;
	bool ccr_out = true;
	bool nosync = false;        // never report events for this function (e.g. inlined helpers)
	// Cross-object leftovers ("leftover_in": {"a2": "FFFFFFFF", ...}): register bits this routine
	// reads from whatever the previously dispatched routine left.  Compared at its entry through its
	// original address even with "regs": "off" (when "leftovers" is on), so the threading of those
	// values through canonical code is verified at every reader.
	u32 leftover_in[15] = {};
	bool has_leftover = false;
};

struct run_config
{
	std::string base_dir;
	std::string ref_rom, hyb_rom, syms, hyb, contracts, scenario, report, record;
	std::string mode = "focused";          // focused | strict
	bool compare_regs = true;
	bool compare_leftovers = false;        // "leftovers": true: compare contracts' leftover_in at entries              // "regs": "contract" (default) | "off" (canonical C: only the SR system byte)
	std::string arm_at = "EntryPoint";
	std::string on_mismatch = "exit";      // exit | break | log
	u32 stop_after_mismatches = 1;
	u32 max_frames = 0;                    // 0 = unlimited (scenario 'end' also stops)
	u32 deep_compare_every_frames = 1;
	u32 starvation_frames = 3;
	bool zero_time_c = true;
	bool gate_all = false;                 // every table function counts as replaced (spans, sync events, interrupt gate): a REF-vs-REF run
	                                       // then delivers interrupts where a fully replaced hybrid does (profiles that match hybrid runs)
	bool z80_busack = false;               // the bus grant bit waits for the Z80's BUSACK (s2v_mdsys set_honest_busack)
	u32 free_limit = 30000000;             // consecutive free (zero-time) instructions before time runs again (hang protection)
	u32 hang_frames = 600;                 // one system waiting this many frames (1/60 s) for the other = HANG
	bool starvation_is_error = false;
	bool compare_z80 = false;              // Z80 RAM differences are hard errors (soft otherwise)
	bool trace_events = false;
	bool debug_nogate = false;
	u32 debug_probe_from = 0;
	u32 checkpoint_every_frames = 0;       // save a checkpoint (MAME save state + harness state) every N frames
	u32 checkpoint_keep = 4;
	std::string checkpoint_dir;
	u64 trace_from_sync = 0;               // trace every instruction of both CPUs from this full sync on
	std::string trace_dir;
	u64 trace_max_lines = 4000000;
	std::string native_trace;              // write the hybrid's interrupt points, I/O reads, pokes and per-frame hashes here (native verification, NATIVE_PLAN.md N4)
	bool native_trace_sound = false;       // ... and add a fifth hash to each frame line: every 68000 write to the YM2612 and the PSG so far (Sonic 1's sound driver is game code)
	std::string profile;                   // profile mode: write per-function statistics (reference) here              // debugging aid: report every event from this frame on             // debugging aid: strict events but natural interrupts             // print every rendezvous to the console
	std::vector<range> extra_ignore;
	// VRAM ranges (plane name tables) where two words that both name tile 0 and differ only in the
	// flip bits (11-12) compare equal: Sonic 1 draws a chunk-0 block from an interrupt with the flip
	// flags of whatever a0 the interrupted code held (LEFTOVER_REGISTERS.md: out of scope for
	// canonical C).  Off unless the run config lists ranges.
	std::vector<range> vram_tile0_flip;
	// ... and only while the reference's game mode byte (RAM offset, masked) is one of these values
	// (empty: always).  Sonic 1: v_gamemode & $7F in {demo $08, level $0C, ending $18}, the modes that
	// draw levels.
	u32 vram_tile0_flip_mode_addr = 0;
	u8 vram_tile0_flip_mode_mask = 0xff;
	std::vector<u8> vram_tile0_flip_modes;
};

class database
{
public:
	bool load_syms(const std::string &path, std::string &err);
	bool load_hyb(const std::string &path, std::string &err);
	bool load_contracts(const std::string &path, std::string &err);

	std::vector<function_info> functions;          // sorted by start
	std::unordered_map<u32, int> func_by_start;
	std::unordered_map<u32, int> canon_by_addr;    // hybrid only: canonical C entry -> function
	u32 leftover_cell = 0;                         // hybrid only: the C leftover-register record (side file leftover_cell)
	std::map<u32, int> func_by_start_ordered;
	std::vector<u32> idle_ref, idle_hyb;
	std::vector<ram_var> ram;                      // sorted by addr
	std::map<std::string, u32> labels;             // ROM labels
	std::map<std::string, u32> ram_by_name;
	std::vector<std::pair<std::string, u32>> sst;  // name, offset (first name per offset first)
	std::vector<range> vram_regions;
	std::vector<range> compare_ignore;
	std::vector<std::pair<u32, std::string>> hyb_symbols;   // sorted by addr
	u32 object_ram_base = 0, object_ram_end = 0, object_size = 0x40;
	u32 new_code_start = 0, new_code_end = 0;
	u32 cstack_start = 0, cstack_end = 0;          // private C stack (24-bit, end exclusive), not compared
	std::unordered_map<u32, int> impl_entry;       // pure layout: a replacement's thunk (impl_addr) -> function
	bool no_patches = false;                       // hybrid only: no original entry is patched (pure layout):
	                                               // injected calls enter the replacement at impl_addr
	std::vector<std::pair<u32, u32>> exec_forbidden; // hybrid only: [start, end) where no instruction may run
	std::string rom_sha1, hyb_rom_sha1, base_rom_sha1;
	std::string vint_name = "V_Int", hint_name = "H_Int";   // the interrupt handlers (syms "vint"/"hint": Sonic 1 calls them VBlank/HBlank)
	std::unordered_map<std::string, contract> contracts;
	contract default_contract;
	bool have_hyb = false;

	int function_containing(u32 addr) const;
	std::string describe_rom(u32 addr, bool hyb) const;
	std::string describe_ram(u32 addr) const;           // addr: 24-bit
	std::string describe_vram(u32 addr) const;
	const contract &contract_for(int func) const;
	bool resolve(const std::string &expr, u32 &value) const;   // symbol[+/-offset] or number
};

bool load_config(const std::string &path, run_config &cfg, std::string &err);
bool sha1_of_file(const std::string &path, std::string &out, std::vector<u8> *data);
std::string reg_name(int r);
std::string hex(u32 v, int digits = 0);

} // namespace s2v

#endif // MAME_S2VERIFY_S2V_SYMBOLS_H
