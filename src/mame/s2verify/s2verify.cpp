// license:BSD-3-Clause
// copyright-holders:Evan Green
/*
    s2verify: lockstep verifier for Sonic the Hedgehog 2 asm-to-C translation.

    Two complete Mega Drive systems run side by side in one machine:
      :ref  the original ROM (assembled from s2disasm)
      :hyb  the hybrid ROM, in which some functions jump into C

    The harness tracks function entry/exit events in both 68000s (via a boundary hook in the
    68000 core), rendezvouses the two CPUs at each reported event on the shared emulated
    timeline, compares RAM / VDP / registers there, and gates interrupts so they are only
    accepted at those events.  See s2verify/PLAN.md for the design.

    The run is configured by a JSON file named by the S2V_CONFIG environment variable.
*/

#include "emu.h"

#include <csignal>

#include "s2v_mdsys.h"
#include "s2v_symbols.h"

#include "debugger.h"
#include "emuopts.h"
#include "video.h"
#include "debug/debugcon.h"

#include "s2verify.lh"

#include <algorithm>
#include <sys/resource.h>
#include <cstdio>
#include <deque>
#include <fstream>
#include <sstream>

namespace {

using namespace s2v;

enum : u8 { F_START = 1, F_IDLE = 2, F_BODY = 4, F_COVER = 8, F_SENTINEL = 16, F_FORBID = 32 };

// Return address used for injected calls: an unused, never-executed ROM word in both images.
constexpr u32 INJECT_SENTINEL = 0x3FFFF0;
constexpr unsigned INJECT_BOUNDARY_STEP_LIMIT = 256;
enum : u8 { EV_ENTRY = 0, EV_EXIT, EV_IDLE, EV_IO, EV_INJECT_BOUNDARY, EV_TRAP_ENTRY };

const char *const ev_names[] = { "ENTRY", "EXIT", "IDLE", "IOSYNC", "INJECT_BOUNDARY", "TRAP_ENTRY" };

struct event
{
	u8 kind = EV_ENTRY;
	bool abnormal = false;
	int func = -1;
	u32 pc = 0;
	u32 sp = 0;
	u64 seq = 0;
	u32 frame = 0;
};

struct frame_t
{
	int func;
	u32 entry_sp;
	bool replaced;
};

struct diff_entry
{
	std::string area;   // RAM, VDP, REG, Z80
	std::string where;  // symbolic location
	u32 addr;
	u32 ref;
	u32 hyb;
};

struct pad_change { u32 frame; int port; u8 buttons; int group = 0; bool cancelled = false; };
struct poke_t { u32 frame; int size; u32 addr; u32 value; std::string text; int group = 0; };
// 'sync <Function> [nth]': later 'at' lines (and 'end') count frames from that entry's frame
struct sync_point { int func; u32 nth; bool fired = false; u32 base = 0; };

struct sysctx
{
	s2v_mdsys_device *sys = nullptr;
	const char *name = "";
	bool is_hyb = false;
	u16 last_vdp_status = 0;            // the last value the 68000 read from the VDP status port
	std::vector<u8> flags;              // per word address
	std::vector<u32> bitmap;            // 1 bit per word address, for the 68000 hook
	std::vector<frame_t> stack;
	int span_depth = 0;
	std::deque<event> queue;
	std::deque<event> history;
	bool armed = false;
	bool stopped = false;
	bool eating = false;        // stopped for long: suspended with eatcycles, so its local time keeps up (see watchdog)
	attotime arrival;
	u64 seq = 0;
	u64 dirty[16] = {};                 // 1024 blocks of 64 bytes
	bool vdp_dirty = true;
	std::vector<memory_passthrough_handler> taps;
	std::unordered_map<u32, u32> coverage;
	bool bypass = false;
	bool forbidden = false;             // hyb fetched an instruction in an exec_forbidden region
	u32 bypass_pc = 0;
	u32 starve = 0;
	u32 guard_pc = ~0U, guard_sp = 0;   // suppress re-entry after an interrupt taken at an entry boundary
	u64 entries = 0;
	std::vector<u32> func_entries;      // per function, entries since arming
	bool at_sentinel = false;           // returned from an injected call
	attotime wait_total;                // time spent stopped at rendezvous (diagnostics)
};

// 'inject' scenario directive: call a function directly in both systems with the same random inputs
struct reg_spec { int reg; enum { VAL, RAND, OBJ } kind; u32 value; u32 mask; };
struct fill_spec { int reg; u32 addr; s32 off; u32 len; u8 mask; };
struct inject_t
{
	u32 frame = 0;
	int func = -1, until = -1;        // stop before the first function transfer
	u32 count = 1, per_frame = 16, done = 0;
	u64 rng = 0;
	std::vector<reg_spec> regs;
	std::vector<fill_spec> fills;
	bool rand_ccr = false;
	std::string text;
};

class s2verify_state : public driver_device
{
public:
	s2verify_state(const machine_config &mconfig, device_type type, const char *tag)
		: driver_device(mconfig, type, tag)
		, m_ref(*this, "ref")
		, m_hyb(*this, "hyb")
		, m_pads(*this, "PAD%u", 1U)
		, m_out_status(*this, "s2v_status")
		, m_out_frame(*this, "s2v_frame%u", 0U)
		, m_out_syncs(*this, "s2v_syncs%u", 0U)
	{
	}

	void s2verify(machine_config &config) ATTR_COLD;

protected:
	virtual void machine_start() override ATTR_COLD;
	virtual void machine_reset() override ATTR_COLD;

private:
	required_device<s2v_mdsys_device> m_ref;
	required_device<s2v_mdsys_device> m_hyb;
	required_ioport_array<2> m_pads;
	output_finder<> m_out_status;
	output_finder<8> m_out_frame, m_out_syncs;
	template <typename T> static void set_digits(T &out, u64 v) { for (int i = 0; i < 8; i++, v /= 10) out[i] = int(v % 10); }

	run_config m_cfg;
	database m_db;
	bool m_enabled = false;
	bool m_strict = false;
	int m_arm_func = -1;
	int m_vint_func = -1;
	// native verification trace (config native_trace, NATIVE_PLAN.md N4): what a native build needs to
	// replay this run and what it must match, all on the hybrid's side, positioned by the number of
	// ENTRY/EXIT events the hybrid has produced
	FILE *m_ntrace = nullptr;
	u64 m_ntrace_ev = 0;
	u64 m_ntrace_sound = 0xcbf29ce484222325ULL;    // FNV-1a over the hybrid's 68000 writes to the YM2612 and PSG (native_trace_sound)
	void ntrace_frame(sysctx &c);
	void ntrace_poke(sysctx &c, u32 addr, int size, u32 value);
	int m_hint_func = -1;
	std::vector<bool> m_nosync;     // functions that never produce events (contract "nosync")
	sysctx m_ctx[2];

	emu_timer *m_sync_timer = nullptr;
	emu_timer *m_watch_timer = nullptr;
	bool m_parked = false;
	u32 m_parked_checks = 0;
	bool m_irq_grace = false;
	bool m_halted = false;
	bool m_finished = false;
	bool m_first_sync = true;

	u64 m_full_syncs = 0;
	u64 m_events_matched = 0;
	u32 m_frame = 0;
	u32 m_frames_seen = 0;
	u64 m_last_idle_sync = ~u64(0) - 1;
	u32 m_last_idle_pc = 0;
	u32 m_one_sided = 0;

	// at_entry scenario pokes
	struct entry_poke { int func; u32 nth; poke_t p; int areg = -1; };  // areg >= 0: address = aN + p.addr at the entry
	std::vector<entry_poke> m_entry_pokes;
	std::vector<bool> m_entry_sync;
	std::vector<u32> m_entry_count;
	std::vector<sync_point> m_syncs;   // group g (1-based) = m_syncs[g - 1]
	int m_parse_group = 0;
	int m_end_group = 0;

	// profile mode (reference only): per-function statistics, coverage and RAM access attribution
	struct prof_func { u64 entries = 0, cycles = 0; u32 cycles_max = 0; u16 regs_changed = 0; std::unordered_map<int, u64> callers; std::unique_ptr<u8[]> ram; };
	struct prof_frame { u32 regs[15]; u64 cyc; };
	bool m_profiling = false;
	std::vector<prof_func> m_prof;
	std::vector<prof_frame> m_prof_stack;
	std::vector<u32> m_prof_cov;
	int m_prof_irq_depth = 0;
	void prof_ram(offs_t offset, u16 mem_mask, bool write);
	void write_profile();

	// injected calls
	std::vector<inject_t> m_injects;
	int m_inj_active = -1;              // index into m_injects while a batch runs
	u32 m_inj_left = 0;                 // calls left in this frame's batch
	std::string m_inj_desc;             // description of the call in progress (for reports)
	u64 m_inj_calls = 0;
	struct
	{
		u32 regs[16], sr, pc, guard_pc, guard_sp;
		int span_depth;
		std::vector<u16> ram;
		u8 leftover[16] = {};           // the hybrid's C leftover record (outside main RAM)
		std::vector<frame_t> stack;
	} m_inj_snap[2];
	std::vector<u32> m_inj_bitmap;       // all instruction boundaries while checking a stub
	unsigned m_inj_steps[2] = {};
	bool start_injection_if_due(int first = 0, bool boundary_only = false);
	void set_boundary_map(int idx, bool inject_boundary);
	void inject_one();
	void inject_restore(bool resume_game);
	static u64 xorshift(u64 &s) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; }

	// Terminal ErrorTrap fixture. Only the trap path is observed at instruction granularity.
	enum trap_phase : u8 { TRAP_PENDING, TRAP_ENTER, TRAP_RUN, TRAP_DONE };
	trap_phase m_trap_phase = TRAP_PENDING;
	int m_trap_func = -1;
	u32 m_trap_frame = 0, m_trap_pc = 0, m_trap_sp = 0, m_trap_wrapper_end = 0;
	emu_timer *m_trap_timer = nullptr;
	struct trap_probe
	{
		u32 steps = 0, loops = 0, loop_pc = 0, z80_r = 0, z80_pc = 0;
		u64 z80_cycles = 0, z80_elapsed = 0;
		attotime last_loop;
	} m_trap[2];
	std::string m_trap_error;
	static constexpr u16 TRAP_OP = 0x4e40, TRAP_SR = 0x2715;
	static constexpr u32 TRAP_VECTOR = 32 * 4;
	bool start_trap_if_due();
	bool trap_boundary(int idx, u32 pc, u16 prev_op, u32 sp);
	bool trap_error(const std::string &text);
	void compare_trap_entry();
	TIMER_CALLBACK_MEMBER(finish_trap);

	u32 m_nosync_ticks = 0;
	std::map<std::string, double> m_waitstats[2];
	bool m_waitstats_on = getenv("S2V_WAITSTATS") != nullptr;
	FILE *m_rdvlog = getenv("S2V_RDVLOG") ? fopen(getenv("S2V_RDVLOG"), "w") : nullptr;
	u32 m_rdvlog_from = getenv("S2V_RDVLOG_FROM") ? u32(atoi(getenv("S2V_RDVLOG_FROM"))) : 1301;   // first frame logged
	int m_rdvlog_n = 0;
	int m_last_stopper = -1;
	bool m_cstack_violation = false;
	u32 m_cstack_violation_addr = 0, m_cstack_violation_pc = 0;

	// checkpoints (save states) and harness state serialization
	std::vector<u8> m_hstate;
	u32 m_hstate_len = 0;
	bool m_ckpt_resume = false;
	struct ckpt_t { u32 frame; u64 sync; std::string file; };
	std::deque<ckpt_t> m_ckpts;
	void harness_presave();
	void harness_postload();
	void maybe_checkpoint();

	// instruction tracing (used when re-running from a checkpoint to explain a mismatch)
	bool m_tracing = false;
	FILE *m_trace[2] = { nullptr, nullptr };
	u64 m_trace_lines = 0;
	void start_trace();
	void stop_trace();
	void trace_insn(int idx, offs_t pc);
	void trace_note(int idx, const std::string &text);
	u64 m_last_full_sync_count = 0;
	struct { bool valid = false; event ev; u32 frame = 0; u64 sync = 0; attotime time; std::vector<std::string> ref_stack, hyb_stack; } m_last_good;

	// scenario
	std::vector<pad_change> m_pad_changes;
	std::vector<poke_t> m_pokes;
	std::vector<std::string> m_expect_reached;
	std::vector<u32> m_snap_frames;
	u32 m_end_frame = 0;
	bool m_have_scenario = false;
	u8 m_cur_pad[2] = {0, 0};
	std::ofstream m_record;
	std::vector<std::string> m_soft_warnings;
	u32 m_hint_warned_frame = ~0u;

	// result
	std::string m_status = "running";
	std::string m_mismatch_kind;
	std::string m_mismatch_text;
	std::vector<diff_entry> m_diffs;
	u32 m_total_diffs = 0;

	void fatal_config(const std::string &msg);
	bool load_scenario(const std::string &path, std::string &err);
	void build_maps(sysctx &c, bool hyb);
	void install_taps(sysctx &c);

	bool on_boundary(int idx, offs_t pc, u16 prev_op);
	bool unwind(sysctx &c, u32 sp, u32 pc, bool abnormal);
	bool enter(sysctx &c, u32 pc, u32 sp);
	void queue_event(sysctx &c, u8 kind, int func, u32 pc, u32 sp, bool abnormal = false);
	// frame of a scenario item in sync group g (0 = absolute); ~0 while its sync has not happened
	u32 group_frame(int g, u32 frame) const
	{
		if (g == 0)
			return frame;
		auto const &sp = m_syncs[g - 1];
		return sp.fired ? sp.base + frame : ~0U;
	}
	u32 pad_frame(const pad_change &pc) const { return group_frame(pc.group, pc.frame); }
	void update_gate(sysctx &c);
	void stop(sysctx &c);
	void resume(sysctx &c);
	void halt_both();

	TIMER_CALLBACK_MEMBER(process);
	TIMER_CALLBACK_MEMBER(watchdog);
	void full_sync(const event &last);
	void handle_parked();
	attotime eff_time(sysctx &c);
	void equalize();
	void take_irq_both(const event *last);
	void on_frame();
	void finish_scenario();
	void irq_changed(s2v_mdsys_device &sys);
	bool io_defer(int idx, int reg, u16 data, u16 mem_mask);

	bool compare_state(const event &last, std::vector<diff_entry> &diffs, u32 &total);
	void compare_z80(std::vector<diff_entry> &diffs, u32 &total);

	void mismatch(const std::string &kind, const std::string &text, std::vector<diff_entry> diffs, u32 total);
	void finish(const std::string &status);
	std::vector<std::string> stack_names(const sysctx &c) const;
	std::string event_text(const event &e) const;
	std::string func_name(int f) const { return (f >= 0 && f < int(m_db.functions.size())) ? m_db.functions[f].name : "?"; }
	void write_report();
	void print_summary();

	void debug_command(const std::vector<std::string_view> &params);
};

//-------------------------------------------------
//  setup
//-------------------------------------------------

void s2verify_state::fatal_config(const std::string &msg)
{
	throw emu_fatalerror("s2verify: %s\n", msg);
}

static u8 parse_buttons(const std::string &s, bool &ok)
{
	ok = true;
	if (s == "-" || s == "none")
		return 0;
	u8 b = 0;
	std::istringstream is(s);
	std::string item;
	while (std::getline(is, item, '+'))
	{
		for (auto &ch : item) ch = toupper(ch);
		if (item == "UP") b |= 0x01;
		else if (item == "DOWN") b |= 0x02;
		else if (item == "LEFT") b |= 0x04;
		else if (item == "RIGHT") b |= 0x08;
		else if (item == "B") b |= 0x10;
		else if (item == "C") b |= 0x20;
		else if (item == "A") b |= 0x40;
		else if (item == "START") b |= 0x80;
		else ok = false;
	}
	return b;
}

static std::string buttons_text(u8 b)
{
	if (!b)
		return "-";
	static const char *const names[] = { "UP", "DOWN", "LEFT", "RIGHT", "B", "C", "A", "START" };
	std::string s;
	for (int i = 0; i < 8; i++)
		if (BIT(b, i))
			s += (s.empty() ? "" : "+") + std::string(names[i]);
	return s;
}

bool s2verify_state::load_scenario(const std::string &path, std::string &err)
{
	std::ifstream f(path);
	if (!f)
	{
		err = "cannot read scenario " + path;
		return false;
	}
	std::string line;
	int lineno = 0;
	while (std::getline(f, line))
	{
		lineno++;
		auto hash = line.find('#');
		if (hash != std::string::npos)
			line = line.substr(0, hash);
		std::istringstream is(line);
		std::vector<std::string> tok;
		std::string t;
		while (is >> t)
			tok.push_back(t);
		if (tok.empty())
			continue;
		auto bad = [&] (const std::string &why) { err = util::string_format("%s:%d: %s", path, lineno, why); return false; };
		if (tok[0] == "arm")
		{
			if (tok.size() < 2 || tok[1].rfind("event=", 0) != 0)
				return bad("expected: arm event=<Function>");
			m_cfg.arm_at = tok[1].substr(6);
		}
		else if (tok[0] == "end")
		{
			if (tok.size() < 2)
				return bad("expected: end <frame>");
			m_end_frame = strtoul(tok[1].c_str(), nullptr, 0);
			m_end_group = m_parse_group;
		}
		else if (tok[0] == "at_entry")
		{
			// at_entry <Function> [nth] poke.<b|w|l> <symbol|addr|aN[+off]> <value>
			if (tok.size() < 5)
				return bad("expected: at_entry <Function> [nth] poke.<b|w|l> <symbol|addr> <value>");
			size_t i = 2;
			u32 nth = 1;
			if (isdigit(u8(tok[2][0])))
				nth = strtoul(tok[i++].c_str(), nullptr, 0);
			if (tok.size() < i + 3 || tok[i].rfind("poke.", 0) != 0)
				return bad("expected: at_entry <Function> [nth] poke.<b|w|l> <symbol|addr> <value>");
			int func = -1;
			for (int f = 0; f < int(m_db.functions.size()); f++)
				if (m_db.functions[f].name == tok[1])
					func = f;
			if (func < 0)
				return bad("unknown function '" + tok[1] + "'");
			entry_poke ep;
			ep.func = func;
			ep.nth = nth;
			ep.p.frame = 0;
			ep.p.size = tok[i] == "poke.b" ? 1 : tok[i] == "poke.w" ? 2 : 4;
			std::string const &at = tok[i + 1];
			if (at.size() >= 2 && at[0] == 'a' && at[1] >= '0' && at[1] <= '7' && (at.size() == 2 || at[2] == '+'))
			{
				// register-relative: aN[+offset], read from each system's CPU at the entry
				ep.areg = at[1] - '0';
				ep.p.addr = 0;
				if (at.size() > 3 && !m_db.resolve(at.substr(3), ep.p.addr))
					return bad("cannot evaluate offset '" + at.substr(3) + "'");
			}
			else if (!m_db.resolve(at, ep.p.addr))
				return bad("unknown symbol '" + at + "'");
			if (!m_db.resolve(tok[i + 2], ep.p.value))
				return bad("cannot evaluate value '" + tok[i + 2] + "'");
			if (ep.areg < 0)
				ep.p.addr &= 0xffffff;
			ep.p.text = line;
			m_entry_pokes.push_back(ep);
		}
		else if (tok[0] == "inject")
		{
			// inject <frame> <Function> [count=N] [per_frame=K] [seed=S] [dN|aN=<val|rand|rand:MASK|obj>] [ccr=rand]
			//        [fill=<aN|sym>[+off]:<len>] [until=<callee>]
			if (tok.size() < 3)
				return bad("expected: inject <frame> <Function> [count=N] [per_frame=K] [seed=S] [reg=spec] [fill=base:len]");
			inject_t in;
			in.frame = strtoul(tok[1].c_str(), nullptr, 0);
			for (int f = 0; f < int(m_db.functions.size()); f++)
				if (m_db.functions[f].name == tok[2])
					in.func = f;
			if (in.func < 0)
				return bad("unknown function '" + tok[2] + "'");
			u64 seed = 0x9E3779B97F4A7C15ULL;
			for (char ch : tok[2])
				seed = (seed ^ u8(ch)) * 0x100000001B3ULL;
			for (size_t i = 3; i < tok.size(); i++)
			{
				auto eq = tok[i].find('=');
				if (eq == std::string::npos)
					return bad("expected key=value: " + tok[i]);
				std::string const k = tok[i].substr(0, eq), v = tok[i].substr(eq + 1);
				if (k == "count") in.count = strtoul(v.c_str(), nullptr, 0);
				else if (k == "per_frame") in.per_frame = std::max<u32>(1, strtoul(v.c_str(), nullptr, 0));
				else if (k == "seed") seed = strtoull(v.c_str(), nullptr, 0) * 0x9E3779B97F4A7C15ULL + 1;
				else if (k == "ccr") in.rand_ccr = (v == "rand");
				else if (k == "until")
				{
					if (in.until >= 0)
						return bad("duplicate until option");
					for (int f = 0; f < int(m_db.functions.size()); f++)
						if (m_db.functions[f].name == v)
							in.until = f;
					if (in.until < 0 || in.until == in.func)
						return bad("until must name a different known function: '" + v + "'");
				}
				else if (k == "fill")
				{
					fill_spec fs{ -1, 0, 0, 0, 0xff };
					auto colon = v.find(':');
					if (colon == std::string::npos)
						return bad("fill=<aN|sym>[+off]:<len>[:<byte mask>]");
					std::string rest = v.substr(colon + 1);
					auto colon2 = rest.find(':');
					fs.len = strtoul(rest.substr(0, colon2).c_str(), nullptr, 0);
					if (colon2 != std::string::npos)
						fs.mask = u8(strtoul(rest.substr(colon2 + 1).c_str(), nullptr, 0));
					std::string base = v.substr(0, colon);
					auto plus = base.find_first_of("+-", 1);
					if (plus != std::string::npos)
					{
						fs.off = strtol(base.substr(plus + 1).c_str(), nullptr, 0) * (base[plus] == '-' ? -1 : 1);
						base = base.substr(0, plus);
					}
					if (base.size() == 2 && (base[0] == 'a' || base[0] == 'd') && isdigit(u8(base[1])))
						fs.reg = (base[0] == 'a' ? 8 : 0) + base[1] - '0';
					else if (!m_db.resolve(base, fs.addr))
						return bad("unknown fill base '" + base + "'");
					in.fills.push_back(fs);
				}
				else if (k.size() == 2 && (k[0] == 'd' || k[0] == 'a') && k[1] >= '0' && k[1] <= '7')
				{
					reg_spec rs{ (k[0] == 'a' ? 8 : 0) + k[1] - '0', reg_spec::VAL, 0, 0xffffffff };
					if (rs.reg == 15)
						return bad("a7 cannot be injected");
					if (v == "rand") rs.kind = reg_spec::RAND;
					else if (v.rfind("rand:", 0) == 0) { rs.kind = reg_spec::RAND; rs.mask = strtoul(v.substr(5).c_str(), nullptr, 0); }
					else if (v == "obj") rs.kind = reg_spec::OBJ;
					else if (!m_db.resolve(v, rs.value))
						return bad("cannot evaluate '" + v + "'");
					else if (rs.value >= 0xff0000 && rs.value <= 0xffffff && !isdigit(u8(v[0])) && v[0] != '$')
						rs.value |= 0xff000000;   // RAM symbols as the game loads them: lea (sym).w sign-extends
					in.regs.push_back(rs);
				}
				else
					return bad("unknown inject option '" + k + "'");
			}
			if (in.until >= 0 && (!in.count || !m_db.functions[in.func].replaced))
				return bad("until requires a replaced source and a positive count");
			in.rng = seed | 1;
			in.text = line;
			m_injects.push_back(in);
		}
		else if (tok[0] == "error_trap")
		{
			if (m_trap_func >= 0)
				return bad("only one terminal error_trap is allowed");
			if (tok.size() != 2 || tok[1].find_first_not_of("0123456789") != std::string::npos)
				return bad("expected: error_trap <frame>");
			auto const frame = strtoull(tok[1].c_str(), nullptr, 10);
			if (frame > 0xffffffffU)
				return bad("error_trap frame out of range");
			m_trap_frame = u32(frame);
			for (int i = 0; i < int(m_db.functions.size()); i++)
				if (m_db.functions[i].name == "ErrorTrap" && m_db.functions[i].replaced)
					m_trap_func = i;
			if (m_trap_func < 0)
				return bad("error_trap requires a hybrid replacement for ErrorTrap");
		}
		else if (tok[0] == "sync")
		{
			// sync <Function> [nth]: the following 'at' lines and 'end' count frames from the frame of
			// the nth entry of <Function> (default the first).  When it happens, the inputs of earlier
			// phases that have not happened yet are cancelled and both pads are released, so a phase
			// boundary that comes earlier or later than expected (load lag that depends on the hybrid's
			// timing) cannot leave a stray button press in the next phase.
			if (tok.size() < 2)
				return bad("expected: sync <Function> [nth]");
			sync_point sp;
			sp.func = -1;
			for (int f = 0; f < int(m_db.functions.size()); f++)
				if (m_db.functions[f].name == tok[1])
					sp.func = f;
			if (sp.func < 0)
				return bad("unknown function '" + tok[1] + "'");
			sp.nth = tok.size() > 2 ? strtoul(tok[2].c_str(), nullptr, 0) : 1;
			m_syncs.push_back(sp);
			m_parse_group = int(m_syncs.size());
			m_pad_changes.push_back({0, 0, 0, m_parse_group});
			m_pad_changes.push_back({0, 1, 0, m_parse_group});
		}
		else if (tok[0] == "expect_reached")
		{
			for (size_t i = 1; i < tok.size(); i++)
				m_expect_reached.push_back(tok[i]);
		}
		else if (tok[0] == "at")
		{
			if (tok.size() < 4 && !(tok.size() == 3 && tok[2] == "snap"))
				return bad("expected: at <frame>[..<frame>] <pad1|pad2|poke.b|poke.w|poke.l|snap> ...");
			u32 f0, f1;
			auto dots = tok[1].find("..");
			if (dots != std::string::npos)
			{
				f0 = strtoul(tok[1].substr(0, dots).c_str(), nullptr, 0);
				f1 = strtoul(tok[1].substr(dots + 2).c_str(), nullptr, 0);
			}
			else
				f0 = f1 = strtoul(tok[1].c_str(), nullptr, 0);
			if (tok[2] == "pad1" || tok[2] == "pad2")
			{
				bool ok;
				u8 b = parse_buttons(tok[3], ok);
				if (!ok)
					return bad("bad buttons '" + tok[3] + "' (use UP DOWN LEFT RIGHT A B C START joined by +, or -)");
				int port = tok[2] == "pad1" ? 0 : 1;
				m_pad_changes.push_back({f0, port, b, m_parse_group});
				if (dots != std::string::npos)
					m_pad_changes.push_back({f1 + 1, port, 0, m_parse_group});
			}
			else if (tok[2] == "snap")
				m_snap_frames.push_back(f0);
			else if (tok[2] == "poke.b" || tok[2] == "poke.w" || tok[2] == "poke.l")
			{
				if (tok.size() < 5)
					return bad("expected: at <frame> poke.<b|w|l> <symbol|addr> <value>");
				poke_t p;
				p.frame = f0;
				p.size = tok[2] == "poke.b" ? 1 : tok[2] == "poke.w" ? 2 : 4;
				if (!m_db.resolve(tok[3], p.addr))
					return bad("unknown symbol '" + tok[3] + "'");
				if (!m_db.resolve(tok[4], p.value))
				{
					// allow constants from s2.constants via labels/ram, else number
					return bad("cannot evaluate value '" + tok[4] + "'");
				}
				p.addr &= 0xffffff;
				p.text = line;
				p.group = m_parse_group;
				m_pokes.push_back(p);
			}
			else
				return bad("unknown action '" + tok[2] + "'");
		}
		else
			return bad("unknown directive '" + tok[0] + "'");
	}
	std::stable_sort(m_pad_changes.begin(), m_pad_changes.end(), [] (auto &a, auto &b) { return a.frame < b.frame; });
	m_have_scenario = true;
	return true;
}

void s2verify_state::build_maps(sysctx &c, bool hyb)
{
	c.flags.assign(0x800000, 0);
	c.bitmap.assign(0x800000 / 32, 0);
	auto set = [&] (u32 addr, u8 f) {
		u32 w = (addr & 0xffffff) >> 1;
		c.flags[w] |= f;
		c.bitmap[w >> 5] |= 1U << (w & 31);
	};
	for (auto &f : m_db.functions)
	{
		set(f.start, F_START);
		if (f.replaced && !(hyb && f.body_reentry_ok))
			for (u32 a = f.start + (hyb ? f.patch_len : 0); a < f.end; a += 2)
				set(a, hyb ? F_BODY : F_COVER);
	}
	if (hyb)
	{
		for (auto const &ca : m_db.canon_by_addr)
			set(ca.first, F_START);
		for (auto const &ie : m_db.impl_entry)
			set(ie.first, F_START);
	}
	// pure layout: no instruction of the original image (or of the hybrid's copy of it) may run at all
	if (hyb)
		for (auto const &r : m_db.exec_forbidden)
			for (u32 a = r.first & ~1U; a < r.second; a += 2)
				set(a, F_FORBID);
	for (u32 a : hyb ? m_db.idle_hyb : m_db.idle_ref)
		set(a, F_IDLE);
	set(INJECT_SENTINEL, F_SENTINEL);
}

void s2verify_state::install_taps(sysctx &c)
{
	address_space &space = c.sys->maincpu().space(AS_PROGRAM);
	int const idx = &c == &m_ctx[0] ? 0 : 1;
	c.taps.push_back(space.install_write_tap(0xe00000, 0xffffff, "s2v_ram",
			[this, &c, idx] (offs_t offset, u16 &data, u16 mem_mask) {
				u32 blk = (offset & 0xffff) >> 6;
				c.dirty[blk >> 6] |= u64(1) << (blk & 63);
				if (m_tracing && m_trace[idx])
					fprintf(m_trace[idx], "W %06X %04X %04X %06X\n", (offset & 0xffff) | 0xff0000, data, mem_mask, unsigned(u32(c.sys->maincpu().state_int(STATE_GENPCBASE)) & 0xffffff));
				if (idx == 0 && m_profiling)
					prof_ram(offset, mem_mask, true);
				if (idx == 0 && m_db.cstack_end && !m_cstack_violation && m_frames_seen)
				{
					u32 const a24 = (offset & 0xffff) | 0xff0000;
					if (a24 >= m_db.cstack_start && a24 < m_db.cstack_end)
					{
						// The original game itself uses the region the hybrid's C code uses as its stack
						m_cstack_violation = true;
						m_cstack_violation_addr = a24;
						m_cstack_violation_pc = u32(c.sys->maincpu().state_int(STATE_GENPCBASE)) & 0xffffff;
					}
				}
			}));
	if (idx == 0 && m_db.cstack_end && m_db.cstack_start < 0xe00000)
		c.taps.push_back(space.install_write_tap(m_db.cstack_start, m_db.cstack_end - 1, "s2v_cstack",
				[this, &c] (offs_t offset, u16 &data, u16 mem_mask) {
					if (!m_cstack_violation && m_frames_seen)
					{
						// the original game writes the extra RAM the hybrid uses as its C stack
						m_cstack_violation = true;
						m_cstack_violation_addr = offset & 0xffffff;
						m_cstack_violation_pc = u32(c.sys->maincpu().state_int(STATE_GENPCBASE)) & 0xffffff;
					}
				}));
	if (idx == 0 && m_profiling)
		c.taps.push_back(space.install_read_tap(0xe00000, 0xffffff, "s2v_prof_read",
				[this] (offs_t offset, u16 &data, u16 mem_mask) { prof_ram(offset, mem_mask, false); }));
	c.taps.push_back(space.install_write_tap(0xc00000, 0xc0001f, "s2v_vdp",
			[this, &c, idx] (offs_t offset, u16 &data, u16 mem_mask) {
				c.vdp_dirty = true;
				if (m_tracing && m_trace[idx])
					fprintf(m_trace[idx], "V %06X %04X %04X %06X\n", offset, data, mem_mask, unsigned(u32(c.sys->maincpu().state_int(STATE_GENPCBASE)) & 0xffffff));
			}));
	c.taps.push_back(space.install_write_tap(0xd00000, 0xd0001f, "s2v_vdp2",
			[&c] (offs_t, u16 &, u16) { c.vdp_dirty = true; }));
	if (idx == 1 && m_ntrace)
	{
		auto io = [this] (offs_t offset, u16 &data, u16 mem_mask) {
			fprintf(m_ntrace, "R %llu %06X %04X %04X\n", (unsigned long long)m_ntrace_ev, unsigned(offset & 0xffffff), mem_mask, data);
		};
		c.taps.push_back(space.install_read_tap(0xa00000, 0xa1ffff, "s2v_ntrace_io", io));
		c.taps.push_back(space.install_read_tap(0xc00000, 0xc0001f, "s2v_ntrace_vdp", io));
		if (m_cfg.native_trace_sound)
		{
			// The sound chips as the game's code drives them (config native_trace_sound): each byte the
			// 68000 writes to the YM2612's four ports ($A04000-3) and to the PSG ($C00011 and mirrors),
			// as (low address byte, data) into a running hash.  The native build hashes its own writes
			// the same way (sonic1c runtime/native/platform.c).  The Z80's writes are not included.
			auto mix = [this] (u8 a, u8 v) {
				m_ntrace_sound = (m_ntrace_sound ^ a) * 0x100000001b3ULL;
				m_ntrace_sound = (m_ntrace_sound ^ v) * 0x100000001b3ULL;
			};
			c.taps.push_back(space.install_write_tap(0xa04000, 0xa04003, "s2v_ntrace_ym",
					[mix] (offs_t offset, u16 &data, u16 mem_mask) {
						if (ACCESSING_BITS_8_15)
							mix(u8(offset & 0xfe), u8(data >> 8));
						if (ACCESSING_BITS_0_7)
							mix(u8((offset & 0xfe) | 1), u8(data));
					}));
			c.taps.push_back(space.install_write_tap(0xc00010, 0xc00017, "s2v_ntrace_psg",
					[mix] (offs_t, u16 &data, u16 mem_mask) {
						if (ACCESSING_BITS_0_7)
							mix(0x11, u8(data));
					}));
		}
	}
	c.taps.push_back(space.install_read_tap(0xc00004, 0xc00007, "s2v_vdp_status",
			[&c] (offs_t, u16 &data, u16) { c.last_vdp_status = data; }));
	if (idx == 1)
	{
		// Polling a status register (VDP status, H/V counter, Z80 bus grant, YM2612 status) from the hybrid's free C
		// code: charge the reading instruction a poll iteration's cycles so that emulated time passes.
		auto charge = [&c] (offs_t, u16 &, u16) { c.sys->maincpu().charge_cycles(28); };
		c.taps.push_back(space.install_read_tap(0xc00004, 0xc0000f, "s2v_poll_vdp", charge));
		// The Z80 bus grant: while the grant is pending (honest BUSACK: the Z80 must finish its instruction),
		// end the hybrid's timeslice as well, so the Z80 runs now instead of when the free-running 68000's
		// boosted slice ends (UpdateMusic's StopZ80 cost 8.6 ms of emulated time, and the reference lost
		// every other VBlank waiting for the hybrid at the next sync point).
		c.taps.push_back(space.install_read_tap(0xa11100, 0xa11101, "s2v_poll_z80",
				[&c] (offs_t, u16 &data, u16 mem_mask) {
					c.sys->maincpu().charge_cycles(28);
					if (data & (ACCESSING_BITS_8_15 ? 0x0100 : 0x0001))
						c.sys->maincpu().abort_timeslice();
				}));
		// The YM2612 status (busy flag), which Sonic 1's 68000 sound driver polls before every register
		// write (WriteFMI: btst #7,(ym2612_a0).l)
		// The busy flag only paces the writes (the YM2612 takes a write at any time; its registers end
		// up the same), and in zero-time C it would never clear, so free code reads it as ready.
		c.taps.push_back(space.install_read_tap(0xa04000, 0xa04003, "s2v_poll_ym",
				[] (offs_t, u16 &data, u16) { data &= ~0x8080; }));
	}
}

static void s2v_rss(const char *where)
{
	if (!getenv("S2V_RSS"))
		return;
	struct rusage ru;
	getrusage(RUSAGE_SELF, &ru);
	fprintf(stderr, "s2v rss %-28s %8ld MB\n", where, long(ru.ru_maxrss / (1024 * 1024)));
}

void s2verify_state::machine_start()
{
	s2v_rss("machine_start begin");
	const char *cfgpath = getenv("S2V_CONFIG");
	if (!cfgpath || !*cfgpath)
		fatal_config("set S2V_CONFIG to the path of a run config JSON file (see s2verify/README.md)");
	std::string err;
	if (!load_config(cfgpath, m_cfg, err))
		fatal_config(err);
	if (!m_db.load_syms(m_cfg.syms, err))
		fatal_config(err);
	s2v_rss("after load_syms");
	if (!m_cfg.hyb.empty() && !m_db.load_hyb(m_cfg.hyb, err))
		fatal_config(err);
	if (!m_db.have_hyb)
		m_db.idle_hyb = m_db.idle_ref;
	if (!m_cfg.contracts.empty() && !m_db.load_contracts(m_cfg.contracts, err))
		fatal_config(err);
	if (!m_cfg.scenario.empty() && !load_scenario(m_cfg.scenario, err))
		fatal_config(err);
	m_strict = m_cfg.mode == "strict";
	m_entry_sync.assign(m_db.functions.size(), false);
	m_entry_count.assign(m_db.functions.size(), 0);
	for (auto &ep : m_entry_pokes)
		m_entry_sync[ep.func] = true;
	for (auto &sp : m_syncs)
		m_entry_sync[sp.func] = true;
	m_profiling = !m_cfg.profile.empty();
	if (m_trap_func >= 0)
	{
		if (m_profiling || !m_injects.empty())
			fatal_config("error_trap cannot be combined with profiling or inject");
		auto const &fn = m_db.functions[m_trap_func];
		for (auto const &[addr, name] : m_db.hyb_symbols)
			if (name == fn.impl_name + ".ret")
				m_trap_wrapper_end = addr;
		if (fn.impl_addr < m_db.new_code_start || m_trap_wrapper_end <= fn.impl_addr || m_trap_wrapper_end >= m_db.new_code_end)
			fatal_config("error_trap requires an ErrorTrap C wrapper with a .ret label");
		m_inj_bitmap.assign(0x800000 / 32, ~0U);
	}
	if (std::any_of(m_injects.begin(), m_injects.end(), [] (const inject_t &in) { return in.until >= 0; }))
	{
		if (m_profiling || !m_db.new_code_end)
			fatal_config("inject until requires a hybrid code region and cannot be used during profiling");
		m_inj_bitmap.assign(0x800000 / 32, ~0U);
	}
	if (m_profiling)
	{
		m_prof.resize(m_db.functions.size() + 1); // last slot: code outside any known function
		m_prof_cov.assign(0x400000 / 2 / 32, 0);
	}

	// ROMs
	std::string sha;
	std::vector<u8> image;
	if (!sha1_of_file(m_cfg.ref_rom, sha, &image))
		fatal_config("cannot read ref_rom " + m_cfg.ref_rom);
	if (!m_db.rom_sha1.empty() && sha != m_db.rom_sha1)
		fatal_config(util::string_format("ref_rom %s has sha1 %s but syms were generated for %s", m_cfg.ref_rom, sha, m_db.rom_sha1));
	m_ref->load_rom(image);
	if (!sha1_of_file(m_cfg.hyb_rom, sha, &image))
		fatal_config("cannot read hyb_rom " + m_cfg.hyb_rom);
	if (m_db.have_hyb && !m_db.hyb_rom_sha1.empty() && sha != m_db.hyb_rom_sha1)
		fatal_config(util::string_format("hyb_rom %s has sha1 %s but %s describes %s", m_cfg.hyb_rom, sha, m_cfg.hyb, m_db.hyb_rom_sha1));
	m_hyb->load_rom(image);

	auto find_func = [this] (const std::string &name) {
		for (int i = 0; i < int(m_db.functions.size()); i++)
			if (m_db.functions[i].name == name)
				return i;
		return -1;
	};
	m_arm_func = find_func(m_cfg.arm_at);
	if (!m_cfg.native_trace.empty())
	{
		signal(SIGPIPE, SIG_IGN);   // a live reader that stops reading must not stop the comparison
		m_ntrace = fopen(m_cfg.native_trace.c_str(), "w");
		if (!m_ntrace)
			fatal_config("cannot write native_trace " + m_cfg.native_trace);
		fprintf(m_ntrace, "# s2verify native trace: I irq, R io read, P poke, F frame (NATIVE_PLAN.md N4)\n");
	}
	if (m_arm_func < 0)
		fatal_config("arm_at function '" + m_cfg.arm_at + "' is not in the function table");
	m_vint_func = find_func(m_db.vint_name);
	m_hint_func = find_func(m_db.hint_name);
	if (m_vint_func < 0)
		fatal_config(m_db.vint_name + " (the vertical interrupt handler) is not in the function table");
	for (auto &n : m_expect_reached)
		if (find_func(n) < 0)
			fatal_config("expect_reached: unknown function " + n);

	m_nosync.assign(m_db.functions.size(), false);
	for (int i = 0; i < int(m_db.functions.size()); i++)
		m_nosync[i] = m_db.contract_for(i).nosync;

	m_ctx[0].sys = m_ref.target();
	m_ctx[0].name = "ref";
	m_ctx[1].sys = m_hyb.target();
	m_ctx[1].name = "hyb";
	m_ctx[1].is_hyb = true;
	for (int i = 0; i < 2; i++)
	{
		sysctx &c = m_ctx[i];
		build_maps(c, c.is_hyb);
		c.func_entries.assign(m_db.functions.size(), 0);
		if (m_profiling && i == 0)
			std::fill(c.bitmap.begin(), c.bitmap.end(), ~0U);
		install_taps(c);
		set_boundary_map(i, false);
		if (c.is_hyb && m_cfg.zero_time_c)
			// the hybrid's new code (side file new_code_region: $100000 for Sonic 2, $80000 for Sonic 1's
			// 512 KB image) up to the end of cartridge space (ROM copy, C stack)
			c.sys->maincpu().set_free_region(m_db.new_code_start ? m_db.new_code_start : 0x100000, 0x400000, m_cfg.free_limit);
		c.sys->set_honest_busack(m_cfg.z80_busack);
		c.sys->set_irq_changed_callback([this] (s2v_mdsys_device &s) { irq_changed(s); });
		c.sys->set_io_defer_callback([this, i] (s2v_mdsys_device &, int reg, u16 data, u16 mask) { return io_defer(i, reg, data, mask); });
	}

	s2v_rss("after build_maps");
	m_hstate.assign(2 * 1024 * 1024, 0);
	save_pointer(NAME(m_hstate.data()), m_hstate.size());
	save_item(NAME(m_hstate_len));
	machine().save().register_presave(save_prepost_delegate(FUNC(s2verify_state::harness_presave), this));
	machine().save().register_postload(save_prepost_delegate(FUNC(s2verify_state::harness_postload), this));

	m_out_status = 3;

	m_sync_timer = timer_alloc(FUNC(s2verify_state::process), this);
	m_watch_timer = timer_alloc(FUNC(s2verify_state::watchdog), this);
	if (m_trap_func >= 0)
		m_trap_timer = timer_alloc(FUNC(s2verify_state::finish_trap), this);

	if (!m_cfg.record.empty())
	{
		m_record.open(m_cfg.record);
		m_record << "# recorded by s2verify\narm event=" << m_cfg.arm_at << "\n";
	}

	if (machine().debug_flags & DEBUG_FLAG_ENABLED)
		machine().debugger().console().register_command("s2v", CMDFLAG_NONE, 0, 3,
				[this] (const std::vector<std::string_view> &p) { debug_command(p); });

	machine().add_notifier(MACHINE_NOTIFY_EXIT, machine_notify_delegate(&s2verify_state::print_summary, this));

	m_enabled = true;
	s2v_rss("machine_start end");
	osd_printf_info("s2verify: mode=%s arm_at=%s functions=%u replaced=%u scenario=%s\n", m_cfg.mode, m_cfg.arm_at,
			unsigned(m_db.functions.size()),
			unsigned(std::count_if(m_db.functions.begin(), m_db.functions.end(), [] (auto &f) { return f.replaced; })),
			m_cfg.scenario.empty() ? "(interactive)" : m_cfg.scenario);
}

void s2verify_state::machine_reset()
{
	s2v_rss("machine_reset");
	for (auto &c : m_ctx)
	{
		c.stack.clear();
		c.span_depth = 0;
		c.queue.clear();
		c.armed = false;
		c.stopped = false;
		c.seq = 0;
		std::fill(std::begin(c.dirty), std::end(c.dirty), ~u64(0));
		c.vdp_dirty = true;
		c.sys->maincpu().set_irq_gate(false);
	}
	m_parked = false;
	m_first_sync = true;
	m_frame = 0;
	m_frames_seen = 0;
	m_watch_timer->adjust(attotime::from_hz(60), 0, attotime::from_hz(60));
}

//-------------------------------------------------
//  event tracking (runs inside the 68000 hook)
//-------------------------------------------------

void s2verify_state::queue_event(sysctx &c, u8 kind, int func, u32 pc, u32 sp, bool abnormal)
{
	event e;
	e.kind = kind;
	e.func = func;
	e.pc = pc;
	e.sp = sp;
	e.abnormal = abnormal;
	e.seq = ++c.seq;
	e.frame = m_frame;
	c.queue.push_back(e);
	if (m_ntrace && c.is_hyb && (kind == EV_ENTRY || kind == EV_EXIT))
		m_ntrace_ev++;
	if (m_tracing)
		trace_note(&c == &m_ctx[0] ? 0 : 1, "E " + event_text(e));
}

void s2verify_state::update_gate(sysctx &c)
{
	bool closed = c.armed && ((m_strict && !m_cfg.debug_nogate) || c.span_depth > 0);
	auto &cpu = c.sys->maincpu();
	if (cpu.irq_gate_closed() != closed)
		cpu.set_irq_gate(closed);
}

bool s2verify_state::unwind(sysctx &c, u32 sp, u32 pc, bool abnormal)
{
	bool any = false;
	while (!c.stack.empty() && c.stack.back().entry_sp < sp)
	{
		frame_t fr = c.stack.back();
		c.stack.pop_back();
		if (m_profiling && &c == &m_ctx[0] && !m_prof_stack.empty())
		{
			prof_frame const pf = m_prof_stack.back();
			m_prof_stack.pop_back();
			auto &cpu = c.sys->maincpu();
			auto &st = m_prof[fr.func];
			u64 const cyc = cpu.total_cycles() - pf.cyc;
			st.cycles += cyc;
			st.cycles_max = std::max<u32>(st.cycles_max, u32(std::min<u64>(cyc, 0xffffffff)));
			for (int r = 0; r < 15; r++)
				if (u32(cpu.state_int(M68K_D0 + r)) != pf.regs[r])
					st.regs_changed |= 1 << r;
			if ((fr.func == m_vint_func || fr.func == m_hint_func) && m_prof_irq_depth > 0)
				m_prof_irq_depth--;
		}
		bool const was_in_span = c.span_depth > 0;
		if (fr.replaced)
			c.span_depth--;
		if (c.armed && (m_strict || was_in_span || (m_cfg.debug_probe_from && m_frame >= m_cfg.debug_probe_from)) && !m_nosync[fr.func])
		{
			queue_event(c, EV_EXIT, fr.func, pc, sp, abnormal);
			any = true;
		}
	}
	update_gate(c);
	return any;
}

bool s2verify_state::enter(sysctx &c, u32 pc, u32 sp)
{
	if (pc == c.guard_pc && sp == c.guard_sp)
	{
		// returning (rte) to an entry boundary where we forced an interrupt: already entered
		c.guard_pc = ~0U;
		return false;
	}
	c.guard_pc = ~0U;
	int fi = -1;
	bool via_canon = false;
	if (auto it = m_db.func_by_start.find(pc); it != m_db.func_by_start.end())
		fi = it->second;
	else if (auto ie = m_db.impl_entry.find(pc); c.is_hyb && ie != m_db.impl_entry.end())
		fi = ie->second;
	else if (c.is_hyb)
	{
		auto ct = m_db.canon_by_addr.find(pc);
		if (ct == m_db.canon_by_addr.end())
			return false;
		fi = ct->second;
		via_canon = true;
		// A legacy caller reaches a canonical function through its original address and shim
		// (original entry -> thunk -> X_c -> X): the canonical entry is the same call, not a new one.
		if (!c.stack.empty() && c.stack.back().func == fi)
			return false;
	}
	else
		return false;
	// Free time (zero_time_c) ends after a long run of free instructions with nothing else in between
	// (hang protection).  In the hybrid layout the patched original entry of V_Int, run every frame,
	// ended each run; with no patches (pure layout) the hybrid never leaves the free region, so
	// V_Int's entry starts a new run explicitly.
	if (c.is_hyb && fi == m_vint_func)
		c.sys->maincpu().reset_free_run();
	if (c.is_hyb && fi == m_vint_func && m_ntrace && c.armed)
		ntrace_frame(c);
	// A branch back to the start of the function we are already in, at the same stack depth, is a
	// loop back-edge (e.g. NemDecRun's 'bra.s NemDecRun'), not a new call.  The same goes for the other
	// entry points of the same routine (functions of one group, e.g. NemDecRun / NemDecRun_Resume).
	if (!c.stack.empty() && c.stack.back().entry_sp == sp && m_db.functions[c.stack.back().func].group == m_db.functions[fi].group)
		return false;
	bool const replaced = m_db.functions[fi].replaced || via_canon || m_cfg.gate_all;
	bool const was_in_span = c.span_depth > 0;
	if (m_profiling && &c == &m_ctx[0])
	{
		auto &cpu = c.sys->maincpu();
		bool const is_irq = fi == m_vint_func || fi == m_hint_func;
		int const caller = is_irq ? -2 : c.stack.empty() ? -1 : c.stack.back().func;
		auto &st = m_prof[fi];
		st.entries++;
		st.callers[caller]++;
		prof_frame pf;
		for (int r = 0; r < 15; r++)
			pf.regs[r] = u32(cpu.state_int(M68K_D0 + r));
		pf.cyc = cpu.total_cycles();
		m_prof_stack.push_back(pf);
		if (is_irq)
			m_prof_irq_depth++;
	}
	c.stack.push_back({ fi, sp, replaced });
	if (c.stack.size() > 4096)
	{
		c.stack.erase(c.stack.begin(), c.stack.begin() + 1024); // runaway protection
		if (&c == &m_ctx[0] && m_prof_stack.size() >= 1024)
			m_prof_stack.erase(m_prof_stack.begin(), m_prof_stack.begin() + 1024);
	}
	if (replaced)
		c.span_depth++;
	c.entries++;
	if (c.armed || fi == m_arm_func)
		c.func_entries[fi]++;
	if (!c.armed)
	{
		if (fi != m_arm_func)
		{
			update_gate(c);
			return false;
		}
		c.armed = true;
		update_gate(c);
		queue_event(c, EV_ENTRY, fi, pc, sp);
		return true;
	}
	update_gate(c);
	if (m_nosync[fi])
		return false;
	if (m_strict || was_in_span || c.span_depth > 0 || fi == m_vint_func || m_entry_sync[fi] || (m_cfg.debug_probe_from && m_frame >= m_cfg.debug_probe_from))
	{
		queue_event(c, EV_ENTRY, fi, pc, sp);
		return true;
	}
	return false;
}

void s2verify_state::set_boundary_map(int idx, bool inject_boundary)
{
	auto &c = m_ctx[idx];
	c.sys->maincpu().set_boundary_hook(
			[this, idx] (offs_t pc, u16 prev) { return on_boundary(idx, pc, prev); },
			inject_boundary ? m_inj_bitmap.data() : c.bitmap.data(), true);
}

bool s2verify_state::on_boundary(int idx, offs_t pc, u16 prev_op)
{
	if (!m_enabled || m_halted)
		return false;
	sysctx &c = m_ctx[idx];
	if (m_tracing)
		trace_insn(idx, pc);
	if (m_profiling && idx == 0)
		m_prof_cov[pc >> 6] |= 1U << ((pc >> 1) & 31);
	u8 const f = c.flags[pc >> 1];
	auto &cpu = c.sys->maincpu();
	u32 const sp = u32(cpu.state_int(M68K_SP));
	if (m_trap_phase == TRAP_ENTER || m_trap_phase == TRAP_RUN)
		return trap_boundary(idx, pc, prev_op, sp);
	bool want_stop = false;

	if (m_inj_active >= 0 && m_injects[m_inj_active].until >= 0)
	{
		auto const &in = m_injects[m_inj_active];
		unsigned const step = m_inj_steps[idx]++;
		// The reference may execute only the original branch. The hybrid may also run
		// its runtime bridge and compiled stub, but never stray into other original code.
		bool const source = !step && pc == m_db.functions[in.func].start;
		bool const bridge = step && step < INJECT_BOUNDARY_STEP_LIMIT && c.is_hyb &&
				pc >= m_db.new_code_start && pc < m_db.new_code_end;
		if (!source && !bridge)
		{
			// Do not enter the callee: it is neither executed nor credited with coverage.
			int dest = -1;
			if ((f & F_START) && step)
			{
				auto const it = m_db.func_by_start.find(pc);
				auto const ct = m_db.canon_by_addr.find(pc);
				dest = it != m_db.func_by_start.end() ? it->second : ct != m_db.canon_by_addr.end() ? ct->second : -1;
			}
			queue_event(c, EV_INJECT_BOUNDARY, dest, pc, sp);
			stop(c);
			return true;
		}
	}

	if (((prev_op & 0xfff8) == 0x4e70) || (f & F_START))
		want_stop |= unwind(c, sp, pc, (prev_op & 0xfff8) != 0x4e70);
	if (f & F_COVER)
		c.coverage[pc]++;
	if ((f & F_BODY) && c.armed)
	{
		c.bypass = true;
		c.bypass_pc = pc;
		want_stop = true;
	}
	if (f & F_FORBID)
	{
		// (armed or not: in the pure layout nothing of the original may run, the boot included)
		c.forbidden = true;
		c.bypass_pc = pc;
		want_stop = true;
	}
	if (f & F_START)
		want_stop |= enter(c, pc, sp);
	if ((f & F_SENTINEL) && m_inj_active >= 0)
	{
		c.at_sentinel = true;
		want_stop = true;
	}
	if ((f & F_IDLE) && c.armed && cpu.irq_gate_closed())
	{
		queue_event(c, EV_IDLE, c.stack.empty() ? -1 : c.stack.back().func, pc, sp);
		want_stop = true;
	}
	if (!want_stop)
		return false;
	stop(c);
	return true;
}

void s2verify_state::stop(sysctx &c)
{
	auto &cpu = c.sys->maincpu();
	c.stopped = true;
	c.arrival = cpu.local_time();
	m_last_stopper = &c == &m_ctx[0] ? 0 : 1;
	// Not eating cycles: a stopped 68000 keeps its local time, and resume() stalls it to the rendezvous
	// time exactly.  (Eating cycles made a CPU that waited across a timeslice boundary jump to the end
	// of the next timeslice, which cost both systems that much 68000 time at every such rendezvous.)
	cpu.suspend(SUSPEND_REASON_HALT, false);
	if (c.bypass)
	{
		halt_both();
		m_sync_timer->adjust(attotime::zero);
		return;
	}
	if (m_ctx[0].stopped && m_ctx[1].stopped)
	{
		// Rendezvous at the later of the two CPUs' current local times.  A CPU that stopped earlier
		// has been eating cycles (stalled) and may already be past its arrival time; both resume at t,
		// so the two systems stay on the same 68000 cycle.
		// The Z80s are included because one of them may already have run ahead in the current
		// timeslice; both Z80s then end at the same instruction boundary and both 68000s at the same
		// cycle (the last 68000 cycle at or before t).
		attotime t = std::max(m_ctx[0].sys->maincpu().local_time(), m_ctx[1].sys->maincpu().local_time());
		// A suspended Z80 (held in reset, or its bus taken) runs no instructions, and MAME may have moved
		// its local time to the end of a long idle timeslice (seconds ahead when both 68000s waited);
		// only a running Z80 can have run ahead.
		for (auto &cc : m_ctx)
			if (!cc.sys->z80().suspended(SUSPEND_ANY_REASON))
				t = std::max(t, cc.sys->z80().local_time());
		if (m_rdvlog && m_rdvlog_n < 400 && m_frame >= m_rdvlog_from)
		{
			m_rdvlog_n++;
			auto ev = [] (sysctx &cc, s2verify_state *self) { return cc.queue.empty() ? std::string("-") : self->event_text(cc.queue.back()); };
			fprintf(m_rdvlog, "f%u now=%.9f Ar=%.9f Ah=%.9f r68=%.9f h68=%.9f rz=%.9f hz=%.9f t=%.9f first=%s  %s | %s\n", m_frame,
					machine().time().as_double(), m_ctx[0].arrival.as_double(), m_ctx[1].arrival.as_double(),
					m_ctx[0].sys->maincpu().local_time().as_double(), m_ctx[1].sys->maincpu().local_time().as_double(),
					m_ctx[0].sys->z80().local_time().as_double(), m_ctx[1].sys->z80().local_time().as_double(), t.as_double(),
					m_last_stopper == 0 ? "ref" : "hyb", ev(m_ctx[0], this).c_str(), ev(m_ctx[1], this).c_str());
		}
		if (m_waitstats_on)
		{
			attotime const lt[4] = { m_ctx[0].sys->maincpu().local_time(), m_ctx[1].sys->maincpu().local_time(),
				m_ctx[0].sys->z80().local_time(), m_ctx[1].sys->z80().local_time() };
			static char const *const nm[4] = { "ref68k", "hyb68k", "refz80", "hybz80" };
			int det = 0;
			for (int k = 1; k < 4; k++)
				if (lt[k] > lt[det])
					det = k;
			attotime const first = std::min(m_ctx[0].arrival, m_ctx[1].arrival);
			m_waitstats[0][std::string("det ") + nm[det]] += (t - first).as_double();
			m_waitstats[1][std::string("det ") + nm[det]] += 1;
			m_waitstats[0]["ahead ref68k vs arrival"] += (lt[0] - m_ctx[0].arrival).as_double();
			m_waitstats[0]["now - ref arrival"] += (machine().time() > m_ctx[0].arrival ? (machine().time() - m_ctx[0].arrival).as_double() : 0);
			if (m_ctx[1].arrival > m_ctx[0].arrival && !m_ctx[1].queue.empty())
			{
				auto &e = m_ctx[1].queue.back();
				m_waitstats[1][util::string_format("late %s %s", ev_names[e.kind], func_name(e.func))] += (m_ctx[1].arrival - m_ctx[0].arrival).as_double();
			}
		}
		for (auto &cc : m_ctx)
			if (t > cc.arrival)
			{
				cc.wait_total += t - cc.arrival;

				if (m_waitstats_on && !cc.queue.empty() && false)
				{
					auto &e = cc.queue.back();
					m_waitstats[(&cc == &m_ctx[0] ? 0 : 1)][util::string_format("%s %s", ev_names[e.kind], func_name(e.func))] += (t - cc.arrival).as_double();
				}
			}
		attotime const now = machine().time();
		m_sync_timer->adjust(t > now ? t - now : attotime::zero);
	}
}

void s2verify_state::resume(sysctx &c)
{
	if (c.at_sentinel)
		return; // returned from an injected call: wait for the other system
	c.stopped = false;
	c.eating = false;
	equalize();
	c.sys->maincpu().resume(SUSPEND_REASON_HALT);
}

// A 68000's effective time: its local time plus the cycles it still owes (an instruction that ran past
// its timeslice, or a stall).
attotime s2verify_state::eff_time(sysctx &c)
{
	auto &cpu = c.sys->maincpu();
	return cpu.local_time() + cpu.clocks_to_attotime(cpu.pending_cycles());
}

// Stall both 68000s to the same cycle: the first cycle at or after max(now, both effective times).
// Both CPUs are on the same cycle grid, so rounding up lands both on the same cycle.  Idempotent.
void s2verify_state::equalize()
{
	attotime target = std::max(machine().time(), std::max(eff_time(m_ctx[0]), eff_time(m_ctx[1])));
	for (auto &c : m_ctx)
	{
		auto &cpu = c.sys->maincpu();
		attotime const e = eff_time(c);
		if (target > e)
		{
			attotime const d = target - e;
			u64 clocks = cpu.attotime_to_clocks(d);
			if (cpu.clocks_to_attotime(clocks) < d)
				clocks++;
			cpu.add_stall_cycles(u32(clocks));
		}
	}
}

void s2verify_state::halt_both()
{
	m_halted = true;
	for (auto &c : m_ctx)
		if (!c.sys->maincpu().suspended(SUSPEND_REASON_HALT))
		{
			c.sys->maincpu().suspend(SUSPEND_REASON_HALT, true);
			c.stopped = true;
		}
}

//-------------------------------------------------
//  rendezvous processing (timer context, both CPUs stopped)
//-------------------------------------------------

std::string s2verify_state::event_text(const event &e) const
{
	if (e.kind == EV_IO)
		return util::string_format("IOSYNC write %s = %04X (in %s)", e.pc == 3 ? "PSG" : e.pc == 2 ? "VDP register" : e.pc ? "Z80 reset ($A11200)" : "Z80 bus request ($A11100)", e.sp, func_name(e.func));
	if (e.kind == EV_INJECT_BOUNDARY && e.func < 0)
		return e.pc == INJECT_SENTINEL ? "INJECT_BOUNDARY (returned without reaching callee)" :
				util::string_format("INJECT_BOUNDARY (unexpected PC $%06X or instruction limit)", e.pc);
	std::string s = util::string_format("%s %s", ev_names[e.kind], func_name(e.func));
	if (e.abnormal)
		s += " (unwound)";
	return s;
}

std::vector<std::string> s2verify_state::stack_names(const sysctx &c) const
{
	std::vector<std::string> v;
	for (auto it = c.stack.rbegin(); it != c.stack.rend(); ++it)
	{
		auto &f = m_db.functions[it->func];
		v.push_back(util::string_format("%s%s (sp=%06X)", f.name, f.replaced ? (c.is_hyb ? " [C:" + f.impl_name + "]" : " [replaced]").c_str() : "", it->entry_sp & 0xffffff));
	}
	return v;
}

TIMER_CALLBACK_MEMBER(s2verify_state::process)
{
	sysctx &r = m_ctx[0], &h = m_ctx[1];
	if (m_finished)
		return;
	if (param == 2)
	{
		mismatch("ERROR_TRAP", m_trap_error, {}, 0);
		return;
	}
	if (param == 1)
	{
		// continuing after loading a checkpoint that was taken just before resuming at a frame sync
		if (start_trap_if_due() || start_injection_if_due())
			return;
		resume(r);
		resume(h);
		return;
	}
	if (h.forbidden)
	{
		int f = m_db.function_containing(h.bypass_pc);
		mismatch("FORBIDDEN_EXEC", util::string_format("hyb fetched an instruction at %s, in a region where no original "
				"code may run (side file exec_forbidden: the pure layout); inside %s. Stack: %s",
				m_db.describe_rom(h.bypass_pc, false), func_name(f),
				h.stack.empty() ? "(empty)" : stack_names(h)[0]), {}, 0);
		return;
	}
	if (h.bypass || r.bypass)
	{
		sysctx &b = h.bypass ? h : r;
		int f = m_db.function_containing(b.bypass_pc);
		u32 retaddr = 0;
		mismatch("BYPASS", util::string_format("%s executed inside the original asm body of replaced function %s at %s "
				"(entry at %06X was bypassed); a branch or call targets an interior label. Stack: %s",
				b.name, func_name(f), m_db.describe_rom(b.bypass_pc, false), f >= 0 ? m_db.functions[f].start : 0,
				b.stack.empty() ? "(empty)" : stack_names(b)[0]), {}, retaddr);
		return;
	}
	if (m_halted || !r.stopped || !h.stopped)
		return;
	if (m_trap_phase == TRAP_ENTER)
	{
		compare_trap_entry();
		return;
	}
	if (m_parked)
	{
		handle_parked();
		return;
	}

	event last;
	bool matched = false;
	while (!r.queue.empty() && !h.queue.empty())
	{
		event a = r.queue.front(), b = h.queue.front();
		if (a.kind != b.kind || (a.kind != EV_IO && a.func != b.func) || (a.kind == EV_IO && (a.pc != b.pc || a.sp != b.sp)))
		{
			mismatch("SEQUENCE", util::string_format("event streams diverged: ref produced %s, hyb produced %s",
					event_text(a), event_text(b)), {}, 0);
			return;
		}
		r.queue.pop_front();
		h.queue.pop_front();
		for (sysctx *c : { &r, &h })
		{
			c->history.push_back(c == &r ? a : b);
			if (c->history.size() > 256)
				c->history.pop_front();
		}
		last = a;
		matched = true;
		m_events_matched++;
	}
	if (!r.queue.empty() || !h.queue.empty())
	{
		// One side produced more events at this boundary; let the other catch up.
		if (r.queue.empty())
			resume(r);
		if (h.queue.empty())
			resume(h);
		return;
	}
	if (!matched)
	{
		if (m_inj_active >= 0 && r.at_sentinel && h.at_sentinel)
		{
			// an injected (non-replaced, so event-less) call returned in both systems
			event e;
			e.kind = EV_EXIT;
			e.func = m_injects[m_inj_active].func;
			full_sync(e);
			return;
		}
		resume(r);
		resume(h);
		return;
	}
	if (last.kind == EV_IO)
	{
		if (m_inj_active >= 0 && m_injects[m_inj_active].until >= 0)
		{
			mismatch("INJECT_TARGET", "forwarding stub attempted synchronized I/O before reaching its callee", {}, 0);
			return;
		}
		// Audio and timing-sensitive register writes take effect at the rendezvous, outside
		// either CPU's timeslice. Do not compare general state in the middle of an instruction.
		m_ref->apply_pending_io();
		m_hyb->apply_pending_io();
		if (m_cfg.trace_events)
			osd_printf_info("s2v: iosync frame %u %s @%s\n", m_frame, event_text(last), machine().time().as_string(9));
		resume(r);
		resume(h);
		return;
	}
	full_sync(last);
}

void s2verify_state::full_sync(const event &last)
{
	sysctx &r = m_ctx[0], &h = m_ctx[1];
	m_full_syncs++;
	m_one_sided = 0;
	bool trace_started = false;
	if (!m_tracing && m_cfg.trace_from_sync && m_full_syncs >= m_cfg.trace_from_sync)
	{
		start_trace();
		trace_started = m_tracing;
	}
	if (m_tracing)
		for (int i = 0; i < 2; i++)
		{
			trace_note(i, util::string_format("S %u %u %s", unsigned(m_full_syncs), m_frame, event_text(last)));
			// the instruction each CPU is stopped in front of will run without another hook call
			if (trace_started)
				trace_insn(i, u32(m_ctx[i].sys->maincpu().state_int(STATE_GENPCBASE)) & 0xffffff);
		}
	if (m_cfg.trace_events)
		osd_printf_info("s2v: sync %u frame %u %s @%s\n", unsigned(m_full_syncs), m_frame, event_text(last), machine().time().as_string(9));

	if (m_cstack_violation)
	{
		mismatch("CSTACK", util::string_format("the original game wrote $%06X at %s, inside the region the hybrid uses as its private C "
				"stack ($%06X-$%06X); choose another region (manifest \"c_stack\")", m_cstack_violation_addr,
				m_db.describe_rom(m_cstack_violation_pc, false), m_db.cstack_start, m_db.cstack_end - 1), {}, 0);
		return;
	}
	if (last.kind == EV_INJECT_BOUNDARY && last.func != m_injects[m_inj_active].until)
	{
		mismatch("INJECT_TARGET", util::string_format("expected transfer to %s, got %s",
				func_name(m_injects[m_inj_active].until), event_text(last)), {}, 0);
		return;
	}
	std::vector<diff_entry> diffs;
	u32 total = 0;
	if (!compare_state(last, diffs, total))
	{
		bool regs_only = std::all_of(diffs.begin(), diffs.end(), [] (auto &d) { return d.area == "REG"; });
		mismatch(regs_only ? "REGS" : "STATE", util::string_format("state differs at %s", event_text(last)), std::move(diffs), total);
		return;
	}
	m_first_sync = false;
	m_out_status = 0;
	set_digits(m_out_syncs, m_full_syncs);
	m_last_good.valid = true;
	m_last_good.ev = last;
	m_last_good.frame = m_frame;
	m_last_good.sync = m_full_syncs;
	m_last_good.time = machine().time();
	m_last_good.ref_stack = stack_names(r);
	m_last_good.hyb_stack = stack_names(h);

	if (last.kind == EV_INJECT_BOUNDARY || (m_inj_active >= 0 && r.at_sentinel && h.at_sentinel))
	{
		// Either the call returned, or both systems stopped before the requested callee.
		inject_restore(true);
		return;
	}
	if (last.kind == EV_ENTRY && last.func == m_vint_func)
	{
		on_frame();
		if (m_finished || m_halted)
			return;
	}
	if (last.kind == EV_ENTRY && last.func >= 0 && m_entry_sync[last.func])
	{
		u32 const n = ++m_entry_count[last.func];
		for (size_t g = 0; g < m_syncs.size(); g++)
		{
			auto &sp = m_syncs[g];
			if (sp.fired || sp.func != last.func || sp.nth != n)
				continue;
			sp.fired = true;
			sp.base = m_frame;
			for (auto &pc : m_pad_changes)       // earlier phases' inputs still to come: cancelled
				if (pc.group <= int(g) && !pc.cancelled && pad_frame(pc) > m_frame)
					pc.cancelled = true;
		}
		for (auto &ep : m_entry_pokes)
			if (ep.func == last.func && ep.nth == n)
				for (auto &c : m_ctx)
				{
					address_space &space = c.sys->maincpu().space(AS_PROGRAM);
					u32 addr = ep.p.addr;
					if (ep.areg >= 0)
					{
						auto &cpu = c.sys->maincpu();
						u32 base = u32(cpu.state_int(M68K_A0 + ep.areg));
						// Entered at a canonical C function: the register is one of its C arguments
						// (cdecl on the stack: return address at SP, argument i at SP + 4 + 4i).
						auto const &fi = m_db.functions[last.func];
						s8 const arg = fi.canon_reg_arg[8 + ep.areg];
						if (c.is_hyb && fi.canon_addr && (u32(cpu.state_int(STATE_GENPCBASE)) & 0xffffff) == fi.canon_addr && arg >= 0)
							base = space.read_dword((u32(cpu.state_int(M68K_SP)) + 4 + 4 * arg) & 0xffffff);
						addr = (base + addr) & 0xffffff;
					}
					if (ep.p.size == 1) space.write_byte(addr, ep.p.value);
					else if (ep.p.size == 2) space.write_word(addr, ep.p.value);
					else space.write_dword(addr, ep.p.value);
					if (c.is_hyb)
						ntrace_poke(c, addr, ep.p.size, ep.p.value);
				}
	}

	auto &rc = r.sys->maincpu(), &hc = h.sys->maincpu();
	if (rc.irq_gate_closed() || hc.irq_gate_closed())
	{
		int const lr = rc.acceptable_irq_level(), lh = hc.acceptable_irq_level();
		if (lr != lh)
		{
			mismatch("IRQ", util::string_format("pending interrupt differs at %s: ref level %d, hyb level %d", event_text(last), lr, lh), {}, 0);
			return;
		}
		if (lr)
		{
			take_irq_both(&last);
			return;
		}
		if (last.kind == EV_IDLE)
		{
			// The idle point is the loop head, reached before the loop condition is evaluated.
			// Let both systems run one more iteration; park only if they come straight back.
			if (!(m_last_idle_sync + 1 == m_full_syncs && m_last_idle_pc == last.pc))
			{
				m_last_idle_sync = m_full_syncs;
				m_last_idle_pc = last.pc;
				resume(r);
				resume(h);
				return;
			}
			m_parked = true;
			m_parked_checks = 0;
			m_irq_grace = false;
			return; // stay stopped until an interrupt arrives (irq_changed)
		}
	}
	if (last.kind == EV_ENTRY && last.func == m_vint_func)
	{
		maybe_checkpoint();
		if (start_trap_if_due() || start_injection_if_due())
			return;
	}
	resume(r);
	resume(h);
}

static u64 ntrace_fnv(u64 h, u8 b) { return (h ^ b) * 0x100000001b3ULL; }

// One line per V_Int entry of the hybrid: the frame, the event count, and FNV-1a hashes of RAM
// (without the system stack, $FFFCC0-$FFFDFF, which the hybrid's C does not use), VRAM, CRAM, VSRAM.
void s2verify_state::ntrace_frame(sysctx &c)
{
	u16 const *ram = c.sys->ram();
	u64 hr = 0xcbf29ce484222325ULL, hv = hr, hc = hr, hs = hr;
	for (u32 w = 0; w < 0x8000; w++)
	{
		u32 const a = w * 2;
		if (a >= 0xfcc0 && a < 0xfe00)
			continue;
		hr = ntrace_fnv(ntrace_fnv(hr, ram[w] >> 8), ram[w] & 0xff);
	}
	auto const v = c.sys->vdp().get_verify_state();
	for (u32 i = 0; i < v.vram_words; i++) hv = ntrace_fnv(ntrace_fnv(hv, v.vram[i] >> 8), v.vram[i] & 0xff);
	for (u32 i = 0; i < v.cram_words; i++) hc = ntrace_fnv(ntrace_fnv(hc, v.cram[i] >> 8), v.cram[i] & 0xff);
	for (u32 i = 0; i < v.vsram_words; i++) hs = ntrace_fnv(ntrace_fnv(hs, v.vsram[i] >> 8), v.vsram[i] & 0xff);
	fprintf(m_ntrace, "F %u %llu %016llx %016llx %016llx %016llx", m_frame, (unsigned long long)m_ntrace_ev,
			(unsigned long long)hr, (unsigned long long)hv, (unsigned long long)hc, (unsigned long long)hs);
	if (m_cfg.native_trace_sound)
		fprintf(m_ntrace, " %016llx", (unsigned long long)m_ntrace_sound);     // (a fifth hash: the sound writes)
	fputc('\n', m_ntrace);
	fflush(m_ntrace);   // (a pipe read live by the native verifier: sonic2c tools/s2v_live.py)
}

void s2verify_state::ntrace_poke(sysctx &c, u32 addr, int size, u32 value)
{
	if (m_ntrace)
		fprintf(m_ntrace, "P %llu %06X %d %X\n", (unsigned long long)m_ntrace_ev, unsigned(addr & 0xffffff), size, value);
}

void s2verify_state::take_irq_both(const event *last)
{
	if (m_ntrace)
		fprintf(m_ntrace, "I %llu %d %s\n", (unsigned long long)m_ntrace_ev, m_ctx[1].sys->maincpu().acceptable_irq_level(),
				!last ? "idle" : last->kind == EV_ENTRY ? "entry" : last->kind == EV_EXIT ? "exit" : last->kind == EV_IDLE ? "idle" : "other");
	for (auto &c : m_ctx)
	{
		auto &cpu = c.sys->maincpu();
		if (last && last->kind == EV_ENTRY)
		{
			c.guard_pc = u32(cpu.state_int(STATE_GENPCBASE)) & 0xffffff;
			c.guard_sp = u32(cpu.state_int(M68K_SP));
		}
		cpu.take_irq_at_boundary();
	}
	m_parked = false;
	resume(m_ctx[0]);
	resume(m_ctx[1]);
}

void s2verify_state::handle_parked()
{
	int const lr = m_ctx[0].sys->maincpu().acceptable_irq_level();
	int const lh = m_ctx[1].sys->maincpu().acceptable_irq_level();
	if (lr == lh)
	{
		m_irq_grace = false;
		if (lr)
			take_irq_both(nullptr);
		return;
	}
	if (!m_irq_grace)
	{
		// The two VDPs assert at the same emulated time but in sequence; give the other a moment.
		m_irq_grace = true;
		m_sync_timer->adjust(attotime::from_usec(80));
		return;
	}
	mismatch("IRQ", util::string_format("while idle, interrupt became pending in one system only: ref level %d, hyb level %d", lr, lh), {}, 0);
}

bool s2verify_state::io_defer(int idx, int reg, u16 data, u16 mem_mask)
{
	sysctx &c = m_ctx[idx];
	auto &cpu = c.sys->maincpu();
	(void)cpu;
	if (!m_enabled || m_halted || m_finished || !c.armed)
		return false;
	if (m_trap_phase == TRAP_ENTER || m_trap_phase == TRAP_RUN)
		return trap_error(util::string_format("%s attempted synchronized I/O during ErrorTrap", c.name));
	// Always (once armed) hold the write and rendezvous on it, so both Z80s stop and start on the same
	// cycle.  Applying it immediately is not slice-invariant: MAME's Z80 eats whole timeslices while the
	// bus is requested, and the two systems see different timeslice boundaries, which over a few
	// hundred frames shifts one Z80 by a cycle.  (Found with REF vs REF in focused mode.)
	// Compare only the byte(s) the device uses: PSG is on the low lane, while
	// 68k word writes to the Z80 control registers use the high lane.
	u16 const mask = reg == 2 ? 0xffff : (reg == 3 || mem_mask == 0x00ff) ? 0x00ff : 0xff00;
	queue_event(c, EV_IO, c.stack.empty() ? -1 : c.stack.back().func, reg, data & mask);
	stop(c);
	return true;
}

void s2verify_state::irq_changed(s2v_mdsys_device &)
{
	if (m_parked && !m_finished && !m_halted)
		m_sync_timer->adjust(attotime::zero);
}

TIMER_CALLBACK_MEMBER(s2verify_state::watchdog)
{
	if (m_finished || m_halted || !m_enabled || m_trap_phase == TRAP_ENTER || m_trap_phase == TRAP_RUN)
		return; // ErrorTrap has its own bounded entry and execution checks.
	// A 68000 stopped at a rendezvous keeps its local time (it resumes at the rendezvous time exactly).
	// MAME's scheduler only handles a CPU that lags the timeslice target by less than a second (its
	// delta arithmetic drops whole seconds), so a CPU that waits for long (the other system running a
	// long loop: Sonic 1's PlaySegaSound busy-waits 1.6 s while the hybrid's C is done at once) eats
	// cycles from then on.  Both systems still resume at the same rendezvous time.
	for (auto &c : m_ctx)
		if (c.stopped && !c.eating && !c.bypass && machine().time() > c.arrival + attotime::from_msec(100))
		{
			c.sys->maincpu().suspend(SUSPEND_REASON_HALT, true);
			c.eating = true;
		}
	if (m_parked)
	{
		if (++m_parked_checks > m_cfg.starvation_frames * 2)
			mismatch("IRQ_STARVATION", "both systems are parked at an idle point but no interrupt has arrived for several frames "
					"(interrupts disabled or masked while waiting?)", {}, 0);
		return;
	}
	bool const synced = m_full_syncs != m_last_full_sync_count;
	// No rendezvous at all for a long time: both systems are running without reaching any event
	// (e.g. an injected call with bad inputs jumped into the weeds with interrupts masked).
	m_nosync_ticks = synced ? 0 : m_nosync_ticks + 1;
	if (m_nosync_ticks > (m_inj_active >= 0 ? 120u : m_cfg.hang_frames))
	{
		mismatch("HANG", util::string_format("no synchronization point for %u frames; ref PC is %s, hyb PC is %s",
				m_nosync_ticks, m_db.describe_rom(u32(m_ctx[0].sys->maincpu().state_int(STATE_GENPCBASE)), false),
				m_db.describe_rom(u32(m_ctx[1].sys->maincpu().state_int(STATE_GENPCBASE)), true)), {}, 0);
		return;
	}
	for (auto &c : m_ctx)
	{
		auto &cpu = c.sys->maincpu();
		// Any rendezvous since the last tick would have delivered a pending interrupt, so only a
		// stretch with no rendezvous at all counts as starvation.
		if (!synced && !c.stopped && cpu.irq_gate_closed() && cpu.acceptable_irq_level())
		{
			if (++c.starve == m_cfg.starvation_frames + 1)
			{
				// Long-running code with no function boundary (e.g. a decompressor) legitimately delays
				// a gated interrupt; that is symmetric between the two systems, so by default it is only
				// a warning.  A busy-wait that can never end is caught as a HANG or by the idle watchdog.
				std::string where = m_db.describe_rom(u32(cpu.state_int(STATE_GENPCBASE)), c.is_hyb);
				if (!m_cfg.starvation_is_error)
				{
					if (m_soft_warnings.size() < 50)
						m_soft_warnings.push_back(util::string_format("frame %u: %s held a pending interrupt for %u+ frames at %s (no function boundary to deliver it)",
								m_frame, c.name, c.starve, where));
					continue;
				}
				mismatch("IRQ_STARVATION", util::string_format("%s has had an interrupt pending for %u frames with no function boundary "
						"or idle point to deliver it at; PC is %s. If this is a busy-wait loop, add an idle point "
						"(meta/idle_points.json, or call s2v_idle from C).", c.name, c.starve, m_db.describe_rom(u32(cpu.state_int(STATE_GENPCBASE)), c.is_hyb)), {}, 0);
				return;
			}
		}
		else
			c.starve = 0;
	}
	bool const one_sided = m_ctx[0].stopped != m_ctx[1].stopped;
	if (one_sided && m_full_syncs == m_last_full_sync_count)
	{
		if (++m_one_sided > m_cfg.hang_frames)
		{
			sysctx &run = m_ctx[0].stopped ? m_ctx[1] : m_ctx[0];
			sysctx &wait = m_ctx[0].stopped ? m_ctx[0] : m_ctx[1];
			mismatch("HANG", util::string_format("%s has been waiting at %s for %u frames while %s runs without reaching the "
					"matching event; %s PC is %s", wait.name, wait.queue.empty() ? "?" : event_text(wait.queue.front()),
					m_cfg.hang_frames, run.name, run.name, m_db.describe_rom(u32(run.sys->maincpu().state_int(STATE_GENPCBASE)), run.is_hyb)), {}, 0);
		}
	}
	else
		m_one_sided = 0;
	m_last_full_sync_count = m_full_syncs;
}

void s2verify_state::on_frame()
{
	// The arm V_Int (first sync) is frame 0.
	if (m_frames_seen++)
		m_frame++;
	set_digits(m_out_frame, m_frame);

	u8 pads[2] = { m_cur_pad[0], m_cur_pad[1] };
	if (m_have_scenario)
	{
		// the latest change at or before this frame wins (sync groups count from their entry)
		u32 best[2] = { 0, 0 };
		int bestg[2] = { 0, 0 };
		bool have[2] = { false, false };
		for (auto &pc : m_pad_changes)
		{
			u32 const f = pad_frame(pc);
			if (pc.cancelled || f > m_frame)
				continue;
			// on a tie the later phase wins (a sync's release beats an earlier phase's change)
			if (!have[pc.port] || f > best[pc.port] || (f == best[pc.port] && pc.group >= bestg[pc.port]))
			{
				best[pc.port] = f;
				bestg[pc.port] = pc.group;
				have[pc.port] = true;
				pads[pc.port] = pc.buttons;
			}
		}
	}
	else
	{
		for (int p = 0; p < 2; p++)
		{
			u32 v = ~m_pads[p]->read() & 0xff; // active low input port -> active high
			pads[p] = v;
		}
	}
	for (int p = 0; p < 2; p++)
	{
		if (pads[p] != m_cur_pad[p] && m_record.is_open())
			m_record << "at " << m_frame << " pad" << (p + 1) << " " << buttons_text(pads[p]) << "\n";
		m_cur_pad[p] = pads[p];
		if (getenv("S2V_DEBUG_PAD") && pads[p])
			fprintf(stderr, "frame %u set_pad %d %02x\n", m_frame, p, pads[p]);
		m_ref->set_pad(p, pads[p]);
		m_hyb->set_pad(p, pads[p]);
	}
	for (u32 f : m_snap_frames)
		if (f == m_frame)
			machine().video().save_active_screen_snapshots();
	for (auto &pk : m_pokes)
		if (group_frame(pk.group, pk.frame) == m_frame)
			for (auto &c : m_ctx)
			{
				address_space &space = c.sys->maincpu().space(AS_PROGRAM);
				if (pk.size == 1) space.write_byte(pk.addr, pk.value);
				else if (pk.size == 2) space.write_word(pk.addr, pk.value);
				else space.write_dword(pk.addr, pk.value);
				if (c.is_hyb)
					ntrace_poke(c, pk.addr, pk.size, pk.value);
			}

	if (m_cfg.deep_compare_every_frames && (m_frame % m_cfg.deep_compare_every_frames) == 0)
	{
		std::vector<diff_entry> diffs;
		u32 total = 0;
		compare_z80(diffs, total);
		if (total)
		{
			if (m_cfg.compare_z80)
			{
				mismatch("STATE", util::string_format("Z80 RAM differs at frame %u", m_frame), std::move(diffs), total);
				return;
			}
			if (m_soft_warnings.size() < 50)
				m_soft_warnings.push_back(util::string_format("frame %u: Z80 RAM differs in %u bytes (first at %s)", m_frame, total, diffs[0].where));
		}
	}

	if ((m_end_frame && m_frame >= group_frame(m_end_group, m_end_frame)) || (m_cfg.max_frames && m_frame >= m_cfg.max_frames))
		finish_scenario();
}

void s2verify_state::finish_scenario()
{
	auto not_reached = [this] (const std::string &why) {
		m_mismatch_kind = "NOT_REACHED";
		m_mismatch_text = why;
		finish("fail");
	};
	if (m_trap_func >= 0 && m_trap_phase != TRAP_DONE)
	{
		not_reached("scenario ended before verifying ErrorTrap");
		return;
	}
	for (auto &n : m_expect_reached)
		for (int i = 0; i < int(m_db.functions.size()); i++)
			if (m_db.functions[i].name == n && !m_ctx[0].func_entries[i])
			{
				not_reached("expect_reached: " + n + " was never entered after arming");
				return;
			}
	for (auto &in : m_injects)
		if (in.done < in.count)
		{
			not_reached(util::string_format("only %u of %u injected calls were made before the end of the scenario: %s "
					"(raise per_frame or the end frame)", in.done, in.count, in.text));
			return;
		}
	finish("pass");
}

//-------------------------------------------------
//  comparison
//-------------------------------------------------

bool s2verify_state::compare_state(const event &last, std::vector<diff_entry> &diffs, u32 &total)
{
	sysctx &r = m_ctx[0], &h = m_ctx[1];
	auto &rc = r.sys->maincpu(), &hc = h.sys->maincpu();
	auto add = [&] (const char *area, const std::string &where, u32 addr, u32 a, u32 b) {
		total++;
		if (diffs.size() < 256)
			diffs.push_back({ area, where, addr, a, b });
	};

	bool const sp_comparable = r.span_depth == 0 && h.span_depth == 0;
	u32 const rsp = u32(rc.state_int(M68K_SP)), hsp = u32(hc.state_int(M68K_SP));

	// --- registers
	// An interrupt taken while inside replaced code starts from the replacement's registers (C locals,
	// the thunk's state), which legitimately differ.  The handler saves and restores them, so while any
	// interrupt frame sits above a replaced frame (and at the interrupt's exit back into replaced code)
	// registers are not compared; memory, VDP and everything else still are.
	auto regs_tainted = [this] (const sysctx &c) {
		bool in_replaced = false;
		for (auto &fr : c.stack)
		{
			// (the interrupt handler may itself be replaced: what matters is that it interrupted replaced code)
			if (in_replaced && m_db.functions[fr.func].kind == FK_INTERRUPT)
				return true;
			if (fr.replaced)
				in_replaced = true;
		}
		return false;
	};
	bool skip_regs = regs_tainted(r) || regs_tainted(h);
	if (last.kind == EV_EXIT && last.func >= 0 && m_db.functions[last.func].kind == FK_INTERRUPT && (r.span_depth || h.span_depth))
		skip_regs = true;
	bool const forwarding = last.kind == EV_INJECT_BOUNDARY;
	if (!m_cfg.compare_regs)
	{
		// Canonical C: registers are no longer part of the interface, but the SR system byte
		// (interrupt mask, supervisor bit) still decides which interrupts are accepted.
		if (!m_first_sync && !skip_regs)
		{
			u32 const rsr = u32(rc.state_int(M68K_SR)), hsr = u32(hc.state_int(M68K_SR));
			if ((rsr & 0xff00) != (hsr & 0xff00))
				add("REG", "sr (system byte)", 16, rsr, hsr);
			// Cross-object leftovers: at the entry of a routine that reads them, the bits it reads must
			// be what the original leaves there.  Entered through its original address (register-file
			// code: a shim's caller, an injected call), the hybrid's registers hold them; entered at its
			// canonical C function (c_addr: RunObjects' direct dispatch, a C caller), the C leftover
			// record does (side file leftover_cell; include/s2/leftover.h struct cpu_leftovers: a2 at
			// +0, d2 at +4, big-endian longs).  A register the record does not hold is not compared there.
			if (m_cfg.compare_leftovers && last.kind == EV_ENTRY && last.func >= 0)
			{
				const contract &k = m_db.contract_for(last.func);
				const function_info &f = m_db.functions[last.func];
				u32 const hpc0 = u32(hc.state_int(STATE_GENPCBASE)) & 0xffffff;
				bool const at_orig = hpc0 == f.start;
				bool const at_canon = !at_orig && f.canon_addr && hpc0 == (f.canon_addr & 0xffffff) && m_db.leftover_cell;
				if (k.has_leftover && (at_orig || at_canon))
					for (int i = 0; i < 15; i++)
						if (k.leftover_in[i])
						{
							u32 b;
							if (at_orig)
								b = u32(hc.state_int(M68K_D0 + i));
							else
							{
								int const off = i == 8 + 2 ? 0 : i == 2 ? 4 : -1;
								if (off < 0)
									continue;
								address_space &hs = hc.space(AS_PROGRAM);
								b = 0;
								for (int j = 0; j < 4; j++)
									b = (b << 8) | hs.read_byte((m_db.leftover_cell + off + j) & 0xffffff);
							}
							u32 const a = u32(rc.state_int(M68K_D0 + i)) & k.leftover_in[i];
							b &= k.leftover_in[i];
							if (a != b)
								add("REG", reg_name(i) + (at_orig ? " (leftover)" : " (leftover record)"), i, a, b);
						}
			}
		}
	}
	else if (forwarding || (!m_first_sync && !skip_regs))
	{
		const contract &k = m_db.contract_for(last.func);
		u16 mask = forwarding ? 0x7fff : last.kind == EV_ENTRY ? k.in : last.kind == EV_EXIT ? k.out : 0;
		mask &= 0x7fff; // a7 handled below
		for (int i = 0; i < 15; i++)
			if (BIT(mask, i))
			{
				u32 a = u32(rc.state_int(M68K_D0 + i)), b = u32(hc.state_int(M68K_D0 + i));
				// A register holding the VDP status each system last read, differing only in its timing
				// bits (DMA busy, H/V blank, FIFO): the hybrid's free code reads it at another moment.
				if (!forwarding && a != b && (a >> 16) == (b >> 16) && u16(a) == r.last_vdp_status && u16(b) == h.last_vdp_status && !((a ^ b) & ~0x030eU))
					continue;
				if (a != b)
					add("REG", reg_name(i), i, a, b);
			}
		if (sp_comparable && rsp != hsp)
			add("REG", "sp", 15, rsp, hsp);
		u32 const rsr = u32(rc.state_int(M68K_SR)), hsr = u32(hc.state_int(M68K_SR));
		bool const ccr = forwarding || (last.kind == EV_ENTRY && k.ccr_in) || (last.kind == EV_EXIT && k.ccr_out);
		u32 const srmask = ccr ? 0xff1f : 0xff00;
		if ((rsr & srmask) != (hsr & srmask))
			add("REG", ccr ? "sr" : "sr (system byte)", 16, rsr, hsr);
		u32 const rpc = u32(rc.state_int(STATE_GENPCBASE)) & 0xffffff, hpc = u32(hc.state_int(STATE_GENPCBASE)) & 0xffffff;
		bool const hpc_in_c = m_db.new_code_end && hpc >= m_db.new_code_start && hpc < m_db.new_code_end;
		if (rpc != hpc && (forwarding || !hpc_in_c))
			add("REG", "pc", 17, rpc, hpc);
	}

	// --- RAM
	u64 dirty[16];
	for (int i = 0; i < 16; i++)
	{
		dirty[i] = r.dirty[i] | h.dirty[i];
		r.dirty[i] = h.dirty[i] = 0;
	}
	if (m_first_sync)
		std::fill(std::begin(dirty), std::end(dirty), ~u64(0));
	// Stack rule.  Outside replaced code both stacks must be identical above SP (live frames); below SP
	// is dead scratch.  Inside replaced code, the frames above the outermost replaced function's entry
	// SP (its return address and everything its asm callers saved) must still be identical, while the
	// replacement's own frames, the dead area and any interrupt frames taken meanwhile are exempt.
	auto span_floor = [] (const sysctx &c) -> u32 {
		for (auto &fr : c.stack)
			if (fr.replaced)
				return fr.entry_sp & 0xffffff;
		return 0;
	};
	u32 const rfloor = span_floor(r), hfloor = span_floor(h);
	u32 live_from = 0x1000000; // stack addresses at or above this are compared
	if (sp_comparable && rsp == hsp)
		live_from = rsp & 0xffffff;
	else if (rfloor && rfloor == hfloor)
		live_from = rfloor;
	auto ignored = [&] (u32 a24) -> bool {
		if (a24 >= m_db.cstack_start && a24 < m_db.cstack_end)
			return true; // the hybrid's private C stack
		for (auto &g : m_db.compare_ignore)
			if (a24 >= g.start && a24 < g.end)
				return !(g.rule == "stack" && a24 >= live_from);
		for (auto &g : m_cfg.extra_ignore)
			if (a24 >= g.start && a24 < g.end)
				return true;
		return false;
	};
	u16 const *rr = r.sys->ram(), *hr = h.sys->ram();
	for (int blk = 0; blk < 1024; blk++)
	{
		if (!BIT(dirty[blk >> 6], blk & 63))
			continue;
		u32 const w0 = blk * 32;
		if (!memcmp(rr + w0, hr + w0, 64))
			continue;
		for (u32 w = w0; w < w0 + 32; w++)
			if (rr[w] != hr[w])
				for (int b = 0; b < 2; b++)
				{
					u32 const a = 0xff0000 | (w * 2 + b);
					u8 const x = b ? rr[w] & 0xff : rr[w] >> 8, y = b ? hr[w] & 0xff : hr[w] >> 8;
					if (x != y && !ignored(a))
						add("RAM", m_db.describe_ram(a), a, x, y);
				}
	}

	// --- VDP
	auto const vr = r.sys->vdp().get_verify_state(), vh = h.sys->vdp().get_verify_state();
	if (r.vdp_dirty || h.vdp_dirty || m_first_sync)
	{
		for (u32 i = 0; i < vr.vram_words; i++)
			if (vr.vram[i] != vh.vram[i])
			{
				u16 const x = vr.vram[i], y = vh.vram[i];
				bool tolerated = false;
				bool mode_ok = m_cfg.vram_tile0_flip_modes.empty();
				if (!mode_ok)
				{
					u32 const a = m_cfg.vram_tile0_flip_mode_addr;
					u8 const mode = u8((a & 1 ? rr[a >> 1] & 0xff : rr[a >> 1] >> 8) & m_cfg.vram_tile0_flip_mode_mask);
					for (u8 v : m_cfg.vram_tile0_flip_modes)
						mode_ok |= mode == v;
				}
				if (mode_ok && !(x & 0x07ff) && !(y & 0x07ff) && !((x ^ y) & ~0x1800))
					for (auto &g : m_cfg.vram_tile0_flip)
						if (i * 2 >= g.start && i * 2 < g.end)
							tolerated = true;
				if (!tolerated)
					add("VRAM", m_db.describe_vram(i * 2), i * 2, x, y);
			}
		for (u32 i = 0; i < vr.cram_words; i++)
			if (vr.cram[i] != vh.cram[i])
				add("CRAM", util::string_format("palette line %u color %u", i / 16, i % 16), i * 2, vr.cram[i], vh.cram[i]);
		for (u32 i = 0; i < vr.vsram_words; i++)
			if (vr.vsram[i] != vh.vsram[i])
				add("VSRAM", util::string_format("VSRAM $%02X", i * 2), i * 2, vr.vsram[i], vh.vsram[i]);
		for (u32 i = 0; i < 24; i++)
			if (vr.regs[i] != vh.regs[i])
				add("VDPREG", util::string_format("VDP register $%02X", i), i, vr.regs[i], vh.regs[i]);
		for (u32 i = 0; i < vr.sat_cache_words; i++)
			if (vr.sat_cache[i] != vh.sat_cache[i])
				add("VDP", util::string_format("internal sprite table cache word %u", i), i, vr.sat_cache[i], vh.sat_cache[i]);
		r.vdp_dirty = h.vdp_dirty = false;
	}
	if (vr.code != vh.code) add("VDP", "command code", 0, vr.code, vh.code);
	if (vr.address != vh.address) add("VDP", "address register", 0, vr.address, vh.address);
	if (vr.command_pending != vh.command_pending) add("VDP", "command pending (first word written)", 0, vr.command_pending, vh.command_pending);
	if (vr.vram_fill_pending != vh.vram_fill_pending) add("VDP", "VRAM fill pending", 0, vr.vram_fill_pending, vh.vram_fill_pending);
	if (vr.irq6_pending != vh.irq6_pending) add("VDP", "vertical interrupt pending", 0, vr.irq6_pending, vh.irq6_pending);
	if (vr.irq4_pending != vh.irq4_pending) add("VDP", "horizontal interrupt pending", 0, vr.irq4_pending, vh.irq4_pending);
	// The H-int line counter runs from the moment register 10 is written.  Replaced (C) code takes no
	// emulated time, so its register writes land earlier in the interval between two syncs than the
	// original's: the counter's phase can differ until the next vertical blank reloads it.  That is a
	// soft warning; an H-int actually taken at another time shows up as an event or state mismatch.
	if (vr.irq4counter != vh.irq4counter || vr.scanline_counter != vh.scanline_counter)
	{
		if (m_soft_warnings.size() < 50 && m_frame != m_hint_warned_frame)
		{
			m_hint_warned_frame = m_frame;
			m_soft_warnings.push_back(util::string_format("frame %u: VDP H-int counter / line counter phase differs (ref %u/%u, hyb %u/%u) at %s",
					m_frame, unsigned(vr.irq4counter), unsigned(vr.scanline_counter), unsigned(vh.irq4counter), unsigned(vh.scanline_counter),
					event_text(last)));
		}
	}
	if (vr.vblank_flag != vh.vblank_flag) add("VDP", "vblank flag (time alignment)", 0, vr.vblank_flag, vh.vblank_flag);

	// --- timing alignment (both 68000s must resume on the same cycle)
	equalize();
	if (rc.total_cycles() + rc.pending_cycles() != hc.total_cycles() + hc.pending_cycles())
		add("TIME", "68000 total cycles (incl. pending stall)", 0, u32(rc.total_cycles() + rc.pending_cycles()), u32(hc.total_cycles() + hc.pending_cycles()));
	if (r.sys->z80().pc() != h.sys->z80().pc())
		add("Z80", "Z80 PC", 0, r.sys->z80().pc(), h.sys->z80().pc());
	if (r.sys->z80().total_cycles() != h.sys->z80().total_cycles())
		add("TIME", "Z80 total cycles", 0, u32(r.sys->z80().total_cycles()), u32(h.sys->z80().total_cycles()));

	// --- Z80 bus state (hard)
	if (r.sys->z80_has_bus() != h.sys->z80_has_bus()) add("Z80", "Z80 bus request state", 0, r.sys->z80_has_bus(), h.sys->z80_has_bus());
	if (r.sys->z80_is_reset() != h.sys->z80_is_reset()) add("Z80", "Z80 reset state", 0, r.sys->z80_is_reset(), h.sys->z80_is_reset());
	if (r.sys->z80_bank() != h.sys->z80_bank()) add("Z80", "Z80 68k bank", 0, r.sys->z80_bank(), h.sys->z80_bank());

	return total == 0;
}

void s2verify_state::compare_z80(std::vector<diff_entry> &diffs, u32 &total)
{
	u8 const *a = m_ref->z80_ram(), *b = m_hyb->z80_ram();
	if (!memcmp(a, b, 0x2000))
		return;
	for (u32 i = 0; i < 0x2000; i++)
		if (a[i] != b[i])
		{
			total++;
			if (diffs.size() < 256)
				diffs.push_back({ "Z80RAM", util::string_format("Z80 RAM $%04X", i), i, a[i], b[i] });
		}
}

//-------------------------------------------------
//  results
//-------------------------------------------------

void s2verify_state::mismatch(const std::string &kind, const std::string &text, std::vector<diff_entry> diffs, u32 total)
{
	if (m_finished)
		return;
	halt_both();
	m_out_status = 1;
	m_mismatch_kind = kind;
	m_mismatch_text = text;
	if (m_inj_active >= 0)
		m_mismatch_text += " [during an injected call: " + m_inj_desc + "]";
	m_diffs = std::move(diffs);
	m_total_diffs = total;
	if (m_cfg.on_mismatch == "break" && (machine().debug_flags & DEBUG_FLAG_ENABLED))
	{
		m_status = "fail";
		write_report();
		print_summary();
		machine().debugger().console().printf("s2verify: %s mismatch; both systems are halted. Type 's2v' for commands.\n", kind);
		machine().debug_break();
		return;
	}
	finish("fail");
}

void s2verify_state::finish(const std::string &status)
{
	if (m_finished)
		return;
	m_finished = true;
	if (m_ntrace) fflush(m_ntrace);
	m_status = status;
	write_profile();
	m_out_status = status == "pass" ? 2 : 1;
	halt_both();
	stop_trace();
	write_report();
	machine().schedule_exit();
}

static std::string json_escape(const std::string &s)
{
	std::string o;
	for (char ch : s)
	{
		switch (ch)
		{
		case '"': o += "\\\""; break;
		case '\\': o += "\\\\"; break;
		case '\n': o += "\\n"; break;
		case '\t': o += "\\t"; break;
		default:
			if (u8(ch) < 0x20) o += util::string_format("\\u%04x", u8(ch));
			else o += ch;
		}
	}
	return o;
}

void s2verify_state::write_report()
{
	if (m_cfg.report.empty())
		return;
	auto q = [] (const std::string &s) { return "\"" + json_escape(s) + "\""; };
	auto strlist = [&] (const std::vector<std::string> &v) {
		std::string s = "[";
		for (size_t i = 0; i < v.size(); i++)
			s += (i ? ", " : "") + q(v[i]);
		return s + "]";
	};
	auto evjson = [&] (const event &e) {
		return util::string_format("{\"kind\": \"%s\", \"function\": %s, \"pc\": \"0x%06X\", \"sp\": \"0x%06X\", \"seq\": %u, \"frame\": %u%s}",
				ev_names[e.kind], q(func_name(e.func)), e.pc & 0xffffff, e.sp & 0xffffff, unsigned(e.seq), e.frame, e.abnormal ? ", \"unwound\": true" : "");
	};
	std::ostringstream o;
	o << "{\n";
	o << " \"status\": " << q(m_status) << ",\n";
	o << " \"mode\": " << q(m_cfg.mode) << ",\n";
	o << " \"frames\": " << m_frame << ",\n";
	o << " \"full_syncs\": " << m_full_syncs << ",\n";
	o << " \"events_matched\": " << m_events_matched << ",\n";
	o << " \"emulated_time\": " << q(machine().time().as_string(6)) << ",\n";
	if (!m_mismatch_kind.empty())
	{
		o << " \"mismatch\": {\n";
		o << "  \"kind\": " << q(m_mismatch_kind) << ",\n";
		o << "  \"text\": " << q(m_mismatch_text) << ",\n";
		o << "  \"frame\": " << m_frame << ",\n";
		o << "  \"total_diffs\": " << m_total_diffs << ",\n";
		o << "  \"diffs\": [";
		for (size_t i = 0; i < m_diffs.size(); i++)
		{
			auto &d = m_diffs[i];
			o << (i ? ",\n   " : "\n   ") << util::string_format("{\"area\": %s, \"where\": %s, \"addr\": \"0x%06X\", \"ref\": \"0x%X\", \"hyb\": \"0x%X\"}",
					q(d.area), q(d.where), d.addr, d.ref, d.hyb);
		}
		o << "\n  ],\n";
		for (int i = 0; i < 2; i++)
		{
			auto &c = m_ctx[i];
			auto &cpu = c.sys->maincpu();
			o << "  \"" << c.name << "\": {\"pc\": " << q(util::string_format("0x%06X", u32(cpu.state_int(STATE_GENPCBASE)) & 0xffffff)) << ", \"pc_sym\": " << q(m_db.describe_rom(u32(cpu.state_int(STATE_GENPCBASE)), c.is_hyb))
					<< ", \"pending\": [";
			for (size_t j = 0; j < c.queue.size(); j++)
				o << (j ? ", " : "") << evjson(c.queue[j]);
			o << "], \"stack\": " << strlist(stack_names(c)) << ", \"regs\": {";
			for (int r = 0; r < 16; r++)
				o << (r ? ", " : "") << "\"" << (r == 15 ? std::string("sp") : reg_name(r)) << "\": \"" << util::string_format("0x%08X", u32(cpu.state_int(r == 15 ? M68K_SP : M68K_D0 + r))) << "\"";
			o << ", \"sr\": \"" << util::string_format("0x%04X", u32(cpu.state_int(M68K_SR))) << "\"}, \"recent_events\": [";
			size_t start = c.history.size() > 32 ? c.history.size() - 32 : 0;
			for (size_t j = start; j < c.history.size(); j++)
				o << (j > start ? ",\n    " : "\n    ") << evjson(c.history[j]);
			o << "]}" << (i == 0 ? ",\n" : "\n");
		}
		o << " },\n";
	}
	if (m_last_good.valid)
	{
		o << " \"last_good\": {\"event\": " << evjson(m_last_good.ev) << ", \"frame\": " << m_last_good.frame << ", \"sync\": " << m_last_good.sync
				<< ", \"time\": " << q(m_last_good.time.as_string(9)) << ",\n  \"ref_stack\": " << strlist(m_last_good.ref_stack)
				<< ",\n  \"hyb_stack\": " << strlist(m_last_good.hyb_stack) << "},\n";
	}
	o << " \"injected_calls\": " << m_inj_calls << ",\n";
	o << " \"injected_boundaries\": [";
	bool first_boundary = true;
	for (auto const &in : m_injects)
		if (in.until >= 0)
		{
			o << (first_boundary ? "" : ", ") << "{\"source\": " << q(m_db.functions[in.func].name)
					<< ", \"target\": " << q(m_db.functions[in.until].name) << ", \"matched\": " << in.done << "}";
			first_boundary = false;
		}
	o << "],\n";
	if (m_trap_func >= 0)
	{
		o << " \"error_trap\": {\"frame\": " << m_trap_frame << ", \"vector\": 32"
		  << ", \"entry_matched\": " << (m_trap_phase >= TRAP_RUN ? "true" : "false")
		  << ", \"verified\": " << (m_trap_phase == TRAP_DONE ? "true" : "false");
		for (int i = 0; i < 2; i++)
			o << ", " << q(m_ctx[i].name) << ": {\"loop_pc\": " << q(util::string_format("0x%06X", m_trap[i].loop_pc))
			  << ", \"iterations\": " << m_trap[i].loops << ", \"z80_cycles\": " << m_trap[i].z80_elapsed << "}";
		o << "},\n";
	}
	o << " \"hyb_free_cycles\": " << m_ctx[1].sys->maincpu().free_cycles() << ",\n";
	o << " \"total_cycles\": [" << m_ctx[0].sys->maincpu().total_cycles() << ", " << m_ctx[1].sys->maincpu().total_cycles() << "],\n";
	o << " \"wait_time\": [" << m_ctx[0].wait_total.as_double() << ", " << m_ctx[1].wait_total.as_double() << "],\n";
	for (int w = 0; w < 2; w++)
		if (!m_waitstats[w].empty())
		{
			std::vector<std::pair<double, std::string>> v;
			for (auto &kv : m_waitstats[w]) v.emplace_back(kv.second, kv.first);
			std::sort(v.rbegin(), v.rend());
			o << " \"wait_by_event_" << w << "\": {";
			for (size_t i = 0; i < v.size() && i < 25; i++)
				o << (i ? ", " : "") << "\"" << v[i].second << "\": " << v[i].first;
			o << "},\n";
		}
	o << " \"checkpoints\": [";
	for (size_t i = 0; i < m_ckpts.size(); i++)
		o << (i ? ", " : "") << util::string_format("{\"frame\": %u, \"sync\": %u, \"file\": %s}", m_ckpts[i].frame, unsigned(m_ckpts[i].sync), q(m_ckpts[i].file));
	o << "],\n";
	o << " \"soft_warnings\": " << strlist(m_soft_warnings) << ",\n";
	o << " \"coverage\": {";
	bool first = true;
	for (int fi = 0; fi < int(m_db.functions.size()); fi++)
	{
		auto &f = m_db.functions[fi];
		if (!f.replaced)
			continue;
		// distinct instruction addresses of the original asm body executed by the reference
		u32 hit = 0;
		for (u32 a = f.start; a < f.end; a += 2)
			if (m_ctx[0].coverage.count(a))
				hit++;
		o << (first ? "\n  " : ",\n  ") << q(f.name) << ": {\"entries\": " << m_ctx[0].func_entries[fi]
				<< ", \"ref_body_addresses_hit\": " << hit << ", \"body_bytes\": " << (f.end - f.start) << ", \"hit\": [";
		bool fh = true;
		for (u32 a = f.start; a < f.end; a += 2)
			if (m_ctx[0].coverage.count(a))
			{
				o << (fh ? "" : ", ") << a;
				fh = false;
			}
		o << "]}";
		first = false;
	}
	o << "\n }\n}\n";
	std::ofstream f(m_cfg.report);
	f << o.str();
}

void s2verify_state::print_summary()
{
	if (!m_enabled)
		return;
	write_profile();
	if (m_status == "running")
	{
		m_status = "incomplete";
		write_report();
	}
	osd_printf_info("s2verify: %s after %u frames, %u syncs, %u events matched\n", m_status, m_frame, unsigned(m_full_syncs), unsigned(m_events_matched));
	if (!m_mismatch_kind.empty())
	{
		osd_printf_info("s2verify: %s: %s\n", m_mismatch_kind, m_mismatch_text);
		if (m_last_good.valid)
			osd_printf_info("s2verify: last good sync #%u at frame %u: %s\n", unsigned(m_last_good.sync), m_last_good.frame, event_text(m_last_good.ev));
		for (size_t i = 0; i < m_diffs.size() && i < 20; i++)
		{
			auto &d = m_diffs[i];
			osd_printf_info("  %-6s %-48s ref=%X hyb=%X\n", d.area, d.where, d.ref, d.hyb);
		}
		if (m_total_diffs > 20)
			osd_printf_info("  ... %u differences in total\n", m_total_diffs);
		for (auto &c : m_ctx)
		{
			auto names = stack_names(c);
			osd_printf_info("s2verify: %s PC %s, stack:", c.name, m_db.describe_rom(u32(c.sys->maincpu().state_int(STATE_GENPCBASE)), c.is_hyb));
			for (size_t i = 0; i < names.size() && i < 8; i++)
				osd_printf_info(" %s%s", i ? "<- " : "", names[i]);
			osd_printf_info("\n");
		}
	}
	if (!m_cfg.report.empty())
		osd_printf_info("s2verify: report written to %s\n", m_cfg.report);
}



//-------------------------------------------------
//  terminal ErrorTrap fixture
//-------------------------------------------------

bool s2verify_state::start_trap_if_due()
{
	if (m_trap_func < 0 || m_trap_phase != TRAP_PENDING || m_frame != m_trap_frame)
		return false;
	m_trap_sp = u32(m_ref->maincpu().state_int(M68K_SP));
	m_trap_pc = (m_trap_sp - 8) & 0xffffff;
	if ((m_trap_pc & 1) || m_trap_pc < 0xff0000 || (m_trap_sp & 0xffffff) < 0xff0008)
	{
		mismatch("ERROR_TRAP", "the fixture needs a valid reference game stack at V_Int", {}, 0);
		return true;
	}
	m_trap_phase = TRAP_ENTER;
	for (int i = 0; i < 2; i++)
	{
		auto &c = m_ctx[i];
		auto &cpu = c.sys->maincpu();
		if (!(cpu.state_int(M68K_SR) & 0x2000))
		{
			mismatch("ERROR_TRAP", "V_Int was not entered in supervisor mode", {}, 0);
			return true;
		}
		// V_Int may have interrupted translated C on its private stack. Give each CPU the
		// same supervisor SP in game RAM; this terminal fixture never resumes the game.
		// The TRAP itself must push SR and PC and read vector 32.
		cpu.space(AS_PROGRAM).write_word(m_trap_pc, TRAP_OP);
		cpu.set_state_int(M68K_SP, m_trap_sp);
		cpu.set_state_int(M68K_SR, TRAP_SR);
		cpu.set_irq_gate(true);
		cpu.set_state_int(STATE_GENPCBASE, m_trap_pc);
		set_boundary_map(i, true);
		trace_note(i, "# execute TRAP #0 from game stack scratch");
	}
	m_trap_timer->adjust(attotime::from_usec(2000)); // deadline for exception entry, not a success condition
	resume(m_ctx[0]);
	resume(m_ctx[1]);
	return true;
}

bool s2verify_state::trap_error(const std::string &text)
{
	// Hooks can run inside an instruction or a timeslice; report in timer context.
	m_trap_error = text;
	halt_both();
	m_sync_timer->adjust(attotime::zero, 2);
	return true;
}

bool s2verify_state::trap_boundary(int idx, u32 pc, u16 prev_op, u32 sp)
{
	auto &c = m_ctx[idx];
	auto &p = m_trap[idx];
	auto const &fn = m_db.functions[m_trap_func];
	unsigned const step = p.steps++;
	if (m_trap_phase == TRAP_ENTER)
	{
		if (!step && pc == m_trap_pc)
			return false;
		// (pure layout: the TRAP #0 vector points at the hybrid's ErrorTrap wrapper itself)
		u32 const entry = c.is_hyb && m_db.no_patches ? fn.impl_addr : fn.start;
		if (step == 1 && pc == entry && prev_op == TRAP_OP && sp == m_trap_sp - 6)
		{
			stop(c);
			return true;
		}
		return trap_error(util::string_format("%s did not enter ErrorTrap from TRAP #0: PC $%06X, previous opcode $%04X, SP $%08X",
				c.name, pc, prev_op, sp));
	}

	if (!idx)
	{
		// The stopped-in-front-of instruction (the first NOP) executes before the next hook.
		static constexpr u16 op[] = { 0x4e71, 0x4e71, 0x60fa };
		if (pc != fn.start + 2 * ((step + 1) % 3) || prev_op != op[step % 3] || sp != m_trap_sp - 6)
			return trap_error(util::string_format("ref escaped its ErrorTrap loop at PC $%06X (previous opcode $%04X)", pc, prev_op));
		c.coverage[fn.start + 2 * (step % 3)]++;
		if (pc != fn.start)
			return false;
	}
	else if (!p.loop_pc)
	{
		// The normal patched entry must jump to its wrapper. Follow only that wrapper's
		// prologue, and identify ErrorTrap_c by its actual JSR from the wrapper into C.
		if (!step && !m_db.no_patches && (pc != fn.impl_addr || prev_op != 0x4ef9))
			return trap_error(util::string_format("hyb ErrorTrap did not jump to its C wrapper: PC $%06X", pc));
		if (step < 32 && pc >= fn.impl_addr && pc < m_trap_wrapper_end)
			return false;
		if (step < 32 && prev_op == 0x4eb9 && pc >= m_db.new_code_start && pc < fn.impl_addr)
		{
			p.loop_pc = pc;
			return false;
		}
		return trap_error(util::string_format("hyb ErrorTrap escaped or stalled in its wrapper at PC $%06X", pc));
	}
	else if (pc != p.loop_pc || prev_op != 0x60fe)
		return trap_error(util::string_format("hyb escaped its ErrorTrap C loop at PC $%06X (previous opcode $%04X, loop $%06X)",
				pc, prev_op, p.loop_pc));

	p.loops++;
	p.last_loop = c.sys->maincpu().local_time();
	return false;
}

void s2verify_state::compare_trap_entry()
{
	auto const &fn = m_db.functions[m_trap_func];
	for (int i = 0; i < 2; i++)
	{
		auto &c = m_ctx[i];
		auto &cpu = c.sys->maincpu();
		auto &space = cpu.space(AS_PROGRAM);
		u32 const sp = u32(cpu.state_int(M68K_SP)) & 0xffffff;
		u32 const vector = space.read_dword(TRAP_VECTOR), saved_pc = space.read_dword(sp + 2);
		u16 const sr = u16(cpu.state_int(M68K_SR)), saved_sr = space.read_word(sp);
		u32 const want_vector = c.is_hyb && m_db.no_patches ? fn.impl_addr : fn.start;   // (pure layout: the wrapper)
		if (vector != want_vector || saved_pc != m_trap_pc + 2 || saved_sr != TRAP_SR || sr != TRAP_SR)
		{
			mismatch("ERROR_TRAP", util::string_format("%s bad TRAP #0 frame: vector $%08X, SR $%04X, saved SR $%04X, saved PC $%08X",
					c.name, vector, sr, saved_sr, saved_pc), {}, 0);
			return;
		}
	}
	event const entry{ EV_TRAP_ENTRY, false, m_trap_func, fn.start, m_trap_sp - 6, 0, m_frame };
	std::vector<diff_entry> diffs;
	u32 total = 0;
	if (!compare_state(entry, diffs, total))
	{
		mismatch("ERROR_TRAP", "machine state differs at TRAP #0 entry", std::move(diffs), total);
		return;
	}
	m_trap_phase = TRAP_RUN;
	for (int i = 0; i < 2; i++)
	{
		auto &c = m_ctx[i];
		c.func_entries[m_trap_func]++;
		m_trap[i].steps = 0;
		m_trap[i].z80_cycles = c.sys->z80().total_cycles();
		m_trap[i].z80_r = u32(c.sys->z80().state_int(Z80_R));
		m_trap[i].z80_pc = c.sys->z80().pc();
		trace_note(i, "# matched TRAP #0 exception entry");
	}
	m_trap[0].loop_pc = fn.start;
	// In normal lockstep C is free. A free infinite loop would monopolize the scheduler
	// until the core's free-run limit; charge cycles during this terminal observation only.
	m_hyb->maincpu().set_free_region(0, 0);
	m_trap_timer->adjust(attotime::from_usec(2000));
	resume(m_ctx[0]);
	resume(m_ctx[1]);
}

TIMER_CALLBACK_MEMBER(s2verify_state::finish_trap)
{
	if (m_finished || m_halted)
		return;
	if (m_trap_phase == TRAP_ENTER)
	{
		mismatch("ERROR_TRAP", util::string_format("TRAP #0 entry deadline: ref %u and hyb %u boundaries observed",
				m_trap[0].steps, m_trap[1].steps), {}, 0);
		return;
	}
	for (int i = 0; i < 2; i++)
	{
		auto &c = m_ctx[i];
		auto &p = m_trap[i];
		auto &z80 = c.sys->z80();
		if (p.loops < 8 || p.last_loop + attotime::from_usec(25) < machine().time())
		{
			mismatch("ERROR_TRAP", util::string_format("%s stopped making progress in its ErrorTrap loop (%u iterations)", c.name, p.loops), {}, 0);
			return;
		}
		p.z80_elapsed = z80.total_cycles() - p.z80_cycles;
		// Total cycles alone are not evidence of execution (a suspended CPU can eat cycles).
		if (!c.sys->z80_has_bus() || c.sys->z80_is_reset() || z80.suspended() || z80.state_int(Z80_HALT) ||
				!p.z80_elapsed || (z80.state_int(Z80_R) == p.z80_r && z80.pc() == p.z80_pc))
		{
			mismatch("ERROR_TRAP", util::string_format("%s Z80 did not continue executing during ErrorTrap", c.name), {}, 0);
			return;
		}
	}
	m_trap_phase = TRAP_DONE;
	finish_scenario();
}

//-------------------------------------------------
//  injected calls
//-------------------------------------------------

bool s2verify_state::start_injection_if_due(int first, bool boundary_only)
{
	if (m_inj_active >= 0 || m_finished || m_halted)
		return false;
	for (int i = first; i < int(m_injects.size()); i++)
	{
		auto &in = m_injects[i];
		if (in.frame <= m_frame && in.done < in.count)
		{
			if (boundary_only && in.until < 0)
				return false;
			// snapshot both systems (stopped at the V_Int entry, identical) so each call starts from the
			// real game state and the game continues unchanged afterwards
			for (int s = 0; s < 2; s++)
			{
				auto &cpu = m_ctx[s].sys->maincpu();
				auto &sn = m_inj_snap[s];
				for (int r = 0; r < 15; r++)
					sn.regs[r] = u32(cpu.state_int(M68K_D0 + r));
				sn.regs[15] = u32(cpu.state_int(M68K_SP));
				sn.sr = u32(cpu.state_int(M68K_SR));
				sn.pc = u32(cpu.state_int(STATE_GENPCBASE));
				auto const &c = m_ctx[s];
				sn.ram.assign(c.sys->ram(), c.sys->ram() + 0x8000);
				if (s == 1 && m_db.leftover_cell)
				{
					address_space &sp = cpu.space(AS_PROGRAM);
					for (int i = 0; i < 16; i++)
						sn.leftover[i] = sp.read_byte((m_db.leftover_cell + i) & 0xffffff);
				}
				if (in.until >= 0)
				{
					sn.stack = c.stack;
					sn.span_depth = c.span_depth;
					sn.guard_pc = c.guard_pc;
					sn.guard_sp = c.guard_sp;
					set_boundary_map(s, true);
				}
			}
			m_inj_active = i;
			m_inj_left = std::min(in.per_frame, in.count - in.done);
			inject_one();
			return true;
		}
	}
	return false;
}

void s2verify_state::inject_one()
{
	auto &in = m_injects[m_inj_active];
	auto const &fn = m_db.functions[in.func];
	u32 vals[15];
	bool set[15] = {};
	for (auto &rs : in.regs)
	{
		u32 v = rs.value;
		if (rs.kind == reg_spec::RAND)
			v = u32(xorshift(in.rng)) & rs.mask;
		else if (rs.kind == reg_spec::OBJ)
		{
			u32 const slots = std::max<u32>(1, (m_db.object_ram_end - m_db.object_ram_base) / m_db.object_size);
			v = 0xff000000 | (m_db.object_ram_base + (u32(xorshift(in.rng)) % slots) * m_db.object_size);
		}
		vals[rs.reg] = v;
		set[rs.reg] = true;
	}
	u8 const ccr = in.rand_ccr ? u8(xorshift(in.rng) & 0x1f) : 0;
	std::vector<u8> fillbytes;
	for (auto &fs : in.fills)
		for (u32 i = 0; i < fs.len; i++)
			fillbytes.push_back(u8(xorshift(in.rng)) & fs.mask);
	m_inj_desc = util::string_format("%s call %u/%u (%s):", fn.name, in.done + 1, in.count, in.text);
	for (int r = 0; r < 15; r++)
		if (set[r])
			m_inj_desc += util::string_format(" %s=$%08X", reg_name(r), vals[r]);
	for (int s = 0; s < 2; s++)
	{
		auto &c = m_ctx[s];
		auto &cpu = c.sys->maincpu();
		auto &sn = m_inj_snap[s];
		address_space &space = cpu.space(AS_PROGRAM);
		for (int r = 0; r < 15; r++)
			if (set[r])
				cpu.set_state_int(M68K_D0 + r, vals[r]);
		size_t k = 0;
		for (auto &fs : in.fills)
		{
			u32 const base = (fs.reg >= 0 ? (set[fs.reg] ? vals[fs.reg] : sn.regs[fs.reg]) : fs.addr) + fs.off;
			for (u32 i = 0; i < fs.len; i++)
				space.write_byte((base + i) & 0xffffff, fillbytes[k++]);
		}
		if (in.rand_ccr)
			cpu.set_state_int(M68K_SR, (sn.sr & 0xff00) | ccr);
		u32 const sp = sn.regs[15] - 4;
		space.write_dword(sp & 0xffffff, INJECT_SENTINEL);   // return address
		cpu.set_state_int(M68K_SP, sp);
		// pure layout: the hybrid's original entry is not patched, so enter the replacement itself
		cpu.set_state_int(STATE_GENPCBASE, c.is_hyb && m_db.no_patches && fn.replaced ? fn.impl_addr : fn.start);
		m_inj_steps[s] = 0;
		cpu.clear_boundary_skip();
		c.at_sentinel = false;
	}
	m_inj_calls++;
	resume(m_ctx[0]);
	resume(m_ctx[1]);
}

void s2verify_state::inject_restore(bool resume_game)
{
	auto &in = m_injects[m_inj_active];
	in.done++;
	m_inj_left--;
	for (int s = 0; s < 2; s++)
	{
		auto &c = m_ctx[s];
		auto &cpu = c.sys->maincpu();
		auto &sn = m_inj_snap[s];
		std::copy(sn.ram.begin(), sn.ram.end(), c.sys->ram());
		if (s == 1 && m_db.leftover_cell)
		{
			address_space &sp = cpu.space(AS_PROGRAM);
			for (int i = 0; i < 16; i++)
				sp.write_byte((m_db.leftover_cell + i) & 0xffffff, sn.leftover[i]);
		}
		std::fill(std::begin(c.dirty), std::end(c.dirty), ~u64(0));
		for (int r = 0; r < 15; r++)
			cpu.set_state_int(M68K_D0 + r, sn.regs[r]);
		cpu.set_state_int(M68K_SP, sn.regs[15]);
		cpu.set_state_int(M68K_SR, sn.sr);
		if (in.until >= 0)
		{
			c.stack = sn.stack;
			c.span_depth = sn.span_depth;
			c.guard_pc = sn.guard_pc;
			c.guard_sp = sn.guard_sp;
			update_gate(c);
		}
		cpu.set_irq_gate(cpu.irq_gate_closed());   // re-evaluate interrupts for the restored SR
		c.at_sentinel = false;
	}
	if (m_inj_left > 0 && in.done < in.count)
	{
		inject_one();
		return;
	}
	// batch finished: continue the game from where it was (the V_Int entry)
	for (int s = 0; s < 2; s++)
	{
		auto &cpu = m_ctx[s].sys->maincpu();
		cpu.set_state_int(STATE_GENPCBASE, m_inj_snap[s].pc);
		if (in.until >= 0)
			set_boundary_map(s, false);
		cpu.clear_boundary_skip();
	}
	int const next = m_inj_active + 1;
	m_inj_active = -1;
	m_inj_desc.clear();
	if (resume_game)
	{
		// Other due boundary directives can use this same game snapshot, without
		// running a V-Int between stubs or re-running any directive's per-frame quota.
		if (in.until >= 0 && start_injection_if_due(next, true))
			return;
		resume(m_ctx[0]);
		resume(m_ctx[1]);
	}
}

//-------------------------------------------------
//  checkpoints: harness state serialization
//-------------------------------------------------

namespace {
struct ser_writer
{
	std::vector<u8> &buf; u32 pos = 0; bool overflow = false;
	ser_writer(std::vector<u8> &b) : buf(b) { }
	void bytes(const void *p, u32 n) { if (pos + n > buf.size()) { overflow = true; return; } memcpy(&buf[pos], p, n); pos += n; }
	template <typename T> void v(const T &x) { bytes(&x, sizeof(T)); }
};
struct ser_reader
{
	const std::vector<u8> &buf; u32 pos = 0, len; bool bad = false;
	ser_reader(const std::vector<u8> &b, u32 l) : buf(b), len(l) { }
	void bytes(void *p, u32 n) { if (pos + n > len) { bad = true; memset(p, 0, n); return; } memcpy(p, &buf[pos], n); pos += n; }
	template <typename T> void v(T &x) { bytes(&x, sizeof(T)); }
};
} // anonymous namespace

void s2verify_state::harness_presave()
{
	ser_writer w(m_hstate);
	u32 const magic = 0x53325631; // 'S2V1'
	w.v(magic);
	for (auto &c : m_ctx)
	{
		u32 n = c.stack.size();
		w.v(n);
		for (auto &f : c.stack) { w.v(f.func); w.v(f.entry_sp); w.v(f.replaced); }
		w.v(c.span_depth);
		n = c.queue.size();
		w.v(n);
		for (auto &e : c.queue) w.v(e);
		n = c.history.size();
		w.v(n);
		for (auto &e : c.history) w.v(e);
		w.v(c.armed); w.v(c.stopped); w.v(c.seq);
		u64 at = c.arrival.as_attoseconds(); s32 as = c.arrival.seconds(); w.v(as); w.v(at);
		w.bytes(c.dirty, sizeof(c.dirty)); w.v(c.vdp_dirty); w.v(c.bypass); w.v(c.bypass_pc); w.v(c.starve);
		w.v(c.guard_pc); w.v(c.guard_sp); w.v(c.entries);
		n = c.func_entries.size();
		w.v(n);
		w.bytes(c.func_entries.data(), n * 4);
		n = c.coverage.size();
		w.v(n);
		for (auto &kv : c.coverage) { w.v(kv.first); w.v(kv.second); }
	}
	w.v(m_parked); w.v(m_parked_checks); w.v(m_irq_grace); w.v(m_first_sync);
	w.v(m_full_syncs); w.v(m_events_matched); w.v(m_frame); w.v(m_frames_seen); w.v(m_one_sided); w.v(m_last_full_sync_count);
	w.v(m_last_idle_sync); w.v(m_last_idle_pc); w.v(m_cur_pad); w.v(m_ckpt_resume);
	w.v(m_last_good.valid); w.v(m_last_good.ev); w.v(m_last_good.frame); w.v(m_last_good.sync);
	for (auto &in : m_injects) { w.v(in.done); w.v(in.rng); }
	w.v(m_inj_calls);
	if (m_trap_func >= 0)
		w.v(m_trap_phase);
	if (w.overflow)
		osd_printf_error("s2verify: harness state does not fit the checkpoint buffer; checkpoint will not restore correctly\n");
	m_hstate_len = w.overflow ? 0 : w.pos;
}

void s2verify_state::harness_postload()
{
	ser_reader r(m_hstate, m_hstate_len);
	u32 magic = 0;
	r.v(magic);
	if (magic != 0x53325631)
	{
		osd_printf_error("s2verify: checkpoint has no harness state\n");
		return;
	}
	for (auto &c : m_ctx)
	{
		u32 n = 0;
		r.v(n);
		c.stack.resize(n);
		for (auto &f : c.stack) { r.v(f.func); r.v(f.entry_sp); r.v(f.replaced); }
		r.v(c.span_depth);
		r.v(n);
		c.queue.resize(n);
		for (auto &e : c.queue) r.v(e);
		r.v(n);
		c.history.resize(n);
		for (auto &e : c.history) r.v(e);
		r.v(c.armed); r.v(c.stopped); r.v(c.seq);
		u64 at; s32 as; r.v(as); r.v(at); c.arrival = attotime(as, at);
		r.bytes(c.dirty, sizeof(c.dirty)); r.v(c.vdp_dirty); r.v(c.bypass); r.v(c.bypass_pc); r.v(c.starve);
		r.v(c.guard_pc); r.v(c.guard_sp); r.v(c.entries);
		r.v(n);
		c.func_entries.assign(n, 0);
		r.bytes(c.func_entries.data(), n * 4);
		r.v(n);
		c.coverage.clear();
		for (u32 i = 0; i < n; i++) { u32 k, v; r.v(k); r.v(v); c.coverage[k] = v; }
	}
	r.v(m_parked); r.v(m_parked_checks); r.v(m_irq_grace); r.v(m_first_sync);
	r.v(m_full_syncs); r.v(m_events_matched); r.v(m_frame); r.v(m_frames_seen); r.v(m_one_sided); r.v(m_last_full_sync_count);
	r.v(m_last_idle_sync); r.v(m_last_idle_pc); r.v(m_cur_pad); r.v(m_ckpt_resume);
	r.v(m_last_good.valid); r.v(m_last_good.ev); r.v(m_last_good.frame); r.v(m_last_good.sync);
	for (auto &in : m_injects) { r.v(in.done); r.v(in.rng); }
	r.v(m_inj_calls);
	if (m_trap_func >= 0)
	{
		// Automatic checkpoints are taken at V_Int, before installing the fixture.
		// Do not silently resume a manual save made partway through this terminal test.
		trap_phase saved_phase = TRAP_PENDING;
		if (r.pos < r.len)
			r.v(saved_phase);
		if (saved_phase != TRAP_PENDING)
			fatal_config("load a checkpoint from before the ErrorTrap fixture started");
		if (m_trap_phase != TRAP_PENDING)
		{
			for (int i = 0; i < 2; i++)
				set_boundary_map(i, false);
			if (m_cfg.zero_time_c)
				m_hyb->maincpu().set_free_region(0x100000, 0x400000);
			for (auto &probe : m_trap)
				probe = {};
			m_trap_phase = TRAP_PENDING;
		}
	}
	if (r.bad)
		osd_printf_error("s2verify: checkpoint harness state is truncated\n");
	osd_printf_info("s2verify: resumed from checkpoint at frame %u, sync %u\n", m_frame, unsigned(m_full_syncs));
	if (m_ckpt_resume)
	{
		m_ckpt_resume = false;
		m_sync_timer->adjust(attotime::zero, 1);
	}
	if (!m_tracing && m_cfg.trace_from_sync && m_full_syncs >= m_cfg.trace_from_sync)
		start_trace();
}

void s2verify_state::maybe_checkpoint()
{
	if (!m_cfg.checkpoint_every_frames || m_cfg.checkpoint_dir.empty() || !m_frame || (m_frame % m_cfg.checkpoint_every_frames))
		return;
	std::string const file = util::string_format("%s/ckpt_f%06u.sta", m_cfg.checkpoint_dir, m_frame);
	m_ckpt_resume = true;
	machine().immediate_save(file);
	m_ckpt_resume = false;
	m_ckpts.push_back({ m_frame, m_full_syncs, file });
	while (m_ckpts.size() > m_cfg.checkpoint_keep)
	{
		std::remove(m_ckpts.front().file.c_str());
		m_ckpts.pop_front();
	}
}

//-------------------------------------------------
//  instruction tracing
//-------------------------------------------------

void s2verify_state::start_trace()
{
	if (m_tracing || m_cfg.trace_dir.empty())
		return;
	for (int i = 0; i < 2; i++)
	{
		m_trace[i] = fopen(util::string_format("%s/%s.trace", m_cfg.trace_dir, m_ctx[i].name).c_str(), "w");
		// hook every instruction (the event flags are separate, so event detection is unchanged)
		std::fill(m_ctx[i].bitmap.begin(), m_ctx[i].bitmap.end(), ~0U);
	}
	m_tracing = true;
	osd_printf_info("s2verify: tracing every instruction from sync %u (frame %u)\n", unsigned(m_full_syncs), m_frame);
}

void s2verify_state::stop_trace()
{
	if (!m_tracing)
		return;
	m_tracing = false;
	for (auto &f : m_trace)
		if (f)
		{
			fclose(f);
			f = nullptr;
		}
}

void s2verify_state::trace_note(int idx, const std::string &text)
{
	if (m_trace[idx])
		fprintf(m_trace[idx], "%s\n", text.c_str());
}

void s2verify_state::trace_insn(int idx, offs_t pc)
{
	FILE *f = m_trace[idx];
	if (!f)
		return;
	if (++m_trace_lines > m_cfg.trace_max_lines)
	{
		if (m_trace_lines == m_cfg.trace_max_lines + 1)
			fprintf(f, "# trace_max_lines reached\n");
		return;
	}
	auto &cpu = m_ctx[idx].sys->maincpu();
	fprintf(f, "I %06X %u", pc, unsigned(cpu.total_cycles()));
	for (int r = 0; r < 16; r++)
		fprintf(f, " %08X", u32(cpu.state_int(M68K_D0 + r)));
	fprintf(f, " %04X\n", u32(cpu.state_int(M68K_SR)));
}


//-------------------------------------------------
//  profile mode
//-------------------------------------------------

void s2verify_state::prof_ram(offs_t offset, u16 mem_mask, bool write)
{
	auto &c = m_ctx[0];
	int const f = c.stack.empty() ? int(m_db.functions.size()) : c.stack.back().func;
	auto &st = m_prof[f];
	if (!st.ram)
	{
		st.ram = std::make_unique<u8[]>(0x10000);
		memset(st.ram.get(), 0, 0x10000);
	}
	u8 const bit = (write ? 2 : 1) << (m_prof_irq_depth ? 2 : 0);
	u32 const a = offset & 0xfffe;
	if (mem_mask & 0xff00)
		st.ram[a] |= bit;
	if (mem_mask & 0x00ff)
		st.ram[a + 1] |= bit;
}

void s2verify_state::write_profile()
{
	if (!m_profiling)
		return;
	std::ofstream o(m_cfg.profile);
	auto name = [this] (int f) -> std::string {
		if (f == -1) return "(top)";
		if (f == -2) return "(interrupt)";
		if (f >= int(m_db.functions.size())) return "(none)";
		return m_db.functions[f].name;
	};
	o << "{\n \"frames\": " << m_frame << ",\n \"functions\": {";
	bool first = true;
	for (int f = 0; f <= int(m_db.functions.size()); f++)
	{
		auto &st = m_prof[f];
		if (!st.entries && !st.ram)
			continue;
		o << (first ? "\n  " : ",\n  ") << "\"" << name(f) << "\": {\"entries\": " << st.entries << ", \"cycles\": " << st.cycles
				<< ", \"cycles_max\": " << st.cycles_max << ", \"regs_changed\": " << st.regs_changed << ", \"callers\": {";
		bool fc = true;
		for (auto &kv : st.callers)
		{
			o << (fc ? "" : ", ") << "\"" << name(kv.first) << "\": " << kv.second;
			fc = false;
		}
		o << "}, \"ram\": [";
		if (st.ram)
		{
			bool fr = true;
			for (u32 a = 0; a < 0x10000; )
			{
				u8 const fl = st.ram[a];
				u32 b = a + 1;
				while (b < 0x10000 && st.ram[b] == fl)
					b++;
				if (fl)
				{
					o << (fr ? "" : ", ") << "[" << (0xff0000 | a) << ", " << (b - a) << ", " << unsigned(fl) << "]";
					fr = false;
				}
				a = b;
			}
		}
		o << "]}";
		first = false;
	}
	o << "\n },\n \"coverage\": \"";
	// executed instruction addresses, one bit per word, $000000-$0FFFFF, hex
	for (u32 w = 0; w < 0x100000 / 2 / 32; w++)
		o << util::string_format("%08x", m_prof_cov[w]);
	o << "\"\n}\n";
	m_profiling = false; // write once
}

void s2verify_state::debug_command(const std::vector<std::string_view> &params)
{
	auto &con = machine().debugger().console();
	std::string sub = params.empty() ? "status" : std::string(params[0]);
	if (sub == "status")
	{
		con.printf("mode %s, status %s, frame %u, syncs %u, events matched %u\n", m_cfg.mode, m_status, m_frame, unsigned(m_full_syncs), unsigned(m_events_matched));
		if (!m_mismatch_kind.empty())
			con.printf("%s: %s\n", m_mismatch_kind, m_mismatch_text);
		if (m_last_good.valid)
			con.printf("last good sync #%u frame %u: %s\n", unsigned(m_last_good.sync), m_last_good.frame, event_text(m_last_good.ev));
	}
	else if (sub == "diff")
	{
		std::vector<diff_entry> d;
		u32 total = 0;
		event e = m_last_good.ev;
		bool fs = m_first_sync;
		m_first_sync = true; // full compare
		for (auto &c : m_ctx) std::fill(std::begin(c.dirty), std::end(c.dirty), ~u64(0));
		compare_state(e, d, total);
		m_first_sync = fs;
		for (auto &x : d)
			con.printf("%-6s %-48s ref=%X hyb=%X\n", x.area, x.where, x.ref, x.hyb);
		con.printf("%u differences\n", total);
	}
	else if (sub == "stack")
	{
		for (auto &c : m_ctx)
		{
			con.printf("%s: PC %s\n", c.name, m_db.describe_rom(u32(c.sys->maincpu().state_int(STATE_GENPCBASE)), c.is_hyb));
			for (auto &n : stack_names(c))
				con.printf("    %s\n", n);
		}
	}
	else if (sub == "events")
	{
		size_t n = params.size() > 1 ? strtoul(std::string(params[1]).c_str(), nullptr, 0) : 20;
		for (auto &c : m_ctx)
		{
			con.printf("%s:\n", c.name);
			size_t start = c.history.size() > n ? c.history.size() - n : 0;
			for (size_t j = start; j < c.history.size(); j++)
				con.printf("  #%u f%u %s\n", unsigned(c.history[j].seq), c.history[j].frame, event_text(c.history[j]));
			for (auto &e : c.queue)
				con.printf("  (pending) %s\n", event_text(e));
		}
	}
	else if (sub == "sym" && params.size() > 1)
	{
		u32 a = strtoul(std::string(params[1]).c_str(), nullptr, 16);
		con.printf("ref: %s  hyb: %s\n", m_db.describe_rom(a, false), m_db.describe_rom(a, true));
	}
	else
		con.printf("s2v status | diff | stack | events [n] | sym <hexaddr>\n");
}

//-------------------------------------------------
//  machine config
//-------------------------------------------------

INPUT_PORTS_START( s2verify )
	// Pad 1's buttons default to letter keys, as in sonic2c's native build: MAME's own defaults (Left Ctrl,
	// Left Alt) are modifiers, and on macOS Ctrl+arrow is a system shortcut, so jump + move did not register.
	PORT_START("PAD1")
	PORT_BIT( 0x0001, IP_ACTIVE_LOW, IPT_JOYSTICK_UP )    PORT_8WAY PORT_PLAYER(1)
	PORT_BIT( 0x0002, IP_ACTIVE_LOW, IPT_JOYSTICK_DOWN )  PORT_8WAY PORT_PLAYER(1)
	PORT_BIT( 0x0004, IP_ACTIVE_LOW, IPT_JOYSTICK_LEFT )  PORT_8WAY PORT_PLAYER(1)
	PORT_BIT( 0x0008, IP_ACTIVE_LOW, IPT_JOYSTICK_RIGHT ) PORT_8WAY PORT_PLAYER(1)
	PORT_BIT( 0x0010, IP_ACTIVE_LOW, IPT_BUTTON2 ) PORT_PLAYER(1) PORT_NAME("%p B") PORT_CODE(KEYCODE_X)
	PORT_BIT( 0x0020, IP_ACTIVE_LOW, IPT_BUTTON3 ) PORT_PLAYER(1) PORT_NAME("%p C") PORT_CODE(KEYCODE_C) PORT_CODE(KEYCODE_SPACE)
	PORT_BIT( 0x0040, IP_ACTIVE_LOW, IPT_BUTTON1 ) PORT_PLAYER(1) PORT_NAME("%p A") PORT_CODE(KEYCODE_Z)
	PORT_BIT( 0x0080, IP_ACTIVE_LOW, IPT_START )   PORT_PLAYER(1) PORT_CODE(KEYCODE_ENTER) PORT_CODE(KEYCODE_1)

	PORT_START("PAD2")
	PORT_BIT( 0x0001, IP_ACTIVE_LOW, IPT_JOYSTICK_UP )    PORT_8WAY PORT_PLAYER(2)
	PORT_BIT( 0x0002, IP_ACTIVE_LOW, IPT_JOYSTICK_DOWN )  PORT_8WAY PORT_PLAYER(2)
	PORT_BIT( 0x0004, IP_ACTIVE_LOW, IPT_JOYSTICK_LEFT )  PORT_8WAY PORT_PLAYER(2)
	PORT_BIT( 0x0008, IP_ACTIVE_LOW, IPT_JOYSTICK_RIGHT ) PORT_8WAY PORT_PLAYER(2)
	PORT_BIT( 0x0010, IP_ACTIVE_LOW, IPT_BUTTON2 ) PORT_PLAYER(2) PORT_NAME("%p B")
	PORT_BIT( 0x0020, IP_ACTIVE_LOW, IPT_BUTTON3 ) PORT_PLAYER(2) PORT_NAME("%p C")
	PORT_BIT( 0x0040, IP_ACTIVE_LOW, IPT_BUTTON1 ) PORT_PLAYER(2) PORT_NAME("%p A")
	PORT_BIT( 0x0080, IP_ACTIVE_LOW, IPT_START )   PORT_PLAYER(2)
INPUT_PORTS_END

void s2verify_state::s2verify(machine_config &config)
{
	S2V_MDSYS(config, m_ref);
	S2V_MDSYS(config, m_hyb);
	config.set_default_layout(layout_s2verify);
	// Scheduling quantum (experiments: S2V_QUANTUM_HZ; 0 = MAME's default).  At every rendezvous both
	// systems resume at the latest local time of the four CPUs, so some 68000 time is lost per sync
	// (identically in both systems); shorter timeslices made that worse, not better.
	double hz = 0;   // MAME's default: measured to lose the least time per rendezvous
	if (char const *q = getenv("S2V_QUANTUM_HZ"))
		hz = atof(q);
	if (hz > 0)
		config.set_maximum_quantum(attotime::from_hz(hz));
}

ROM_START( s2verify )
ROM_END

} // anonymous namespace

//    YEAR  NAME      PARENT  COMPAT  MACHINE   INPUT     CLASS           INIT        COMPANY       FULLNAME                                   FLAGS
CONS( 2026, s2verify, 0,      0,      s2verify, s2verify, s2verify_state, empty_init, "s2c",        "Sonic 2 asm/C lockstep verifier",         MACHINE_SUPPORTS_SAVE )
