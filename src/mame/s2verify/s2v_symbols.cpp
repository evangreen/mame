// license:BSD-3-Clause
// copyright-holders:Evan Green
/*
    s2verify: symbol database, contracts and run configuration (JSON side files).
*/

#include <map>
#include "emu.h"
#include "s2v_symbols.h"

#include <regex>

#include "hashing.h"

#include <rapidjson/document.h>
#include <rapidjson/error/en.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>

namespace s2v {

namespace {

bool read_file(const std::string &path, std::string &out)
{
	std::ifstream f(path, std::ios::binary);
	if (!f)
		return false;
	std::ostringstream ss;
	ss << f.rdbuf();
	out = ss.str();
	return true;
}

bool parse_json(const std::string &path, rapidjson::Document &doc, std::string &err)
{
	std::string text;
	if (!read_file(path, text))
	{
		err = "cannot read " + path;
		return false;
	}
	doc.Parse(text.c_str());
	if (doc.HasParseError())
	{
		err = util::string_format("%s: JSON error at offset %u: %s", path, unsigned(doc.GetErrorOffset()), rapidjson::GetParseError_En(doc.GetParseError()));
		return false;
	}
	return true;
}

u32 num(const rapidjson::Value &v)
{
	if (v.IsUint())
		return v.GetUint();
	if (v.IsInt())
		return u32(v.GetInt());
	if (v.IsString())
		return u32(strtoul(v.GetString(), nullptr, 0));
	return 0;
}

std::string str(const rapidjson::Value &obj, const char *key, const char *def = "")
{
	if (obj.IsObject() && obj.HasMember(key) && obj[key].IsString())
		return obj[key].GetString();
	return def;
}

int reg_index(const std::string &r)
{
	if (r.size() == 2 && (r[0] == 'd' || r[0] == 'D') && r[1] >= '0' && r[1] <= '7')
		return r[1] - '0';
	if (r.size() == 2 && (r[0] == 'a' || r[0] == 'A') && r[1] >= '0' && r[1] <= '7')
		return 8 + r[1] - '0';
	if (r == "sp" || r == "SP")
		return 15;
	return -1;
}

// "all", "none", "all-but:d0,d1", ["d0","d2-d7","a0"]
u16 parse_regset(const rapidjson::Value &v)
{
	auto parse_list = [] (const std::string &s) -> u16 {
		u16 mask = 0;
		std::string item;
		std::istringstream is(s);
		while (std::getline(is, item, ','))
		{
			item.erase(std::remove_if(item.begin(), item.end(), isspace), item.end());
			auto dash = item.find('-');
			if (dash != std::string::npos)
			{
				int a = reg_index(item.substr(0, dash)), b = reg_index(item.substr(dash + 1));
				if (a >= 0 && b >= a)
					for (int i = a; i <= b; i++)
						mask |= 1 << i;
			}
			else if (reg_index(item) >= 0)
				mask |= 1 << reg_index(item);
		}
		return mask;
	};
	if (v.IsString())
	{
		std::string s = v.GetString();
		if (s == "all")
			return 0xffff;
		if (s == "none")
			return 0;
		if (s.rfind("all-but:", 0) == 0)
			return 0xffff & ~parse_list(s.substr(8));
		return parse_list(s);
	}
	if (v.IsArray())
	{
		u16 mask = 0;
		for (auto &e : v.GetArray())
			if (e.IsString())
				mask |= parse_list(e.GetString());
		return mask;
	}
	return 0xffff;
}

contract parse_contract(const rapidjson::Value &v, const contract &base)
{
	contract c = base;
	if (!v.IsObject())
		return c;
	if (v.HasMember("in"))
		c.in = parse_regset(v["in"]);
	u16 out = c.out, preserve = 0;
	bool have_out = v.HasMember("out"), have_pres = v.HasMember("preserve");
	if (have_out)
		out = parse_regset(v["out"]);
	if (have_pres)
		preserve = parse_regset(v["preserve"]);
	if (have_out || have_pres)
		c.out = (have_out ? out : 0) | preserve;
	if (v.HasMember("ccr") && v["ccr"].IsString())
	{
		std::string s = v["ccr"].GetString();
		c.ccr_in = (s == "in" || s == "both");
		c.ccr_out = (s == "out" || s == "both");
	}
	if (v.HasMember("nosync") && v["nosync"].IsBool())
		c.nosync = v["nosync"].GetBool();
	if (v.HasMember("leftover_in") && v["leftover_in"].IsObject())
		for (auto m = v["leftover_in"].MemberBegin(); m != v["leftover_in"].MemberEnd(); ++m)
		{
			std::string const reg = m->name.GetString();
			if (reg.size() == 2 && (reg[0] == 'd' || reg[0] == 'a') && reg[1] >= '0' && reg[1] <= '7' && m->value.IsString())
			{
				int const k = (reg[0] == 'a' ? 8 : 0) + (reg[1] - '0');
				if (k < 15)
				{
					c.leftover_in[k] = u32(strtoul(m->value.GetString(), nullptr, 16));
					c.has_leftover = true;
				}
			}
		}
	return c;
}

std::string join_path(const std::string &base, const std::string &p)
{
	if (p.empty() || p[0] == '/' || base.empty())
		return p;
	if (p[0] == '~')
	{
		const char *home = getenv("HOME");
		return std::string(home ? home : "") + p.substr(1);
	}
	return base + "/" + p;
}

} // anonymous namespace

std::string hex(u32 v, int digits)
{
	return digits ? util::string_format("$%0*X", digits, v) : util::string_format("$%X", v);
}

std::string reg_name(int r)
{
	if (r < 8)
		return util::string_format("d%d", r);
	return util::string_format("a%d", r - 8);
}

bool sha1_of_file(const std::string &path, std::string &out, std::vector<u8> *data)
{
	std::string text;
	if (!read_file(path, text))
		return false;
	util::sha1_creator h;
	h.append(text.data(), text.size());
	out = h.finish().as_string();
	if (data)
		data->assign(text.begin(), text.end());
	return true;
}

bool database::load_syms(const std::string &path, std::string &err)
{
	rapidjson::Document d;
	if (!parse_json(path, d, err))
		return false;
	rom_sha1 = str(d, "rom_sha1");
	vint_name = str(d, "vint", "V_Int");
	hint_name = str(d, "hint", "H_Int");
	functions.clear();
	if (d.HasMember("functions"))
		for (auto &f : d["functions"].GetArray())
		{
			function_info fi;
			fi.name = str(f, "name");
			fi.start = num(f["start"]);
			fi.end = num(f["end"]);
			std::string k = str(f, "kind", "sub");
			fi.kind = k == "routine" ? FK_ROUTINE : k == "object" ? FK_OBJECT : k == "interrupt" ? FK_INTERRUPT : FK_SUB;
			fi.group_name = str(f, "group");
			functions.push_back(fi);
		}
	std::sort(functions.begin(), functions.end(), [] (auto &a, auto &b) { return a.start < b.start; });
	std::unordered_map<std::string, int> by_name;
	for (int i = 0; i < int(functions.size()); i++)
	{
		func_by_start[functions[i].start] = i;
		func_by_start_ordered[functions[i].start] = i;
		by_name[functions[i].name] = i;
	}
	// A group is named after one of its functions, or (a routine whose entries are all local labels,
	// e.g. Obj18_ShortVertical.normal / .reversed) after a label that is no function: the functions
	// naming the same group share the first one's index either way.
	std::map<std::string, int> group_first;
	for (int i = 0; i < int(functions.size()); i++)
	{
		auto it = functions[i].group_name.empty() ? by_name.end() : by_name.find(functions[i].group_name);
		if (it != by_name.end())
			functions[i].group = it->second;
		else if (!functions[i].group_name.empty())
			functions[i].group = group_first.emplace(functions[i].group_name, i).first->second;
		else
			functions[i].group = i;
	}
	if (d.HasMember("idle_points"))
		for (auto &ip : d["idle_points"].GetArray())
			idle_ref.push_back(num(ip["addr"]));
	if (d.HasMember("ram"))
		for (auto &r : d["ram"].GetArray())
		{
			ram_var v;
			v.name = str(r, "name");
			v.addr = num(r["addr"]) & 0xffffff;
			v.size = num(r["size"]);
			if (str(r, "kind") == "end_marker")
				continue;
			ram.push_back(v);
			ram_by_name.emplace(v.name, v.addr);
		}
	std::stable_sort(ram.begin(), ram.end(), [] (auto &a, auto &b) { return a.addr < b.addr; });
	if (d.HasMember("labels"))
		for (auto it = d["labels"].MemberBegin(); it != d["labels"].MemberEnd(); ++it)
			labels[it->name.GetString()] = num(it->value);
	if (d.HasMember("structs") && d["structs"].HasMember("sst"))
	{
		std::vector<bool> seen(0x100, false);
		std::vector<std::pair<std::string, u32>> later;
		for (auto &e : d["structs"]["sst"].GetArray())
		{
			u32 off = num(e["off"]);
			if (off < 0x100 && !seen[off])
			{
				seen[off] = true;
				sst.emplace_back(str(e, "name"), off);
			}
			else
				later.emplace_back(str(e, "name"), off);
		}
		sst.insert(sst.end(), later.begin(), later.end());
		if (d["structs"].HasMember("object_size"))
			object_size = num(d["structs"]["object_size"]);
	}
	if (d.HasMember("object_ram") && d["object_ram"].IsObject())
	{
		object_ram_base = num(d["object_ram"]["base"]) & 0xffffff;
		object_ram_end = num(d["object_ram"]["end"]) & 0xffffff;
	}
	if (d.HasMember("vram_regions"))
		for (auto &r : d["vram_regions"].GetArray())
		{
			range rg;
			rg.name = str(r, "name");
			rg.start = num(r["start"]);
			rg.end = r.HasMember("size") && !r["size"].IsNull() ? rg.start + num(r["size"]) : rg.start + 2;
			vram_regions.push_back(rg);
		}
	if (d.HasMember("compare_ignore"))
		for (auto &r : d["compare_ignore"].GetArray())
		{
			range rg;
			rg.name = str(r, "name");
			rg.start = num(r["start"]) & 0xffffff;
			rg.end = num(r["end"]) & 0xffffff;
			if (rg.end == 0)
				rg.end = 0x1000000;
			rg.rule = str(r, "rule");
			compare_ignore.push_back(rg);
		}
	return true;
}

bool database::load_hyb(const std::string &path, std::string &err)
{
	rapidjson::Document d;
	if (!parse_json(path, d, err))
		return false;
	have_hyb = true;
	hyb_rom_sha1 = str(d, "hyb_rom_sha1");
	base_rom_sha1 = str(d, "base_rom_sha1");
	if (d.HasMember("replaced"))
		for (auto &r : d["replaced"].GetArray())
		{
			u32 start = num(r["asm_start"]);
			auto it = func_by_start.find(start);
			if (it == func_by_start.end())
			{
				err = util::string_format("%s: replaced function %s at %06X is not in the function table", path, str(r, "name"), start);
				return false;
			}
			auto &f = functions[it->second];
			f.replaced = true;
			f.impl_addr = num(r["impl_addr"]);
			f.impl_name = str(r, "impl");
			f.patch_len = r.HasMember("patch_len") ? num(r["patch_len"]) : 6;
			f.body_reentry_ok = r.HasMember("body_reentry_ok") && r["body_reentry_ok"].IsBool() && r["body_reentry_ok"].GetBool();
		}
	if (d.HasMember("leftover_cell") && d["leftover_cell"].IsString())
		leftover_cell = u32(strtoul(d["leftover_cell"].GetString(), nullptr, 16)) & 0xffffff;
	// "canonical": [{"function": name, "c_symbol": sym, "c_addr": addr}]: functions whose C version is
	// called directly from other C code; reaching c_addr in the hybrid is an entry of the function.
	if (d.HasMember("canonical") && d["canonical"].IsArray())
	{
		std::unordered_map<std::string, int> by_name;
		for (int i = 0; i < int(functions.size()); i++)
			by_name.emplace(functions[i].name, i);
		for (auto &r : d["canonical"].GetArray())
		{
			auto it = by_name.find(str(r, "function"));
			if (it == by_name.end())
			{
				err = util::string_format("%s: canonical function %s is not in the function table", path, str(r, "function"));
				return false;
			}
			u32 const addr = num(r["c_addr"]);
			if (func_by_start.count(addr) || !canon_by_addr.emplace(addr, it->second).second)
			{
				err = util::string_format("%s: canonical %s at %06X collides with another entry (identical code folded?)", path, str(r, "function"), addr);
				return false;
			}
			functions[it->second].canon_addr = addr;
			functions[it->second].canon_name = str(r, "c_symbol");
			if (r.HasMember("reg_args") && r["reg_args"].IsObject())
				for (auto m = r["reg_args"].MemberBegin(); m != r["reg_args"].MemberEnd(); ++m)
				{
					std::string const reg = m->name.GetString();
					if (reg.size() == 2 && (reg[0] == 'd' || reg[0] == 'a') && reg[1] >= '0' && reg[1] <= '7' && m->value.IsInt())
					{
						int const k = (reg[0] == 'a' ? 8 : 0) + (reg[1] - '0');
						if (k < 15)
							functions[it->second].canon_reg_arg[k] = s8(m->value.GetInt());
					}
				}
		}
	}
	if (d.HasMember("new_code_region") && d["new_code_region"].IsArray() && d["new_code_region"].Size() == 2)
	{
		new_code_start = num(d["new_code_region"][0]);
		new_code_end = num(d["new_code_region"][1]) + 1;
	}
	if (d.HasMember("c_stack") && d["c_stack"].IsArray() && d["c_stack"].Size() == 2)
	{
		cstack_start = num(d["c_stack"][0]) & 0xffffff;
		cstack_end = (num(d["c_stack"][1]) & 0xffffff) + 1;
	}
	if (d.HasMember("no_patches") && d["no_patches"].IsBool())
		no_patches = d["no_patches"].GetBool();
	// With no patched original entries, the vectors and injected calls enter a replacement at its thunk:
	// that entry is the function's entry (the canonical C entry it then calls folds into it, as it folds
	// into the patched original entry of the hybrid layout).
	if (no_patches)
		for (int i = 0; i < int(functions.size()); i++)
			if (functions[i].replaced && functions[i].impl_addr)
				impl_entry[functions[i].impl_addr & 0xffffff] = i;
	if (d.HasMember("exec_forbidden") && d["exec_forbidden"].IsArray())
		for (auto &r : d["exec_forbidden"].GetArray())
			if (r.IsArray() && r.Size() == 2)
				exec_forbidden.emplace_back(num(r[0]) & 0xffffff, (num(r[1]) & 0xffffff) + 1);
	idle_hyb = idle_ref;
	if (d.HasMember("idle_points"))
		for (auto &ip : d["idle_points"].GetArray())
			idle_hyb.push_back(num(ip["addr"]));
	if (d.HasMember("symbols"))
		for (auto &s : d["symbols"].GetArray())
			hyb_symbols.emplace_back(num(s["addr"]), str(s, "name"));
	std::sort(hyb_symbols.begin(), hyb_symbols.end());
	return true;
}

bool database::load_contracts(const std::string &path, std::string &err)
{
	rapidjson::Document d;
	if (!parse_json(path, d, err))
		return false;
	if (d.HasMember("default"))
		default_contract = parse_contract(d["default"], contract());
	for (auto it = d.MemberBegin(); it != d.MemberEnd(); ++it)
	{
		std::string name = it->name.GetString();
		if (name == "default" || name.rfind("_", 0) == 0)
			continue;
		contracts[name] = parse_contract(it->value, default_contract);
	}
	// "_patterns": [{"match": "<regex over function names>", "contract": {...}, "reason": "..."}]
	// applies a contract to every function whose name matches and that has no entry of its own
	// (e.g. nosync for all jmpTo stubs).  Needs the function table (load_syms) first.
	if (d.HasMember("_patterns") && d["_patterns"].IsArray())
	{
		for (auto const &p : d["_patterns"].GetArray())
		{
			if (!p.IsObject() || !p.HasMember("match") || !p["match"].IsString() || !p.HasMember("contract"))
			{
				err = path + ": each _patterns entry needs \"match\" and \"contract\"";
				return false;
			}
			if (!p.HasMember("reason") || !p["reason"].IsString() || !*p["reason"].GetString())
			{
				err = path + ": _patterns entry " + p["match"].GetString() + " has no reason";
				return false;
			}
			std::regex re;
			try { re = std::regex(p["match"].GetString()); }
			catch (std::regex_error const &e) { err = path + ": bad regex " + p["match"].GetString(); return false; }
			contract const c = parse_contract(p["contract"], default_contract);
			for (auto const &f : functions)
				if (!contracts.count(f.name) && std::regex_search(f.name, re))
					contracts[f.name] = c;
		}
	}
	return true;
}

const contract &database::contract_for(int func) const
{
	if (func >= 0 && func < int(functions.size()))
	{
		auto it = contracts.find(functions[func].name);
		if (it != contracts.end())
			return it->second;
	}
	return default_contract;
}

int database::function_containing(u32 addr) const
{
	auto it = func_by_start_ordered.upper_bound(addr);
	if (it == func_by_start_ordered.begin())
		return -1;
	--it;
	auto &f = functions[it->second];
	return (addr < f.end) ? it->second : -1;
}

std::string database::describe_rom(u32 addr, bool hyb) const
{
	addr &= 0xffffff;
	if (hyb && new_code_end && addr >= new_code_start && addr < new_code_end)
	{
		auto it = std::upper_bound(hyb_symbols.begin(), hyb_symbols.end(), std::make_pair(addr, std::string("\xff")));
		if (it != hyb_symbols.begin())
		{
			--it;
			return util::string_format("%s+$%X [C]", it->second, addr - it->first);
		}
		return util::string_format("$%06X [C]", addr);
	}
	if (addr >= 0xe00000)
		return describe_ram(addr);
	int f = function_containing(addr);
	if (f >= 0)
	{
		if (addr == functions[f].start)
			return functions[f].name;
		return util::string_format("%s+$%X", functions[f].name, addr - functions[f].start);
	}
	return util::string_format("$%06X", addr);
}

std::string database::describe_ram(u32 addr) const
{
	addr = (addr & 0xffff) | 0xff0000;
	if (object_ram_end > object_ram_base && addr >= object_ram_base && addr < object_ram_end)
	{
		u32 slot = (addr - object_ram_base) / object_size, off = (addr - object_ram_base) % object_size;
		// exact field name, else the nearest field below it (e.g. y_pos+1)
		std::string field;
		u32 best = ~0U;
		for (auto &f : sst)
		{
			if (f.second == off)
			{
				field = f.first;
				break;
			}
			if (f.second < off && (best == ~0U || f.second > best) && off - f.second < 4)
			{
				best = f.second;
				field = util::string_format("%s+%u", f.first, off - f.second);
			}
		}
		// find a named slot (MainCharacter, Sidekick, ...)
		std::string slotname;
		for (auto &v : ram)
			if (v.addr == object_ram_base + slot * object_size && v.size == object_size)
			{
				slotname = v.name;
				break;
			}
		return util::string_format("Object slot %u%s+$%02X%s", slot, slotname.empty() ? "" : (" (" + slotname + ")").c_str(), off,
				field.empty() ? "" : (" (" + field + ")").c_str());
	}
	if (addr >= cstack_start && addr < cstack_end)
		return util::string_format("C stack $%06X", addr);
	for (auto &g : compare_ignore)
		if (g.rule == "stack" && addr >= g.start && addr < g.end)
			return util::string_format("stack $%06X (System_Stack-$%X)", addr, g.end - addr);
	// smallest variable containing addr
	const ram_var *best = nullptr;
	for (auto &v : ram)
	{
		if (v.addr > addr)
			break;
		u32 sz = std::max<u32>(v.size, 1);
		if (addr < v.addr + sz && (!best || sz < std::max<u32>(best->size, 1)))
			best = &v;
	}
	if (best)
	{
		if (addr == best->addr)
			return best->name;
		return util::string_format("%s+$%X", best->name, addr - best->addr);
	}
	return util::string_format("$%06X", addr);
}

std::string database::describe_vram(u32 addr) const
{
	const range *best = nullptr;
	for (auto &r : vram_regions)
		if (addr >= r.start && addr < r.end && (!best || (r.end - r.start) < (best->end - best->start)))
			best = &r;
	if (best)
		return util::string_format("%s+$%X", best->name, addr - best->start);
	return util::string_format("tiles $%04X (tile %u)", addr, addr / 32);
}

bool database::resolve(const std::string &expr0, u32 &value) const
{
	std::string expr = expr0;
	long offset = 0;
	auto pos = expr.find_first_of("+-", 1);
	if (pos != std::string::npos)
	{
		offset = strtol(expr.substr(pos + 1).c_str(), nullptr, 0);
		if (expr[pos] == '-')
			offset = -offset;
		expr = expr.substr(0, pos);
	}
	char *end = nullptr;
	if (!expr.empty() && (isdigit(u8(expr[0])) || expr[0] == '$'))
	{
		const char *s = expr.c_str();
		value = (expr[0] == '$') ? strtoul(s + 1, &end, 16) : strtoul(s, &end, 0);
		value += offset;
		return true;
	}
	auto r = ram_by_name.find(expr);
	if (r != ram_by_name.end())
	{
		value = r->second + offset;
		return true;
	}
	auto l = labels.find(expr);
	if (l != labels.end())
	{
		value = l->second + offset;
		return true;
	}
	return false;
}

bool load_config(const std::string &path, run_config &cfg, std::string &err)
{
	rapidjson::Document d;
	if (!parse_json(path, d, err))
		return false;
	auto slash = path.rfind('/');
	cfg.base_dir = slash == std::string::npos ? "." : path.substr(0, slash);
	auto p = [&] (const char *key) { return join_path(cfg.base_dir, str(d, key)); };
	cfg.ref_rom = p("ref_rom");
	cfg.hyb_rom = p("hyb_rom");
	cfg.syms = p("syms");
	cfg.hyb = p("hyb");
	cfg.contracts = p("contracts");
	cfg.scenario = p("scenario");
	cfg.report = p("report");
	cfg.record = p("record");
	cfg.mode = str(d, "mode", "focused");
	{
		std::string const regs = str(d, "regs", "contract");
		if (regs != "contract" && regs != "off")
		{
			err = path + ": \"regs\" must be \"contract\" or \"off\"";
			return false;
		}
		cfg.compare_regs = regs == "contract";
	}
	if (d.HasMember("leftovers") && d["leftovers"].IsBool()) cfg.compare_leftovers = d["leftovers"].GetBool();
	cfg.arm_at = str(d, "arm_at", "EntryPoint");
	cfg.on_mismatch = str(d, "on_mismatch", "exit");
	if (d.HasMember("stop_after_mismatches")) cfg.stop_after_mismatches = num(d["stop_after_mismatches"]);
	if (d.HasMember("max_frames")) cfg.max_frames = num(d["max_frames"]);
	if (d.HasMember("deep_compare_every_frames")) cfg.deep_compare_every_frames = num(d["deep_compare_every_frames"]);
	if (d.HasMember("hang_frames")) cfg.hang_frames = num(d["hang_frames"]);
	if (d.HasMember("zero_time_c") && d["zero_time_c"].IsBool()) cfg.zero_time_c = d["zero_time_c"].GetBool();
	if (d.HasMember("z80_busack") && d["z80_busack"].IsBool()) cfg.z80_busack = d["z80_busack"].GetBool();
	if (d.HasMember("gate_all") && d["gate_all"].IsBool()) cfg.gate_all = d["gate_all"].GetBool();
	if (d.HasMember("free_limit") && d["free_limit"].IsNumber()) cfg.free_limit = u32(d["free_limit"].GetDouble());
	if (d.HasMember("starvation_frames")) cfg.starvation_frames = num(d["starvation_frames"]);
	if (d.HasMember("starvation_is_error") && d["starvation_is_error"].IsBool()) cfg.starvation_is_error = d["starvation_is_error"].GetBool();
	if (d.HasMember("compare_z80") && d["compare_z80"].IsBool()) cfg.compare_z80 = d["compare_z80"].GetBool();
	if (d.HasMember("checkpoint_every_frames")) cfg.checkpoint_every_frames = num(d["checkpoint_every_frames"]);
	if (d.HasMember("checkpoint_keep")) cfg.checkpoint_keep = num(d["checkpoint_keep"]);
	cfg.checkpoint_dir = str(d, "checkpoint_dir").empty() ? "" : join_path(cfg.base_dir, str(d, "checkpoint_dir"));
	if (d.HasMember("trace_from_sync")) cfg.trace_from_sync = num(d["trace_from_sync"]);
	cfg.trace_dir = str(d, "trace_dir").empty() ? "" : join_path(cfg.base_dir, str(d, "trace_dir"));
	cfg.profile = str(d, "profile").empty() ? "" : join_path(cfg.base_dir, str(d, "profile"));
	cfg.native_trace = str(d, "native_trace").empty() ? "" : join_path(cfg.base_dir, str(d, "native_trace"));
	if (d.HasMember("native_trace_sound") && d["native_trace_sound"].IsBool()) cfg.native_trace_sound = d["native_trace_sound"].GetBool();
	if (d.HasMember("trace_max_lines")) cfg.trace_max_lines = num(d["trace_max_lines"]);
	if (d.HasMember("debug_probe_from")) cfg.debug_probe_from = num(d["debug_probe_from"]);
	if (d.HasMember("debug_nogate") && d["debug_nogate"].IsBool()) cfg.debug_nogate = d["debug_nogate"].GetBool();
	if (d.HasMember("trace_events") && d["trace_events"].IsBool()) cfg.trace_events = d["trace_events"].GetBool();
	if (d.HasMember("ignore"))
		for (auto &r : d["ignore"].GetArray())
		{
			range rg;
			rg.name = str(r, "name");
			rg.start = num(r["start"]) & 0xffffff;
			rg.end = num(r["end"]) & 0xffffff;
			cfg.extra_ignore.push_back(rg);
		}
	if (d.HasMember("vram_tile0_flip"))
		for (auto &r : d["vram_tile0_flip"].GetArray())
		{
			range rg;
			rg.name = "vram_tile0_flip";
			rg.start = num(r["start"]) & 0xffff;
			rg.end = num(r["end"]) & 0x1ffff;
			cfg.vram_tile0_flip.push_back(rg);
		}
	if (d.HasMember("vram_tile0_flip_gamemode") && d["vram_tile0_flip_gamemode"].IsObject())
	{
		auto const &g = d["vram_tile0_flip_gamemode"];
		cfg.vram_tile0_flip_mode_addr = num(g["addr"]) & 0xffff;
		if (g.HasMember("mask")) cfg.vram_tile0_flip_mode_mask = u8(num(g["mask"]));
		for (auto &v : g["values"].GetArray())
			cfg.vram_tile0_flip_modes.push_back(u8(num(v)));
	}
	if (cfg.mode != "focused" && cfg.mode != "strict")
	{
		err = "mode must be 'focused' or 'strict'";
		return false;
	}
	if (cfg.ref_rom.empty() || cfg.syms.empty())
	{
		err = "config needs at least ref_rom and syms";
		return false;
	}
	if (cfg.hyb_rom.empty())
		cfg.hyb_rom = cfg.ref_rom;
	return true;
}

} // namespace s2v
