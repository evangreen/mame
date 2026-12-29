// license:BSD-3-Clause
// copyright-holders:David Haywood, Evan Green
/*
    s2verify: one complete Mega Drive / Genesis (NTSC, export) as a self-contained device.

    Adapted from md_core_state / md_base_state / md_ctrl_state (src/mame/sega/megadriv.cpp) so that
    two independent systems can live in one machine.  Differences from the upstream driver:
      * ROM is a 4 MB share filled by the owner (no cart slot, no mapper).
      * Controllers are driven by set_pad() rather than input ports (3-button protocol).
      * Uses of machine().rand() (a machine-global RNG that would couple the two systems) are
        replaced with a per-system deterministic value.
      * VDP interrupt line changes are reported to the owner via irq_changed().
*/

#ifndef MAME_S2VERIFY_S2V_MDSYS_H
#define MAME_S2VERIFY_S2V_MDSYS_H

#pragma once

#include "cpu/m68000/m68000.h"
#include "cpu/z80/z80.h"
#include "machine/sega_md_ioport.h"
#include "machine/timer.h"
#include "sound/ymopn.h"
#include "video/315_5313.h"

#include "screen.h"

#include <functional>

class s2v_mdsys_device : public device_t
{
public:
	static inline constexpr XTAL MASTER_CLOCK_NTSC = 53.693175_MHz_XTAL;

	s2v_mdsys_device(const machine_config &mconfig, const char *tag, device_t *owner, u32 clock = 0);

	m68000_device &maincpu() { return *m_maincpu; }
	cpu_device &z80() { return *m_z80snd; }
	sega315_5313_device &vdp() { return *m_vdp; }
	screen_device &screen() { return *m_screen; }

	// 68k work RAM, 32K words, host-endian words; byte address A is (ram()[A>>1] >> (A&1 ? 0 : 8))
	u16 *ram() { return &m_ram[0]; }
	u8 ram_byte(offs_t a) const { a &= 0xffff; u16 w = m_ram[a >> 1]; return (a & 1) ? (w & 0xff) : (w >> 8); }
	u8 *z80_ram() { return &m_z80ram[0]; }
	u16 *rom() { return &m_rom[0]; }
	static constexpr u32 ROM_BYTES = 0x400000;

	// Load a big-endian ROM image (padded with 0xff)
	void load_rom(const std::vector<u8> &image);

	// Controller state: active-high bits 0 up, 1 down, 2 left, 3 right, 4 B, 5 C, 6 A, 7 start
	void set_pad(int port, u8 buttons) { m_pad[port & 1] = buttons; }
	u8 pad(int port) const { return m_pad[port & 1]; }

	bool z80_has_bus() const { return m_z80_has_bus; }
	bool z80_is_reset() const { return m_z80_is_reset; }
	u32 z80_bank() const { return m_z80_bank_addr; }

	// Writes to the Z80 bus request (reg 0) / reset (reg 1) registers are offered to this callback
	// first; if it returns true the write is held until apply_pending_io().
	using io_defer_func = std::function<bool (s2v_mdsys_device &, int reg, u16 data, u16 mem_mask)>;
	void set_io_defer_callback(io_defer_func cb) { m_io_defer = std::move(cb); }
	// The bus grant bit ($A11100) reads 'granted' only once the Z80 has acknowledged (BUSACK, at the end of
	// its current instruction), as on hardware; otherwise at once (Sonic 2's runs keep the old behaviour)
	void set_honest_busack(bool on) { m_honest_busack = on; }
	bool has_pending_io() const { return m_pending_io_valid; }
	void apply_pending_io();

	// Called whenever a VDP interrupt line to the 68k changes.
	void set_irq_changed_callback(std::function<void (s2v_mdsys_device &)> cb) { m_irq_changed = std::move(cb); }

protected:
	virtual void device_add_mconfig(machine_config &config) override ATTR_COLD;
	virtual void device_start() override ATTR_COLD;
	virtual void device_reset() override ATTR_COLD;

private:
	required_device<m68000_device> m_maincpu;
	required_device<z80_device> m_z80snd;
	required_device<sega315_5313_device> m_vdp;
	required_device<timer_device> m_scan_timer;
	required_device<screen_device> m_screen;
	required_device<ym2612_device> m_ymsnd;
	required_device_array<megadrive_io_port_device, 3> m_ioports;
	memory_share_creator<u16> m_rom;
	memory_share_creator<u16> m_ram;
	memory_share_creator<u8> m_z80ram;

	emu_timer *m_z80_run_timer;
	u8 m_z80_is_reset;
	u8 m_z80_has_bus;
	bool m_honest_busack = false;
	u32 m_z80_bank_addr;
	u8 m_pad[2];
	u8 m_ioport_th[3];
	u32 m_open_bus;
	std::function<void (s2v_mdsys_device &)> m_irq_changed;
	io_defer_func m_io_defer;
	bool m_pending_io_valid = false;
	int m_pending_io_reg = 0;
	u16 m_pending_io_data = 0, m_pending_io_mask = 0;
	void do_req_z80_bus(u16 data, u16 mem_mask);
	void do_req_z80_reset(u16 data, u16 mem_mask);

	void m68k_map(address_map &map) ATTR_COLD;
	void cpu_space_map(address_map &map) ATTR_COLD;
	void z80_map(address_map &map) ATTR_COLD;
	void z80_io_map(address_map &map) ATTR_COLD;

	u16 open_bus16() { m_open_bus = m_open_bus * 1103515245 + 12345; return u16(m_open_bus >> 16); }

	u16 read_z80_ram(offs_t offset, u16 mem_mask);
	void write_z80_ram(offs_t offset, u16 data, u16 mem_mask);
	u16 check_z80_bus(offs_t offset, u16 mem_mask);
	void req_z80_bus(offs_t offset, u16 data, u16 mem_mask);
	void vdp_write(offs_t offset, u16 data, u16 mem_mask);
	void req_z80_reset(offs_t offset, u16 data, u16 mem_mask);
	u8 ym_read(offs_t offset);
	void ym_write(offs_t offset, u8 data);
	void z80_bank_w(u16 data) { m_z80_bank_addr = ((m_z80_bank_addr >> 1) | (data << 23)) & 0xff8000; }
	TIMER_CALLBACK_MEMBER(z80_run_state);
	u8 z80_read_68k_banked(offs_t offset);
	void z80_write_68k_banked(offs_t offset, u8 data);
	u8 z80_vdp_read(offs_t offset);
	void z80_vdp_write(offs_t offset, u8 data);

	u16 version_read();
	u16 serial_r(offs_t offset);
	void serial_w(offs_t offset, u16 data);
	void tas_write(offs_t offset, u8 data) { } // TAS writeback not allowed on the Mega Drive
	template <unsigned N> u8 pad_in();
	template <unsigned N> void pad_out(u8 data, u8 mem_mask);

	void vdp_vint_cb(int state);
	void vdp_hint_cb(int state);
	void screen_vblank(int state);
	u32 screen_update(screen_device &screen, bitmap_rgb32 &bitmap, const rectangle &cliprect);
};

DECLARE_DEVICE_TYPE(S2V_MDSYS, s2v_mdsys_device)

#endif // MAME_S2VERIFY_S2V_MDSYS_H
