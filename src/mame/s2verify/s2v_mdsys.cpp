// license:BSD-3-Clause
// copyright-holders:David Haywood, Evan Green
/*
    s2verify: one complete Mega Drive / Genesis system as a device.  See s2v_mdsys.h.
*/

#include "emu.h"
#include "s2v_mdsys.h"

#include "speaker.h"


DEFINE_DEVICE_TYPE(S2V_MDSYS, s2v_mdsys_device, "s2v_mdsys", "s2verify Mega Drive system")

s2v_mdsys_device::s2v_mdsys_device(const machine_config &mconfig, const char *tag, device_t *owner, u32 clock)
	: device_t(mconfig, S2V_MDSYS, tag, owner, clock)
	, m_maincpu(*this, "maincpu")
	, m_z80snd(*this, "z80")
	, m_vdp(*this, "vdp")
	, m_scan_timer(*this, "scan_timer")
	, m_screen(*this, "screen")
	, m_ymsnd(*this, "ymsnd")
	, m_ioports(*this, "ioport%u", 1U)
	, m_rom(*this, "rom", ROM_BYTES, ENDIANNESS_BIG)
	, m_ram(*this, "ram", 0x10000, ENDIANNESS_BIG)
	, m_z80ram(*this, "z80ram", 0x2000, ENDIANNESS_LITTLE)
	, m_z80_run_timer(nullptr)
	, m_z80_is_reset(1)
	, m_z80_has_bus(1)
	, m_z80_bank_addr(0)
	, m_pad{0, 0}
	, m_ioport_th{1, 1, 1}
	, m_open_bus(0x12345678)
{
}

void s2v_mdsys_device::load_rom(const std::vector<u8> &image)
{
	for (u32 i = 0; i < ROM_BYTES / 2; i++)
	{
		u8 hi = (2 * i < image.size()) ? image[2 * i] : 0xff;
		u8 lo = (2 * i + 1 < image.size()) ? image[2 * i + 1] : 0xff;
		m_rom[i] = (hi << 8) | lo;
	}
}

//-------------------------------------------------
//  68k side
//-------------------------------------------------

u16 s2v_mdsys_device::version_read()
{
	// Export NTSC, no Sega CD, version 0
	u16 const v = 0xa0;
	return v | (v << 8);
}

u8 s2v_mdsys_device::ym_read(offs_t offset)
{
	if (!m_z80_has_bus && !m_z80_is_reset)
		return m_ymsnd->read(offset);
	return 0;
}

void s2v_mdsys_device::ym_write(offs_t offset, u8 data)
{
	if (!m_z80_has_bus && !m_z80_is_reset)
		m_ymsnd->write(offset, data);
}

static FILE *s2v_z80trace();

u16 s2v_mdsys_device::read_z80_ram(offs_t offset, u16 mem_mask)
{
	u16 const v = (!m_z80_has_bus && !m_z80_is_reset) ? u16(m_z80ram[(offset << 1) ^ 1] | (m_z80ram[offset << 1] << 8)) : open_bus16();
	if (FILE *f = s2v_z80trace())
		if (!machine().side_effects_disabled())
			fprintf(f, "%s z80ram_r %04X = %04X bus=%d t=%s z80pc=%04x z80cyc=%llu\n", tag(), unsigned(offset << 1), v, m_z80_has_bus,
					machine().time().as_string(12), unsigned(m_z80snd->pc()), (unsigned long long)m_z80snd->total_cycles());
	return v;
}

void s2v_mdsys_device::write_z80_ram(offs_t offset, u16 data, u16 mem_mask)
{
	if (!m_z80_has_bus && !m_z80_is_reset)
	{
		if (!ACCESSING_BITS_0_7)
			m_z80ram[offset << 1] = data >> 8;
		else if (!ACCESSING_BITS_8_15)
			m_z80ram[(offset << 1) ^ 1] = data & 0xff;
		else
			m_z80ram[offset << 1] = data >> 8; // word access: only the MSB is used
	}
}

u16 s2v_mdsys_device::check_z80_bus(offs_t offset, u16 mem_mask)
{
	// Unused bits read back as open bus (deterministic per system).
	u16 const next = open_bus16();
	bool const busy = m_z80_has_bus || m_z80_is_reset || (m_honest_busack && !m_z80snd->busack_r());
	if (!ACCESSING_BITS_0_7)
		return busy ? (next | 0x0100) : (next & 0xfeff);
	else if (!ACCESSING_BITS_8_15)
		return busy ? 0x0001 : 0x0000;
	return busy ? (next | 0x0100) : (next & 0xfeff);
}

void s2v_mdsys_device::apply_pending_io()
{
	if (!m_pending_io_valid)
		return;
	m_pending_io_valid = false;
	if (m_pending_io_reg == 0)
		do_req_z80_bus(m_pending_io_data, m_pending_io_mask);
	else if (m_pending_io_reg == 1)
		do_req_z80_reset(m_pending_io_data, m_pending_io_mask);
	else if (m_pending_io_reg == 2)
		m_vdp->vdp_w(2, m_pending_io_data, m_pending_io_mask);
	else
		m_vdp->vdp_w(8, m_pending_io_data, m_pending_io_mask); // PSG (all four port addresses are mirrors)
}

// VDP register writes ($8rvv to the control port) are held and applied in both systems at the same
// instant, like the Z80 bus writes: several take effect at a frame or line boundary (interlace mode,
// 240-line mode, the H-int counter, interrupt enables), and the hybrid's C code reaches its writes
// earlier in emulated time than the original does.
void s2v_mdsys_device::vdp_write(offs_t offset, u16 data, u16 mem_mask)
{
	int reg = -1;
	if ((offset & ~1) == 2 && mem_mask == 0xffff && (data & 0xc000) == 0x8000 && !m_vdp->get_verify_state().command_pending)
		reg = 2;
	else if ((offset & ~3) == 8 && ACCESSING_BITS_0_7)
		reg = 3; // The PSG updates its stream against scheduler time; never do that on a boosted C timeslice.
	if (reg >= 0 && m_io_defer && !machine().side_effects_disabled() && m_io_defer(*this, reg, data, mem_mask))
	{
		m_pending_io_valid = true;
		m_pending_io_reg = reg;
		m_pending_io_data = data;
		m_pending_io_mask = mem_mask;
		return;
	}
	m_vdp->vdp_w(offset, data, mem_mask);
}

void s2v_mdsys_device::req_z80_bus(offs_t offset, u16 data, u16 mem_mask)
{
	if (m_io_defer && !machine().side_effects_disabled() && m_io_defer(*this, 0, data, mem_mask))
	{
		m_pending_io_valid = true;
		m_pending_io_reg = 0;
		m_pending_io_data = data;
		m_pending_io_mask = mem_mask;
		return;
	}
	do_req_z80_bus(data, mem_mask);
}

static FILE *s2v_z80trace()
{
	static FILE *f = getenv("S2V_TRACE_Z80") ? fopen(getenv("S2V_TRACE_Z80"), "w") : nullptr;
	return f;
}

void s2v_mdsys_device::do_req_z80_bus(u16 data, u16 mem_mask)
{
	if (FILE *f = s2v_z80trace())
		fprintf(f, "%s busreq_w %04x t=%s z80t=%s z80pc=%04x z80cyc=%llu 68kcyc=%llu\n", tag(), data, machine().time().as_string(12), m_z80snd->local_time().as_string(12),
				unsigned(m_z80snd->pc()), (unsigned long long)m_z80snd->total_cycles(), (unsigned long long)m_maincpu->total_cycles());
	bool req;
	if (!ACCESSING_BITS_0_7)
		req = data & 0x0100;
	else if (!ACCESSING_BITS_8_15)
		req = data & 0x0001;
	else
		req = data & 0x0100;
	m_z80_has_bus = req ? 0 : 1;
	if (!m_z80_is_reset)
		m_z80_run_timer->adjust(attotime::zero);
}

void s2v_mdsys_device::req_z80_reset(offs_t offset, u16 data, u16 mem_mask)
{
	if (m_io_defer && !machine().side_effects_disabled() && m_io_defer(*this, 1, data, mem_mask))
	{
		m_pending_io_valid = true;
		m_pending_io_reg = 1;
		m_pending_io_data = data;
		m_pending_io_mask = mem_mask;
		return;
	}
	do_req_z80_reset(data, mem_mask);
}

void s2v_mdsys_device::do_req_z80_reset(u16 data, u16 mem_mask)
{
	bool release;
	if (!ACCESSING_BITS_0_7)
		release = data & 0x0100;
	else if (!ACCESSING_BITS_8_15)
		release = data & 0x0001;
	else
		release = data & 0x0100;
	m_z80_is_reset = release ? 0 : 1;
	m_z80_run_timer->adjust(attotime::zero);
}

TIMER_CALLBACK_MEMBER(s2v_mdsys_device::z80_run_state)
{
	if (FILE *f = s2v_z80trace())
		fprintf(f, "%s run_state bus=%d reset=%d t=%s z80t=%s z80pc=%04x z80cyc=%llu\n", tag(), m_z80_has_bus, m_z80_is_reset, machine().time().as_string(12),
				m_z80snd->local_time().as_string(12), unsigned(m_z80snd->pc()), (unsigned long long)m_z80snd->total_cycles());
	if (m_z80_is_reset)
	{
		m_z80snd->set_input_line(INPUT_LINE_RESET, ASSERT_LINE);
		m_ymsnd->reset();
	}
	else
	{
		m_z80snd->set_input_line(INPUT_LINE_RESET, CLEAR_LINE);
		m_z80snd->set_input_line(Z80_INPUT_LINE_BUSREQ, m_z80_has_bus ? CLEAR_LINE : ASSERT_LINE);
	}
}

template <unsigned N>
u8 s2v_mdsys_device::pad_in()
{
	if (N > 1)
		return 0x7f;
	u8 const pad = ~m_pad[N]; // active low
	if (getenv("S2V_DEBUG_PAD") && m_pad[N])
		fprintf(stderr, "%s pad_in%u pad=%02x th=%d\n", tag(), N, m_pad[N], m_ioport_th[N]);
	if (m_ioport_th[N])
		return BIT(pad, 0, 6);
	else
		return (BIT(pad, 6, 2) << 4) | BIT(pad, 0, 2);
}

template <unsigned N>
void s2v_mdsys_device::pad_out(u8 data, u8 mem_mask)
{
	m_ioport_th[N] = BIT(data, 6);
}

u16 s2v_mdsys_device::serial_r(offs_t offset)
{
	unsigned const port = offset / 3, reg = offset % 3;
	u16 const r = (reg == 0) ? m_ioports[port]->txdata_r() : (reg == 1) ? m_ioports[port]->rxdata_r() : m_ioports[port]->s_ctrl_r();
	return r | (r << 8);
}

void s2v_mdsys_device::serial_w(offs_t offset, u16 data)
{
	unsigned const port = offset / 3, reg = offset % 3;
	if (reg == 0)
		m_ioports[port]->txdata_w(u8(data));
	else if (reg == 2)
		m_ioports[port]->s_ctrl_w(u8(data));
}

void s2v_mdsys_device::m68k_map(address_map &map)
{
	map(0x000000, 0x3fffff).rom().share(m_rom);
	// s2verify: 64 KB of extra RAM at the top of the cartridge space for the hybrid's private C
	// stack (the original 1 MB game never touches it; the hybrid's new code grows up from $100000).
	map(0x3f0000, 0x3fffff).ram();

	map(0xa00000, 0xa01fff).before_delay(NAME([](offs_t) { return 1; })).rw(FUNC(s2v_mdsys_device::read_z80_ram), FUNC(s2v_mdsys_device::write_z80_ram));
	map(0xa02000, 0xa03fff).before_delay(NAME([](offs_t) { return 1; })).w(FUNC(s2v_mdsys_device::write_z80_ram));
	map(0xa04000, 0xa04003).before_delay(NAME([](offs_t) { return 1; })).rw(FUNC(s2v_mdsys_device::ym_read), FUNC(s2v_mdsys_device::ym_write));
	map(0xa06000, 0xa06001).before_delay(NAME([](offs_t) { return 1; })).lw16(NAME([this](u16 data) { z80_bank_w(data & 1); }));

	map(0xa10000, 0xa10001).r(FUNC(s2v_mdsys_device::version_read));
	map(0xa10002, 0xa10007).lrw16(
			NAME([this](offs_t offset) -> u16 { u16 r = m_ioports[offset]->data_r(); return r | (r << 8); }),
			NAME([this](offs_t offset, u16 data) { m_ioports[offset]->data_w(u8(data)); }));
	map(0xa10008, 0xa1000d).lrw16(
			NAME([this](offs_t offset) -> u16 { u16 r = m_ioports[offset]->ctrl_r(); return r | (r << 8); }),
			NAME([this](offs_t offset, u16 data) { m_ioports[offset]->ctrl_w(u8(data)); }));
	map(0xa1000e, 0xa1001f).rw(FUNC(s2v_mdsys_device::serial_r), FUNC(s2v_mdsys_device::serial_w));

	map(0xa11100, 0xa11101).rw(FUNC(s2v_mdsys_device::check_z80_bus), FUNC(s2v_mdsys_device::req_z80_bus));
	map(0xa11200, 0xa11201).w(FUNC(s2v_mdsys_device::req_z80_reset));

	map(0xc00000, 0xc0001f).r(m_vdp, FUNC(sega315_5313_device::vdp_r)).w(FUNC(s2v_mdsys_device::vdp_write));
	map(0xd00000, 0xd0001f).r(m_vdp, FUNC(sega315_5313_device::vdp_r)).w(FUNC(s2v_mdsys_device::vdp_write));
	map(0xe00000, 0xe0ffff).ram().mirror(0x1f0000).share(m_ram);
}

void s2v_mdsys_device::cpu_space_map(address_map &map)
{
	map(0xfffff3, 0xfffff3).before_time(m_maincpu, FUNC(m68000_device::vpa_sync)).after_delay(m_maincpu, FUNC(m68000_device::vpa_after)).lr8(NAME([] () -> u8 { return 25; }));
	map(0xfffff5, 0xfffff5).before_time(m_maincpu, FUNC(m68000_device::vpa_sync)).after_delay(m_maincpu, FUNC(m68000_device::vpa_after)).lr8(NAME([] () -> u8 { return 26; }));
	map(0xfffff7, 0xfffff7).before_time(m_maincpu, FUNC(m68000_device::vpa_sync)).after_delay(m_maincpu, FUNC(m68000_device::vpa_after)).lr8(NAME([] () -> u8 { return 27; }));
	map(0xfffff9, 0xfffff9).before_time(m_maincpu, FUNC(m68000_device::vpa_sync)).after_delay(m_maincpu, FUNC(m68000_device::vpa_after)).lr8(NAME([this] () -> u8 {
		m_vdp->irq_ack();
		return 28;
	}));
	map(0xfffffb, 0xfffffb).before_time(m_maincpu, FUNC(m68000_device::vpa_sync)).after_delay(m_maincpu, FUNC(m68000_device::vpa_after)).lr8(NAME([] () -> u8 { return 29; }));
	map(0xfffffd, 0xfffffd).before_time(m_maincpu, FUNC(m68000_device::vpa_sync)).after_delay(m_maincpu, FUNC(m68000_device::vpa_after)).lr8(NAME([this] () -> u8 {
		m_vdp->irq_ack();
		return 30;
	}));
	map(0xffffff, 0xffffff).before_time(m_maincpu, FUNC(m68000_device::vpa_sync)).after_delay(m_maincpu, FUNC(m68000_device::vpa_after)).lr8(NAME([] () -> u8 { return 31; }));
}

//-------------------------------------------------
//  Z80 side
//-------------------------------------------------

u8 s2v_mdsys_device::z80_read_68k_banked(offs_t offset)
{
	address_space &space68k = m_maincpu->space(AS_PROGRAM);
	return space68k.read_byte(m_z80_bank_addr + offset);
}

void s2v_mdsys_device::z80_write_68k_banked(offs_t offset, u8 data)
{
	address_space &space68k = m_maincpu->space(AS_PROGRAM);
	space68k.write_byte(m_z80_bank_addr + offset, data);
}

u8 s2v_mdsys_device::z80_vdp_read(offs_t offset)
{
	u8 const shift = ((~offset & 1) << 3);
	switch (offset & ~1)
	{
	case 0x04: case 0x06: case 0x08: case 0x0a: case 0x0c: case 0x0e:
		return m_vdp->vdp_r(offset >> 1, 0xff << shift) >> shift;
	default:
		return u8(open_bus16());
	}
}

void s2v_mdsys_device::z80_vdp_write(offs_t offset, u8 data)
{
	switch (offset)
	{
	case 0x11: case 0x13: case 0x15: case 0x17:
		m_vdp->vdp_w(offset >> 1, data, 0x00ff);
		break;
	default:
		break;
	}
}

void s2v_mdsys_device::z80_map(address_map &map)
{
	map(0x0000, 0x1fff).ram().share(m_z80ram).mirror(0x2000);
	map(0x4000, 0x4003).mirror(0x1ffc).rw(m_ymsnd, FUNC(ym2612_device::read), FUNC(ym2612_device::write));
	map(0x6000, 0x60ff).lw8(NAME([this](u8 data) { z80_bank_w(data & 1); }));
	map(0x6100, 0x7eff).lr8(NAME([]() -> u8 { return 0xff; }));
	map(0x7f00, 0x7fff).rw(FUNC(s2v_mdsys_device::z80_vdp_read), FUNC(s2v_mdsys_device::z80_vdp_write));
	map(0x8000, 0xffff).rw(FUNC(s2v_mdsys_device::z80_read_68k_banked), FUNC(s2v_mdsys_device::z80_write_68k_banked));
}

void s2v_mdsys_device::z80_io_map(address_map &map)
{
	map.global_mask(0xff);
	map(0x00, 0xff).noprw();
}

//-------------------------------------------------
//  video / interrupts
//-------------------------------------------------

void s2v_mdsys_device::vdp_vint_cb(int state)
{
	m_maincpu->set_input_line(6, state ? ASSERT_LINE : CLEAR_LINE);
	if (m_irq_changed)
		m_irq_changed(*this);
}

void s2v_mdsys_device::vdp_hint_cb(int state)
{
	m_maincpu->set_input_line(4, state ? ASSERT_LINE : CLEAR_LINE);
	if (m_irq_changed)
		m_irq_changed(*this);
}

void s2v_mdsys_device::screen_vblank(int state)
{
	if (state && !m_vdp->m_use_alt_timing)
	{
		m_vdp->vdp_handle_eof();
		m_vdp->m_megadriv_scanline_timer->adjust(attotime::zero);
	}
}

u32 s2v_mdsys_device::screen_update(screen_device &screen, bitmap_rgb32 &bitmap, const rectangle &cliprect)
{
	for (int y = cliprect.min_y; y <= cliprect.max_y; y++)
	{
		u32 *const dest = &bitmap.pix(y, 0);
		u32 const *const src = m_vdp->m_use_alt_timing ? m_vdp->m_render_line.get() : &m_vdp->m_render_bitmap->pix(y, 0);
		for (int x = cliprect.min_x; x <= cliprect.max_x; x++)
			dest[x] = src[x];
	}
	return 0;
}

//-------------------------------------------------
//  device interface
//-------------------------------------------------

void s2v_mdsys_device::device_add_mconfig(machine_config &config)
{
	M68000(config, m_maincpu, MASTER_CLOCK_NTSC / 7);
	m_maincpu->set_addrmap(AS_PROGRAM, &s2v_mdsys_device::m68k_map);
	m_maincpu->set_addrmap(m68000_base_device::AS_CPU_SPACE, &s2v_mdsys_device::cpu_space_map);

	TIMER(config, m_scan_timer).configure_generic(m_vdp, FUNC(sega315_5313_device::megadriv_scanline_timer_callback));

	SEGA315_5313(config, m_vdp, MASTER_CLOCK_NTSC, m_maincpu);
	m_vdp->set_is_pal(false);
	m_vdp->vint_cb().set(FUNC(s2v_mdsys_device::vdp_vint_cb));
	m_vdp->hint_cb().set(FUNC(s2v_mdsys_device::vdp_hint_cb));
	m_vdp->set_screen(m_screen);

	SCREEN(config, m_screen);
	m_screen->set_refresh_hz(MASTER_CLOCK_NTSC / 10 / 262 / 342);
	m_screen->set_vblank_time(ATTOSECONDS_IN_USEC(0));
	m_screen->set_size(64 * 8, 620);
	m_screen->set_visarea(0, 32 * 8 - 1, 0, 28 * 8 - 1);
	m_screen->set_screen_update(FUNC(s2v_mdsys_device::screen_update));
	m_screen->screen_vblank().set(FUNC(s2v_mdsys_device::screen_vblank));

	Z80(config, m_z80snd, MASTER_CLOCK_NTSC / 15);
	m_z80snd->set_addrmap(AS_PROGRAM, &s2v_mdsys_device::z80_map);
	m_z80snd->set_addrmap(AS_IO, &s2v_mdsys_device::z80_io_map);

	MEGADRIVE_IO_PORT(config, m_ioports[0]);
	m_ioports[0]->set_in_handler(FUNC(s2v_mdsys_device::pad_in<0>));
	m_ioports[0]->set_out_handler(FUNC(s2v_mdsys_device::pad_out<0>));
	MEGADRIVE_IO_PORT(config, m_ioports[1]);
	m_ioports[1]->set_in_handler(FUNC(s2v_mdsys_device::pad_in<1>));
	m_ioports[1]->set_out_handler(FUNC(s2v_mdsys_device::pad_out<1>));
	MEGADRIVE_IO_PORT(config, m_ioports[2]);

	m_vdp->snd_irq().set_inputline(m_z80snd, 0);

	SPEAKER(config, "speaker", 2).front();
	m_vdp->add_route(ALL_OUTPUTS, "speaker", 0.50, 0);
	m_vdp->add_route(ALL_OUTPUTS, "speaker", 0.50, 1);
	YM2612(config, m_ymsnd, MASTER_CLOCK_NTSC / 7);
	m_ymsnd->add_route(0, "speaker", 0.50, 0);
	m_ymsnd->add_route(1, "speaker", 0.50, 1);
}

void s2v_mdsys_device::device_start()
{
	m_vdp->set_use_cram(1);
	m_vdp->set_vdp_pal(false);
	m_vdp->set_framerate(60);
	m_vdp->set_total_scanlines(262);

	m_maincpu->set_tas_write_callback(*this, FUNC(s2v_mdsys_device::tas_write));

	m_z80_run_timer = timer_alloc(FUNC(s2v_mdsys_device::z80_run_state), this);

	save_item(NAME(m_z80_is_reset));
	save_item(NAME(m_z80_has_bus));
	save_item(NAME(m_z80_bank_addr));
	save_item(NAME(m_pad));
	save_item(NAME(m_ioport_th));
	save_item(NAME(m_open_bus));
	save_item(NAME(m_pending_io_valid));
	save_item(NAME(m_pending_io_reg));
	save_item(NAME(m_pending_io_data));
	save_item(NAME(m_pending_io_mask));
}

void s2v_mdsys_device::device_reset()
{
	if (!m_vdp->m_use_alt_timing)
	{
		m_vdp->m_megadriv_scanline_timer = m_scan_timer;
		m_vdp->m_megadriv_scanline_timer->adjust(attotime::zero);
	}
	m_vdp->device_reset_old();

	m_z80_is_reset = 1;
	m_z80_has_bus = 1;
	m_z80_bank_addr = 0;
	m_vdp->set_scanline_counter(-1);
	m_z80_run_timer->adjust(attotime::zero);
	std::fill_n(&m_ram[0], 0x8000, 0);
	std::fill(std::begin(m_ioport_th), std::end(m_ioport_th), 1);
	m_open_bus = 0x12345678;
}
