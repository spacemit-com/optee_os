/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * K3 platform IOPMP policy data and application.
 *
 * The addresses below are register encodings. Use the macros instead of raw
 * values so every rule remains reviewable as a physical address range.
 * Policy ranges are derived from the board table's inclusive start/end
 * addresses. TOR upper bounds below are therefore end + 1.
 */

#include <assert.h>
#include <io.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <spacemit_iopmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <util.h>

#include <k3_iopmp_policy.h>
#include "platform_config.h"

struct k3_iopmp_policy_entry {
	uint32_t index;
	uint64_t addr;
	uint32_t cfg;
};

struct k3_iopmp_policy_sid {
	uint32_t sid;
	uint64_t mds;
};

struct k3_iopmp_policy_defaults {
	uint64_t read_addr;
	uint64_t write_addr;
};

struct k3_iopmp_sec_ciu_field {
	uint32_t offset;
	uint32_t shift;
	uint32_t width;
	uint32_t value;
};

struct k3_iopmp_policy {
	bool defined;
	const struct k3_iopmp_policy_entry *entries;
	size_t entry_count;
	const struct k3_iopmp_policy_sid *sids;
	size_t sid_count;
	const struct k3_iopmp_policy_defaults *defaults;
	const struct k3_iopmp_sec_ciu_field *sec_ciu_fields;
	size_t sec_ciu_field_count;
};

struct k3_iopmp_policy_set {
	const struct k3_iopmp_sec_ciu_field *common_sec_ciu_fields;
	size_t common_sec_ciu_field_count;
	struct k3_iopmp_policy policies[K3_IOPMP_COUNT];
};

#define K3_MD(_n)		(UINT64_C(1) << (_n))
#define K3_MD_RANGE(_first, _last) \
	(GENMASK_64((_last), (_first)))

#define K3_CFG_NONE		0
#define K3_CFG_RW		IOPMP_ENTRY_RW
#define K3_CFG_RWX		IOPMP_ENTRY_RWX

#define K3_BOUND(_index, _addr) \
	{ (_index), ((uint64_t)(_addr) >> 2), IOPMP_ENTRY_A_OFF }
#define K3_TOR(_index, _top, _perm) \
	{ (_index), ((uint64_t)(_top) >> 2), IOPMP_ENTRY_A_TOR | (_perm) }
#define K3_NAPOT(_index, _base, _size, _perm) \
	{ (_index), ((uint64_t)(_base) >> 2) | \
		  (((uint64_t)(_size) >> 3) - 1), \
	  IOPMP_ENTRY_A_NAPOT | (_perm) }

/* M2F / F2M */
static const struct k3_iopmp_policy_defaults k3_iopmp_io_defaults = {
	.read_addr = 0xc0870000,
	.write_addr = 0xc0870000,
};

/* INT0 / INT1 / INT2 / INT3 / HSDMA */
static const struct k3_iopmp_policy_defaults k3_iopmp_ddr_defaults = {
	.read_addr = 0x1001ff000,
	.write_addr = 0x1001ff000,
};

/* DMA */
static const struct k3_iopmp_policy_defaults k3_iopmp_dma_defaults = {
	.read_addr = 0xff800000,
	.write_addr = 0xff800000,
};

/*
 * These are the board's authoritative SID assignments. OP-TEE programs the
 * selector bits and SID fields once, then uses these fixed values to populate
 * the static IOPMP SID associations below.
 */
static const struct k3_iopmp_sec_ciu_field k3_iopmp_sec_ciu_fields[] = {
	/*
	 * AP secure peripherals from the platform permission table:
	 * VPU[8], V2D[9], LCD[12] and LCDSAT2[14]. Sec_eng has no
	 * MAS_SEC_CTRL switch; it is
	 * identified by fixed SID 3 in the F2M/SOC-to-RMU namespace.
	 */
	{ K3_SEC_CIU_MAS_SEC_CTRL, 0, 15, 0x5300 },
	/* Match Gerrit 16978 patchset 3: SEC_CIU supplies AXUSER for V2D,
	 * PCIE_USB and LCDSAT2. */
	{ K3_SEC_CIU_MAS_SEC_CTRL, 29, 3, 0x7 },

	/* NSAID_CTRL1 selectors: GPU/VPU retain their confirmed selections;
	 * LCD follows Gerrit 16978 and uses NSAID_CTRL1[7:4]. */
	{ K3_SEC_CIU_NSAID_CTRL1, 28, 1, 0 },
	{ K3_SEC_CIU_NSAID_CTRL1, 30, 1, 1 },
	{ K3_SEC_CIU_NSAID_CTRL1, 31, 1, 1 },

	/* IOPMP6/INT0 */
	{ K3_SEC_CIU_NSAID_CTRL0, 0, 4, 5 },
	{ K3_SEC_CIU_NSAID_CTRL0, 4, 4, 6 },
	{ K3_SEC_CIU_NSAID_CTRL0, 24, 4, 0 },
	{ K3_SEC_CIU_NSAID_CTRL0, 28, 4, 0 },
	{ K3_SEC_CIU_NSAID_CTRL1, 8, 4, 3 },
	{ K3_SEC_CIU_NSAID_CTRL1, 16, 4, 1 },
	{ K3_SEC_CIU_NSAID_CTRL1, 20, 4, 2 },

	/* IOPMP9/INT3. Gerrit 16978 calls these DPU0 and DPU1. */
	{ K3_SEC_CIU_NSAID_CTRL1, 4, 4, 2 },
	/* IOPMP9/INT3 ISP requester SID. */
	{ K3_SEC_CIU_NSAID_CTRL1, 0, 4, 1 },

	/* IOPMP7/INT1 SOC-to-RMU AXUSER values from the leader's table. */
	{ K3_SEC_CIU_DDRPORT_USER_CTRL, 0, 4, 10 },
	{ K3_SEC_CIU_DDRPORT_USER_CTRL, 4, 4, 11 },
	{ K3_SEC_CIU_DDRPORT_USER_CTRL, 8, 4, 14 }, /* AUD/RCPU */
	{ K3_SEC_CIU_DDRPORT_USER_CTRL, 12, 4, 13 },
	{ K3_SEC_CIU_DDRPORT_USER_CTRL, 16, 4, 12 },
	/* IOPMP8/INT2 PCIE_USB requester AXUSER/SID. */
	{ K3_SEC_CIU_DDRPORT_USER_CTRL, 28, 4, 0 },

	/* SID_CTRL[3:0] is the F2M SID.  RISCV2TCM SID [23:20] is explicitly
	 * pending in the leader's table and is intentionally left untouched. */
	{ K3_SEC_CIU_SID_CTRL, 0, 4, 0 },
};

/* SID associations, ordered by the nine hardware instances. */
static const struct k3_iopmp_policy_sid k3_iopmp_m2f_sids[] = {
	{ .sid = 0, .mds = K3_MD_RANGE(0, 7) },
};

static const struct k3_iopmp_policy_sid k3_iopmp_f2m_sids[] = {
	{ .sid = 0, .mds = K3_MD(1) | K3_MD(5) | K3_MD_RANGE(8, 15) },
	{ .sid = 1, .mds = K3_MD_RANGE(2, 4) }, /* ACPU */
	{ .sid = 2, .mds = K3_MD(0) | K3_MD(5) | K3_MD_RANGE(8, 15) }, /* M3 USB3 */
	{ .sid = 3, .mds = K3_MD_RANGE(1, 4) | K3_MD(5) | K3_MD_RANGE(8, 15) }, /* security engine */
	{ .sid = 4, .mds = K3_MD(0) | K3_MD(5) | K3_MD_RANGE(8, 15) }, /* SD */
	{ .sid = 5, .mds = K3_MD(0) | K3_MD(5) | K3_MD_RANGE(8, 15) }, /* USB, SID 5 */
	{ .sid = 6, .mds = K3_MD(0) | K3_MD(5) | K3_MD_RANGE(8, 15) }, /* UFS */
	{ .sid = 8, .mds = K3_MD(0) | K3_MD(5) | K3_MD_RANGE(8, 15) }, /* PCIE, SID 8 */
	{ .sid = 9, .mds = K3_MD(0) | K3_MD(5) | K3_MD_RANGE(8, 15) }, /* M9 ESPI */
	{ .sid = 15, .mds = K3_MD(0) | K3_MD_RANGE(5, 11) | K3_MD(15) }, /* non-secure DMA */
};

static const struct k3_iopmp_policy_sid k3_iopmp_dma_sids[] = {
	/* IOPMP3/DMA has one SID: SID 0 is NS DMA only. MD8 carries only the
	 * additional shared window configured below. */
	{ .sid = 0, .mds = K3_MD_RANGE(0, 10)},
};

static const struct k3_iopmp_policy_sid k3_iopmp_hsdma_sids[] = {
	{ .sid = 0, .mds = K3_MD_RANGE(0, 7)},
};

/* DBG_AW and DBG_AR both use SID 0 and the same permission class, so they
 * share one association entry. */
static const struct k3_iopmp_policy_sid k3_iopmp_int0_sids[] = {
	{ .sid = 0, .mds = K3_MD_RANGE(0, 1) | K3_MD(3) | K3_MD_RANGE(7, 15)}, /* DBG_AW/DBG_AR */
	{ .sid = 1, .mds = K3_MD_RANGE(0, 2) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11)}, /* GPU */
	{ .sid = 2, .mds = K3_MD_RANGE(0, 1) | K3_MD(3) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11)}, /* VPU */
	{ .sid = 3, .mds = K3_MD_RANGE(0, 1) | K3_MD(3) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11)}, /* V2D */
	{ .sid = 4, .mds = K3_MD_RANGE(0, 2) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* ETR */
	{ .sid = 5, .mds = K3_MD_RANGE(0, 2) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11)}, /* REE_W */
	{ .sid = 6, .mds = K3_MD_RANGE(0, 2) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11)}, /* REE_R */
};

/* INT1 uses only the leader-provided SOC-to-RMU requester namespace. */
static const struct k3_iopmp_policy_sid k3_iopmp_int1_sids[] = {
	{ .sid = 0, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(3, 6) | K3_MD_RANGE(10, 11)}, /* S DMA */
	{ .sid = 2, .mds = K3_MD_RANGE(0, 2) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* M3 USB3 */
	{ .sid = 3, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) | K3_MD(14) }, /* Security engine */
	{ .sid = 4, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* SD */
	{ .sid = 5, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* M5 USB */
	{ .sid = 6, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* UFS */
	{ .sid = 8, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* PCIE */
	{ .sid = 9, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* M9 ESPI */
	{ .sid = 10, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* GMAC0 */
	{ .sid = 11, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* GMAC1 */
	{ .sid = 12, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* GMAC2 */
	{ .sid = 13, .mds = K3_MD_RANGE(0, 1) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* UCIE */
	{ .sid = 14, .mds = K3_MD_RANGE(0, 2) | K3_MD_RANGE(7, 9) | K3_MD_RANGE(12, 13) }, /* RCPU */
	{ .sid = 15, .mds = K3_MD_RANGE(0, 2) | K3_MD_RANGE(4, 6) | K3_MD_RANGE(10, 11) }, /* NS DMA */
};

static const struct k3_iopmp_policy_sid k3_iopmp_int2_sids[] = {
	/* PCIE_USB is one requester name, not separate PCIe and USB sources. */
	{ .sid = 0, .mds = K3_MD_RANGE(0, 7) }, /* PCIE_USB, SID 0 */
};

static const struct k3_iopmp_policy_sid k3_iopmp_int3_sids[] = {
	{ .sid = 1, .mds = K3_MD_RANGE(0, 7)}, /* ISP */
	{ .sid = 2, .mds = K3_MD_RANGE(0, 7)}, /* LCD/DPU0 */
	{ .sid = 3, .mds = K3_MD_RANGE(0, 7)}, /* LCD_sat2/DPU1 */
};

#define K3_UCIE_PCIE \
	K3_NAPOT(0, 0x3300000000, 0x0100000000, K3_CFG_RW), \
	K3_NAPOT(1, 0x3400000000, 0x0400000000, K3_CFG_RW), \
	K3_NAPOT(2, 0x3800000000, 0x0800000000, K3_CFG_RW), \
	K3_BOUND(3, 0x2100000000), \
	K3_TOR(4, 0x3100000000, K3_CFG_RW), \
	K3_BOUND(5, 0x1300000000), \
	K3_TOR(6, 0x1900000000, K3_CFG_RW)

#define K3_DDR(_base, _perm)                         \
	K3_NAPOT((_base) + 0, 0x100e00000, 0x4000, (_perm)), \
	K3_NAPOT((_base) + 1, 0x100cfc000, 0x4000, (_perm)), \
	K3_BOUND((_base) + 2, 0x100c00000),                \
	K3_TOR  ((_base) + 3, 0x100cfc000, (_perm)),       \
	K3_NAPOT((_base) + 4, 0x100a00000, 0x00200000, (_perm)), \
	K3_NAPOT((_base) + 5, 0x100800000, 0x00200000, (_perm)), \
	K3_NAPOT((_base) + 6, 0x1006fc000, 0x4000, (_perm)), \
	K3_BOUND((_base) + 7, 0x100600000),               \
	K3_TOR  ((_base) + 8, 0x1006fc000, (_perm)),      \
	K3_NAPOT((_base) + 9, 0x100400000, 0x00200000, (_perm)), \
	K3_NAPOT((_base) + 10, 0x100200000, 0x00200000, (_perm))

#define K3_otherDDR(_base, _perm)                              \
	K3_BOUND((_base) + 0, 0x173000000),                  \
	K3_TOR  ((_base) + 1, 0x1000000000, (_perm)),        \
	K3_BOUND((_base) + 2, 0x100e04000),                  \
	K3_TOR  ((_base) + 3, 0x171000000, (_perm)),         \
	K3_NAPOT((_base) + 4, 0x100d00000, 0x00100000, (_perm)), \
	K3_NAPOT((_base) + 5, 0x100700000, 0x00100000, (_perm)), \
	K3_NAPOT((_base) + 6, 0x100100000, 0x00100000, (_perm)), \
	K3_BOUND((_base) + 7, 0)

/* Address entries, ordered by the nine hardware instances. */
static const struct k3_iopmp_policy_entry k3_iopmp_m2f_entries[] = {
	K3_BOUND(0, 0xf0000000),
	K3_TOR(1, 0xf0880000, K3_CFG_NONE),
	K3_NAPOT(2, 0xe0000000, 0x10000000, K3_CFG_RW),
	K3_BOUND(3, 0),

	K3_BOUND(4, 0xd4283000),
	K3_TOR(5, 0xd9045000, K3_CFG_NONE),
	K3_NAPOT(6, 0xd4282800, 0x800, K3_CFG_RW),
	K3_BOUND(7, 0xd4091000),
	K3_TOR(8, 0xd4282800, K3_CFG_NONE),
	K3_NAPOT(9, 0xd4090000, 0x1000, K3_CFG_RW),
	K3_BOUND(10, 0xd4052800),
	K3_TOR(11, 0xd4090000, K3_CFG_NONE),
	K3_BOUND(12, 0xd4050000),
	K3_TOR(13, 0xd4052800, K3_CFG_RW),
	K3_BOUND(14, 0xd4020000),
	K3_TOR(15, 0xd4050000, K3_CFG_NONE),

	K3_NAPOT(16, 0xd401f000, 0x800, K3_CFG_NONE),
	K3_NAPOT(17, 0xd401e000, 0x800, K3_CFG_RW),
	K3_NAPOT(18, 0xd4019000, 0x1000, K3_CFG_RW),
	K3_NAPOT(19, 0xd4017000, 0x1000, K3_CFG_NONE),
	K3_BOUND(20, 0xd4010800),
	K3_TOR(21, 0xd4013000, K3_CFG_NONE),
	K3_BOUND(22, 0xd4000000),
	K3_TOR(23, 0xd4010800, K3_CFG_NONE),
	K3_BOUND(24, 0xcac92000),
	K3_TOR(25, 0xcd000000, K3_CFG_NONE),
	K3_NAPOT(26, 0xcac90000, 0x2000, K3_CFG_RW),
	K3_BOUND(27, 0xc0a00000),
	K3_TOR(28, 0xcac90000, K3_CFG_NONE),
	K3_BOUND(29, 0xc0100000),
	K3_TOR(30, 0xc0700000, K3_CFG_NONE),
};

static const struct k3_iopmp_policy_entry k3_iopmp_f2m_entries[] = {
	K3_BOUND(0, 0xf0000000),
	K3_TOR(1, 0xf0880000, K3_CFG_NONE),
	K3_NAPOT(2, 0xe0000000, 0x10000000, K3_CFG_RW),
	K3_BOUND(3, 0),
	K3_BOUND(4, 0xf0000000),
	K3_TOR(5, 0xf0880000, K3_CFG_RW),
	K3_NAPOT(6, 0xe0000000, 0x10000000, K3_CFG_RW),
	K3_BOUND(7, 0),
	//acpu
	K3_BOUND(8, 0xc08d0000),
	K3_TOR(9, 0xc08e0800, K3_CFG_RWX),
	K3_BOUND(10, 0xc0880000),
	K3_TOR(11, 0xc08d0000, K3_CFG_RW),
	K3_NAPOT(12, 0xc0800000, 0x80000, K3_CFG_RWX),
	K3_NAPOT(13, 0xc0700000, 0x100000, K3_CFG_RW),
	K3_BOUND(14, 0x90000000),
	K3_TOR  (15, 0xb0000000, K3_CFG_RW),
	K3_BOUND(16, 0x10000000),
	K3_TOR  (17, 0x30000000, K3_CFG_RW),

	K3_BOUND(20, 0xc0a00000),
	K3_TOR  (21, 0xcd000000, K3_CFG_NONE),
	K3_NAPOT(22, 0xd401e000, 0x800, K3_CFG_NONE),
	K3_NAPOT(23, 0xd4019000, 0x1000, K3_CFG_NONE),

	K3_NAPOT(24, 0xd4041000, 0x1000, K3_CFG_RW),
	K3_BOUND(25, 0xd4034000),
	K3_TOR  (26, 0xd4040000, K3_CFG_RW),
	K3_NAPOT(27, 0xd4028000, 0x8000, K3_CFG_RW),

	K3_NAPOT(28, 0xd4026000, 0x2000, K3_CFG_RW),
	K3_NAPOT(29, 0xd401f000, 0x800, K3_CFG_RW),
	K3_NAPOT(30, 0xd4017000, 0x1000, K3_CFG_RW),
	K3_NAPOT(31, 0xd4010000, 0x4000, K3_CFG_RW),

	K3_BOUND(32, 0xc08d0000),
	K3_TOR  (33, 0xc08e0800, K3_CFG_RW),
	K3_BOUND(34, 0xc0880000),
	K3_TOR  (35, 0xc08d0000, K3_CFG_NONE),
	K3_NAPOT(36, 0xc0800000, 0x80000, K3_CFG_RW),
	K3_NAPOT(37, 0xc0700000, 0x100000, K3_CFG_NONE),
	K3_BOUND(38, 0xc0100000),
	K3_TOR  (39, 0xc0700000, K3_CFG_NONE),
	K3_BOUND(40, 0x90000000),
	K3_TOR  (41, 0xb0000000, K3_CFG_NONE),
	K3_BOUND(42, 0x10000000),
	K3_TOR  (43, 0x30000000, K3_CFG_NONE),

	K3_BOUND(44, 0xd4042000),
	K3_TOR  (45, 0xd9045000, K3_CFG_NONE),
	K3_NAPOT(46, 0xd4040000, 0x1000, K3_CFG_NONE),
	K3_NAPOT(47, 0xd4030000, 0x4000, K3_CFG_NONE),

	K3_BOUND(48, 0xd4010800),
	K3_TOR  (49, 0xd4013000, K3_CFG_NONE),
	K3_BOUND(50, 0xd4026000),
	K3_TOR  (51, 0xd4030000, K3_CFG_NONE),
	K3_BOUND(52, 0xd4034000),
	K3_TOR  (53, 0xd4040000, K3_CFG_NONE),
	K3_NAPOT(54, 0xd4041000, 0x1000, K3_CFG_NONE),
	K3_NAPOT(55, 0xd401f000, 0x800, K3_CFG_NONE),
	K3_NAPOT(56, 0xd4017000, 0x1000, K3_CFG_NONE),

	K3_NAPOT(60, 0xd4000000, 0x20000, K3_CFG_NONE),
};

static const struct k3_iopmp_policy_entry k3_iopmp_dma_entries[] = {
	K3_UCIE_PCIE,
	K3_BOUND(8, 0xf0000000),
	K3_TOR(9, 0xf0880000, K3_CFG_NONE),
	K3_NAPOT(10, 0xe0000000, 0x10000000, K3_CFG_RW),
	K3_BOUND(11, 0),
	K3_BOUND(12, 0xc0a00000),
	K3_TOR  (13, 0xcd000000, K3_CFG_NONE),
	K3_NAPOT(14, 0xd401e000, 0x800, K3_CFG_NONE),
	K3_NAPOT(15, 0xd4019000, 0x1000, K3_CFG_NONE),

	K3_NAPOT(16, 0xd4041000, 0x1000, K3_CFG_RW),
	K3_BOUND(17, 0xd4034000),
	K3_TOR  (18, 0xd4040000, K3_CFG_RW),
	K3_NAPOT(19, 0xd4028000, 0x8000, K3_CFG_RW),

	K3_NAPOT(20, 0xd4026000, 0x2000, K3_CFG_RW),
	K3_NAPOT(21, 0xd401f000, 0x800, K3_CFG_RW),
	K3_NAPOT(22, 0xd4017000, 0x1000, K3_CFG_RW),
	K3_NAPOT(23, 0xd4010000, 0x4000, K3_CFG_RW),

	K3_BOUND(24, 0xc08d0000),
	K3_TOR  (25, 0xc08e0800, K3_CFG_RW),
	K3_BOUND(26, 0xc0880000),
	K3_TOR  (27, 0xc08d0000, K3_CFG_NONE),
	K3_NAPOT(28, 0xc0800000, 0x80000, K3_CFG_RW),
	K3_NAPOT(29, 0xc0700000, 0x100000, K3_CFG_NONE),
	K3_BOUND(30, 0xc0100000),
	K3_TOR  (31, 0xc0700000, K3_CFG_NONE),
	K3_BOUND(32, 0x90000000),
	K3_TOR  (33, 0xb0000000, K3_CFG_NONE),
	K3_BOUND(34, 0x10000000),
	K3_TOR  (35, 0x30000000, K3_CFG_NONE),

	K3_BOUND(36, 0xd4042000),
	K3_TOR  (37, 0xd9045000, K3_CFG_NONE),
	K3_NAPOT(38, 0xd4040000, 0x1000, K3_CFG_NONE),
	K3_NAPOT(39, 0xd4030000, 0x4000, K3_CFG_NONE),
	K3_NAPOT(40, 0xd4000000, 0x20000, K3_CFG_NONE),
};

static const struct k3_iopmp_policy_entry k3_iopmp_hsdma_entries[] = {
	K3_UCIE_PCIE,
	K3_NAPOT(8, 0x172000000, 0x01000000, K3_CFG_NONE),
	K3_NAPOT(9, 0x171000000, 0x01000000, K3_CFG_NONE),
	K3_DDR(12, K3_CFG_NONE),
	K3_NAPOT(23, 0x100000000, 0x00100000, K3_CFG_NONE),
	K3_otherDDR(24, K3_CFG_RW),
};

static const struct k3_iopmp_policy_entry k3_iopmp_int0_entries[] = {
	K3_UCIE_PCIE,
	K3_NAPOT(8, 0x172000000, 0x01000000, K3_CFG_NONE),
	K3_NAPOT(9, 0x171000000, 0x01000000, K3_CFG_NONE),
	K3_NAPOT(12, 0x172000000, 0x01000000, K3_CFG_RW),
	K3_NAPOT(13, 0x171000000, 0x01000000, K3_CFG_RW),
	K3_DDR(16, K3_CFG_NONE),
	K3_NAPOT(27, 0x100000000, 0x00100000, K3_CFG_NONE),
	K3_DDR(28, K3_CFG_NONE),
	K3_NAPOT(39, 0x100000000, 0x00100000, K3_CFG_RW),
	K3_otherDDR(40, K3_CFG_RW),

	/* DBG-only windows.  Merge adjacent RW ranges to stay within Entry 63. */
	K3_BOUND(48, 0xe0000000),
	K3_TOR(49, 0xf0880000, K3_CFG_RW),
	K3_BOUND(50, 0xc0100000),
	K3_TOR(51, 0xc0700000, K3_CFG_RW),
	K3_NAPOT(52, 0xc0700000, 0x00100000, K3_CFG_NONE),
	K3_BOUND(53, 0xc0880000),
	K3_TOR(54, 0xc08d0000, K3_CFG_RW),
	K3_BOUND(55, 0xc0a00000),
	K3_TOR(56, 0xcac90000, K3_CFG_RW),
	K3_NAPOT(57, 0xcac90000, 0x00002000, K3_CFG_NONE),
	K3_BOUND(58, 0xcac92000),
	K3_TOR(59, 0xcd000000, K3_CFG_RW),
	K3_BOUND(60, 0xd4000000),
	K3_TOR(61, 0xd9045000, K3_CFG_RW),
	K3_BOUND(62, 0x10000000),
	K3_TOR(63, 0x30000000, K3_CFG_RW)

};

static const struct k3_iopmp_policy_entry k3_iopmp_int1_entries[] = {
	K3_UCIE_PCIE,
	K3_NAPOT(8, 0x172000000, 0x01000000, K3_CFG_NONE),
	K3_NAPOT(9, 0x171000000, 0x01000000, K3_CFG_NONE),
	K3_NAPOT(12, 0x172000000, 0x01000000, K3_CFG_RW),
	K3_NAPOT(13, 0x171000000, 0x01000000, K3_CFG_RW),
	K3_DDR(16, K3_CFG_NONE),
	K3_NAPOT(27, 0x100000000, 0x00100000, K3_CFG_NONE),
	K3_DDR(28, K3_CFG_RWX),
	K3_NAPOT(39, 0x100000000, 0x00100000, K3_CFG_NONE),
	K3_otherDDR(40, K3_CFG_RW),
	K3_otherDDR(48, K3_CFG_RWX),
	K3_NAPOT(56, 0x170000000, 0x02000000, K3_CFG_RWX),
	K3_NAPOT(57, 0x172000000, 0x01000000, K3_CFG_RWX),
};

static const struct k3_iopmp_policy_entry k3_iopmp_int2_entries[] = {
	K3_UCIE_PCIE,
	K3_NAPOT(8, 0x172000000, 0x01000000, K3_CFG_RW),
	K3_NAPOT(9, 0x171000000, 0x01000000, K3_CFG_RW),
	K3_DDR(12, K3_CFG_RWX),
	K3_NAPOT(23, 0x100000000, 0x00100000, K3_CFG_NONE),
	K3_otherDDR(24, K3_CFG_RW),

};

static const struct k3_iopmp_policy_entry k3_iopmp_int3_entries[] = {
	K3_UCIE_PCIE,
	K3_NAPOT(8, 0x172000000, 0x01000000, K3_CFG_NONE),
	K3_NAPOT(9, 0x171000000, 0x01000000, K3_CFG_NONE),
	K3_DDR(12, K3_CFG_NONE),
	K3_NAPOT(23, 0x100000000, 0x00100000, K3_CFG_NONE),
	K3_otherDDR(24, K3_CFG_RW),
};

static const struct k3_iopmp_policy_set k3_iopmp_platform_policy = {
	.common_sec_ciu_fields = k3_iopmp_sec_ciu_fields,
	.common_sec_ciu_field_count = ARRAY_SIZE(k3_iopmp_sec_ciu_fields),
	.policies = {
		[K3_IOPMP_M2F] = {
			.defined = true,
			.entries = k3_iopmp_m2f_entries,
			.entry_count = ARRAY_SIZE(k3_iopmp_m2f_entries),
			.sids = k3_iopmp_m2f_sids,
			.sid_count = ARRAY_SIZE(k3_iopmp_m2f_sids),
			.defaults = &k3_iopmp_io_defaults,
		},
		[K3_IOPMP_INT0] = {
			.defined = true,
			.entries = k3_iopmp_int0_entries,
			.entry_count = ARRAY_SIZE(k3_iopmp_int0_entries),
			.sids = k3_iopmp_int0_sids,
			.sid_count = ARRAY_SIZE(k3_iopmp_int0_sids),
			.defaults = &k3_iopmp_ddr_defaults,
		},
		[K3_IOPMP_INT1] = {
			.defined = true,
			.entries = k3_iopmp_int1_entries,
			.entry_count = ARRAY_SIZE(k3_iopmp_int1_entries),
			.sids = k3_iopmp_int1_sids,
			.sid_count = ARRAY_SIZE(k3_iopmp_int1_sids),
			.defaults = &k3_iopmp_ddr_defaults,
		},
		[K3_IOPMP_INT2] = {
			.defined = true,
			.entries = k3_iopmp_int2_entries,
			.entry_count = ARRAY_SIZE(k3_iopmp_int2_entries),
			.sids = k3_iopmp_int2_sids,
			.sid_count = ARRAY_SIZE(k3_iopmp_int2_sids),
			.defaults = &k3_iopmp_ddr_defaults,
		},
		[K3_IOPMP_INT3] = {
			.defined = true,
			.entries = k3_iopmp_int3_entries,
			.entry_count = ARRAY_SIZE(k3_iopmp_int3_entries),
			.sids = k3_iopmp_int3_sids,
			.sid_count = ARRAY_SIZE(k3_iopmp_int3_sids),
			.defaults = &k3_iopmp_ddr_defaults,
		},
		[K3_IOPMP_F2M] = {
			.defined = true,
			.entries = k3_iopmp_f2m_entries,
			.entry_count = ARRAY_SIZE(k3_iopmp_f2m_entries),
			.sids = k3_iopmp_f2m_sids,
			.sid_count = ARRAY_SIZE(k3_iopmp_f2m_sids),
			.defaults = &k3_iopmp_io_defaults,
		},
		[K3_IOPMP_RISCV] = {
			/* RISCV IOPMP is intentionally left unconfigured. */
		},
		[K3_IOPMP_DMA] = {
			.defined = true,
			.entries = k3_iopmp_dma_entries,
			.entry_count = ARRAY_SIZE(k3_iopmp_dma_entries),
			.sids = k3_iopmp_dma_sids,
			.sid_count = ARRAY_SIZE(k3_iopmp_dma_sids),
			.defaults = &k3_iopmp_dma_defaults,
		},
		[K3_IOPMP_HSDMA] = {
			.defined = true,
			.entries = k3_iopmp_hsdma_entries,
			.entry_count = ARRAY_SIZE(k3_iopmp_hsdma_entries),
			.sids = k3_iopmp_hsdma_sids,
			.sid_count = ARRAY_SIZE(k3_iopmp_hsdma_sids),
			.defaults = &k3_iopmp_ddr_defaults,
		},
	},
};

#undef K3_BOUND
#undef K3_TOR
#undef K3_NAPOT
#undef K3_CFG_NONE
#undef K3_CFG_RW
#undef K3_CFG_RWX
#undef K3_MD
#undef K3_MD_RANGE

register_phys_mem(MEM_AREA_IO_SEC, K3_SEC_CIU_BASE, K3_SEC_CIU_SIZE);

static vaddr_t k3_sec_ciu_base(void)
{
	struct io_pa_va base = { .pa = K3_SEC_CIU_BASE };

	return io_pa_or_va(&base, K3_SEC_CIU_SIZE);
}

static TEE_Result set_sec_ciu_field(const struct k3_iopmp_sec_ciu_field *field)
{
	uint32_t mask = 0;
	uint32_t value = 0;
	vaddr_t reg = 0;

	if (!field || !field->width || field->width > 32 || field->shift >= 32 ||
	    field->width > 32 - field->shift)
		return TEE_ERROR_BAD_PARAMETERS;

	mask = GENMASK_32(field->shift + field->width - 1, field->shift);
	reg = k3_sec_ciu_base() + field->offset;
	/* Preserve unrelated fields in the shared SEC_CIU register. */
	value = (io_read32(reg) & ~mask) |
		((field->value << field->shift) & mask);
	io_write32(reg, value);

	return TEE_SUCCESS;
}

static TEE_Result apply_sec_ciu_fields(
	const struct k3_iopmp_sec_ciu_field *fields, size_t count)
{
	size_t index = 0;

	if (count && !fields)
		return TEE_ERROR_BAD_PARAMETERS;

	for (index = 0; index < count; index++) {
		TEE_Result res = set_sec_ciu_field(fields + index);

		if (res)
			return res;
	}

	return TEE_SUCCESS;
}

static TEE_Result apply_entries(IOPMP_t *iopmp,
				const struct k3_iopmp_policy *policy)
{
	size_t index = 0;

	if (policy->entry_count && !policy->entries)
		return TEE_ERROR_BAD_PARAMETERS;

	for (index = 0; index < policy->entry_count; index++) {
		const struct k3_iopmp_policy_entry *item =
			policy->entries + index;
		struct iopmp_entry entry = { .addr = item->addr,
					    .cfg = item->cfg,
					    .prient_flag = IOPMP_PRIENT_ANY };
		struct iopmp_entry readback = { };
		uint64_t compare_mask = iopmp->entry_addr_bits;
		TEE_Result ret = iopmp_set_entry(iopmp, &entry,
						       item->index);

		if (!ret)
			ret = iopmp_get_entry(iopmp, &readback, item->index);
		/* K3 hardwires the low granularity bits.  For NAPOT these bits are
		 * part of the size mask, not physical address bits, so compare only
		 * the implemented portion and retain the readback for diagnostics. */
		if ((entry.cfg & IOPMP_ENTRY_A_MASK) == IOPMP_ENTRY_A_NAPOT &&
		    iopmp->granularity > 4)
			compare_mask &= ~((iopmp->granularity >> 2) - 1);
		if (ret || ((readback.addr ^ entry.addr) & compare_mask) ||
		    readback.cfg != entry.cfg)
			return TEE_ERROR_GENERIC;
	}

	return TEE_SUCCESS;
}

static uint64_t napot_entry_size(uint64_t addr)
{
	unsigned int trailing_ones = 0;

	while (trailing_ones < 61 &&
	       (addr & (UINT64_C(1) << trailing_ones)))
		trailing_ones++;
	if (trailing_ones >= 61)
		return 0;

	return UINT64_C(1) << (trailing_ones + 3);
}

static TEE_Result validate_policy(IOPMP_t *iopmp,
				  const struct k3_iopmp_policy *policy)
{
	uint64_t seen_entries = 0;
	uint32_t entry_num = iopmp_get_entry_num(iopmp);
	uint32_t sid_num = iopmp_get_rrid_num(iopmp);
	uint32_t md_num = iopmp_get_md_num(iopmp);
	size_t index = 0;

	if ((policy->entry_count && !policy->entries) ||
	    (policy->sid_count && !policy->sids))
		return TEE_ERROR_BAD_PARAMETERS;

	for (index = 0; index < policy->entry_count; index++) {
		const struct k3_iopmp_policy_entry *item =
			policy->entries + index;
		uint64_t valid_addr_mask = iopmp->entry_addr_bits;
		uint64_t napot_size = 0;

		if ((item->cfg & IOPMP_ENTRY_A_MASK) == IOPMP_ENTRY_A_NAPOT) {
			napot_size = napot_entry_size(item->addr);
			if (iopmp->granularity > 4)
				valid_addr_mask |= (iopmp->granularity >> 2) - 1;
		}

		if (item->index >= entry_num || item->index >= 64 ||
		    (seen_entries & (UINT64_C(1) << item->index)) ||
		    (item->addr & ~valid_addr_mask) ||
		    (napot_size && napot_size < iopmp->granularity)) {
			EMSG("K3 IOPMP policy invalid entry=%u encoded=%#" PRIx64
			     " mask=%#" PRIx64 " gran=%#x napot=%#" PRIx64
			     " entry_num=%u addrh=%u",
			     item->index, item->addr, valid_addr_mask,
			     iopmp->granularity, napot_size, entry_num,
			     iopmp->addrh_en);
			return TEE_ERROR_BAD_PARAMETERS;
		}
		seen_entries |= UINT64_C(1) << item->index;
	}
	for (index = 0; index < policy->sid_count; index++) {
		const struct k3_iopmp_policy_sid *item = policy->sids + index;
		size_t previous = 0;

		if (item->sid >= sid_num ||
		    item->mds >> iopmp_get_md_num(iopmp)) {
			EMSG("K3 IOPMP policy invalid SID=%u mds=%#" PRIx64
			     " sid_num=%u md_num=%u", item->sid, item->mds,
			     sid_num, md_num);
			return TEE_ERROR_BAD_PARAMETERS;
		}
		for (previous = 0; previous < index; previous++) {
			if (policy->sids[previous].sid == item->sid)
				return TEE_ERROR_BAD_PARAMETERS;
		}
	}

	return TEE_SUCCESS;
}

static TEE_Result clear_policy_state(IOPMP_t *iopmp)
{
	uint64_t valid_mds =
		(UINT64_C(1) << iopmp_get_md_num(iopmp)) - 1;
	uint32_t sid = 0;
	TEE_Result ret = TEE_SUCCESS;

	ret = iopmp_clear_entries(iopmp, 0, iopmp_get_entry_num(iopmp));
	if (ret)
		return TEE_ERROR_GENERIC;

	for (sid = 0; sid < iopmp_get_rrid_num(iopmp); sid++) {
		uint64_t applied = 0;

		ret = iopmp_set_rrid_md_association(iopmp, sid, 0,
						     valid_mds, &applied, false);
		if (ret || applied)
			return TEE_ERROR_GENERIC;
	}

	return TEE_SUCCESS;
}

static TEE_Result apply_sids(IOPMP_t *iopmp,
			     const struct k3_iopmp_policy *policy)
{
	uint64_t valid_mds = 0;
	size_t index = 0;

	if (policy->sid_count && !policy->sids)
		return TEE_ERROR_BAD_PARAMETERS;

	valid_mds = (UINT64_C(1) << iopmp_get_md_num(iopmp)) - 1;
	for (index = 0; index < policy->sid_count; index++) {
		const struct k3_iopmp_policy_sid *item = policy->sids + index;
		uint64_t applied = 0;
		uint64_t readback = 0;
		bool locked = false;
		TEE_Result ret = TEE_SUCCESS;

		ret = iopmp_set_rrid_md_association(iopmp, item->sid,
						     item->mds,
						     valid_mds & ~item->mds,
						     &applied, false);
		if (!ret)
			ret = iopmp_get_rrid_md_association(iopmp, item->sid,
							     &readback,
							     &locked);
		if (ret || applied != (item->mds & valid_mds) ||
		    readback != applied || locked)
			return TEE_ERROR_GENERIC;
	}

	return TEE_SUCCESS;
}

static TEE_Result apply_defaults(
	IOPMP_t *iopmp, const struct k3_iopmp_policy_defaults *defaults)
{
	uint64_t readback_read = 0;
	uint64_t readback_write = 0;
	TEE_Result ret = TEE_SUCCESS;

	if (!defaults)
		return TEE_SUCCESS;

	ret = spacemit_iopmp_set_default_addr(iopmp, defaults->read_addr,
						 defaults->write_addr);
	if (!ret)
		ret = spacemit_iopmp_get_default_addr(iopmp, &readback_read,
							 &readback_write);
	if (ret || readback_read != (defaults->read_addr & ~UINT64_C(3)) ||
	    readback_write != (defaults->write_addr & ~UINT64_C(3)))
		return TEE_ERROR_GENERIC;

	return TEE_SUCCESS;
}

TEE_Result k3_iopmp_apply_policy(IOPMP_t *iopmp, enum k3_iopmp_id id,
				 enum k3_iopmp_policy_status *status)
{
	static bool common_sec_ciu_applied;
	const struct k3_iopmp_policy *policy = NULL;
	bool policy_state_touched = false;
	TEE_Result res = TEE_SUCCESS;

	if (!iopmp || id >= K3_IOPMP_COUNT || !status)
		return TEE_ERROR_BAD_PARAMETERS;

	*status = K3_IOPMP_POLICY_NOT_DEFINED;
	policy = k3_iopmp_platform_policy.policies + id;
	if (!policy->defined)
		return TEE_SUCCESS;

	if (!common_sec_ciu_applied) {
		res = apply_sec_ciu_fields(
			k3_iopmp_platform_policy.common_sec_ciu_fields,
			k3_iopmp_platform_policy.common_sec_ciu_field_count);
		if (!res)
			common_sec_ciu_applied = true;
	}
	if (!res)
		res = apply_sec_ciu_fields(policy->sec_ciu_fields,
					   policy->sec_ciu_field_count);
	if (!res)
		res = validate_policy(iopmp, policy);
	if (!res)
		res = clear_policy_state(iopmp);
	if (!res)
		policy_state_touched = true;
	if (!res)
		res = apply_entries(iopmp, policy);
	if (!res)
		res = apply_sids(iopmp, policy);
	if (!res)
		res = apply_defaults(iopmp, policy->defaults);

	if (res) {
		if (policy_state_touched)
			(void)clear_policy_state(iopmp);
		*status = K3_IOPMP_POLICY_FAILED;
		return res;
	}

	*status = K3_IOPMP_POLICY_APPLIED;
	return TEE_SUCCESS;
}
