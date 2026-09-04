/*
 * Copyright 2026 SpacemiT Tech. Co., Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

#include <string.h>

#include "iopmp_drv_common.h"
#include <spacemit_iopmp.h>
#include "libiopmp_def.h"

#define SPACEMIT_IOPMP_VERSION	0x0000
#define SPACEMIT_IOPMP_IMPLEMENTATION	0x0004
#define SPACEMIT_IOPMP_HWCFG0		0x0008
#define SPACEMIT_IOPMP_HWCFG1		0x000c
#define SPACEMIT_IOPMP_ENTRY_OFFSET	0x0014
#define SPACEMIT_IOPMP_MDLCK		0x0040
#define SPACEMIT_IOPMP_MDLCKH		0x0044
#define SPACEMIT_IOPMP_ENTRYLCK	0x004c

#define SPACEMIT_IOPMP_DFT_ADDR_W	0x0210
#define SPACEMIT_IOPMP_DFT_ADDRH_W	0x0214
#define SPACEMIT_IOPMP_DFT_ADDR_R	0x0218
#define SPACEMIT_IOPMP_DFT_ADDRH_R	0x021c

#define SPACEMIT_IOPMP_HWCFG0_ENABLE	(UINT32_C(1) << 31)

#define SPACEMIT_IOPMP_STD_ENTRY_OFFSET	0x002c
#define SPACEMIT_IOPMP_EXPECTED_ENTRY_OFFSET	0xa000
#define SPACEMIT_IOPMP_EXPECTED_ENTRY_NUM	64
#define SPACEMIT_IOPMP_EXPECTED_MD_NUM	16
#define SPACEMIT_IOPMP_EXPECTED_MD_ENTRY_NUM	3

#define SPACEMIT_IOPMP_HWCFG0_MDCFG_FMT(hwcfg0) ((hwcfg0) & 0x3)
#define SPACEMIT_IOPMP_HWCFG0_SRCMD_FMT(hwcfg0) (((hwcfg0) >> 2) & 0x3)
#define SPACEMIT_IOPMP_HWCFG0_MD_ENTRY_NUM(hwcfg0) (((hwcfg0) >> 17) & 0x7f)
#define SPACEMIT_IOPMP_HWCFG0_MD_NUM(hwcfg0) (((hwcfg0) >> 24) & 0x3f)
#define SPACEMIT_IOPMP_HWCFG0_ADDRH_EN(hwcfg0) (((hwcfg0) >> 30) & 0x1)
#define SPACEMIT_IOPMP_HWCFG1_SID_NUM(hwcfg1) ((hwcfg1) & 0xffff)
#define SPACEMIT_IOPMP_HWCFG1_ENTRY_NUM(hwcfg1) (((hwcfg1) >> 16) & 0xffff)

/*
 * SpacemiT IOPMP exposes a legacy fixed-K layout:
 * - HWCFG0 carries SRCMD/MDCFG/K fields in the older format.
 * - ENTRYOFFSET is at 0x14 instead of the standard 0x2c ENTRY_OFFSET.
 *
 * Reuse the fixed-K common operations that match SRCMD_FMT=0/MDCFG_FMT=1, but
 * do not call iopmp_drv_init_common(), because that routine follows the
 * standard register discovery path and probes entries by writing them.
 */
static void spacemit_enable(IOPMP_t *iopmp);

static const struct iopmp_operations_override spacemit_iopmp_ops = {
	.enable = spacemit_enable,
	.set_md_lock = srcmd_fmt_0_2_set_md_lock,
	.get_md_entry_top = mdcfg_fmt_1_2_get_md_entry_top,
	.get_association_rrid_md = srcmd_fmt_0_get_association_rrid_md,
	.set_association_rrid_md = srcmd_fmt_0_set_association_rrid_md,
	.lock_srcmd_table = srcmd_fmt_0_lock_srcmd_table,
};

static void spacemit_enable(IOPMP_t *iopmp)
{
	uint32_t hwcfg0 = io_read32(iopmp->addr + SPACEMIT_IOPMP_HWCFG0);

	io_write32(iopmp->addr + SPACEMIT_IOPMP_HWCFG0,
		   hwcfg0 | SPACEMIT_IOPMP_HWCFG0_ENABLE);
}

TEE_Result
spacemit_iopmp_init(IOPMP_t *iopmp, uintptr_t addr,
		       uint16_t expected_sid_num)
{
	uint32_t entrylck = 0;
	uint32_t hwcfg0 = 0;
	uint32_t hwcfg1 = 0;
	uint32_t mdlck = 0;
	uint32_t mdlckh = 0;
	uint16_t sid_num = 0;

	if (!iopmp || !addr || !expected_sid_num)
		return TEE_ERROR_BAD_PARAMETERS;

	hwcfg0 = io_read32(addr + SPACEMIT_IOPMP_HWCFG0);
	hwcfg1 = io_read32(addr + SPACEMIT_IOPMP_HWCFG1);
	sid_num = SPACEMIT_IOPMP_HWCFG1_SID_NUM(hwcfg1);

	if (io_read32(addr + SPACEMIT_IOPMP_STD_ENTRY_OFFSET) ||
	    io_read32(addr + SPACEMIT_IOPMP_ENTRY_OFFSET) !=
		SPACEMIT_IOPMP_EXPECTED_ENTRY_OFFSET ||
	    (hwcfg0 & SPACEMIT_IOPMP_HWCFG0_ENABLE) ||
	    SPACEMIT_IOPMP_HWCFG0_MDCFG_FMT(hwcfg0) != IOPMP_MDCFG_FMT_1 ||
	    SPACEMIT_IOPMP_HWCFG0_SRCMD_FMT(hwcfg0) != IOPMP_SRCMD_FMT_0 ||
	    SPACEMIT_IOPMP_HWCFG0_MD_ENTRY_NUM(hwcfg0) !=
		SPACEMIT_IOPMP_EXPECTED_MD_ENTRY_NUM ||
	    SPACEMIT_IOPMP_HWCFG0_MD_NUM(hwcfg0) !=
		SPACEMIT_IOPMP_EXPECTED_MD_NUM ||
	    SPACEMIT_IOPMP_HWCFG1_ENTRY_NUM(hwcfg1) !=
		SPACEMIT_IOPMP_EXPECTED_ENTRY_NUM ||
	    sid_num != expected_sid_num)
		return TEE_ERROR_NOT_SUPPORTED;

	mdlck = io_read32(addr + SPACEMIT_IOPMP_MDLCK);
	mdlckh = io_read32(addr + SPACEMIT_IOPMP_MDLCKH);
	entrylck = io_read32(addr + SPACEMIT_IOPMP_ENTRYLCK);

	memset(iopmp, 0, sizeof(*iopmp));

	iopmp->addr = addr;
	iopmp->addr_entry_array = addr +
		SPACEMIT_IOPMP_EXPECTED_ENTRY_OFFSET;
	iopmp->vendor = io_read32(addr + SPACEMIT_IOPMP_VERSION) & 0xffffff;
	iopmp->specver = io_read32(addr + SPACEMIT_IOPMP_VERSION) >> 24;
	iopmp->impid = io_read32(addr + SPACEMIT_IOPMP_IMPLEMENTATION);
	/* libiopmp names the hardware requester-ID count rrid_num. */
	iopmp->rrid_num = sid_num;
	iopmp->entry_num = SPACEMIT_IOPMP_EXPECTED_ENTRY_NUM;
	iopmp->prio_entry_num = SPACEMIT_IOPMP_EXPECTED_ENTRY_NUM;
	iopmp->md_num = SPACEMIT_IOPMP_EXPECTED_MD_NUM;
	iopmp->md_entry_num = SPACEMIT_IOPMP_EXPECTED_MD_ENTRY_NUM;
	iopmp->stall_md_mask = (UINT64_C(1) <<
		SPACEMIT_IOPMP_EXPECTED_MD_NUM) - 1;
	iopmp->granularity = 4;
	iopmp->entry_addr_bits = UINT32_MAX;
	iopmp->mdcfg_fmt = IOPMP_MDCFG_FMT_1;
	iopmp->srcmd_fmt = IOPMP_SRCMD_FMT_0;
	iopmp->addrh_en = SPACEMIT_IOPMP_HWCFG0_ADDRH_EN(hwcfg0);
	iopmp->enable = !!(hwcfg0 & SPACEMIT_IOPMP_HWCFG0_ENABLE);
	iopmp->mdlck_lock = mdlck & 0x1;
	iopmp->mdlck_md = (((uint64_t)mdlckh << 32) | mdlck) >> 1;
	iopmp->entrylck_lock = entrylck & 0x1;
	iopmp->entrylck_f = entrylck >> 1;
	iopmp->ops_override = &spacemit_iopmp_ops;

	/* Probe the actual WARL address mask and granularity.  Instances do
	 * not all implement the same address width, and some implement a larger
	 * minimum granularity than the nominal 4-byte value. */
	if (detect_entry_addr_bits(iopmp) != TEE_SUCCESS)
		return TEE_ERROR_NOT_SUPPORTED;

	iopmp->init = true;

	return TEE_SUCCESS;
}

bool spacemit_iopmp_is_enabled(IOPMP_t *iopmp)
{
	if (!iopmp || !iopmp_is_initialized(iopmp))
		return false;

	return !!(io_read32(iopmp->addr + SPACEMIT_IOPMP_HWCFG0) &
		  SPACEMIT_IOPMP_HWCFG0_ENABLE);
}

static uint32_t spacemit_default_addr_low(uint64_t addr)
{
	return addr >> 2;
}

static uint32_t spacemit_default_addr_high(uint64_t addr)
{
	return addr >> 33;
}

static uint64_t spacemit_decode_addr(uint32_t addrh, uint32_t addr)
{
	return ((uint64_t)addrh << 33) | ((uint64_t)addr << 2);
}

TEE_Result
spacemit_iopmp_set_default_addr(IOPMP_t *iopmp, uint64_t read_addr,
				   uint64_t write_addr)
{
	if (!iopmp || !iopmp_is_initialized(iopmp))
		return TEE_ERROR_BAD_PARAMETERS;

	io_write32(iopmp->addr + SPACEMIT_IOPMP_DFT_ADDR_W,
		   spacemit_default_addr_low(write_addr));
	io_write32(iopmp->addr + SPACEMIT_IOPMP_DFT_ADDRH_W,
		   spacemit_default_addr_high(write_addr));
	io_write32(iopmp->addr + SPACEMIT_IOPMP_DFT_ADDR_R,
		   spacemit_default_addr_low(read_addr));
	io_write32(iopmp->addr + SPACEMIT_IOPMP_DFT_ADDRH_R,
		   spacemit_default_addr_high(read_addr));

	return TEE_SUCCESS;
}

TEE_Result
spacemit_iopmp_get_default_addr(IOPMP_t *iopmp, uint64_t *read_addr,
				   uint64_t *write_addr)
{
	uint32_t read_addr_low = 0;
	uint32_t read_addr_high = 0;
	uint32_t write_addr_low = 0;
	uint32_t write_addr_high = 0;

	if (!iopmp || !iopmp_is_initialized(iopmp) || !read_addr ||
	    !write_addr)
		return TEE_ERROR_BAD_PARAMETERS;

	write_addr_low = io_read32(iopmp->addr + SPACEMIT_IOPMP_DFT_ADDR_W);
	write_addr_high =
		io_read32(iopmp->addr + SPACEMIT_IOPMP_DFT_ADDRH_W);
	read_addr_low = io_read32(iopmp->addr + SPACEMIT_IOPMP_DFT_ADDR_R);
	read_addr_high =
		io_read32(iopmp->addr + SPACEMIT_IOPMP_DFT_ADDRH_R);

	*write_addr = spacemit_decode_addr(write_addr_high, write_addr_low);
	*read_addr = spacemit_decode_addr(read_addr_high, read_addr_low);

	return TEE_SUCCESS;
}
