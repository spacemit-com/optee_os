/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 */

#include <io.h>
#include <mm/core_memprot.h>
#include <k3_regmap.h>

static TEE_Result k3_regmap_map(paddr_t pa, size_t width, vaddr_t *va)
{
	struct io_pa_va base = { .pa = pa };

	if (width != 1 && width != 2 && width != 4)
		return TEE_ERROR_BAD_PARAMETERS;

	*va = io_pa_or_va(&base, width);
	if (!*va)
		return TEE_ERROR_GENERIC;

	return TEE_SUCCESS;
}

static TEE_Result k3_regmap_rw(paddr_t pa, size_t width, uint32_t val,
			       uint32_t mask, bool is_update)
{
	vaddr_t va = 0;
	TEE_Result res = k3_regmap_map(pa, width, &va);

	if (res)
		return res;

	switch (width) {
	case 1:
		if (is_update)
			io_mask8(va, (uint8_t)val, (uint8_t)mask);
		else
			io_write8(va, (uint8_t)val);
		break;
	case 2:
		if (is_update)
			io_mask16(va, (uint16_t)val, (uint16_t)mask);
		else
			io_write16(va, (uint16_t)val);
		break;
	case 4:
		if (is_update)
			io_mask32(va, val, mask);
		else
			io_write32(va, val);
		break;
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}

	return TEE_SUCCESS;
}

TEE_Result k3_regmap_update(paddr_t pa, size_t width, uint32_t val,
			    uint32_t mask)
{
	return k3_regmap_rw(pa, width, val, mask, true);
}

TEE_Result k3_regmap_write(paddr_t pa, size_t width, uint32_t val)
{
	return k3_regmap_rw(pa, width, val, 0, false);
}
