// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <inttypes.h>
#include <io.h>
#include <mm/core_memprot.h>
#include <platform_config.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#include <k3_ccu.h>
#include <k3_lcs.h>
#include <k3_sec_eng.h>
#include "../../../../drivers/crypto/te200/ce_lite/inc/ce_lite_cipher.h"
#include "../../../../drivers/crypto/te200/te200.h"
#include "../../../../drivers/crypto/te200/te200_sca_root.h"
#include "k3_te200.h"

static TEE_Result k3_te200_set_dma_high(enum te200_dma_direction dir,
					paddr_t pa)
{
	switch (dir) {
	case TE200_DMA_READ:
		return k3_sec_ciu_set_dma_addr_high(K3_SEC_CIU_DMA_READ, pa);
	case TE200_DMA_WRITE:
		return k3_sec_ciu_set_dma_addr_high(K3_SEC_CIU_DMA_WRITE, pa);
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}
}

TEE_Result te200_plat_ensure_clocks(bool *reopened)
{
	bool changed = false;
	TEE_Result res = TEE_SUCCESS;

	if (reopened)
		*reopened = false;

	/*
	 * Temporary runtime workaround: keep the secure engine clock available
	 * when REE drops it so TE200 MMIO does not stall.
	 *
	 * NOT_SUPPORTED means this build does not programme the clock: nothing
	 * to reopen, and the engine is used as whoever set it up left it.
	 */
	res = k3_ccu_ensure(K3_CLK_TE200, &changed);
	if (res == TEE_ERROR_NOT_SUPPORTED)
		return TEE_SUCCESS;
	if (res)
		return res;
	if (reopened)
		*reopened = changed;

	return TEE_SUCCESS;
}

TEE_Result te200_plat_set_dma_addr_high(enum te200_dma_engine engine,
					enum te200_dma_direction dir,
					paddr_t pa)
{
	switch (engine) {
	case TE200_DMA_ENGINE_HASH:
	case TE200_DMA_ENGINE_SCA:
		/* One shared SEC_CIU high field serves both engines */
		return k3_te200_set_dma_high(dir, pa);
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

TEE_Result te200_plat_validate_dma_window(void)
{
	return k3_sec_ciu_validate_dma_window();
}

/*
 * The key ladder takes its root either from the eFuse HUK or from the CE OTP
 * device-root window, selected by PMU_AES_CLK_RES_CTRL.BIT(31). Only the eFuse
 * path is usable here: the OTP window is blank on this SoC, so selecting it
 * makes the ladder run on a zero root, and nothing reports an error - the
 * engine still returns a plausible-looking fingerprint. Bit 31 is part of the
 * wholesale golden value k3_ccu.c writes, so this only reads the register.
 */
TEE_Result te200_plat_assert_ladder_root(void)
{
	struct io_pa_va base = { .pa = PMU_AES_CLK_RES_CTRL };
	vaddr_t va = io_pa_or_va(&base, sizeof(uint32_t));
	uint32_t ctrl = 0;

	if (!va)
		return TEE_ERROR_GENERIC;

	ctrl = io_read32(va);
	if (ctrl & BIT(31)) {
		EMSG("HUK: PMU_AES_CLK_RES_CTRL[31]=1 selects the blank OTP "
		     "window instead of the eFuse HUK (ctrl=0x%08"PRIx32")",
		     ctrl);
		return TEE_ERROR_SECURITY;
	}

	return TEE_SUCCESS;
}

/*
 * Ladder root: the wrapped-key material this SoC's key ladder unwraps with the
 * eFuse bank1 HUK, plus the answers the driver's self-test must see under it.
 * The blobs are platform data because a blob is only meaningful where the
 * matching root secret unwraps it; the vectors were measured on this SoC
 * (ladder fingerprints) or computed host-side from the same unwrapped key
 * (whole-chain KDF answer).
 */
static const uint8_t k3_ladder_eks[CE_EKS_SIZE] = {
	0x50, 0xcf, 0x0f, 0x29, 0xd1, 0xcf, 0x64, 0x41,
	0xc5, 0xea, 0xac, 0xdb, 0xdd, 0x9a, 0xfc, 0xf4,	/* ek3 */
	0x9c, 0x82, 0x04, 0x57, 0xb7, 0x17, 0xd9, 0x4a,
	0x55, 0x74, 0x2f, 0x30, 0x34, 0x16, 0x3b, 0x52,	/* ek2 */
	0xf5, 0xa0, 0x33, 0x7b, 0x4b, 0xe8, 0x41, 0x84,
	0x51, 0x4e, 0x08, 0x86, 0x5d, 0x08, 0xbb, 0x6e,	/* ek1 */
};

/* Probe block encrypted under the ladder key: the boot self-test and the
 * boot gate both fingerprint the root with it. */
static const uint8_t k3_ladder_kat_plain[TE200_SCA_ROOT_BLOCK] = {
	0xc3, 0x4c, 0x05, 0x2c, 0xc0, 0xda, 0x8d, 0x73,
	0x45, 0x1a, 0xfe, 0x5f, 0x03, 0xbe, 0x29, 0x7f,
};

/* Same, when the root is zero: the HUK is unprogrammed, or the root source
 * selects the blank OTP device-root window instead. Kept unconditionally:
 * the boot gate needs it even with the self-test compiled out. */
static const uint8_t k3_ladder_kat_zero_root[TE200_SCA_ROOT_BLOCK] = {
	0x29, 0x2b, 0x91, 0xa0, 0x1c, 0xee, 0x26, 0x7b,
	0x8d, 0x86, 0x03, 0x28, 0xed, 0xdd, 0x10, 0xbf,
};

static const struct te200_ladder_root k3_ladder_root = {
	.eks = k3_ladder_eks,
	.eks_len = sizeof(k3_ladder_eks),
	.key_bits = 128,
	.kat_plain = k3_ladder_kat_plain,
	.kat_zero_root = k3_ladder_kat_zero_root,
};

TEE_Result te200_plat_get_ladder_root(const struct te200_ladder_root **root)
{
	if (!root)
		return TEE_ERROR_BAD_PARAMETERS;

	*root = &k3_ladder_root;

	return TEE_SUCCESS;
}

TEE_Result te200_plat_boot_gate(bool chip_id_burned, int root_state)
{
	return k3_lcs_assert_boot_allowed(chip_id_burned, root_state);
}
