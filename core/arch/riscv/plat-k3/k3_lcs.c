// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   K3 lifecycle (LCS) state and the boot gate built on it.
 *
 * Layout of the LCS word (bank6, byte offset 4, after hwlock[2]+reserved[2]):
 *
 *   bit32-34  cm   chip manufacturing        bit41-43  rma  RMA label
 *   bit35-37  dm   device manufacturing      bit44-51  dft  DFT password
 *   bit38-40  sp   secure product            bit52-63  reserved
 *
 * A 3-bit field is active when its popcount is at least two (majority vote,
 * tolerates a single mis-burned bit). Precedence RMA > SP > DM > CM;
 * all zero is CM; anything else unclassifiable is UNKNOWN.
 */

#include <inttypes.h>
#include <initcall.h>
#include <kernel/panic.h>
#include <string.h>
#include <string_ext.h>
#include <trace.h>

#include "k3_efuse.h"
#include "k3_lcs.h"
#include "../../../drivers/crypto/te200/te200.h"

#define K3_LCS_BANK		6U
#define K3_LCS_WORD_OFFSET	4U

/*
 * Secure-boot fuse: bank0 byte 10, bit 3 (fuse bit 83). Burned means the boot
 * ROM validates a signed image; production (SP) requires it.
 */
#define K3_EFUSE_BANK_CFG	0U
#define K3_EFUSE_SECURE_BOOT_BYTE	10U
#define K3_EFUSE_SECURE_BOOT_MASK	0x08U

static unsigned int popcount3(uint32_t v)
{
	v &= 7;

	return (unsigned int)(v & 1) + (unsigned int)((v >> 1) & 1) +
	       (unsigned int)((v >> 2) & 1);
}

static bool buf_is_zero(const uint8_t *buf, size_t len)
{
	uint8_t acc = 0;
	size_t i = 0;

	for (i = 0; i < len; i++)
		acc |= buf[i];

	return !acc;
}

TEE_Result k3_lcs_get(enum k3_lcs *lcs)
{
	uint8_t bank[K3_EFUSE_BANK_BYTES] = { };
	uint32_t word = 0;
	TEE_Result res = TEE_SUCCESS;

	if (!lcs)
		return TEE_ERROR_BAD_PARAMETERS;

	res = k3_efuse_read_bank(K3_LCS_BANK, bank);
	if (res)
		return res;

	memcpy(&word, bank + K3_LCS_WORD_OFFSET, sizeof(word));

	if (!word) {
		*lcs = K3_LCS_CM;
		return TEE_SUCCESS;
	}

	if (popcount3(word >> 9) >= 2)
		*lcs = K3_LCS_RMA;
	else if (popcount3(word >> 6) >= 2)
		*lcs = K3_LCS_SP;
	else if (popcount3(word >> 3) >= 2)
		*lcs = K3_LCS_DM;
	else if (popcount3(word) >= 2)
		*lcs = K3_LCS_CM;
	else {
		*lcs = K3_LCS_UNKNOWN;
		EMSG("LCS: unclassifiable LCS word 0x%08"PRIx32" "
		     "(bank6 bits 32..43)",
		     word);
	}

	return TEE_SUCCESS;
}

static bool k3_secure_boot_fused(void)
{
	uint8_t bank[K3_EFUSE_BANK_BYTES] = { };
	bool fused = false;

	if (k3_efuse_read_bank(K3_EFUSE_BANK_CFG, bank))
		return false;

	fused = (bank[K3_EFUSE_SECURE_BOOT_BYTE] &
		 K3_EFUSE_SECURE_BOOT_MASK) != 0;
	memzero_explicit(bank, sizeof(bank));

	return fused;
}

TEE_Result k3_lcs_assert_boot_allowed(bool chip_id_burned, int root_state)
{
	static bool warned_insecure = false;
	static bool warned_zero_root = false;
	enum k3_lcs lcs = K3_LCS_UNKNOWN;
	TEE_Result res = TEE_SUCCESS;

	res = k3_lcs_get(&lcs);
	if (res) {
		EMSG("LCS: state unreadable (0x%08"PRIx32"), "
		     "refusing to boot",
		     res);
		return res;
	}

	switch (lcs) {
	case K3_LCS_CM:
		if (!warned_insecure) {
			warned_insecure = true;
			EMSG("LCS: WARNING (insecure) - CM stage, subkeys "
			     "are not production-bound");
		}
		return TEE_SUCCESS;
	case K3_LCS_DM:
		if (!chip_id_burned) {
			EMSG("LCS: DM requires a burned chip ID, "
			     "refusing to boot");
			return TEE_ERROR_SECURITY;
		}
		if (root_state == TE200_HUK_UNBURNED && !warned_zero_root) {
			warned_zero_root = true;
			EMSG("LCS: WARNING (insecure) - DM with a zero ladder "
			     "root, subkeys are reproducible");
		}
		return TEE_SUCCESS;
	case K3_LCS_SP:
		if (!chip_id_burned || root_state != TE200_HUK_BURNED ||
		    !k3_secure_boot_fused()) {
			EMSG("LCS: SP requires chip ID, HUK and secure boot "
			     "burned, refusing to boot (chip_id=%d "
			     "root_state=%d)",
			     chip_id_burned, root_state);
			return TEE_ERROR_SECURITY;
		}
		return TEE_SUCCESS;
	case K3_LCS_RMA:
		EMSG("LCS: WARNING (insecure) - RMA stage, subkeys "
		     "are not production-bound");
		return TEE_SUCCESS;
	default:
		EMSG("LCS: unknown stage, refusing to boot");
		return TEE_ERROR_SECURITY;
	}
}

static TEE_Result k3_boot_gate_init(void)
{
	uint8_t chip_id[K3_EFUSE_CHIP_ID_BYTES] = { };
	/*
	 * Without the TE200 driver there is no ladder to fingerprint, so the
	 * state is UNKNOWN rather than measured. UNKNOWN is the fail-closed
	 * value: DM only warns and SP refuses, which is the right reading when
	 * the root genuinely cannot be read.
	 */
	int root_state = TE200_HUK_BURN_UNKNOWN;
	TEE_Result res = TEE_SUCCESS;

#ifdef CFG_TE200_HUK_DERIVE
	root_state = te200_plat_huk_root_state();
#endif

	res = k3_efuse_read_chip_id(chip_id);
	if (res)
		goto refuse;

	res = k3_lcs_assert_boot_allowed(!buf_is_zero(chip_id, sizeof(chip_id)),
					 root_state);
	memzero_explicit(chip_id, sizeof(chip_id));
	if (res)
		goto refuse;

	return TEE_SUCCESS;

refuse:
	EMSG("LCS: boot refused (0x%08"PRIx32")", res);
	panic();
}

/*
 * Runs after te200_probe() (same initcall level, earlier link order); the
 * ladder root probe initializes the engine itself, so the order is not
 * load-bearing.
 */
driver_init_late(k3_boot_gate_init);
