/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   K3 hardware unique key derived from GEU/eFuse secret banks.
 *
 * Overrides the weak tee_otp_get_hw_unique_key() from core/kernel/otp_stubs.c,
 * which otherwise yields an all-zero HUK. Every huk_subkey_derive() consumer
 * (secure storage SSK, RPMB auth key, TA encryption, die ID) keys off this.
 *
 * Derivation:
 *
 *	HUK = SHA-256("k3-huk-v1" || bank1 || bank2)[0..15]
 *
 * A hash is required rather than a slice: fuse banks are 32 bytes while
 * HW_UNIQUE_KEY_LENGTH is 16, and truncating would discard half the entropy
 * while leaving the retained half as cleartext fuse material in every subkey.
 *
 * Both banks are mixed because they have different owners: bank1 is programmed
 * by the SoC vendor, bank2 by the OEM. Combining them means neither party alone
 * holds enough to reproduce the HUK.
 *
 * The version tag makes future migrations expressible: a "k3-huk-v2" scheme
 * would yield a different HUK from identical fuse contents instead of silently
 * colliding with this one.
 */

#include <config.h>
#include <crypto/crypto.h>
#include <k3_efuse.h>
#include <kernel/panic.h>
#include <kernel/tee_common_otp.h>
#include <string.h>
#include <string_ext.h>
#include <tee/tee_cryp_utl.h>
#include <trace.h>
#include <utee_defines.h>

#define HUK_LABEL	"k3-huk-v1"

static bool buf_is_zero(const uint8_t *buf, size_t len)
{
	uint8_t acc = 0;
	size_t n = 0;

	for (n = 0; n < len; n++)
		acc |= buf[n];

	return !acc;
}

TEE_Result tee_otp_get_hw_unique_key(struct tee_hw_unique_key *hwkey)
{
	uint8_t material[sizeof(HUK_LABEL) - 1 + 2 * K3_EFUSE_BANK_BYTES] = { };
	uint8_t digest[TEE_SHA256_HASH_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;
	size_t pos = sizeof(HUK_LABEL) - 1;

	COMPILE_TIME_ASSERT(sizeof(hwkey->data) <= sizeof(digest));

	memcpy(material, HUK_LABEL, pos);

	res = k3_efuse_read_bank(K3_EFUSE_BANK_HUK, material + pos);
	if (res) {
		EMSG("HUK: bank%u read failed: 0x%08"PRIx32,
		     K3_EFUSE_BANK_HUK, res);
		goto out;
	}
	pos += K3_EFUSE_BANK_BYTES;

	res = k3_efuse_read_bank(K3_EFUSE_BANK_SSK, material + pos);
	if (res) {
		EMSG("HUK: bank%u read failed: 0x%08"PRIx32,
		     K3_EFUSE_BANK_SSK, res);
		goto out;
	}
	pos += K3_EFUSE_BANK_BYTES;

	/*
	 * Unprogrammed fuses yield a device-independent HUK, and the damage is
	 * silent and permanent: the RPMB authentication key is written into the
	 * eMMC once and cannot be changed afterwards. Refuse by default.
	 *
	 * Check each bank separately: checking only the two-bank concatenation
	 * would let a single unprogrammed (all-zero) bank pass as long as the
	 * other is non-zero, silently reducing the HUK to the remaining bank
	 * alone and breaking the vendor/OEM two-party property.
	 *
	 * Refusing also costs more than secure storage: with CFG_REE_FS_TA=y,
	 * TA loading goes through tee_fs_key_manager, so a board with blank
	 * fuses cannot load any REE FS TA either. CFG_K3_HUK_ALLOW_UNFUSED
	 * trades that away for bring-up on such boards by keying off the label
	 * alone, which is reproducible by anyone reading this file.
	 */
	if (buf_is_zero(material + sizeof(HUK_LABEL) - 1,
			K3_EFUSE_BANK_BYTES) ||
	    buf_is_zero(material + sizeof(HUK_LABEL) - 1 +
			K3_EFUSE_BANK_BYTES, K3_EFUSE_BANK_BYTES)) {
		if (!IS_ENABLED(CFG_K3_HUK_ALLOW_UNFUSED)) {
			EMSG("HUK: eFuse banks %u/%u unprogrammed, refusing to derive",
			     K3_EFUSE_BANK_HUK, K3_EFUSE_BANK_SSK);
			res = TEE_ERROR_SECURITY;
			goto out;
		}

		EMSG("HUK: WARNING (insecure): eFuse banks %u/%u unprogrammed, using development key",
		     K3_EFUSE_BANK_HUK, K3_EFUSE_BANK_SSK);
		EMSG("HUK: all subkeys are public; never ship or provision RPMB with this");
		pos = sizeof(HUK_LABEL) - 1;
	}

	res = tee_hash_createdigest(TEE_ALG_SHA256, material, pos,
				    digest, sizeof(digest));
	if (res) {
		EMSG("HUK: digest failed: 0x%08"PRIx32, res);
		goto out;
	}

	memcpy(hwkey->data, digest, sizeof(hwkey->data));

out:
	memzero_explicit(material, sizeof(material));
	memzero_explicit(digest, sizeof(digest));

	return res;
}
