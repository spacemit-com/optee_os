/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Temporary bring-up check tying secure storage back to the eFuse.
 *
 * xtest regression 6xxx passing proves the storage stack is self-consistent, but
 * not that the key material originates from the eFuse: a constant stub HUK would
 * pass identically. This logs fingerprints of the fuse banks, the derived HUK,
 * and the SSK that secure storage actually consumes, so all three can be checked
 * against an independent host-side computation.
 *
 * Only SHA-256 prefixes are logged, never key material. Remove before shipping.
 */

#include <initcall.h>
#include <k3_efuse.h>
#include <kernel/huk_subkey.h>
#include <kernel/tee_common_otp.h>
#include <string.h>
#include <string_ext.h>
#include <tee/tee_cryp_utl.h>
#include <tee/tee_fs_key_manager.h>
#include <trace.h>
#include <utee_defines.h>

static void log_fp(const char *what, const void *buf, size_t len)
{
	uint8_t fp[TEE_SHA256_HASH_SIZE] = { };

	if (tee_hash_createdigest(TEE_ALG_SHA256, buf, len, fp, sizeof(fp)))
		return;

	IMSG("verify: %-10s fp %02x%02x%02x%02x", what,
	     fp[0], fp[1], fp[2], fp[3]);
}

static TEE_Result k3_huk_verify(void)
{
	uint8_t bank[K3_EFUSE_BANK_BYTES] = { };
	struct tee_hw_unique_key hwkey = { };
	uint8_t ssk[TEE_FS_KM_SSK_SIZE] = { };
	TEE_Result res = TEE_SUCCESS;

	if (!k3_efuse_read_bank(K3_EFUSE_BANK_HUK, bank))
		log_fp("bank1", bank, sizeof(bank));
	if (!k3_efuse_read_bank(K3_EFUSE_BANK_SSK, bank))
		log_fp("bank2", bank, sizeof(bank));

	res = tee_otp_get_hw_unique_key(&hwkey);
	if (res) {
		EMSG("verify: HUK derive failed 0x%08"PRIx32, res);
		goto out;
	}
	log_fp("HUK", hwkey.data, sizeof(hwkey.data));

	/*
	 * Same call secure storage makes, so a matching fingerprint proves the
	 * storage keys chain back to the fuse rather than to a constant.
	 */
	res = huk_subkey_derive(HUK_SUBKEY_SSK, NULL, 0, ssk, sizeof(ssk));
	if (res) {
		EMSG("verify: SSK derive failed 0x%08"PRIx32, res);
		goto out;
	}
	log_fp("SSK", ssk, sizeof(ssk));

out:
	memzero_explicit(bank, sizeof(bank));
	memzero_explicit(&hwkey, sizeof(hwkey));
	memzero_explicit(ssk, sizeof(ssk));

	return TEE_SUCCESS;
}

driver_init_late(k3_huk_verify);
