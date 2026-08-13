// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <string.h>
#include <trace.h>

#include "ce_lite/inc/ce_lite_bn.h"
#include "ce_lite/inc/ce_lite_common.h"
#include "ce_lite/src/ce_aca.h"
#include "ce_lite/src/ce_aca_internal.h"
#include "te200.h"
#include "te200_aca.h"

#if defined(CFG_TE200_ACA_SELFTEST)
static TEE_Result te200_aca_selftest(void)
{
	static const uint8_t input[] = { 0x04 };
	static const uint8_t exponent[] = { 0x0d };
	static const uint8_t modulus[] = { 0x01, 0xf1 };
	static const uint8_t expected[] = { 0x01, 0xbd };
	uint8_t output[sizeof(expected)] = { 0 };
	uint8_t oversized[ACA_MAX_OP_BITS / 8 + 1] = { 0 };
	ce_bn_t a = { 0 };
	ce_bn_t e = { 0 };
	ce_bn_t n = { 0 };
	ce_bn_t r = { 0 };
	TEE_Result res = TEE_SUCCESS;
	TEE_Result ret = TEE_SUCCESS;
	bool reopened = false;

	res = te200_begin_access(&reopened);
	if (res)
		return res;

	te200_aca_owner_lock();
	ret = ce_bn_init(&a);
	if (ret)
		goto out;
	ret = ce_bn_init(&e);
	if (ret)
		goto out;
	ret = ce_bn_init(&n);
	if (ret)
		goto out;
	ret = ce_bn_init(&r);
	if (ret)
		goto out;

	ret = ce_bn_import(&a, input, sizeof(input));
	if (ret)
		goto out;
	ret = ce_bn_export(&a, output, sizeof(output));
	if (ret || output[0] || output[1] != input[0]) {
		ret = TEE_ERROR_GENERIC;
		goto out;
	}

	ret = ce_bn_import(&e, exponent, sizeof(exponent));
	if (ret)
		goto out;
	ret = ce_bn_import(&n, modulus, sizeof(modulus));
	if (ret)
		goto out;
	ret = ce_bn_exp_mod(&r, &a, &e, &n);
	if (ret)
		goto out;
	ret = ce_bn_export(&r, output, sizeof(output));
	if (ret || memcmp(output, expected, sizeof(expected))) {
		ret = TEE_ERROR_GENERIC;
		goto out;
	}

	/*
	 * The public BN boundary must reject over-capacity input without
	 * asserting. The rejection path logs a vendor EMSG reporting the
	 * refused size, so one error line below is expected here.
	 */
	IMSG("TE200 ACA/BN selftest: expecting one rejected over-capacity import");
	ret = ce_bn_import(&a, oversized, sizeof(oversized));
	if ((uint32_t)ret != TEE_ERROR_BAD_PARAMETERS) {
		ret = TEE_ERROR_GENERIC;
		goto out;
	}

	ret = TEE_SUCCESS;
out:
	ce_bn_free(&r);
	ce_bn_free(&n);
	ce_bn_free(&e);
	ce_bn_free(&a);
	te200_aca_owner_unlock();
	te200_end_access();

	if (ret) {
		EMSG("TE200 ACA/BN selftest failed: 0x%08x", ret);
		return ret;
	}

	IMSG("TE200 ACA/BN selftest passed");
	return TEE_SUCCESS;
}
#endif

TEE_Result te200_aca_register(void)
{
	TEE_Result res = TEE_SUCCESS;

	IMSG("TE200 ACA register: selftest=%d",
	     IS_ENABLED(CFG_TE200_ACA_SELFTEST));

#if defined(CFG_TE200_ACA_SELFTEST)
	res = te200_aca_selftest();
	if (res)
		EMSG("TE200 ACA selftest failed: 0x%08x", res);
#else
	IMSG("TE200 ACA selftest disabled");
#endif

	return res;
}
