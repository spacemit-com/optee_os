// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <string.h>
#include <trace.h>

#include "ce_lite/inc/ce_lite_bn.h"
#include "ce_lite/inc/ce_lite_common.h"
#include "ce_lite/inc/ce_lite_ecp.h"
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

#if defined(CE_LITE_ECP)
/*
 * Exercise one enabled curve: load its domain parameters, accept the
 * generator, and reject a point that is not on the curve. The generator is
 * the only point whose coordinates are known without a scalar multiply, and
 * check_pubkey() runs the on-curve equation on ACA, so this covers the ECP
 * field arithmetic without needing a signature test vector.
 */
static TEE_Result te200_ecp_selftest_curve(ce_ecp_group_id_t id,
					   const char *name)
{
	static const uint8_t off_curve[] = { 0x02 };
	static const uint8_t one[] = { 0x01 };
	/* Widest supported coordinate is P-521, so 66 bytes covers every curve. */
	uint8_t coord[66] = { 0 };
	ce_ecp_group_t grp = { 0 };
	ce_ecp_point_t bad = { 0 };
	TEE_Result ret = TEE_SUCCESS;

	ret = ce_ecp_group_init(&grp);
	if (ret)
		goto out;
	ret = ce_ecp_point_init(&bad);
	if (ret)
		goto out;

	ret = ce_ecp_group_load(&grp, id);
	if (ret)
		goto out;

	ret = ce_ecp_check_pubkey(&grp, &grp.G);
	if (ret)
		goto out;

	/*
	 * Build (2, 2, 1) in affine form. It satisfies no supported curve
	 * equation, so check_pubkey() must refuse it. A hardware fault would
	 * surface as TEE_ERROR_GENERIC instead, which this comparison also
	 * catches. Building the point by import keeps the check independent of
	 * the internal ECP copy helpers.
	 */
	ret = ce_bn_import(&bad.X, off_curve, sizeof(off_curve));
	if (ret)
		goto out;
	ret = ce_bn_import(&bad.Y, off_curve, sizeof(off_curve));
	if (ret)
		goto out;
	ret = ce_bn_import(&bad.Z, one, sizeof(one));
	if (ret)
		goto out;

	ret = ce_ecp_check_pubkey(&grp, &bad);
	if (ret != TEE_ERROR_BAD_PARAMETERS) {
		ret = TEE_ERROR_GENERIC;
		goto out;
	}

	/*
	 * The rejection above only proves the curve equation ran if the point
	 * cleared the cheap range checks first. Re-run with G's own X and Y
	 * swapped: both stay in [1, P), so check_pubkey() must reach the
	 * Y^2 == X^3 + AX + B comparison on ACA to refuse it. For every
	 * supported curve G.X != G.Y, so the swapped point is off the curve.
	 */
	ret = ce_bn_export(&grp.G.X, coord, sizeof(coord));
	if (ret)
		goto out;
	ret = ce_bn_import(&bad.Y, coord, sizeof(coord));
	if (ret)
		goto out;
	ret = ce_bn_export(&grp.G.Y, coord, sizeof(coord));
	if (ret)
		goto out;
	ret = ce_bn_import(&bad.X, coord, sizeof(coord));
	if (ret)
		goto out;

	ret = ce_ecp_check_pubkey(&grp, &bad);
	if (ret != TEE_ERROR_BAD_PARAMETERS) {
		ret = TEE_ERROR_GENERIC;
		goto out;
	}

	ret = TEE_SUCCESS;
out:
	ce_ecp_point_free(&bad);
	ce_ecp_group_free(&grp);

	if (ret)
		EMSG("TE200 ACA/ECP selftest failed on %s: 0x%08x", name, ret);

	return ret;
}

static TEE_Result te200_ecp_selftest(void)
{
	static const struct {
		ce_ecp_group_id_t id;
		const char *name;
	} curves[] = {
#if defined(CE_LITE_ECP_DP_SECP256R1)
		{ CE_ECP_DP_SECP256R1, "P-256" },
#endif
#if defined(CE_LITE_ECP_DP_SECP521R1)
		{ CE_ECP_DP_SECP521R1, "P-521" },
#endif
#if defined(CE_LITE_ECP_DP_SM2P256V1)
		{ CE_ECP_DP_SM2P256V1, "SM2-P256" },
#endif
	};
	TEE_Result res = TEE_SUCCESS;
	TEE_Result ret = TEE_SUCCESS;
	bool reopened = false;
	size_t i = 0;

	res = te200_begin_access(&reopened);
	if (res)
		return res;

	/*
	 * One owner window covers the whole sweep: every curve here is a
	 * complete synchronous ACA operation and no OP-TEE API is called
	 * while the lock is held.
	 */
	te200_aca_owner_lock();
	IMSG("TE200 ACA/ECP selftest: expecting one rejected off-curve point per curve");
	for (i = 0; i < ARRAY_SIZE(curves); i++) {
		ret = te200_ecp_selftest_curve(curves[i].id, curves[i].name);
		if (ret)
			break;
	}
	te200_aca_owner_unlock();
	te200_end_access();

	if (ret)
		return ret;

	IMSG("TE200 ACA/ECP selftest passed: %zu curve(s)", ARRAY_SIZE(curves));
	return TEE_SUCCESS;
}
#endif /* CE_LITE_ECP */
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
#if defined(CE_LITE_ECP)
	if (!res) {
		res = te200_ecp_selftest();
		if (res)
			EMSG("TE200 ACA/ECP selftest failed: 0x%08x", res);
	}
#endif
#else
	IMSG("TE200 ACA selftest disabled");
#endif

	return res;
}
