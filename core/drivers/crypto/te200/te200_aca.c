// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <string.h>
#include <trace.h>

#include "ce_lite/inc/ce_lite_bn.h"
#include "ce_lite/inc/ce_lite_common.h"
#include "ce_lite/inc/ce_lite_ecp.h"
#include "ce_lite/inc/ce_lite_ecdsa.h"
#include "ce_lite/inc/ce_lite_sm2dsa.h"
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
#if defined(CE_LITE_ECP_DP_SECP192R1)
		{ CE_ECP_DP_SECP192R1, "P-192" },
#endif
#if defined(CE_LITE_ECP_DP_SECP224R1)
		{ CE_ECP_DP_SECP224R1, "P-224" },
#endif
#if defined(CE_LITE_ECP_DP_SECP256R1)
		{ CE_ECP_DP_SECP256R1, "P-256" },
#endif
#if defined(CE_LITE_ECP_DP_SECP384R1)
		{ CE_ECP_DP_SECP384R1, "P-384" },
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

#if defined(CE_LITE_ECDSA)
#if defined(CFG_TE200_ACA_CURVE_P192)
/* NIST FIPS 186-2 ECDSA test vector 1 (P-192), SHA-1 digest precomputed. */
static const uint8_t ecdsa_p192_digest[] = {
	0x5c, 0x81, 0x90, 0xe8, 0x7a, 0xdb, 0x63, 0x1b, 0xb5, 0x53, 0x7f,
	0x3f, 0x5f, 0x47, 0x88, 0x88, 0xbd, 0x00, 0x2f, 0xf5,
};
static const uint8_t ecdsa_p192_qx[] = {
	0x14, 0xf6, 0x97, 0x38, 0x59, 0x96, 0x89, 0xf5, 0x70, 0x6a, 0xb7,
	0x13, 0x43, 0xbe, 0xcc, 0x88, 0x6e, 0xf1, 0x56, 0x9a, 0x2d, 0x11,
	0x37, 0xfe,
};
static const uint8_t ecdsa_p192_qy[] = {
	0x0c, 0xf5, 0xa4, 0x33, 0x90, 0x9e, 0x33, 0x21, 0x7f, 0xb4, 0xdf,
	0x6b, 0x95, 0x93, 0xf7, 0x1d, 0x43, 0xfb, 0x1c, 0x2a, 0x56, 0x53,
	0xb7, 0x63,
};
static const uint8_t ecdsa_p192_sig[] = {
	0xaf, 0x1f, 0x74, 0x9e, 0x3d, 0xf6, 0x22, 0x0f, 0xf0, 0x4e, 0xfd,
	0x17, 0x86, 0x18, 0xa9, 0x77, 0xe0, 0x83, 0x8b, 0x1b, 0x9d, 0xc1,
	0x26, 0xe3, 0x89, 0x90, 0xa0, 0x4c, 0x6c, 0xc0, 0xff, 0x26, 0x26,
	0x4e, 0xcf, 0x8f, 0x78, 0x31, 0x38, 0x1a, 0x9d, 0xbc, 0x6e, 0x53,
	0xcc, 0x8c, 0xc8, 0x60,
};
#endif

#if defined(CFG_TE200_ACA_CURVE_P224)
/* NIST FIPS 186-2 ECDSA test vector 16 (P-224), SHA-1 digest precomputed. */
static const uint8_t ecdsa_p224_digest[] = {
	0x5c, 0x81, 0x90, 0xe8, 0x7a, 0xdb, 0x63, 0x1b, 0xb5, 0x53, 0x7f,
	0x3f, 0x5f, 0x47, 0x88, 0x88, 0xbd, 0x00, 0x2f, 0xf5,
};
static const uint8_t ecdsa_p224_qx[] = {
	0x56, 0xfb, 0x65, 0x38, 0xf1, 0x72, 0x3d, 0x2b, 0xef, 0x3c, 0x76,
	0x41, 0x34, 0x32, 0x0b, 0x44, 0xba, 0x61, 0x5f, 0x66, 0x3d, 0xb8,
	0x04, 0xe5, 0x40, 0x50, 0xb9, 0x5a,
};
static const uint8_t ecdsa_p224_qy[] = {
	0x95, 0x14, 0xa4, 0x42, 0xeb, 0x66, 0xdb, 0xf2, 0xb4, 0x50, 0x74,
	0x6f, 0x66, 0xd5, 0x41, 0x01, 0x87, 0x7a, 0x50, 0xd4, 0xbc, 0x29,
	0x10, 0xc6, 0x1d, 0x00, 0x5a, 0xdd,
};
static const uint8_t ecdsa_p224_sig[] = {
	0x96, 0x60, 0xbf, 0xff, 0xc1, 0x73, 0x43, 0x1d, 0x29, 0xf8, 0x3f,
	0xa2, 0xaf, 0x0b, 0xa5, 0x81, 0x79, 0x1b, 0xe3, 0xf4, 0x36, 0x25,
	0x31, 0x6f, 0x39, 0x5d, 0x27, 0xff, 0x9e, 0x8c, 0x3b, 0x82, 0xbc,
	0xa2, 0xa4, 0x46, 0x7c, 0x96, 0x94, 0xc6, 0x66, 0xdf, 0xf7, 0xf0,
	0xe7, 0x9d, 0x27, 0x9b, 0xd6, 0x4e, 0xb8, 0x3b, 0xce, 0x2e, 0x30,
	0x18,
};
#endif

#if defined(CFG_TE200_ACA_CURVE_P256)
/*
 * NIST FIPS 186-2 ECDSA test vector 31 (P-256), from the same
 * 186-2ecdsatestvectors.h that xtest uses. Every vector in that file was signed
 * with SHA-1 regardless of curve size, so the digest is SHA-1(Msg) and is only
 * 20 bytes even on P-256. It is precomputed here so the selftest needs no hash
 * engine; sig is the raw r || s pair.
 */
static const uint8_t ecdsa_p256_digest[] = {
	0xb4, 0x68, 0x06, 0x83, 0x7d, 0x5e, 0x31, 0x1b, 0x7c, 0xb0, 0x75, 0xef,
	0x63, 0xe6, 0xf5, 0x48, 0x9a, 0x4b, 0xf0, 0x99,
};
static const uint8_t ecdsa_p256_qx[] = {
	0xe9, 0xcd, 0x2e, 0x8f, 0x15, 0xbd, 0x90, 0xcb, 0x07, 0x07, 0xe0, 0x5e,
	0xd3, 0xb6, 0x01, 0xaa, 0xce, 0x7e, 0xf5, 0x71, 0x42, 0xa6, 0x46, 0x61,
	0xea, 0x1d, 0xd7, 0x19, 0x9e, 0xbb, 0xa9, 0xac,
};
static const uint8_t ecdsa_p256_qy[] = {
	0xc9, 0x6b, 0x01, 0x15, 0xbe, 0xd1, 0xc1, 0x34, 0xb6, 0x8f, 0x89, 0x58,
	0x4b, 0x04, 0x0a, 0x19, 0x4b, 0xfa, 0xd9, 0x4a, 0x40, 0x4f, 0xdb, 0x37,
	0xad, 0xad, 0x10, 0x7d, 0x5a, 0x0b, 0x4c, 0x5e,
};
static const uint8_t ecdsa_p256_sig[] = {
	0x15, 0xbf, 0x46, 0x93, 0x7c, 0x7a, 0x1e, 0x2f, 0xa7, 0xad, 0xc6, 0x5c,
	0x89, 0xfe, 0x03, 0xae, 0x60, 0x2d, 0xd7, 0xdf, 0xa6, 0x72, 0x2c, 0xda,
	0xfa, 0x92, 0xd6, 0x24, 0xb3, 0x2b, 0x15, 0x6e, 0x59, 0xc5, 0x91, 0x79,
	0x2e, 0xe9, 0x4f, 0x0b, 0x20, 0x2e, 0x7a, 0x59, 0x0e, 0x70, 0xd0, 0x1d,
	0xd8, 0xa9, 0x77, 0x48, 0x84, 0xe2, 0xb5, 0xba, 0x99, 0x45, 0x43, 0x7c,
	0xfe, 0xd0, 0x16, 0x86,
};
#endif

#if defined(CFG_TE200_ACA_CURVE_P521)
/*
 * NIST FIPS 186-2 ECDSA test vector 61 (P-521), same source file as the P-256
 * vector above and likewise signed with SHA-1, so the digest is 20 bytes and
 * much shorter than the 521-bit group order. That is legal ECDSA input and
 * exercises the short-digest import path in ce_ecdsa_verify().
 */
static const uint8_t ecdsa_p521_digest[] = {
	0xe1, 0xf9, 0x04, 0x0f, 0x4d, 0x39, 0x2d, 0x31, 0x7a, 0xb3, 0xed, 0x56,
	0xd8, 0x0e, 0xa4, 0xa7, 0x6f, 0xb1, 0x16, 0xc2,
};
static const uint8_t ecdsa_p521_qx[] = {
	0x00, 0xf1, 0xdc, 0x7c, 0xcb, 0x09, 0xd6, 0x1e, 0x6a, 0xf3, 0x79, 0xb8,
	0x9a, 0xca, 0x90, 0x5b, 0x49, 0x77, 0x9f, 0xbe, 0x43, 0xa9, 0x4c, 0x8e,
	0xf3, 0x84, 0xcc, 0xbf, 0x66, 0x0f, 0x48, 0x05, 0xc9, 0x65, 0xa3, 0xa2,
	0x4e, 0xd5, 0xa9, 0x62, 0xc2, 0x48, 0x09, 0x41, 0x5c, 0xde, 0xcf, 0xdf,
	0xe5, 0x0f, 0xd1, 0x8f, 0x12, 0x66, 0x07, 0x31, 0x54, 0xb6, 0x2f, 0x35,
	0x5f, 0xe4, 0xc9, 0x8a, 0xf6, 0xe5,
};
static const uint8_t ecdsa_p521_qy[] = {
	0x01, 0x74, 0x0e, 0xb9, 0x5b, 0x8e, 0x31, 0xa0, 0x43, 0x4c, 0x98, 0x8f,
	0x2e, 0xdd, 0x55, 0x0b, 0x8d, 0xc6, 0xc4, 0x5c, 0x6f, 0x50, 0x43, 0x09,
	0x25, 0x53, 0x70, 0xcc, 0xe5, 0x7e, 0x82, 0x1f, 0xcb, 0x4f, 0x60, 0xba,
	0xd1, 0x7a, 0x8f, 0xb9, 0xa3, 0xf4, 0xdc, 0x67, 0xed, 0x48, 0x60, 0xae,
	0x6d, 0xd3, 0xed, 0x4b, 0x1f, 0x51, 0xb9, 0x84, 0x51, 0xb7, 0xe7, 0x09,
	0x5c, 0xc8, 0x7d, 0x4d, 0x62, 0x79,
};
static const uint8_t ecdsa_p521_sig[] = {
	0x00, 0xd3, 0x14, 0xdd, 0xe7, 0x4c, 0xce, 0x60, 0x24, 0x51, 0x89, 0x80,
	0xad, 0x85, 0xcc, 0x7d, 0x5a, 0x29, 0x4e, 0x14, 0x8f, 0xa2, 0x6f, 0x06,
	0x48, 0x48, 0x6a, 0x6d, 0x28, 0x82, 0xca, 0x7a, 0x92, 0xa1, 0xc9, 0x34,
	0xc4, 0xb0, 0x1e, 0xe1, 0xf6, 0xcc, 0x1d, 0xcc, 0x59, 0x20, 0xd4, 0x97,
	0x19, 0xa1, 0x82, 0x3c, 0xfa, 0x32, 0xa6, 0x9c, 0xda, 0x71, 0x0b, 0x0e,
	0x95, 0x62, 0x3b, 0xbb, 0x04, 0x51, 0x01, 0x4b, 0x0b, 0x93, 0xbd, 0xa1,
	0x37, 0xa5, 0x29, 0x39, 0x00, 0xeb, 0x6c, 0xb6, 0xb1, 0x51, 0xe3, 0x30,
	0x1b, 0x8e, 0x29, 0x44, 0xea, 0xee, 0x5c, 0xe0, 0xf8, 0xdf, 0x87, 0xc9,
	0x84, 0x1b, 0x61, 0x37, 0x2a, 0x2d, 0x70, 0xe7, 0x75, 0xc6, 0x75, 0x8d,
	0x29, 0xa7, 0xd2, 0x4f, 0x62, 0xc6, 0x9d, 0xc8, 0x84, 0xb5, 0x4c, 0xe6,
	0x7a, 0x8e, 0xdb, 0x51, 0xa0, 0x72, 0xe4, 0x79, 0x7a, 0x9b, 0x03, 0x6d,
};
#endif

#if defined(CFG_TE200_ACA_CURVE_P384)
/* NIST FIPS 186-2 ECDSA test vector 46 (P-384), SHA-1 digest precomputed. */
static const uint8_t ecdsa_p384_digest[] = {
	0x4d, 0xe2, 0x91, 0x5f, 0xbd, 0x63, 0xb4, 0xec, 0x74, 0xbd,
	0x65, 0x8e, 0x2f, 0xd8, 0x6e, 0x6c, 0x6b, 0xa0, 0x99, 0xde,
};
static const uint8_t ecdsa_p384_qx[] = {
	0x32, 0x71, 0x93, 0x8d, 0x4c, 0xd1, 0x44, 0x00, 0x6b, 0x45, 0xc7, 0x3f,
	0x2a, 0x89, 0x30, 0xdf, 0xf8, 0x23, 0x8e, 0x72, 0x20, 0x49, 0x60, 0x00,
	0xbe, 0x36, 0x94, 0xaa, 0x54, 0x18, 0x06, 0x32, 0x71, 0xc2, 0xe1, 0x29,
	0x12, 0xb6, 0xc1, 0xcb, 0xc0, 0x3c, 0x41, 0x75, 0x37, 0x3c, 0x3a, 0x3e,
};
static const uint8_t ecdsa_p384_qy[] = {
	0xd3, 0x4f, 0x52, 0x57, 0xd2, 0x30, 0xa4, 0x64, 0x95, 0x8d, 0x1f, 0xff,
	0x57, 0x0a, 0x2f, 0x55, 0xfe, 0x64, 0x01, 0xc8, 0x3a, 0x61, 0x3a, 0x53,
	0x38, 0x9a, 0x82, 0x95, 0x7e, 0xaa, 0x63, 0x9e, 0x38, 0x98, 0xcf, 0xe9,
	0x82, 0x3d, 0x57, 0xb3, 0x8b, 0xae, 0xe3, 0x0f, 0x5c, 0x94, 0xf7, 0xe1,
};
static const uint8_t ecdsa_p384_sig[] = {
	0xa8, 0x92, 0x97, 0x84, 0xc4, 0x3f, 0xa3, 0xd1, 0x1e, 0x31, 0x69, 0x61,
	0x61, 0x31, 0xa9, 0x61, 0xc8, 0x80, 0xba, 0x74, 0x42, 0xca, 0xdc, 0xab,
	0x6d, 0xf9, 0x87, 0x44, 0xdb, 0x7d, 0x1e, 0xc0, 0x15, 0x0a, 0x5e, 0x34,
	0x5c, 0xc1, 0x49, 0x9d, 0xb7, 0x1e, 0xd7, 0x17, 0x5d, 0xb2, 0x95, 0x4d,
	0x56, 0xdd, 0xef, 0x0b, 0x15, 0xa8, 0x80, 0x4b, 0x08, 0x90, 0x9e, 0x66,
	0x96, 0x58, 0x1b, 0x7d, 0x5a, 0x3a, 0xba, 0x1c, 0x7d, 0x28, 0x0c, 0x74,
	0x86, 0xbc, 0x26, 0x4a, 0x24, 0x63, 0x54, 0x47, 0x0d, 0x80, 0x3e, 0xac,
	0x03, 0x4b, 0xbe, 0x0d, 0xc9, 0xe7, 0x8a, 0x74, 0x2c, 0x83, 0x16, 0x0f,
};
#endif

/*
 * A valid signature and a one-bit-corrupted signature are both
 * flipped. The accept proves the ACA scalar multiply and the r comparison agree
 * with the reference; the reject proves the comparison is actually consulted
 * rather than the path returning success unconditionally. Both directions are
 * required, so neither a stuck-at-pass nor a stuck-at-fail engine passes.
 */
static TEE_Result te200_ecdsa_selftest_curve(ce_ecp_group_id_t id,
					     const char *name,
					     const uint8_t *digest,
					     size_t digest_len,
					     const uint8_t *qx,
					     const uint8_t *qy,
					     const uint8_t *sig,
					     size_t coord_len)
{
	static const uint8_t one[] = { 0x01 };
	/* Widest supported coordinate is P-521, so 66 bytes covers every curve. */
	uint8_t bad_s[66] = { 0 };
	ce_ecp_group_t grp = { 0 };
	ce_ecp_point_t Q = { 0 };
	ce_bn_t r = { 0 };
	ce_bn_t s = { 0 };
	TEE_Result ret = TEE_SUCCESS;

	ret = ce_ecp_group_init(&grp);
	if (ret)
		goto out;
	ret = ce_ecp_point_init(&Q);
	if (ret)
		goto out;
	ret = ce_bn_init(&r);
	if (ret)
		goto out;
	ret = ce_bn_init(&s);
	if (ret)
		goto out;

	ret = ce_ecp_group_load(&grp, id);
	if (ret)
		goto out;

	ret = ce_bn_import(&Q.X, qx, coord_len);
	if (ret)
		goto out;
	ret = ce_bn_import(&Q.Y, qy, coord_len);
	if (ret)
		goto out;
	ret = ce_bn_import(&Q.Z, one, sizeof(one));
	if (ret)
		goto out;

	ret = ce_ecp_check_pubkey(&grp, &Q);
	if (ret)
		goto out;

	ret = ce_bn_import(&r, sig, coord_len);
	if (ret)
		goto out;
	ret = ce_bn_import(&s, sig + coord_len, coord_len);
	if (ret)
		goto out;

	ret = ce_ecdsa_verify(&grp, digest, digest_len, &Q, &r, &s);
	if (ret) {
		EMSG("TE200 ACA/ECDSA %s: good signature rejected: 0x%08x",
		     name, ret);
		goto out;
	}

	memcpy(bad_s, sig + coord_len, coord_len);
	bad_s[coord_len - 1] ^= 0x01;
	ret = ce_bn_import(&s, bad_s, coord_len);
	if (ret)
		goto out;

	ret = ce_ecdsa_verify(&grp, digest, digest_len, &Q, &r, &s);
	if (ret != TEE_ERROR_SIGNATURE_INVALID) {
		EMSG("TE200 ACA/ECDSA %s: tampered signature not refused: 0x%08x",
		     name, ret);
		ret = TEE_ERROR_GENERIC;
		goto out;
	}
	ret = TEE_SUCCESS;

out:
	ce_bn_free(&s);
	ce_bn_free(&r);
	ce_ecp_point_free(&Q);
	ce_ecp_group_free(&grp);
	return ret;
}

static TEE_Result te200_ecdsa_selftest(void)
{
	static const struct {
		ce_ecp_group_id_t id;
		const char *name;
		const uint8_t *digest;
		size_t digest_len;
		const uint8_t *qx;
		const uint8_t *qy;
		const uint8_t *sig;
		size_t coord_len;
	} vectors[] = {
#if defined(CFG_TE200_ACA_CURVE_P192)
		{ CE_ECP_DP_SECP192R1, "P-192",
		  ecdsa_p192_digest, sizeof(ecdsa_p192_digest),
		  ecdsa_p192_qx, ecdsa_p192_qy, ecdsa_p192_sig,
		  sizeof(ecdsa_p192_qx) },
#endif
#if defined(CFG_TE200_ACA_CURVE_P224)
		{ CE_ECP_DP_SECP224R1, "P-224",
		  ecdsa_p224_digest, sizeof(ecdsa_p224_digest),
		  ecdsa_p224_qx, ecdsa_p224_qy, ecdsa_p224_sig,
		  sizeof(ecdsa_p224_qx) },
#endif
#if defined(CFG_TE200_ACA_CURVE_P256)
		{ CE_ECP_DP_SECP256R1, "P-256",
		  ecdsa_p256_digest, sizeof(ecdsa_p256_digest),
		  ecdsa_p256_qx, ecdsa_p256_qy, ecdsa_p256_sig,
		  sizeof(ecdsa_p256_qx) },
#endif
#if defined(CFG_TE200_ACA_CURVE_P521)
		{ CE_ECP_DP_SECP521R1, "P-521",
		  ecdsa_p521_digest, sizeof(ecdsa_p521_digest),
		  ecdsa_p521_qx, ecdsa_p521_qy, ecdsa_p521_sig,
		  sizeof(ecdsa_p521_qx) },
#endif
#if defined(CFG_TE200_ACA_CURVE_P384)
		{ CE_ECP_DP_SECP384R1, "P-384",
		  ecdsa_p384_digest, sizeof(ecdsa_p384_digest),
		  ecdsa_p384_qx, ecdsa_p384_qy, ecdsa_p384_sig,
		  sizeof(ecdsa_p384_qx) },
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
	 * One owner window covers the whole sweep: each verify is a complete
	 * synchronous ACA operation and no OP-TEE API is called while held.
	 */
	te200_aca_owner_lock();
	IMSG("TE200 ACA/ECDSA selftest: expecting one refused tampered signature per curve");
	for (i = 0; i < ARRAY_SIZE(vectors); i++) {
		ret = te200_ecdsa_selftest_curve(vectors[i].id, vectors[i].name,
						 vectors[i].digest,
						 vectors[i].digest_len,
						 vectors[i].qx, vectors[i].qy,
						 vectors[i].sig,
						 vectors[i].coord_len);
		if (ret)
			break;
	}
	te200_aca_owner_unlock();
	te200_end_access();

	if (ret)
		return ret;

	IMSG("TE200 ACA/ECDSA selftest passed: %zu curve(s)", ARRAY_SIZE(vectors));
	return TEE_SUCCESS;
}
#endif /* CE_LITE_ECDSA */

#if defined(CE_LITE_SM2DSA)
/*
 * GM/T 0003 part 5 A.2 SM2 vector, from the same regression_4000_data.h that
 * xtest uses. That file stores ZA || M, while verify consumes
 * e = SM3(ZA || M), so the digest below is that hash precomputed: the selftest
 * needs no hash engine, and the value was cross-checked against the digest
 * published in A.2. sig is the raw r || s pair.
 */
static const uint8_t sm2_digest[] = {
	0xF0, 0xB4, 0x3E, 0x94, 0xBA, 0x45, 0xAC, 0xCA, 0xAC, 0xE6, 0x92, 0xED,
	0x53, 0x43, 0x82, 0xEB, 0x17, 0xE6, 0xAB, 0x5A, 0x19, 0xCE, 0x7B, 0x31,
	0xF4, 0x48, 0x6F, 0xDF, 0xC0, 0xD2, 0x86, 0x40,
};
static const uint8_t sm2_qx[] = {
	0x09, 0xF9, 0xDF, 0x31, 0x1E, 0x54, 0x21, 0xA1, 0x50, 0xDD, 0x7D, 0x16,
	0x1E, 0x4B, 0xC5, 0xC6, 0x72, 0x17, 0x9F, 0xAD, 0x18, 0x33, 0xFC, 0x07,
	0x6B, 0xB0, 0x8F, 0xF3, 0x56, 0xF3, 0x50, 0x20,
};
static const uint8_t sm2_qy[] = {
	0xCC, 0xEA, 0x49, 0x0C, 0xE2, 0x67, 0x75, 0xA5, 0x2D, 0xC6, 0xEA, 0x71,
	0x8C, 0xC1, 0xAA, 0x60, 0x0A, 0xED, 0x05, 0xFB, 0xF3, 0x5E, 0x08, 0x4A,
	0x66, 0x32, 0xF6, 0x07, 0x2D, 0xA9, 0xAD, 0x13,
};
static const uint8_t sm2_sig[] = {
	0xF5, 0xA0, 0x3B, 0x06, 0x48, 0xD2, 0xC4, 0x63, 0x0E, 0xEA, 0xC5, 0x13,
	0xE1, 0xBB, 0x81, 0xA1, 0x59, 0x44, 0xDA, 0x38, 0x27, 0xD5, 0xB7, 0x41,
	0x43, 0xAC, 0x7E, 0xAC, 0xEE, 0xE7, 0x20, 0xB3,
	0xB1, 0xB6, 0xAA, 0x29, 0xDF, 0x21, 0x2F, 0xD8, 0x76, 0x31, 0x82, 0xBC,
	0x0D, 0x42, 0x1C, 0xA1, 0xBB, 0x90, 0x38, 0xFD, 0x1F, 0x7F, 0x42, 0xD4,
	0x84, 0x0B, 0x69, 0xC4, 0x85, 0xBB, 0xC1, 0xAA,
};

/*
 * Assert both directions, so neither an engine that always passes nor one that
 * always fails can survive: the published signature must be accepted, and each
 * of r, s and e perturbed by one bit must be refused. ce_sm2dsa_verify() is
 * called directly, bypassing drvcrypt, so software cannot answer for it.
 */
static TEE_Result te200_sm2dsa_selftest(void)
{
	const size_t coord_len = sizeof(sm2_qx);
	static const uint8_t one[] = { 0x01 };
	uint8_t tampered[sizeof(sm2_digest)] = { 0 };
	ce_ecp_point_t Q = { 0 };
	ce_bn_t r = { 0 };
	ce_bn_t s = { 0 };
	TEE_Result ret = TEE_SUCCESS;
	bool reopened = false;
	size_t i = 0;

	ret = te200_begin_access(&reopened);
	if (ret)
		return ret;
	te200_aca_owner_lock();

	IMSG("TE200 ACA/SM2-DSA selftest: expecting three refused perturbations");

	ret = ce_ecp_point_init(&Q);
	if (ret)
		goto out;
	ret = ce_bn_init(&r);
	if (ret)
		goto out;
	ret = ce_bn_init(&s);
	if (ret)
		goto out;

	ret = ce_bn_import(&Q.X, sm2_qx, coord_len);
	if (ret)
		goto out;
	ret = ce_bn_import(&Q.Y, sm2_qy, coord_len);
	if (ret)
		goto out;
	ret = ce_bn_import(&Q.Z, one, sizeof(one));
	if (ret)
		goto out;

	ret = ce_bn_import(&r, sm2_sig, coord_len);
	if (ret)
		goto out;
	ret = ce_bn_import(&s, sm2_sig + coord_len, coord_len);
	if (ret)
		goto out;

	ret = ce_sm2dsa_verify(sm2_digest, sizeof(sm2_digest), &Q, &r, &s);
	if (ret) {
		EMSG("TE200 ACA/SM2-DSA: good signature rejected: 0x%08x", ret);
		goto out;
	}

	/*
	 * Flip the low bit of r, then s, then e. All three inputs are rebuilt
	 * from the pristine vector every round, so one perturbation is never
	 * masked by the previous one.
	 */
	for (i = 0; i < 3; i++) {
		static const char * const what[] = { "r", "s", "e" };
		uint8_t bad_r[sizeof(sm2_qx)] = { 0 };
		uint8_t bad_s[sizeof(sm2_qx)] = { 0 };

		memcpy(bad_r, sm2_sig, coord_len);
		memcpy(bad_s, sm2_sig + coord_len, coord_len);
		memcpy(tampered, sm2_digest, sizeof(tampered));
		if (i == 0)
			bad_r[coord_len - 1] ^= 0x01;
		else if (i == 1)
			bad_s[coord_len - 1] ^= 0x01;
		else
			tampered[sizeof(tampered) - 1] ^= 0x01;

		ret = ce_bn_import(&r, bad_r, coord_len);
		if (!ret)
			ret = ce_bn_import(&s, bad_s, coord_len);
		if (ret)
			goto out;

		ret = ce_sm2dsa_verify(tampered, sizeof(tampered), &Q, &r, &s);
		if (ret != TEE_ERROR_SIGNATURE_INVALID) {
			EMSG("TE200 ACA/SM2-DSA: tampered %s not refused: 0x%08x",
			     what[i], ret);
			ret = TEE_ERROR_GENERIC;
			goto out;
		}
	}
	ret = TEE_SUCCESS;

out:
	ce_bn_free(&s);
	ce_bn_free(&r);
	ce_ecp_point_free(&Q);
	te200_aca_owner_unlock();
	te200_end_access();

	if (!ret)
		IMSG("TE200 ACA/SM2-DSA selftest passed");

	return ret;
}
#endif /* CE_LITE_SM2DSA */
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
#if defined(CE_LITE_ECDSA)
	if (!res) {
		res = te200_ecdsa_selftest();
		if (res)
			EMSG("TE200 ACA/ECDSA selftest failed: 0x%08x", res);
	}
#endif
#if defined(CE_LITE_SM2DSA)
	if (!res) {
		res = te200_sm2dsa_selftest();
		if (res)
			EMSG("TE200 ACA/SM2-DSA selftest failed: 0x%08x", res);
	}
#endif
#else
	IMSG("TE200 ACA selftest disabled");
#endif

	return res;
}
