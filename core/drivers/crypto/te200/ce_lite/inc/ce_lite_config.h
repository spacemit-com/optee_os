/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef CE_LITE_CONFIG_H
#define CE_LITE_CONFIG_H

#include <config.h>

/*
 * Base port configuration: keep all algorithm engines disabled until their
 * OP-TEE drvcrypt backends are added by the algorithm-specific plans.
 */
#if defined(CFG_TE200_HASH_DRV) && defined(CFG_TE200_HAS_HASH)
#define CE_LITE_HASH
#endif

/*
 * The per-algorithm HASH flags are deliberately *not* nested under
 * CE_LITE_HASH: they also gate the digest-size/OID tables in the ACA layer
 * (ce_aca_internal.h ce_md_size(), ce_aca_rsa.c) for ECDSA/SM2/RSA hash
 * selection, which is independent of whether the HASH engine is compiled in.
 */
#if defined(CFG_TE200_HASH_SHA1)
#define CE_LITE_SHA1
#endif

#if defined(CFG_TE200_HASH_SHA224)
#define CE_LITE_SHA224
#endif

#if defined(CFG_TE200_HASH_SHA256)
#define CE_LITE_SHA256
#endif

#if defined(CFG_TE200_HASH_SM3)
#define CE_LITE_SM3
#endif

/*
 * SCA cipher capability is platform-owned. The driver only translates the
 * CFG_TE200_* defaults; it must not assume AES, SM4, or a chaining mode.
 *
 * Two consumers share the AES-ECB/CBC core: the drvcrypt cipher backend, and
 * the HUK key-ladder path (te200_sca_root.c), which needs AES but no backend.
 * SM4 and CTR belong to the cipher backend alone.
 */
#if defined(CFG_TE200_HAS_SCA) && \
	(defined(CFG_TE200_CIPHER_DRV) || defined(CFG_TE200_HUK_DERIVE))
#define CE_LITE_CIPHER
#define CE_LITE_AES

/* ECB/CBC NOPAD are the modes this port implements */
#define CE_LITE_CIPHER_MODE_ECB
#define CE_LITE_CIPHER_MODE_CBC

#if defined(CFG_TE200_CIPHER_DRV)
#if defined(CFG_TE200_CIPHER_SM4)
#define CE_LITE_SM4
#endif
#define CE_LITE_CIPHER_MODE_CTR
#endif
#endif

#if defined(CFG_TE200_ACA_DRV) && defined(CFG_TE200_HAS_ACA)
#define CE_LITE_BN
#define CE_LITE_BN_MOD_ARITH
#endif

/*
 * Only the public RSA primitive is enabled. CE_LITE_RSA_PKCS_V15 and
 * CE_LITE_RSA_PKCS_V21 stay off because OP-TEE owns PKCS#1 v1.5/PSS/MGF1
 * encoding and would never call the CE Lite SSA layer, which additionally
 * depends on the CE hash engine.
 *
 * CE_LITE_RSASSA_SIGN enables ce_rsa_private(), the raw private primitive that
 * carries the dominant RSA cost: d is modulus-wide where the public e is
 * typically 17 bits. Its f_rng argument is caller-supplied, so no hardware RNG
 * is involved.
 *
 * CE_LITE_BLINDING stays off, matching the vendor U-Boot configuration. Without
 * it rsa_private_core() is a single ce_bn_exp_mod(); enabling it is a
 * side-channel hardening decision to be taken on its own evidence.
 */
#if defined(CFG_TE200_ACA_RSA)
#define CE_LITE_RSASSA
#define CE_LITE_RSASSA_SIGN
#endif

/*
 * ECP is the shared point arithmetic layer for ECDSA and SM2-DSA. Each curve's
 * domain parameters are compiled in only when its own switch is set, so an
 * ECDSA-only build does not carry the SM2 curve. Signing stays off with
 * CE_LITE_ECDSA_SIGN: ce_aca_ecdsa.c references CE_RANDOM_RETRY_CNT, which this
 * port dropped from ce_common.h, so enabling it does not build.
 */
#if defined(CFG_TE200_ACA_ECDSA) || defined(CFG_TE200_ACA_SM2DSA)
#define CE_LITE_ECP
/* ce_aca_ecp.c defines the ASN.1 helpers unconditionally, so their
 * declarations in ce_aca_internal.h must be visible alongside it.
 */
#define CE_LITE_ASN1
#endif

#ifdef CFG_TE200_ACA_ECDSA
#define CE_LITE_ECDSA
#endif

/*
 * Verify only. CE_LITE_SM2DSA_SIGN stays off with ECDSA signing for the same
 * reason: ce_aca_sm2dsa.c references the CE_RANDOM_RETRY_CNT this port dropped.
 * ZA is not computed here: OP-TEE hands the driver a digest that
 * already is e = SM3(ZA || M).
 */
#ifdef CFG_TE200_ACA_SM2DSA
#define CE_LITE_SM2DSA
#endif

#if defined(CFG_TE200_ACA_CURVE_P192)
#define CE_LITE_ECP_DP_SECP192R1
#endif

#if defined(CFG_TE200_ACA_CURVE_P224)
#define CE_LITE_ECP_DP_SECP224R1
#endif

#if defined(CFG_TE200_ACA_CURVE_P256)
#define CE_LITE_ECP_DP_SECP256R1
#endif

#if defined(CFG_TE200_ACA_CURVE_P384)
#define CE_LITE_ECP_DP_SECP384R1
#endif

#if defined(CFG_TE200_ACA_CURVE_P521)
#define CE_LITE_ECP_DP_SECP521R1
#endif

#if defined(CFG_TE200_ACA_CURVE_SM2P256)
#define CE_LITE_ECP_DP_SM2P256V1
#endif

#if defined(CFG_TE200_RNG_DRV) && defined(CFG_TE200_HAS_TRNG)
#define CE_LITE_TRNG
#endif

#if defined(CFG_TE200_USE_DUMMY_OTP)
#define CE_LITE_OTP_DUMMY
#endif

#if defined(CFG_TE200_USE_DUMMY_TRNG)
#define CE_LITE_TRNG_DUMMY
#endif

#endif /* CE_LITE_CONFIG_H */
