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
 */
#if defined(CFG_TE200_CIPHER_DRV) && defined(CFG_TE200_HAS_SCA)
#define CE_LITE_CIPHER

#if defined(CFG_TE200_CIPHER_AES)
#define CE_LITE_AES
#endif

#if defined(CFG_TE200_CIPHER_SM4)
#define CE_LITE_SM4
#endif

/* ECB/CBC/CTR NOPAD are the modes this port implements */
#define CE_LITE_CIPHER_MODE_ECB
#define CE_LITE_CIPHER_MODE_CBC
#define CE_LITE_CIPHER_MODE_CTR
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
 * CE_LITE_RSASSA_SIGN and CE_LITE_BLINDING stay off because this port does not
 * build with them yet: ce_common.h is missing CE_RANDOM_RETRY_CNT, and
 * aca_op_mul()/aca_op_add() lack the 'error' label that OP_EXEC_ONE_CMD() jumps
 * to. Blinding needs no hardware RNG; ce_rsa_private() takes f_rng from the
 * caller.
 */
#if defined(CFG_TE200_ACA_RSA)
#define CE_LITE_RSASSA
#endif

#if defined(CFG_TE200_RNG_DRV) && defined(CFG_TE200_HAS_TRNG)
#define CE_LITE_TRNG
#endif

#if defined(CFG_TE200_USE_DUMMY_OTP)
#define CE_LITE_OTP_DUMMY
#endif

#if defined(CFG_TE200_USE_DUMMY_TRNG)
#define ASR_DUMMY_TRNG
#endif

#endif /* CE_LITE_CONFIG_H */
