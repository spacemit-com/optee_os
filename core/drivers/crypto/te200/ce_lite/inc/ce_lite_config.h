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
