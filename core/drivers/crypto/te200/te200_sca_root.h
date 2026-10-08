/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   AES primitives keyed by the TE200 key ladder, for HUK derivation.
 *
 * Private to the TE200 driver: never registered with drvcrypt and never
 * reachable from crypto_cipher_alloc_ctx().
 */

#ifndef TE200_SCA_ROOT_H
#define TE200_SCA_ROOT_H

#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

#define TE200_SCA_ROOT_BLOCK	16U

/*
 * AES-ECB / AES-CBC encrypt under the key the ladder unwraps from the
 * platform's wrapped-key material with a root secret software cannot read.
 * The unwrapped key never leaves the engine, so the output is only useful
 * where ciphertext is what is wanted (CMAC, KDF); there is no way to ask
 * these for plaintext of a known input.
 *
 * @len is a non-zero multiple of TE200_SCA_ROOT_BLOCK.
 */
TEE_Result te200_sca_ecb_root(const uint8_t in[TE200_SCA_ROOT_BLOCK],
			      uint8_t out[TE200_SCA_ROOT_BLOCK]);
TEE_Result te200_sca_cbc_root(const uint8_t iv[TE200_SCA_ROOT_BLOCK],
			      const uint8_t *in, uint8_t *out, size_t len);

#endif /* TE200_SCA_ROOT_H */
