/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef CE_LITE_CIPHER_H
#define CE_LITE_CIPHER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

#include "ce_lite_common.h"

/*
 * Two key sources, both caller-supplied: a plaintext user key
 * (ce_cipher_setkey) or key-ladder wrapped-key material
 * (ce_cipher_set_seckey). The ladder unwraps inside the engine using a root
 * key software cannot read, so the working key is never exposed to OP-TEE.
 * Which root the ladder starts from is a platform property, not a parameter.
 */

/* Crypto engine operation mode */
typedef enum ce_operation {
	CE_ENCRYPT = 0,
	CE_DECRYPT,
} ce_operation_t;

struct ce_sca_crypt;

typedef struct ce_cipher_ctx {
	struct ce_sca_crypt *crypt;
} ce_cipher_ctx_t;

/*
 * Context setup. These calls only populate software state; no SCA command is
 * submitted until ce_cipher_start_pa().
 */
TEE_Result ce_cipher_init(ce_cipher_ctx_t *ctx, ce_algo_t alg);
void ce_cipher_free(ce_cipher_ctx_t *ctx);
TEE_Result ce_cipher_set_iv(ce_cipher_ctx_t *ctx, const uint8_t *iv);
TEE_Result ce_cipher_set_op_mode(ce_cipher_ctx_t *ctx, ce_operation_t op);
TEE_Result ce_cipher_setkey(ce_cipher_ctx_t *ctx, const uint8_t *key,
			    uint32_t keybits);

/*
 * Key-ladder (secure key) classes. The ladder input is caller-supplied
 * wrapped-key material (eks = ek3 || ek2 || ek1); the engine unwraps it with a
 * root key that software cannot read, and the unwrapped key never leaves the
 * engine. Only these two classes are reachable through a ladder.
 */
#define SCA_MODEL_KEY			(0x00U << 22)
#define SCA_ROOT_KEY			(0x01U << 22)

/*
 * Key-ladder blob layout: ek3 || ek2 || ek1, each at a fixed 16-byte
 * offset. ek1 is 16 bytes in every implementation seen so far (the
 * engine accepts a 256-bit unwrapped key too, but no caller uses it).
 */
#define CE_EKS_STEP			16U
#define CE_EKS_SLOTS			3U
#define CE_EKS_SIZE			(CE_EKS_SLOTS * CE_EKS_STEP)

/*
 * Bounded SCA transaction. One complete hardware lifetime is
 * ce_cipher_start_pa() -> ce_cipher_update_pa()* -> ce_cipher_finish().
 * All addresses are caller-prepared low-32-bit physical addresses; these
 * helpers never translate OP-TEE virtual addresses and never touch caches.
 */
TEE_Result ce_cipher_start_pa(ce_cipher_ctx_t *ctx, uint32_t key_pa,
			      uint32_t iv_pa);

/*
 * Select the key-ladder key material instead of a user key. @eks_pa is the
 * caller-prepared physical address of the ek3 || ek2 || ek1 blob (48 bytes,
 * all three slots 16 bytes). @key_class is SCA_ROOT_KEY or SCA_MODEL_KEY and
 * @ek1bits is the unwrapped key length in bits (128 in every caller so far;
 * the engine also accepts 256, which would need a longer ek1 slot). Replaces
 * the key set by ce_cipher_setkey(); the following ce_cipher_start_pa() then
 * reads the blob from @eks_pa and ignores its own key_pa argument.
 */
TEE_Result ce_cipher_set_seckey(ce_cipher_ctx_t *ctx, uint32_t key_class,
				uint32_t eks_pa, uint32_t ek1bits);
TEE_Result ce_cipher_update_pa(ce_cipher_ctx_t *ctx, uint32_t src_pa,
			       uint32_t dst_pa, size_t len);
TEE_Result ce_cipher_finish(ce_cipher_ctx_t *ctx);

/*
 * Engine clock, RUN and reset are deliberately not exposed. Each transaction
 * brings the engine up itself and recovers it on failure, so no caller can
 * gate the clock or reset SCA outside the transaction lock.
 */

#endif /* CE_LITE_CIPHER_H */
