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
 * Caller-provided user keys only. Root/model key selection, key ladder, and
 * secure-key material are deliberately outside this port; K3 HUK is an
 * eFuse-owned facility that does not use the SCA key path.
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
 * Bounded SCA transaction. One complete hardware lifetime is
 * ce_cipher_start_pa() -> ce_cipher_update_pa()* -> ce_cipher_finish().
 * All addresses are caller-prepared low-32-bit physical addresses; these
 * helpers never translate OP-TEE virtual addresses and never touch caches.
 */
TEE_Result ce_cipher_start_pa(ce_cipher_ctx_t *ctx, uint32_t key_pa,
			      uint32_t iv_pa);
TEE_Result ce_cipher_update_pa(ce_cipher_ctx_t *ctx, uint32_t src_pa,
			       uint32_t dst_pa, size_t len);
TEE_Result ce_cipher_finish(ce_cipher_ctx_t *ctx);

/*
 * Engine clock, RUN and reset are deliberately not exposed. Each transaction
 * brings the engine up itself and recovers it on failure, so no caller can
 * gate the clock or reset SCA outside the transaction lock.
 */

#endif /* CE_LITE_CIPHER_H */
