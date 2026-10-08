/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef TE200_H
#define TE200_H

#include <kernel/huk_subkey.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <types_ext.h>

struct crypto_hash_ctx;

enum te200_dma_engine {
	TE200_DMA_ENGINE_HASH,
	TE200_DMA_ENGINE_SCA,
};

enum te200_dma_direction {
	TE200_DMA_READ,
	TE200_DMA_WRITE,
};

TEE_Result te200_init_once(void);
TEE_Result te200_probe(void);
TEE_Result te200_probe_readonly(void);
TEE_Result te200_begin_access(bool *reopened);
void te200_end_access(void);
TEE_Result te200_plat_ensure_clocks(bool *reopened);
TEE_Result te200_va2pa_contig(const void *va, size_t len, paddr_t *pa);
TEE_Result te200_dma_addr_prepare(enum te200_dma_engine engine,
				  enum te200_dma_direction dir,
				  paddr_t pa, size_t len,
				  uint32_t *pa_low);
TEE_Result te200_plat_set_dma_addr_high(enum te200_dma_engine engine,
					enum te200_dma_direction dir,
					paddr_t pa);
TEE_Result te200_plat_validate_dma_window(void);

/*
 * Platform policy for the HUK ladder path (te200_huk.c, te200_sca_root.c).
 * Weak defaults live in te200.c; the platform provides the real ones because
 * both answers are platform facts: which register selects the ladder root and
 * which wrapped-key material the platform's ladder root unwraps.
 */
TEE_Result te200_plat_assert_ladder_root(void);

/*
 * Whether the HUK is burned, as told by the fingerprint measured under the
 * ladder root:
 * TE200_HUK_BURN_UNKNOWN  no known-answer data, or the fingerprint read failed
 * TE200_HUK_UNBURNED    fingerprint matches the zero root
 * TE200_HUK_BURNED        fingerprint differs from the zero root
 */
#define TE200_HUK_BURN_UNKNOWN	0
#define TE200_HUK_UNBURNED	1
#define TE200_HUK_BURNED	2

/*
 * Whether the ladder root is burned, one of TE200_HUK_BURN_* above. Measured
 * once and cached internally: the root cannot change at runtime.
 */
int te200_plat_huk_root_state(void);

/*
 * Lifecycle gate for the boot, called once from a late driver initcall with
 * the facts the generic driver can own. Everything else (lifecycle state,
 * per-bank burned flags, secure-boot fuses) is platform policy. The weak
 * default in te200.c allows the boot, so platforms without a lifecycle
 * concept keep the previous behavior.
 *
 * @chip_id_burned  platform chip ID read back non-zero
 * @root_state      whether the HUK is burned, one of TE200_HUK_BURN_*
 */
TEE_Result te200_plat_boot_gate(bool chip_id_burned, int root_state);

/*
 * Ladder root data. All of it is platform data rather than driver logic: the
 * wrapped-key material is only meaningful where the matching root secret
 * unwraps it, so both it and the known-answer values measured under it differ
 * between platforms.
 *
 * @eks is the wrapped-key blob the engine unwraps with a root secret software
 * cannot read (layout in ce_lite_cipher.h); @key_bits is the length of the
 * unwrapped key, which then lives only inside the engine.
 *
 * @kat_plain and @kat_zero_root are the zero-root probe shared by the boot
 * self-test and the boot gate: fingerprint = ladder(@kat_plain), compared
 * against @kat_zero_root, the answer when the root secret is all zero.
 * There is deliberately no known answer for a real root: with a per-device
 * HUK no frozen value can match more than one board.
 */
struct te200_ladder_root {
	const uint8_t *eks;
	size_t eks_len;
	uint32_t key_bits;
	const uint8_t *kat_plain;
	const uint8_t *kat_zero_root;
};

TEE_Result te200_plat_get_ladder_root(const struct te200_ladder_root **root);
TEE_Result te200_cache_clean(const void *buf, size_t len);
TEE_Result te200_cache_invalidate(void *buf, size_t len);
TEE_Result te200_cache_clean_invalidate(void *buf, size_t len);
void te200_lock(void);
void te200_unlock(void);
bool te200_hash_owner_trylock(void);
void te200_hash_owner_unlock(void);
/*
 * Blocking ownership of one complete SCA cipher transaction
 * (INIT -> PROC* -> FINISH). Scoped to a single public update, so it cannot
 * be held across a drvcrypt context lifetime. Lock order is this mutex ->
 * platform DMA-high serialization -> the short te200_mu MMIO lock.
 */
void te200_sca_transaction_lock(void);
void te200_sca_transaction_unlock(void);

void te200_aca_owner_lock(void);
void te200_aca_owner_unlock(void);
TEE_Result te200_hash_alloc_ctx(struct crypto_hash_ctx **ctx, uint32_t algo);
TEE_Result te200_hash_register(void);
TEE_Result te200_cipher_register(void);
TEE_Result te200_rsa_register(void);
TEE_Result te200_ecc_register(void);

#endif /* TE200_H */
