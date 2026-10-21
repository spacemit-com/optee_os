/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Read-only K3 GEU/eFuse access.
 *
 * Fuses are programmed once during manufacturing; secure world never burns
 * them and only consumes them. The read path is all that is implemented here
 * by design.
 */

#ifndef K3_EFUSE_H
#define K3_EFUSE_H

#include <stdint.h>
#include <tee_api_types.h>

#define K3_EFUSE_BANK_BYTES	32U
#define K3_EFUSE_BANK_COUNT	12U

/* Banks holding device secrets. Nothing reads them in software: the ladder
 * consumes the HUK inside the engine, and the OEM bank is not used at all. */
#define K3_EFUSE_BANK_HUK	1U	/* 256-bit, SoC vendor */
#define K3_EFUSE_BANK_SSK	2U	/* 256-bit, OEM vendor, consumed by the ladder */
#define K3_EFUSE_BANK_CDPKH	3U	/* 256-bit chip debug public key hash */
#define K3_EFUSE_BANK_ROTPKH	4U	/* 256-bit root of trust public key hash */
#define K3_EFUSE_BANK_ARCN	5U	/* 256-bit anti-rollback counter */

/*
 * Bank 6 carries the per-bank hardware locks in its first 16 bits
 * (hwlock[2]), followed by the lifecycle word at byte 4. Bit i locks bank i,
 * with 1 meaning locked. The lock is write-once: a set bit cannot be cleared.
 */
#define K3_EFUSE_BANK_LOCK	6U
#define K3_EFUSE_LOCK_BIT(bank)	(1U << (bank))

/*
 * Device identity, from the die-specific chip ID fuses in bank 7
 * (bit 191..251). Truncated to 61 bits by the programming scheme, so it is
 * not a secret: it is only an identifier that differs between dies.
 */
#define K3_EFUSE_BANK_CHIP_ID		7U
#define K3_EFUSE_CHIP_ID_BYTES		8U

/*
 * Read one 32-byte fuse bank.
 *
 * Reloads the fuse array on first use and caches every bank, so repeated calls
 * cost no extra hardware sequence. Returns TEE_ERROR_ITEM_NOT_FOUND when the
 * bank index is out of range.
 */
TEE_Result k3_efuse_read_bank(unsigned int bank,
			      uint8_t buf[K3_EFUSE_BANK_BYTES]);

/*
 * Read the chip ID as the 8 bytes that go into key derivation input, in the
 * die's own fuse order (little-endian u64).
 * Returns TEE_ERROR_ITEM_NOT_FOUND when the fuse is unreadable.
 */
TEE_Result k3_efuse_read_chip_id(uint8_t chip_id[K3_EFUSE_CHIP_ID_BYTES]);

/*
 * Read the per-bank hardware lock bits (bank 6, low 16 bits). Bit i of *mask
 * is set when bank i is locked. Reuses the cached bank read, so it costs no
 * extra hardware sequence.
 */
TEE_Result k3_efuse_read_lock_bits(uint16_t *mask);

/*
 * Load every fuse bank into the cache. Safe to call more than once: the cache
 * is dropped first, so a resumed platform re-reads the fuses rather than
 * trusting content the reset may have invalidated.
 */
TEE_Result k3_efuse_init(void);

#endif /* K3_EFUSE_H */
