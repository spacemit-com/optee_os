/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Read-only K3 GEU/eFuse access.
 *
 * Secure world never burns fuses: manufacturing programs them from U-Boot.
 * Only the read path is implemented here by design.
 */

#ifndef K3_EFUSE_H
#define K3_EFUSE_H

#include <stdint.h>
#include <tee_api_types.h>

#define K3_EFUSE_BANK_BYTES	32U
#define K3_EFUSE_BANK_COUNT	12U

/* Banks holding device secrets. */
#define K3_EFUSE_BANK_HUK	1U	/* 256-bit, SoC vendor */
#define K3_EFUSE_BANK_SSK	2U	/* 256-bit, OEM */

/*
 * Read one 32-byte fuse bank.
 *
 * Reloads the fuse array on first use and caches every bank, so repeated calls
 * cost no extra hardware sequence. Returns TEE_ERROR_ITEM_NOT_FOUND when the
 * bank index is out of range.
 */
TEE_Result k3_efuse_read_bank(unsigned int bank,
			      uint8_t buf[K3_EFUSE_BANK_BYTES]);

/* Raw EFUSE_STATUS, carrying the per-bank lock bits in [28:14]. */
TEE_Result k3_efuse_read_status(uint32_t *status);

#endif /* K3_EFUSE_H */
