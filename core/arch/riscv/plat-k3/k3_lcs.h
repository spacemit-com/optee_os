/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   K3 lifecycle (LCS) state and the boot gate built on it.
 *
 * The lifecycle word lives in eFuse bank6 bits 32..43: four 3-bit fields
 * cm/dm/sp/rma (LSB first), each active when its popcount is at least two.
 * When several are active the highest-priority one wins: RMA > SP > DM > CM.
 * All zero means CM (nothing burned yet); anything unclassifiable is
 * UNKNOWN and fails closed.
 */

#ifndef K3_LCS_H
#define K3_LCS_H

#include <stdbool.h>
#include <tee_api_types.h>

enum k3_lcs {
	K3_LCS_CM = 0,	/* chip manufacturing */
	K3_LCS_DM,	/* device manufacturing */
	K3_LCS_SP,	/* secure product */
	K3_LCS_RMA,	/* return merchandise authorization */
	K3_LCS_UNKNOWN,
};

TEE_Result k3_lcs_get(enum k3_lcs *lcs);

/*
 * Lifecycle policy for the boot, from the platform's boot-gate hook.
 * @chip_id_burned and @root_state are supplied by the caller because they are
 * engine facts; this function adds the LCS word and the secure-boot fuse and
 * applies the stage matrix:
 *
 *   CM       allow (one-time WARNING, insecure)
 *   DM       allow when the chip ID is burned
 *            (zero root tolerated with a WARNING)
 *   SP       allow when the chip ID, the HUK and the secure-boot fuse are
 *            all burned
 *   RMA      allow, with a WARNING: the ROM deliberately boots unsigned
 *            images and offers a download path here, so refusing would
 *            strand a returned board; the subkeys are not production-bound
 *   UNKNOWN  refuse (k3_lcs_get() logs the raw word)
 *
 * @root_state tells whether the HUK is burned, one of the TE200_HUK_BURN_*
 * values from the boot-gate contract (te200.h). UNKNOWN and "unknown root"
 * both fail closed on the SP row. Returns TEE_SUCCESS when the boot may
 * proceed.
 */
TEE_Result k3_lcs_assert_boot_allowed(bool chip_id_burned, int root_state);

#endif /* K3_LCS_H */
