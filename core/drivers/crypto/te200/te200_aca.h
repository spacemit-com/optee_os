/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef TE200_ACA_H
#define TE200_ACA_H

#include <stdint.h>
#include <tee_api_types.h>

/*
 * Poll bound for one ACA command, in pal_udelay(1) iterations. The engine is
 * held exclusively for the whole operation and takes no interrupts, so a
 * command that never signals done is a hardware fault: this is a wedge
 * detector, not a retry budget, and hitting it must surface as an error rather
 * than fall back to software.
 *
 * MODEXP runs the entire square-and-multiply chain in one command, so a private
 * exponentiation costs O(n^3) in the modulus width where the ~17-bit public
 * exponent is nearly free. Measured on this SoC:
 *
 *	1024 bits	 17 ms
 *	2048 bits	130 ms
 *	3072 bits	436 ms
 *	4096 bits	1010 ms
 *
 * The original 100 ms bound sat between the 1024- and 2048-bit points, so
 * enabling modulus-wide private exponents turned every 2048-bit key into
 * TEE_ERROR_BUSY. Sized at ~4x the 4096-bit worst case, which is the largest
 * modulus CE_RSA_MAX_KEY_BITS admits.
 */
#define TE200_ACA_WAIT_MAX	4000000U

TEE_Result te200_aca_register(void);

#endif /* TE200_ACA_H */
