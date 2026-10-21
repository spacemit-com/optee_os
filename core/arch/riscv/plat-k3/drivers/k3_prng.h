/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 */

#ifndef K3_PRNG_H
#define K3_PRNG_H

#include <tee_api_types.h>

/*
 * Program the PRNG from scratch. Safe to call more than once: the driver
 * resets its own state first, so a resumed platform can reuse this entry
 * instead of needing a separate resume path.
 */
TEE_Result k3_prng_init(void);

#endif /* K3_PRNG_H */
