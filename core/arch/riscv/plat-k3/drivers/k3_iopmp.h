/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 */

#ifndef K3_IOPMP_H
#define K3_IOPMP_H

#include <tee_api_types.h>

/*
 * Program every IOPMP checker and apply its policy. Safe to call more than
 * once: the driver clears per-instance state before writing, so a resumed
 * platform can reuse this entry instead of needing a separate resume path.
 *
 * Panics if a checker cannot be programmed: a silently empty policy is a
 * fail-open hole, which is worse than refusing to run.
 */
TEE_Result k3_iopmp_init(void);

#endif /* K3_IOPMP_H */
