/*
 * Copyright 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef __SPACEMIT_IOPMP_H__
#define __SPACEMIT_IOPMP_H__

#include <stdbool.h>
#include <stdint.h>
#include <tee_api_types.h>

#include <libiopmp.h>

TEE_Result
spacemit_iopmp_init(IOPMP_t *iopmp, uintptr_t addr,
		       uint16_t expected_sid_num);

bool spacemit_iopmp_is_enabled(IOPMP_t *iopmp);

TEE_Result
spacemit_iopmp_set_default_addr(IOPMP_t *iopmp, uint64_t read_addr,
				   uint64_t write_addr);

TEE_Result
spacemit_iopmp_get_default_addr(IOPMP_t *iopmp, uint64_t *read_addr,
				   uint64_t *write_addr);

#endif /* __SPACEMIT_IOPMP_H__ */
