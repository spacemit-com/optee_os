/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef K3_SEC_CIU_H
#define K3_SEC_CIU_H

#include <tee_api_types.h>
#include <types_ext.h>

enum k3_sec_ciu_dma_direction {
	K3_SEC_CIU_DMA_READ,
	K3_SEC_CIU_DMA_WRITE,
};

TEE_Result k3_sec_ciu_set_dma_addr_high(
				 enum k3_sec_ciu_dma_direction direction,
				 paddr_t pa);
TEE_Result k3_sec_ciu_validate_dma_window(void);

#endif /* K3_SEC_CIU_H */
