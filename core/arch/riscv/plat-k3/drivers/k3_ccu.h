/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 */

#ifndef K3_CCU_H
#define K3_CCU_H

#include <tee_api_types.h>
#include <types_ext.h>

struct k3_ccu_update {
	paddr_t reg;
	uint32_t val;
	uint32_t mask;
};

struct k3_ccu_resource {
	const struct k3_ccu_update *updates;
	size_t num_updates;
};

enum k3_clk_id {
	K3_CLK_SEC_UART1,
	K3_CLK_SEC_RTC,
	K3_CLK_AIB,
	K3_CLK_GPIO,
	K3_CLK_TE200,
	K3_CLK_HSDMA,
	K3_CLK_COUNT,
};

TEE_Result k3_ccu_enable(enum k3_clk_id id);
TEE_Result k3_ccu_ensure(enum k3_clk_id id, bool *changed);

#endif /* K3_CCU_H */
