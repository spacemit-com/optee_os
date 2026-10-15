/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 */

#ifndef K3_PINCTRL_H
#define K3_PINCTRL_H

#include <tee_api_types.h>
#include <types_ext.h>

struct k3_pinconf {
	uint16_t pin;
	uint32_t val;
	uint32_t mask;
};

enum k3_pinctrl_state {
	K3_PINCTRL_STATE_SEC_UART1,
};

TEE_Result k3_pinctrl_apply(const struct k3_pinconf *pins, size_t count);
TEE_Result k3_pinctrl_apply_state(enum k3_pinctrl_state state);
TEE_Result k3_iopwr_set(uint32_t offset, uint32_t val);

#endif /* K3_PINCTRL_H */
