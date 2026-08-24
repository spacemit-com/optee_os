/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 */

#include <k3_pinctrl.h>
#include <k3_regmap.h>
#include <pinctrl.h>
#include <platform_config.h>
#include <util.h>

#define AKEY_ASFAR		0xBABA
#define AKEY_ASSAR		0xEB10

static const struct k3_pinconf uart1_pins[] = {
	{ .pin = GPIO_121, .val = K3_PADCONF(EDGE_NONE, PULL_UP, PAD_DS8, MUX_MODE1),
	  .mask = K3_PINCTRL_MASK },
	{ .pin = GPIO_120, .val = K3_PADCONF(EDGE_NONE, PULL_UP, PAD_DS8, MUX_MODE1),
	  .mask = K3_PINCTRL_MASK },
	{ .pin = GPIO_119, .val = K3_PADCONF(EDGE_NONE, PULL_UP, PAD_DS8, MUX_MODE1),
	  .mask = K3_PINCTRL_MASK },
	{ .pin = GPIO_118, .val = K3_PADCONF(EDGE_NONE, PULL_UP, PAD_DS8, MUX_MODE1),
	  .mask = K3_PINCTRL_MASK },
};

TEE_Result k3_pinctrl_apply(const struct k3_pinconf *pins, size_t count)
{
	size_t n;

	if (!pins && count)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Each MFPR register is 4 bytes and the pin number is its index:
	 * MFPR[pin] = MFPR_BASE + pin * 4. Pin values must stay in range. */
	for (n = 0; n < count; n++) {
		paddr_t pa = MFPR_BASE + (paddr_t)pins[n].pin * 4;
		TEE_Result ret;

		if ((size_t)pins[n].pin * 4 + 4 > MFPR_SIZE)
			return TEE_ERROR_BAD_PARAMETERS;

		ret = k3_regmap_update(pa, 4, pins[n].val, pins[n].mask);
		if (ret)
			return ret;
	}

	return TEE_SUCCESS;
}

TEE_Result k3_iopwr_set(uint32_t offset, uint32_t val)
{
	TEE_Result res = TEE_SUCCESS;

	/* IO power domain register window; offsets must be 4-byte aligned
	 * and stay inside it (a misaligned or out-of-range offset would
	 * corrupt neighbouring MMIO). */
	if (offset >= IOPWRDOM_SIZE || (offset % 4))
		return TEE_ERROR_BAD_PARAMETERS;

	/*
	 * IO power domain registers are protected and cannot be accessed
	 * directly. Before performing any read or write to the IO power
	 * domain registers, an explicit unlock sequence must be issued
	 * via the AIB Secure Access Register (ASAR).
	 *
	 * The unlock sequence allows exactly one subsequent access to the
	 * IO power domain registers. After that access completes, the ASAR
	 * keys are automatically cleared, and the registers become locked
	 * again.
	 */
	res = k3_regmap_write(APBC_ASFAR, 4, AKEY_ASFAR);
	if (res)
		return res;
	res = k3_regmap_write(APBC_ASSAR, 4, AKEY_ASSAR);
	if (res)
		return res;

	return k3_regmap_write(IOPWRDOM_BASE + offset, 4, val);
}

TEE_Result k3_pinctrl_apply_state(enum k3_pinctrl_state state)
{
	switch (state) {
	case K3_PINCTRL_STATE_SEC_UART1:
		return k3_pinctrl_apply(uart1_pins, ARRAY_SIZE(uart1_pins));
	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}
}
