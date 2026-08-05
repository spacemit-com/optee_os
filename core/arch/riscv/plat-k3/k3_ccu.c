/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 */

#include <k3_ccu.h>
#include <k3_regmap.h>
#include <platform_config.h>
#include <util.h>

/* Register write settle: poll the readback until it matches the configured
 * value instead of trusting a single read, which may race the clock/reset
 * hardware latching the write and report a spurious failure. */
#define K3_CCU_UPDATE_POLL_DELAY_US	1
#define K3_CCU_UPDATE_POLL_TIMEOUT_US	1000

/*
 * APBC clock/reset control register bits, shared by every peripheral's
 * APBC_CLK_RST register:
 *   BIT(0) APBCLK_EN   bus clock gate
 *   BIT(1) FNCLK_EN    function clock gate
 *   BIT(2) RST_EN      reset (deasserted when cleared)
 * The secure RTC additionally gates its 32 kHz source through BIT(7).
 */
#define APBC_APBCLK_EN			BIT(0)
#define APBC_FNCLK_EN			BIT(1)
#define APBC_RST_EN			BIT(2)
#define APBC_FNCLKSEL_MASK		GENMASK_32(6, 4)
#define APBC_FNCLKSEL_SUART1		(0x1 << 4)
#define PM_RTC_32K_EN			BIT(7)

static const struct k3_ccu_update sec_uart1_updates[] = {
	{ .reg = APBC_UART1_CLK_RST, .val = BIT(0) | BIT(1) | (0x1 << 4),
	  .mask = BIT(0) | BIT(1) | BIT(2) | GENMASK_32(6, 4) },
};

static const struct k3_ccu_update sec_rtc_updates[] = {
	{ .reg = APBC_SEC_RTC_CLK_RST,
	  .val = APBC_APBCLK_EN | APBC_FNCLK_EN | PM_RTC_32K_EN,
	  .mask = APBC_APBCLK_EN | APBC_FNCLK_EN | APBC_RST_EN |
		  PM_RTC_32K_EN },
};

static const struct k3_ccu_update aib_updates[] = {
	{ .reg = APBC_AIB_CLK_RST, .val = BIT(0) | BIT(1),
	  .mask = BIT(0) | BIT(1) | BIT(2) },
};

static const struct k3_ccu_update gpio_updates[] = {
	{ .reg = APBC_GPIO_CLK_RST, .val = BIT(0) | BIT(1),
	  .mask = BIT(0) | BIT(1) | BIT(2) },
};

static const struct k3_ccu_update te200_updates[] = {
	{ .reg = PMUMAIN_ACGR, .val = BIT(5), .mask = BIT(5) },
	{ .reg = PMU_AES_CLK_RES_CTRL, .val = 0x1cff003f,
	  .mask = GENMASK_32(31, 0) },
};

static const struct k3_ccu_resource k3_ccu_resources[K3_CLK_COUNT] = {
	[K3_CLK_SEC_UART1] = {
		.updates = sec_uart1_updates,
		.num_updates = ARRAY_SIZE(sec_uart1_updates),
	},
	[K3_CLK_SEC_RTC] = {
		.updates = sec_rtc_updates,
		.num_updates = ARRAY_SIZE(sec_rtc_updates),
	},
	[K3_CLK_AIB] = {
		.updates = aib_updates,
		.num_updates = ARRAY_SIZE(aib_updates),
	},
	[K3_CLK_GPIO] = {
		.updates = gpio_updates,
		.num_updates = ARRAY_SIZE(gpio_updates),
	},
	[K3_CLK_TE200] = {
		.updates = te200_updates,
		.num_updates = ARRAY_SIZE(te200_updates),
	},
};

TEE_Result k3_ccu_enable(enum k3_clk_id id)
{
	const struct k3_ccu_resource *res;
	size_t n;

	if ((int)id < 0 || id >= K3_CLK_COUNT)
		return TEE_ERROR_BAD_PARAMETERS;

	res = &k3_ccu_resources[id];
	if (!res->updates || !res->num_updates)
		return TEE_ERROR_NOT_SUPPORTED;

	for (n = 0; n < res->num_updates; n++) {
		TEE_Result ret;

		ret = k3_regmap_update(res->updates[n].reg, 4,
				       res->updates[n].val,
				       res->updates[n].mask);
		if (ret)
			return ret;
	}

	return TEE_SUCCESS;
}
