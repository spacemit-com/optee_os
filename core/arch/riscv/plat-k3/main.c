/* SPDX-License-Identifier: BSD-2-Clause */
/*
 *  Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Spacemit K3 platform configuration.
 */

#include <mm/core_mmu.h>
#include <mm/core_memprot.h>
#include <platform_config.h>
#include <console.h>
#include <initcall.h>
#include <io.h>
#include <util.h>

#ifdef CFG_MMP_RTC
#include <drivers/mmp_rtc.h>
#endif

#ifdef CFG_16550_UART
#include <drivers/ns16550.h>
#include <pinctrl.h>
#endif

#define APBC_APBCLK_EN		BIT(0)
#define APBC_FNCLK_EN		BIT(1)
#define	APBC_RST_EN		BIT(2)

#define APBC_FNCLKSEL_MASK	GENMASK_32(6, 4)
#define FNCLKSEL_SUART1		(0x1 << 4)

#define AKEY_ASFAR		0xBABA
#define AKEY_ASSAR		0xEB10
#define IO_PWR_DOMAIN_1V8EN	BIT(2)

#ifdef CFG_16550_UART
register_phys_mem(MEM_AREA_IO_SEC, CONSOLE_UART_BASE, UART_SIZE);
register_phys_mem(MEM_AREA_IO_NSEC, APBCLOCK_BASE, APBCLOCK_SIZE);
register_phys_mem(MEM_AREA_IO_NSEC, MFPR_BASE, MFPR_SIZE);
#endif
#if defined(CFG_16550_UART) || defined(CFG_MMP_RTC)
register_phys_mem(MEM_AREA_IO_SEC, APB2CLOCK_BASE, APB2CLOCK_SIZE);
#endif
#ifdef CFG_MMP_RTC
register_phys_mem(MEM_AREA_IO_SEC, SEC_RTC_BASE, RTC_SIZE);
#endif

#if defined(CFG_16550_UART) || defined(CFG_MMP_RTC)
static TEE_Result k3_regmap_update(paddr_t pa, uint32_t width, uint32_t val,
				   uint32_t mask)
{
	struct io_pa_va base = { .pa = pa };
	vaddr_t va = 0;

	va = io_pa_or_va(&base, width);

	switch (width) {
	case 1:
		io_mask8(va, (uint8_t)val, (uint8_t)mask);
		break;
	case 2:
		io_mask16(va, (uint16_t)val, (uint16_t)mask);
		break;
	case 4:
		io_mask32(va, val, mask);
		break;
	default:
		return TEE_ERROR_ACCESS_DENIED;
	}

	return TEE_SUCCESS;
}
#endif

#ifdef CFG_16550_UART
static void k3_cru_init(void)
{
	uint32_t val, mask;

	val = APBC_APBCLK_EN | APBC_FNCLK_EN;
	val &= ~APBC_RST_EN;
	mask = APBC_APBCLK_EN |
		APBC_FNCLK_EN |
		APBC_RST_EN;

	/* init secure UART1 clock & reset */
	k3_regmap_update(APBC_UART1_CLK_RST, 4,
		val | FNCLKSEL_SUART1, mask | APBC_FNCLKSEL_MASK);

	/* init pinctrl clock & reset*/
	k3_regmap_update(APBC_AIB_CLK_RST, 4, val, mask);

	/* init GPIO clock & reset */
	k3_regmap_update(APBC_GPIO_CLK_RST, 4, val, mask);
}
#endif

#ifdef CFG_MMP_RTC
static TEE_Result k3_rtc_init(void)
{
	uint32_t val = APBC_APBCLK_EN | APBC_FNCLK_EN | BIT(7);
	uint32_t mask = val | APBC_RST_EN;

	k3_regmap_update(APBC_SEC_RTC_CLK_RST, 4, val, mask);
	mmp_rtc_init(SEC_RTC_BASE);

	return TEE_SUCCESS;
}
driver_init(k3_rtc_init);
#endif

#ifdef CFG_16550_UART
static void k3_set_pwr_domain(uint32_t offset, uint32_t val)
{
	struct io_pa_va base = { .pa = IOPWRDOM_BASE + offset };
	vaddr_t va;

	va = io_pa_or_va(&base, 4);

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
	 *
	 * This mechanism ensures that IO power domain configuration is
	 * performed intentionally, as incorrect voltage settings may
	 * result in functional failures or hardware damage.
	 */
	k3_regmap_update(APBC_ASFAR, 4, AKEY_ASFAR, 0xFFFFFFFF);
	k3_regmap_update(APBC_ASSAR, 4, AKEY_ASSAR, 0xFFFFFFFF);

	io_write32(va, val);
}

static void k3_pinctrl_configure_uart1(void)
{
	k3_regmap_update(PINCTRL_UART1_1_UART1_TXD_REG,
		4, PINCTRL_UART1_1_UART1_TXD_VAL, K3_PINCTRL_MASK); // UART1_TX
	k3_regmap_update(PINCTRL_UART1_1_UART1_RXD_REG,
		4, PINCTRL_UART1_1_UART1_RXD_VAL, K3_PINCTRL_MASK); // UART1_RX
	k3_regmap_update(PINCTRL_UART1_1_UART1_CTSN_REG,
		4, PINCTRL_UART1_1_UART1_CTSN_VAL, K3_PINCTRL_MASK); // UART1_CTSN
	k3_regmap_update(PINCTRL_UART1_1_UART1_RTSN_REG,
		4, PINCTRL_UART1_1_UART1_RTSN_VAL, K3_PINCTRL_MASK); // UART1_RTSN
}

/**
 * k3_secure_uart1_init - Initialize secure UART1 for console output
 *
 * Since OP-TEE assume shared UART with non-secure world, we need to
 * configuration secure UART1 here.
 *
 */
static void k3_secure_uart1_init(void)
{
	struct io_pa_va base = { .pa = SEC_UART1_BASE };
	vaddr_t va;

	uint32_t bdiv = (SEC_UART1_FREQUENCY + 8 * SEC_UART1_BAUDARATE) /
			(16 * SEC_UART1_BAUDARATE);

	va = io_pa_or_va(&base, UART_SIZE);

	/* Disable all interrupts */
	io_write32(va + UART_IER_OFFSET, 0);

	/* Enable DLAB */
	io_write32(va + UART_LCR_OFFSET, 0x80);

	io_write32(va + UART_DLL_OFFSET, bdiv & 0xff);
	io_write32(va + UART_DLM_OFFSET, (bdiv >> 8) & 0xff);//DLM

	/* 8 bits, no parity, one stop bit */
	io_write32(va + UART_LCR_OFFSET, 0x3);//LCR

	/* Enable FIFO */
	io_write32(va + UART_FCR_OFFSET, 0x1);//FCR

	/* No modem control DTR RTS */
	io_write32(va + UART_MCR_OFFSET, 0x0);

	/* Clear line status */
	io_read32(va + UART_LSR_OFFSET);

	/* Read receive buffer */
	io_read32(va + UART_RBR_OFFSET);

	/* enable uart. */
	io_write32(va + UART_IER_OFFSET, 0x40);
}

static struct ns16550_data console_data;
void plat_console_init(void)
{
	k3_cru_init();
	k3_set_pwr_domain(IOPRWDOM_AIB_GPIO5_IO_REG_K3, IO_PWR_DOMAIN_1V8EN);
	k3_pinctrl_configure_uart1();
	k3_secure_uart1_init();

	ns16550_init(&console_data, CONSOLE_UART_BASE, IO_WIDTH_U32, 2);
	register_serial_console(&console_data.chip);
}
#endif /* CFG_16550_UART */
