/* SPDX-License-Identifier: BSD-2-Clause */
/*
 *  Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Spacemit K3 platform configuration.
 */

#ifndef PLATFORM_CONFIG_H
#define PLATFORM_CONFIG_H

#include <mm/generic_ram_layout.h>
#include <riscv.h>

/* The stack pointer is always kept 16-byte aligned */
#define STACK_ALIGNMENT		16

/* DRAM */
#ifndef DRAM_BASE
#define DRAM_BASE		0x102000000ULL
#define DRAM_SIZE		0x7e000000
#endif

/* CLINT */
#ifndef CLINT_BASE
#define CLINT_BASE		0xe081c000
#endif

/* UART */
#define SEC_UART1_BASE		0xf0612000
#define UART_SIZE		0x1000
#define CONSOLE_UART_BASE 	SEC_UART1_BASE

/* RTC */
#define SEC_RTC_BASE		0xf0615000
#define SEC_RTC_SIZE		0x1000

/* TE200 crypto engine */
#define TE200_BASE			0xf0718000
#define TE200_SIZE			0x4000

/*
 * TE200 HASH DMA Address Constraint
 *
 * The TE200 HASH engine uses 32-bit queue entries for DMA addresses.
 * High address bits (pa >> 32) are routed through SEC_CIU_DDR_ACCESS_CTRL.
 *
 * CONSTRAINT: TDDRAM and SHMEM must be in the 4GB-8GB physical address range
 * (pa >> 32 == 1) for hardware acceleration. Other ranges will fall back to
 * software implementation with ~10x performance penalty.
 *
 * Current memory layout:
 *   DRAM_BASE        = 0x102000000 (4GB + 32MB)
 *   CFG_TDDRAM_START = 0x171000000 (5GB + 784MB)
 *   CFG_SHMEM_START  = 0x172000000 (5GB + 800MB)
 *
 * All addresses satisfy: (addr >> 32) == 1
 */

/* SEC_CIU */
#define SEC_CIU_BASE			0xf0580000
#define SEC_CIU_SIZE			0x1000

/* PMUMAIN */
#define PMUMAIN_BASE			0xd4050000
#define PMUMAIN_SIZE			0x3000
#define PMUMAIN_ACGR			(PMUMAIN_BASE + 0x1024)

/* PMUAP */
#define PMUAP_BASE			0xd4282000
#define PMUAP_SIZE			0x1000
#define PMU_AES_CLK_RES_CTRL		(PMUAP_BASE + 0x868)

/* WTM random-number generator (the RNG registers start at +0x800). */
#define K3_TRNG_BASE			0xf0703800
#define K3_TRNG_MAP_BASE		0xf0703000
#define K3_TRNG_MAP_SIZE		0x1000

/*
 * GEU / eFuse
 *
 * The register window is 0xf0702800..0xf0702bff, which is neither page-aligned
 * nor a full page, so the mapping covers the containing 4K page instead.
 */
#define K3_EFUSE_MMIO_BASE		0xf0702000
#define K3_EFUSE_MMIO_SIZE		0x1000
#define K3_EFUSE_BASE			0xf0702800
#define K3_EFUSE_SIZE			0x400

#define UART_RBR_OFFSET		0x0
#define UART_DLL_OFFSET		0x0
#define UART_DLM_OFFSET		0x4
#define UART_IER_OFFSET		0x4
#define UART_FCR_OFFSET		0x8
#define UART_LCR_OFFSET		0xc
#define UART_MCR_OFFSET		0x10
#define UART_LSR_OFFSET		0x14
#define UART_MSR_OFFSET		0x18

/* APB2CLOCK (Secure Domain CRU) */
#define APB2CLOCK_BASE			0xf0610000
#define APB2CLOCK_SIZE			0x2000
#define APBC_UART1_CLK_RST		(APB2CLOCK_BASE + 0x0)
#define APBC_SEC_RTC_CLK_RST		(APB2CLOCK_BASE + 0xc)

/* APBCLOCK */
#define APBCLOCK_BASE			0xd4015000
#define APBCLOCK_SIZE			0x1000
#define APBC_GPIO_CLK_RST		(APBCLOCK_BASE + 0x8)
#define APBC_AIB_CLK_RST		(APBCLOCK_BASE + 0x3c)	/* pinctrl */
#define APBC_ASFAR			(APBCLOCK_BASE + 0x50)
#define APBC_ASSAR			(APBCLOCK_BASE + 0x54)

/* SEC_CIU */
#define K3_SEC_CIU_BASE			0xf0580000
#define K3_SEC_CIU_SIZE			0x1000
#define K3_SEC_CIU_MAS_SEC_CTRL		0x0008
#define K3_SEC_CIU_NSAID_CTRL0		0x0010
#define K3_SEC_CIU_NSAID_CTRL1		0x0014
#define K3_SEC_CIU_SID_CTRL		0x0074
#define K3_SEC_CIU_DDRPORT_USER_CTRL	0x007c

/* DCIU DMA system clock and reset controls. */
#define K3_DCIU_BASE			0xd8440000
#define K3_DCIU_MAP_SIZE		0x1000
#define K3_DCIU_DMASYS_S0_RSTN		(K3_DCIU_BASE + 0x204)
#define K3_DCIU_DMASYS_S1_RSTN		(K3_DCIU_BASE + 0x208)
#define K3_DCIU_DMASYS_A0_RSTN		(K3_DCIU_BASE + 0x20c)
#define K3_DCIU_DMASYS_A1_RSTN		(K3_DCIU_BASE + 0x210)
#define K3_DCIU_DMASYS_A2_RSTN		(K3_DCIU_BASE + 0x214)
#define K3_DCIU_DMASYS_A3_RSTN		(K3_DCIU_BASE + 0x218)
#define K3_DCIU_DMASYS_A4_RSTN		(K3_DCIU_BASE + 0x21c)
#define K3_DCIU_DMASYS_A5_RSTN		(K3_DCIU_BASE + 0x220)
#define K3_DCIU_DMASYS_A6_RSTN		(K3_DCIU_BASE + 0x224)
#define K3_DCIU_DMASYS_A7_RSTN		(K3_DCIU_BASE + 0x228)
#define K3_DCIU_DMASYS_RSTN		(K3_DCIU_BASE + 0x22c)
#define K3_DCIU_DMASYS_SDMA_RSTN	(K3_DCIU_BASE + 0x230)
#define K3_DCIU_DMASYS_CLK_EN		(K3_DCIU_BASE + 0x234)
#define K3_DCIU_DMASYS_SDMA_CLK_EN	(K3_DCIU_BASE + 0x238)

/* PINCTRL */
#define MFPR_BASE	0xd401e000
#define MFPR_SIZE	0x1000

#define IOPWRDOM_BASE			0xD401E800
#define IOPWRDOM_SIZE			0x1000
#define IOPRWDOM_AIB_GPIO5_IO_REG_K3	0x10

#define SEC_UART1_BAUDARATE		115200
#define SEC_UART1_FREQUENCY		14745600

#define PLAT_THREAD_EXCP_FOREIGN_INTR	\
	(CSR_XIE_EIE | CSR_XIE_TIE | CSR_XIE_SIE)
#define PLAT_THREAD_EXCP_NATIVE_INTR	(0)

#endif /*PLATFORM_CONFIG_H*/
