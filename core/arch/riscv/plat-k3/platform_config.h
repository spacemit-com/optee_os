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
#define UART0_BASE		0xD4017000
#define CONSOLE_UART_BASE UART0_BASE
#define UART0_IRQ		138

#define PLAT_THREAD_EXCP_FOREIGN_INTR	\
	(CSR_XIE_EIE | CSR_XIE_TIE | CSR_XIE_SIE)
#define PLAT_THREAD_EXCP_NATIVE_INTR	(0)

#endif /*PLATFORM_CONFIG_H*/
