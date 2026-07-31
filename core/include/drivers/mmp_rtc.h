/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026, SpacemiT
 */

#ifndef __DRIVERS_MMP_RTC_H
#define __DRIVERS_MMP_RTC_H

#include <compiler.h>
#include <types_ext.h>

#ifdef CFG_MMP_RTC
void mmp_rtc_init(paddr_t base);
#else
static inline void mmp_rtc_init(paddr_t base __unused) {}
#endif

#endif /* __DRIVERS_MMP_RTC_H */
