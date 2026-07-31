// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026, SpacemiT
 *
 * Generic driver for the MMP/PXA RTC block.
 */

#include <drivers/mmp_rtc.h>
#include <drivers/rtc.h>
#include <io.h>
#include <mm/core_memprot.h>
#include <trace.h>
#include <util.h>

#define MMP_RTC_RCNR			0x00
#define MMP_RTC_RTAR			0x04
#define MMP_RTC_RTSR			0x08
#define MMP_RTC_RTTR			0x0c
#define MMP_RTC_REG_SIZE		0x1000

#define MMP_RTC_RTSR_AL			BIT(0)
#define MMP_RTC_RTSR_HZ			BIT(1)

#define MMP_RTC_DEFAULT_RTTR		0x7fff
#define MMP_RTC_RTTR_C_MASK		GENMASK_32(15, 0)
#define MMP_RTC_RTTR_D_SHIFT		16
#define MMP_RTC_RTTR_D_MASK		GENMASK_32(25, 16)
#define MMP_RTC_RTTR_D_MAX		1023

#define MMP_RTC_NOMINAL_HZ		32768
#define MMP_RTC_PPB			1000000000LL

#define SECS_PER_MIN			60
#define SECS_PER_HOUR			(60 * SECS_PER_MIN)
#define SECS_PER_DAY			(24 * SECS_PER_HOUR)

struct mmp_rtc_data {
	struct rtc rtc;
	struct io_pa_va base;
};

static struct mmp_rtc_data mmp_rtc_data;

static bool is_leap_year(unsigned int year)
{
	return !(year % 4) && (!!(year % 100) || !(year % 400));
}

static unsigned int days_in_year(unsigned int year)
{
	return is_leap_year(year) ? 366 : 365;
}

static unsigned int days_in_month(unsigned int year, unsigned int month)
{
	static const uint8_t month_days[] = {
		31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31,
	};

	if (month == 1 && is_leap_year(year))
		return 29;

	return month_days[month];
}

static void mmp_rtc_seconds_to_tm(uint32_t seconds, struct optee_rtc_time *tm)
{
	uint32_t rem = seconds % SECS_PER_DAY;
	uint32_t days = seconds / SECS_PER_DAY;
	unsigned int year = 1970;
	unsigned int month = 0;

	tm->tm_hour = rem / SECS_PER_HOUR;
	rem %= SECS_PER_HOUR;
	tm->tm_min = rem / SECS_PER_MIN;
	tm->tm_sec = rem % SECS_PER_MIN;

	tm->tm_wday = (days + 4) % 7;

	while (days >= days_in_year(year))
		days -= days_in_year(year++);

	while (days >= days_in_month(year, month))
		days -= days_in_month(year, month++);

	tm->tm_year = year;
	tm->tm_mon = month;
	tm->tm_mday = days + 1;
}

static TEE_Result mmp_rtc_tm_to_seconds(const struct optee_rtc_time *tm,
					uint32_t *seconds)
{
	uint64_t days = 0;
	uint64_t secs = 0;
	unsigned int year = 0;
	unsigned int month = 0;

	if (tm->tm_year < 1970 || tm->tm_year > 2106 || tm->tm_mon > 11 ||
	    tm->tm_mday < 1 || tm->tm_hour > 23 || tm->tm_min > 59 ||
	    tm->tm_sec > 59)
		return TEE_ERROR_BAD_PARAMETERS;

	if (tm->tm_mday > days_in_month(tm->tm_year, tm->tm_mon))
		return TEE_ERROR_BAD_PARAMETERS;

	for (year = 1970; year < tm->tm_year; year++)
		days += days_in_year(year);

	for (month = 0; month < tm->tm_mon; month++)
		days += days_in_month(tm->tm_year, month);

	days += tm->tm_mday - 1;

	secs = days * SECS_PER_DAY;
	secs += tm->tm_hour * SECS_PER_HOUR;
	secs += tm->tm_min * SECS_PER_MIN;
	secs += tm->tm_sec;

	if (secs > UINT32_MAX)
		return TEE_ERROR_BAD_PARAMETERS;

	*seconds = secs;

	return TEE_SUCCESS;
}

static vaddr_t mmp_rtc_base(void)
{
	return io_pa_or_va_secure(&mmp_rtc_data.base, MMP_RTC_REG_SIZE);
}

static uint32_t mmp_rtc_read(unsigned int offset)
{
	return io_read32(mmp_rtc_base() + offset);
}

static void mmp_rtc_write(unsigned int offset, uint32_t value)
{
	io_write32(mmp_rtc_base() + offset, value);
}

static int64_t mmp_rtc_div_round_closest(int64_t dividend, int64_t divisor)
{
	if (dividend < 0)
		return -((-dividend + divisor / 2) / divisor);

	return (dividend + divisor / 2) / divisor;
}

static TEE_Result mmp_rtc_get_offset(struct rtc *rtc __unused, long *offset)
{
	uint32_t rttr = mmp_rtc_read(MMP_RTC_RTTR);
	uint32_t c = rttr & MMP_RTC_RTTR_C_MASK;
	uint32_t d = (rttr & MMP_RTC_RTTR_D_MASK) >> MMP_RTC_RTTR_D_SHIFT;
	int64_t ticks = ((int64_t)c + 1) * MMP_RTC_RTTR_D_MAX + d;
	int64_t nominal = (int64_t)MMP_RTC_NOMINAL_HZ * MMP_RTC_RTTR_D_MAX;

	*offset = mmp_rtc_div_round_closest((ticks - nominal) * MMP_RTC_PPB,
					    nominal);

	return TEE_SUCCESS;
}

static TEE_Result mmp_rtc_set_offset(struct rtc *rtc __unused, long offset)
{
	int64_t ppb_adjusted = MMP_RTC_PPB + offset;
	int64_t numerator = 0;
	uint32_t c = 0;
	uint32_t d = 0;
	uint32_t freq = 0;
	uint32_t rem = 0;

	if (ppb_adjusted <= 0)
		return TEE_ERROR_BAD_PARAMETERS;

	/*
	 * freq is limited to UINT16_MAX + 1 below, which bounds ppb_adjusted
	 * to (UINT16_MAX + 1) * PPB / NOMINAL_HZ. Reject anything above that
	 * before the multiply so NOMINAL_HZ * ppb_adjusted cannot overflow
	 * int64_t.
	 */
	if (ppb_adjusted >
	    (MMP_RTC_PPB * (int64_t)(UINT16_MAX + 1)) / MMP_RTC_NOMINAL_HZ)
		return TEE_ERROR_BAD_PARAMETERS;

	numerator = MMP_RTC_NOMINAL_HZ * ppb_adjusted;
	freq = numerator / MMP_RTC_PPB;
	rem = numerator % MMP_RTC_PPB;

	if (!freq || freq > UINT16_MAX + 1)
		return TEE_ERROR_BAD_PARAMETERS;

	c = freq - 1;
	d = UDIV_ROUND_NEAREST((uint64_t)rem * MMP_RTC_RTTR_D_MAX,
			       MMP_RTC_PPB);

	mmp_rtc_write(MMP_RTC_RTTR, (d << MMP_RTC_RTTR_D_SHIFT) | c);

	return TEE_SUCCESS;
}

static TEE_Result mmp_rtc_get_time(struct rtc *rtc __unused,
				   struct optee_rtc_time *tm)
{
	mmp_rtc_seconds_to_tm(mmp_rtc_read(MMP_RTC_RCNR), tm);

	return TEE_SUCCESS;
}

static TEE_Result mmp_rtc_set_time(struct rtc *rtc __unused,
				   struct optee_rtc_time *tm)
{
	uint32_t seconds = 0;
	TEE_Result res = TEE_SUCCESS;

	res = mmp_rtc_tm_to_seconds(tm, &seconds);
	if (res)
		return res;

	mmp_rtc_write(MMP_RTC_RCNR, seconds);

	return TEE_SUCCESS;
}

static const struct rtc_ops mmp_rtc_ops = {
	.get_time = mmp_rtc_get_time,
	.set_time = mmp_rtc_set_time,
	.get_offset = mmp_rtc_get_offset,
	.set_offset = mmp_rtc_set_offset,
};

void mmp_rtc_init(paddr_t base)
{
	if (mmp_rtc_data.base.pa)
		return;

	mmp_rtc_data.base.pa = base;
	mmp_rtc_data.rtc.ops = &mmp_rtc_ops;
	mmp_rtc_data.rtc.range_min = (struct optee_rtc_time) {
		.tm_year = 1970,
		.tm_mon = 0,
		.tm_mday = 1,
		.tm_wday = 4,
	};
	mmp_rtc_data.rtc.range_max = (struct optee_rtc_time) {
		.tm_year = 2106,
		.tm_mon = 1,
		.tm_mday = 7,
		.tm_hour = 6,
		.tm_min = 28,
		.tm_sec = 15,
	};

	if (!mmp_rtc_read(MMP_RTC_RTTR)) {
		/*
		 * RTTR == 0 means the trim register was never programmed.
		 * Set the default trim only; do NOT reset RCNR, because the
		 * firmware may have preloaded a valid time and clearing it
		 * would silently jump back to 1970.
		 */
		mmp_rtc_write(MMP_RTC_RTTR, MMP_RTC_DEFAULT_RTTR);
	}

	/* Preserve unrelated RTSR bits: only arm the AL/HZ interrupt sources. */
	mmp_rtc_write(MMP_RTC_RTSR, mmp_rtc_read(MMP_RTC_RTSR) |
		      MMP_RTC_RTSR_AL | MMP_RTC_RTSR_HZ);
	rtc_register(&mmp_rtc_data.rtc);

	IMSG("MMP RTC registered");
}
