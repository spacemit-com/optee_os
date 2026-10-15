/* SPDX-License-Identifier: BSD-2-Clause */
/*
 *  Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Spacemit K3 platform configuration.
 */

#ifndef K3_PLAT_PINCTRL_H
#define K3_PLAT_PINCTRL_H

/*
 * For K3:
 * +---------+----------+-----------+--------+--------+----------+--------+
 * |   pull  |   drive  | schmitter |  slew  |  edge  |  strong  |   mux  |
 * | up/down | strength |  trigger  |  rate  | detect |   pull   |  mode  |
 * +---------+----------+-----------+--------+--------+----------+--------+
 *   3 bits     4 bits     1 bits     1 bit    3 bits     1 bit    3 bits
 */

enum k3_gpio_pin {
	GPIO_118 = 118,
	GPIO_119 = 119,
	GPIO_120 = 120,
	GPIO_121 = 121,
};

/* edge detect */
#define EDGE_NONE		(1 << 6)
#define EDGE_RISE		(1 << 4)
#define EDGE_FALL		(1 << 5)
#define EDGE_BOTH		(3 << 4)

/* pull up/down */
#define PULL_DIS		(0 << 13)
#define PULL_UP			(6 << 13)
#define PULL_DOWN		(5 << 13)

/* drive strength */
#define PAD_DS0			(0 << 9)
#define PAD_DS1			(1 << 9)
#define PAD_DS2			(2 << 9)
#define PAD_DS3			(3 << 9)
#define PAD_DS4			(4 << 9)
#define PAD_DS5			(5 << 9)
#define PAD_DS6			(6 << 9)
#define PAD_DS7			(7 << 9)
#define PAD_DS8			(8 << 9)
#define PAD_DS9			(9 << 9)
#define PAD_DS10		(10 << 9)
#define PAD_DS11		(11 << 9)
#define PAD_DS12		(12 << 9)
#define PAD_DS13		(13 << 9)
#define PAD_DS14		(14 << 9)
#define PAD_DS15		(15 << 9)

/* pin mux */
#define MUX_MODE0		0
#define MUX_MODE1		1
#define MUX_MODE2		2
#define MUX_MODE3		3
#define MUX_MODE4		4
#define MUX_MODE5		5
#define MUX_MODE6		6
#define MUX_MODE7		7

#define K3_PADCONF(_edge, _pull, _strength, _mux)		((_edge) | (_pull) | (_strength) | (_mux))

#define K3_PINCTRL_MASK		0xFFFF

#endif /* K3_PLAT_PINCTRL_H */
