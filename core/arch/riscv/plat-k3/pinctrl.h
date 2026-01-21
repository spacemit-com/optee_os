/* SPDX-License-Identifier: BSD-2-Clause */
/*
 *  Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Spacemit K3 platform configuration.
 */

/*
 * For K3:
 * +---------+----------+-----------+--------+--------+----------+--------+
 * |   pull  |   drive  | schmitter |  slew  |  edge  |  strong  |   mux  |
 * | up/down | strength |  trigger  |  rate  | detect |   pull   |  mode  |
 * +---------+----------+-----------+--------+--------+----------+--------+
 *   3 bits     4 bits     1 bits     1 bit    3 bits     1 bit    3 bits
 */

#ifndef K3_PINCTRL_H
#define K3_PINCTRL_H

/* pin offset */
#define GPIO_118		0xd401e1d8
#define GPIO_119		0xd401e1dc
#define GPIO_120		0xd401e1e0
#define GPIO_121		0xd401e1e4

/* edge detect */
#define EDGE_NONE		(1 << 6)
#define EDGE_RISE		(1 << 4)
#define EDGE_FALL		(1 << 5)
#define EDGE_BOTH		(3 << 4)

/* pull up/down */
#define PULL_DIS		(0 << 13)		/* bit[15:13] 000 */
#define PULL_UP			(6 << 13)		/* bit[15:13] 110 */
#define PULL_DOWN		(5 << 13)		/* bit[15:13] 101 */

/*
 * drive strength
 * DRIVE[3:0] -> bits[12:9]
*/
#define PAD_DS0			(0 << 9)		/* bit[12:9] 0000 */
#define PAD_DS1			(1 << 9)		/* bit[12:9] 0001 */
#define PAD_DS2			(2 << 9)		/* bit[12:9] 0010 */
#define PAD_DS3			(3 << 9)		/* bit[12:9] 0011 */
#define PAD_DS4			(4 << 9)		/* bit[12:9] 0100 */
#define PAD_DS5			(5 << 9)		/* bit[12:9] 0101 */
#define PAD_DS6			(6 << 9)		/* bit[12:9] 0110 */
#define PAD_DS7			(7 << 9)		/* bit[12:9] 0111 */
#define PAD_DS8			(8 << 9)		/* bit[12:9] 1000 */
#define PAD_DS9			(9 << 9)		/* bit[12:9] 1001 */
#define PAD_DS10		(10 << 9)		/* bit[12:9] 1010 */
#define PAD_DS11		(11 << 9)		/* bit[12:9] 1011 */
#define PAD_DS12		(12 << 9)		/* bit[12:9] 1100 */
#define PAD_DS13		(13 << 9)		/* bit[12:9] 1101 */
#define PAD_DS14		(14 << 9)		/* bit[12:9] 1110 */
#define PAD_DS15		(15 << 9)		/* bit[12:9] 1111 */

/* pin mux */
#define MUX_MODE0		0
#define MUX_MODE1		1
#define MUX_MODE2		2
#define MUX_MODE3		3
#define MUX_MODE4		4
#define MUX_MODE5		5
#define MUX_MODE6		6
#define MUX_MODE7		7

#define K3_PADCONF(_edge, _pull, _strength, _mux)	\
                        ((_edge) | (_pull) | (_strength) | _mux)

#define PINCTRL_UART1_1_UART1_TXD_REG		GPIO_121
#define PINCTRL_UART1_1_UART1_RXD_REG		GPIO_120
#define PINCTRL_UART1_1_UART1_CTSN_REG		GPIO_119
#define PINCTRL_UART1_1_UART1_RTSN_REG		GPIO_118

#define PINCTRL_UART1_1_UART1_TXD_VAL	\
        K3_PADCONF(EDGE_NONE, PULL_UP, PAD_DS8, MUX_MODE1)
#define PINCTRL_UART1_1_UART1_RXD_VAL	\
        K3_PADCONF(EDGE_NONE, PULL_UP, PAD_DS8, MUX_MODE1)
#define PINCTRL_UART1_1_UART1_CTSN_VAL	\
        K3_PADCONF(EDGE_NONE, PULL_UP, PAD_DS8, MUX_MODE1)
#define PINCTRL_UART1_1_UART1_RTSN_VAL	\
        K3_PADCONF(EDGE_NONE, PULL_UP, PAD_DS8, MUX_MODE1)

#define K3_PINCTRL_MASK         0xFFFF
#endif