global-incdirs-y += .
srcs-y += main.c
srcs-y += k3_regmap.c
srcs-y += k3_ccu.c
srcs-$(CFG_16550_UART) += k3_pinctrl.c
