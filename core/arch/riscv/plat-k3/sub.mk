global-incdirs-y += .
srcs-y += main.c
srcs-y += k3_regmap.c
srcs-y += k3_ccu.c
srcs-$(CFG_TE200_CRYPTO_DRIVER) += k3_te200.c
srcs-$(CFG_16550_UART) += k3_pinctrl.c
