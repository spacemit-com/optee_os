global-incdirs-y += .
srcs-y += main.c
srcs-y += k3_regmap.c
srcs-y += k3_ccu.c
srcs-y += k3_sec_eng.c
srcs-$(CFG_K3_PRNG) += k3_prng.c
srcs-$(CFG_TE200_CRYPTO_DRIVER) += k3_te200.c
srcs-$(CFG_16550_UART) += k3_pinctrl.c
# No fuse-bank HUK source here: subkeys come from the TE200 key ladder
# (CFG_TE200_HUK_DERIVE), so k3_huk.c and k3_huk_verify.c are retired.
srcs-$(CFG_K3_EFUSE) += k3_efuse.c
srcs-$(CFG_K3_EFUSE) += k3_lcs.c
srcs-$(CFG_K3_IOPMP) += k3_iopmp.c
srcs-$(CFG_K3_IOPMP) += k3_iopmp_policy.c
