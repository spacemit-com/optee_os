incdirs-y += .
incdirs-y += ce_lite/inc
incdirs-y += ce_lite/src

srcs-y += te200.c
srcs-y += te200_pal.c
srcs-y += ce_lite/src/ce_common.c
srcs-y += ce_lite/src/ce_config.c

srcs-$(CFG_TE200_HASH_DRV) += te200_hash.c
srcs-$(CFG_TE200_HASH_DRV) += ce_lite/src/ce_hash.c

srcs-$(CFG_TE200_CIPHER_DRV) += te200_cipher.c
srcs-$(CFG_TE200_CIPHER_DRV) += ce_lite/src/ce_cipher.c

srcs-$(CFG_TE200_ACA_DRV) += te200_aca.c
srcs-$(CFG_TE200_ACA_DRV) += ce_lite/src/ce_aca.c
srcs-$(CFG_TE200_ACA_DRV) += ce_lite/src/ce_aca_bn.c

srcs-$(CFG_TE200_ACA_RSA) += te200_rsa.c
srcs-$(CFG_TE200_ACA_RSA) += ce_lite/src/ce_aca_rsa.c

srcs-$(CFG_TE200_ACA_ECDSA) += ce_lite/src/ce_aca_ecdsa.c
srcs-$(CFG_TE200_ACA_ECDSA) += te200_ecc.c

# ECP is shared by ECDSA and SM2-DSA; compile it once when either is enabled.
ifeq ($(call cfg-one-enabled,CFG_TE200_ACA_ECDSA CFG_TE200_ACA_SM2DSA),y)
srcs-y += ce_lite/src/ce_aca_ecp.c
endif
