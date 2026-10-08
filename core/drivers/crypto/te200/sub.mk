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

# ce_cipher.c carries the SCA queue primitives both consumers need, so it is
# linked once when either of them is enabled.
ifeq ($(call cfg-one-enabled,CFG_TE200_CIPHER_DRV CFG_TE200_HUK_DERIVE),y)
srcs-y += ce_lite/src/ce_cipher.c
endif

srcs-$(CFG_TE200_HUK_DERIVE) += te200_sca_root.c
srcs-$(CFG_TE200_HUK_DERIVE) += te200_huk.c

srcs-$(CFG_TE200_ACA_DRV) += te200_aca.c
srcs-$(CFG_TE200_ACA_DRV) += ce_lite/src/ce_aca.c
srcs-$(CFG_TE200_ACA_DRV) += ce_lite/src/ce_aca_bn.c

srcs-$(CFG_TE200_ACA_RSA) += te200_rsa.c
srcs-$(CFG_TE200_ACA_RSA) += ce_lite/src/ce_aca_rsa.c

srcs-$(CFG_TE200_ACA_ECDSA) += ce_lite/src/ce_aca_ecdsa.c
srcs-$(CFG_TE200_ACA_SM2DSA) += ce_lite/src/ce_aca_sm2dsa.c

# ECP and the ECC backend are shared by ECDSA and SM2-DSA; compile each once
# when either is enabled. te200_ecc.c registers the single drvcrypt ECC backend
# that dispatches both algorithms.
ifeq ($(call cfg-one-enabled,CFG_TE200_ACA_ECDSA CFG_TE200_ACA_SM2DSA),y)
srcs-y += ce_lite/src/ce_aca_ecp.c
srcs-y += te200_ecc.c
endif
