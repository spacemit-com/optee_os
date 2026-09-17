# FIT packaging for the platform, mirroring opensbi's rule
#   $(platform_build_itb_dir)/%.itb: $(platform_src_its_dir)/%.its
# where the ITS basename picks the output name: optee.its -> optee.itb,
# optee_sign.its -> optee_sign.itb.
#
# Which one is built follows opensbi's switch style: its
# CONFIG_FIT_SIGNATURE + -k <platform key dir> is ours as KEY_DIR on the
# command line,
#
#   make KEY_DIR=/path/to/keys
#
# The key directory is deliberately not a CFG_ option: passing it per
# invocation keeps key material out of the configuration (and out of the
# tree). Without KEY_DIR the platform packs nothing here - the SDK still
# builds output/sec/optee.itb from optee.its itself.
#
# ITB_OUT_DIR optionally drops the packed FIT into a consumer's output tree
# as optee.itb. The name is left to the caller because optee_os cannot derive
# it: the secure firmware set sits at a different offset in each consumer
#   BSP SDK  : make KEY_DIR=... ITB_OUT_DIR=${HBIRD_OUT_DIR}/sec
#   buildroot: OPTEE_OS_MAKE_OPTS += ITB_OUT_DIR=$(BINARIES_DIR)/sec
# (buildroot also builds out of a copy under output/<chip>/build/optee-os-*).
include core/arch/riscv/kernel/link.mk

ifneq ($(KEY_DIR),)
optee-its := $(platform-dir)/optee_sign.its
optee-itb := $(link-out-dir)/$(basename $(notdir $(optee-its))).itb
all: $(optee-itb)
cleanfiles += $(optee-itb)

$(optee-itb): $(link-out-dir)/tee.bin $(optee-its) scripts/sign_tee_bin.py
	@$(cmd-echo-silent) '  SIGN    $@'
	$(q)$(PYTHON3) scripts/sign_tee_bin.py --tee-bin $< --its $(optee-its) \
		--key-dir $(KEY_DIR) --out $@

ifneq ($(ITB_OUT_DIR),)
all: install-itb
.PHONY: install-itb
install-itb: $(optee-itb)
	@$(cmd-echo-silent) '  COPY    $(ITB_OUT_DIR)/optee.itb'
	$(q)mkdir -p $(ITB_OUT_DIR)
	$(q)cp -f $(optee-itb) $(ITB_OUT_DIR)/optee.itb
endif
endif
