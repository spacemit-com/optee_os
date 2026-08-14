global-incdirs-y += src
global-incdirs-y += include

# Common IOPMP API and register operations.
srcs-y += src/libiopmp.c
srcs-y += src/iopmp_drv_common.c

cflags-y += -Wno-cast-align
cflags-y += -Wno-sign-compare
