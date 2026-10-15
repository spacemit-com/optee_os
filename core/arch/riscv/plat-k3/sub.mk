# Both the platform files here and the driver sources in drivers/ include the
# k3_*.h headers by bare name, so both directories are on the core include
# path.
global-incdirs-y += .
global-incdirs-y += drivers

srcs-y += main.c

subdirs-y += drivers
