#!/bin/bash
# PE8108 hybrid rootfs post-build.
#
# The PE8108 vendor firmware (PE8208_NUC977 1.0.097, one image for the PE8108/PE8208/PE6x08/
# PE5x08 family) has the same uClibc ABI, open-source versions, init and web anchors as the
# PE4102G 1.0.069 the PE4102AJ layers were written against. So the PE4102AJ post-build
# (vendor overlay, compat links, rcS hardening, wdt-guard, config-id fix, CORS, A7 gate)
# runs unchanged, only fed the PE8108 firmware. The shared parts move to board/aten/common
# later; board/aten/pe4102aj stays untouched until then.
set -euo pipefail
BOARD=$(cd "$(dirname "$0")" && pwd)
TARGET=$1

VENDOR_FW=${PE8108_VENDOR_FW:-$HOME/pe8108/vendor-fw/PE8208_NUC977_1.0.097.bin}
[ -f "$VENDOR_FW" ] || { echo "vendor firmware not found: $VENDOR_FW (set PE8108_VENDOR_FW)" >&2; exit 1; }

echo ">>> pe8108 post-build: vendor firmware $(basename "$VENDOR_FW")"
PE4102_VENDOR_FW=$VENDOR_FW "$BOARD/../pe4102aj/post-build.sh" "$@"

# ---------------------------------------------------------------- dsPIC33 reflash deferral
# Off by default: the image ships the vendor ade_init, which reflashes the dsPIC33 meter MCU on
# the first boot after an upgrade. That needs a kernel whose nuc970 serial driver hands the
# vendor libuart_module complete replies, as the 3.10 BSP does: it pushes RX data on the RX
# timeout, not on every FIFO-threshold interrupt (6.18-for-Nuvoton 6af6338). With an older
# 6.18 the reflash fails and leaves the MCU stuck in its bootloader.
# PE8108_DSPIC_DEFER=1 builds the workaround instead: /sbin/ade_init becomes a wrapper
# (files/ade_init) around /sbin/ade_init.vendor that runs files/pe-dspic-defer, so the
# vendor ade_init stays on its "read version" path, plus the test-only trace and
# reflash-once switches. It runs from the wrapper because init_task mounts /nv/* itself.
SB=$TARGET/sbin
# Take the vendor binary from the pristine extracted vendor tree: in an incremental build,
# target/ copies were stripped by target-finalize on the previous make.
VADE=${BUILD_DIR:-$TARGET/../build}/pe4102-vendor/rootfs/sbin/ade_init
[ -f "$VADE" ] || { echo "pe8108: vendor ade_init not found at $VADE" >&2; exit 1; }
if [ "${PE8108_DSPIC_DEFER:-0}" = 1 ]; then
	install -m 0755 "$VADE" "$SB/ade_init.vendor"
	install -m 0755 "$BOARD/files/ade_init" "$SB/ade_init"
	install -m 0755 "$BOARD/files/pe-dspic-defer" "$SB/pe-dspic-defer"
	echo ">>> pe8108 post-build: dsPIC33 reflash deferral installed (PE8108_DSPIC_DEFER=1)"
else
	# vendor behaviour; also undoes a PE8108_DSPIC_DEFER=1 build in an incremental target/
	install -m 0755 "$VADE" "$SB/ade_init"
	rm -f "$SB/ade_init.vendor" "$SB/pe-dspic-defer"
fi
