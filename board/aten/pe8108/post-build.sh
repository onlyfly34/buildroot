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
# On the 6.18 kernel the dsPIC33 meter MCU cannot be reflashed over ttyS7 (RX stops once the
# MCU resets into its bootloader, leaving it stuck there). files/pe-dspic-defer keeps the
# vendor ade_init on its "read version" path; see that script. Set PE8108_DSPIC_DEFER=0 (or
# drop this block) once the kernel UART is fixed.
RCS=$TARGET/etc/init.d/rcS
if [ "${PE8108_DSPIC_DEFER:-1}" = 1 ]; then
	install -D -m 0755 "$BOARD/files/pe-dspic-defer" "$TARGET/sbin/pe-dspic-defer"
	if ! grep -q 'pe-dspic-defer' "$RCS"; then
		sed -i -e 's#^init_task$#/sbin/pe-dspic-defer pre\n&\n/sbin/pe-dspic-defer post#' "$RCS"
		[ "$(grep -c -e '^/sbin/pe-dspic-defer pre$' -e '^/sbin/pe-dspic-defer post$' "$RCS")" = 2 ] ||
			{ echo "rcS: 'init_task' anchor not found for pe-dspic-defer" >&2; exit 1; }
	fi
	echo ">>> pe8108 post-build: dsPIC33 reflash deferral installed (PE8108_DSPIC_DEFER=1)"
else
	rm -f "$TARGET/sbin/pe-dspic-defer"
	sed -i -e '/^\/sbin\/pe-dspic-defer /d' "$RCS"
fi
