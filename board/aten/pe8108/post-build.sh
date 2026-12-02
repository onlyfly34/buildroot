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

VENDOR_FW=${PE8108_VENDOR_FW:-$HOME/pe8108/vendor-fw/PE8208_NUC977_1.0.097.bin}
[ -f "$VENDOR_FW" ] || { echo "vendor firmware not found: $VENDOR_FW (set PE8108_VENDOR_FW)" >&2; exit 1; }

echo ">>> pe8108 post-build: vendor firmware $(basename "$VENDOR_FW")"
PE4102_VENDOR_FW=$VENDOR_FW "$BOARD/../pe4102aj/post-build.sh" "$@"
