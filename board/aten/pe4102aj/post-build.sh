#!/bin/bash
# PE4102AJ hybrid rootfs post-build: board/aten/common/post-build.sh fed the PE4102G firmware.
set -euo pipefail
BOARD=$(cd "$(dirname "$0")" && pwd)
export ATEN_BOARD=pe4102aj
export ATEN_VENDOR_FW=${PE4102_VENDOR_FW:-$HOME/pe4102/vendor-fw/PE4102G_1.0.069.bin}
exec "$BOARD/../common/post-build.sh" "$@"
