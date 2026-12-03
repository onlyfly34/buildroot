#!/bin/sh
# A3 gate: the cramfs must fit the rootfs partitions (mtd3 bank A / mtd5 bank B = 0x900000).
set -e
IMG=$BINARIES_DIR/rootfs.cramfs
MAX=9437184
[ -f "$IMG" ] || { echo "A3: $IMG not found" >&2; exit 1; }
SIZE=$(stat -c %s "$IMG")
if [ "$SIZE" -gt "$MAX" ]; then
	echo "A3 FAIL: rootfs.cramfs is $SIZE bytes, partition is $MAX (over by $((SIZE - MAX)))" >&2
	exit 1
fi
echo ">>> pe4102aj post-image: A3 PASS rootfs.cramfs $SIZE / $MAX bytes ($((MAX - SIZE)) free)"
