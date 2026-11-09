#!/bin/bash
# R2/R3 libc ABI gate (rootfs-validation-checklist.md §R), CI-runnable without a board.
# Runs every closed vendor executable under qemu-arm twice, vendor side vs new side, and
# compares exit code + normalised output.
#
# usage: r2-libc-sweep.sh <vendor-rootfs-dir> <buildroot-target-dir> <closed-blobs.txt> [qemu-arm-static]
#   MODE=libc  (default) new side = vendor rootfs with only the uClibc family swapped for the
#                        Buildroot uClibc-ng                               -> R2/R3 libc gate
#   MODE=image           new side = the complete hybrid image, so blobs also resolve OpenSSL 3
#                        through the 1.1 shims, libxml2.so.16, the new libcurl, ...
#   BIND_NOW=1           LD_BIND_NOW=1 on both sides: every PLT slot is bound at load time, so a
#                        missing function fails even on code paths that never run
# Each run is chroot'ed into its root inside an unprivileged user+mount+net namespace (fresh
# tmpfs /tmp, host /dev and /proc bind-mounted), so the vendor's absolute symlinks
# (/lib/libcgic.so -> /web/cgi/libcgic.so, /etc/passwd -> /tmp/etc/passwd) resolve as on the
# device. qemu-arm's -L prefix mode cannot do that: it would make ~40 CGIs fail to load on both
# sides and compare as "SAME". The qemu binary must be static.
# bin/mtp_tool is only ever run without arguments (prints usage); never pass it gen/enc.
# exit 0 = PASS (no crash or loader error that only happens on the new side), 1 = FAIL.
set -u
V=$(realpath "$1"); T=$(realpath "$2"); LIST=$3; Q=$(realpath "${4:-$(command -v qemu-arm-static)}")
OUT=${OUT:-$PWD/r2-out}; rm -rf "$OUT"; mkdir -p "$OUT"
MODE=${MODE:-libc}
BINDENV=""; [ "${BIND_NOW:-0}" = 1 ] && BINDENV="LD_BIND_NOW=1"

unshare -rmn sh -c 'true' 2>/dev/null || { echo "need unprivileged user namespaces (unshare -rmn)" >&2; exit 2; }

VR=$OUT/vendor-root; NR=$OUT/new-root
cp -a "$V/." "$VR/"
if [ "$MODE" = image ]; then
	cp -a "$T/." "$NR/"
else
	# vendor rootfs with the uClibc-0.9.33.2 family swapped for the Buildroot libc
	cp -a "$V/." "$NR/"
	rm -f "$NR"/lib/ld-uClibc* "$NR"/lib/libuClibc-* "$NR"/lib/lib{c,crypt,dl,m,nsl,pthread,rt,util}.so.0 \
	      "$NR"/lib/lib{crypt,dl,m,nsl,pthread,rt,util}-0.9.33.2.so "$NR"/lib/libgcc_s.so.1
	cp -a "$T"/lib/ld-uClibc* "$T"/lib/libuClibc-* "$T"/lib/libc.so.* "$NR/lib/"
	[ -e "$T/lib/libgcc_s.so.1" ] && cp -a "$T/lib/libgcc_s.so.1" "$NR/lib/"
	NGSO=; for f in "$NR"/lib/libuClibc-*.so; do [ -e "$f" ] && NGSO=${f##*/}; done
	for l in c crypt dl m nsl pthread rt util; do ln -sf "$NGSO" "$NR/lib/lib$l.so.0"; done
	if [ ! -e "$NR/lib/ld-uClibc.so.0" ]; then
		for f in "$NR"/lib/ld-uClibc-*.so; do [ -e "$f" ] && ln -sf "${f##*/}" "$NR/lib/ld-uClibc.so.0"; done
	fi
fi
for r in "$VR" "$NR"; do
	cp "$Q" "$r/.qemu-arm"
	mkdir -p "$r/dev" "$r/proc" "$r/tmp" "$r/var" "$r/sys"
done

run1() { # root bin -> "rc<TAB>normalised-output-hash<TAB>first-line"
	local root=$1 bin=$2 o rc
	# shellcheck disable=SC2016  # the inner script is expanded by the sandboxed sh
	o=$(env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin R="$root" B="/$bin" E="$BINDENV" \
	    timeout -k 2 8 unshare -rmn sh -c '
		mount --rbind /dev "$R/dev" && mount --rbind /proc "$R/proc" &&
		mount -t tmpfs none "$R/tmp" && mount -t tmpfs none "$R/var" &&
		exec env -i PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/ $E chroot "$R" /.qemu-arm "$B"' \
	    </dev/null 2>&1); rc=$?
	o=$(printf '%s' "$o" | sed -e 's/[0-9]\{4,\}/N/g')   # pids / timestamps
	printf '%s\t%s\t%s\n' "$rc" "$(printf '%s' "$o" | md5sum | cut -c1-8)" "$(printf '%s' "$o" | tr '\n' '|' | cut -c1-110)"
}

pass=0 diff=0 fail=0 n=0
: > "$OUT/r2-report.txt"
while read -r rel; do
	case "$rel" in *.so|*.so.*|"") continue;; esac
	[ -x "$V/$rel" ] || continue
	n=$((n+1))
	a=$(run1 "$VR" "$rel"); b=$(run1 "$NR" "$rel")
	ra=${a%%$'\t'*}; rb=${b%%$'\t'*}
	ha=$(cut -f2 <<<"$a"); hb=$(cut -f2 <<<"$b")
	la=$(cut -f3 <<<"$a"); lb=$(cut -f3 <<<"$b")
	loaderr="can't resolve symbol|undefined symbol|can't load library|cannot load|not found.*\\.so|No such file or directory.*ld-uClibc"
	if grep -aqiE "$loaderr" <<<"$la"; then st=VEND-LOADER   # harness problem: vendor side must load
	elif [ "$ra" = "$rb" ] && [ "$ha" = "$hb" ]; then st=SAME; pass=$((pass+1))
	elif grep -aqiE "$loaderr" <<<"$lb"; then st=NG-LOADER; fail=$((fail+1))
	elif [[ "$rb" =~ ^(132|133|134|135|136|139)$ ]] && ! [[ "$ra" =~ ^(132|133|134|135|136|139)$ ]]; then st=NG-CRASH; fail=$((fail+1))
	else st=DIFF; diff=$((diff+1)); fi
	printf '%-11s %-38s VEND[%s %s] NG[%s %s]\n' "$st" "$rel" "$ra" "$la" "$rb" "$lb" >> "$OUT/r2-report.txt"
done < "$LIST"
vl=$(grep -ac '^VEND-LOADER' "$OUT/r2-report.txt")
{ echo; echo "mode=$MODE bind_now=${BIND_NOW:-0} executables=$n SAME=$pass DIFF=$diff FAIL=$fail VEND-LOADER=$vl"; } >> "$OUT/r2-report.txt"
grep -avE '^SAME' "$OUT/r2-report.txt"
[ "$fail" -eq 0 ] && [ "$vl" -eq 0 ]
