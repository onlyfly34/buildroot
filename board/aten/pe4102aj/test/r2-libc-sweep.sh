#!/bin/bash
# R2/R3 libc ABI gate (rootfs-validation-checklist.md §R), CI-runnable without a board.
# Runs every closed vendor executable under qemu-arm twice — vendor uClibc-0.9.33.2 vs the
# Buildroot uClibc-ng — and compares exit code + output (path prefix normalised).
#
# usage: r2-libc-sweep.sh <vendor-rootfs-dir> <buildroot-target-dir> <closed-blobs.txt> [qemu-arm]
# exit 0 = R3 PASS (no NG-only crash), 1 = FAIL.  Report: $OUT/r2-report.txt
set -u
V=$(realpath "$1"); T=$(realpath "$2"); LIST=$3; Q=${4:-qemu-arm}
OUT=${OUT:-$PWD/r2-out}; rm -rf "$OUT"; mkdir -p "$OUT"
P=$OUT/ng-prefix

# NG prefix = vendor rootfs with the uClibc-0.9.33.2 family swapped for the Buildroot libc
cp -a "$V/." "$P/"
rm -f "$P"/lib/ld-uClibc* "$P"/lib/libuClibc-* "$P"/lib/lib{c,crypt,dl,m,nsl,pthread,rt,util}.so.0 \
      "$P"/lib/lib{crypt,dl,m,nsl,pthread,rt,util}-0.9.33.2.so "$P"/lib/libgcc_s.so.1
cp -a "$T"/lib/ld-uClibc* "$T"/lib/libuClibc-* "$T"/lib/libc.so.* "$P/lib/"
[ -e "$T/lib/libgcc_s.so.1" ] && cp -a "$T/lib/libgcc_s.so.1" "$P/lib/"
NGSO=; for f in "$P"/lib/libuClibc-*.so; do [ -e "$f" ] && NGSO=${f##*/}; done
for l in c crypt dl m nsl pthread rt util; do ln -sf "$NGSO" "$P/lib/lib$l.so.0"; done
if [ ! -e "$P/lib/ld-uClibc.so.0" ]; then
  for f in "$P"/lib/ld-uClibc-*.so; do [ -e "$f" ] && ln -sf "${f##*/}" "$P/lib/ld-uClibc.so.0"; done
fi

# sandbox: private net + mount namespace with a fresh tmpfs /tmp per run (blobs write
# /tmp/.boot_ready etc.; without this they pollute the host and the second run of the pair)
SB=""; unshare -rmn sh -c 'mount -t tmpfs none /tmp' 2>/dev/null && SB=1
WORK=$OUT/cwd; mkdir -p "$WORK"

run1() { # prefix bin -> "rc<TAB>normalised-output-hash<TAB>first-line"
  local pre=$1 bin=$2 o rc
  if [ -n "$SB" ]; then
    # shellcheck disable=SC2016  # the inner script is expanded by the sandboxed sh
    o=$(cd "$WORK" && env -i PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/ Q="$Q" PRE="$pre" BIN="$bin" \
        unshare -rmn sh -c 'mount -t tmpfs none /tmp && exec timeout -k 2 6 "$Q" -L "$PRE" "$PRE/$BIN"' </dev/null 2>&1); rc=$?
  else
    o=$(cd "$WORK" && env -i PATH=/bin:/sbin:/usr/bin:/usr/sbin HOME=/ timeout -k 2 6 "$Q" -L "$pre" "$pre/$bin" </dev/null 2>&1); rc=$?
  fi
  o=$(printf '%s' "$o" | sed -e "s#$pre##g" -e 's/[0-9]\{4,\}/N/g')   # drop prefix, pids/timestamps
  printf '%s\t%s\t%s\n' "$rc" "$(printf '%s' "$o" | md5sum | cut -c1-8)" "$(printf '%s' "$o" | tr '\n' '|' | cut -c1-110)"
}

pass=0 diff=0 fail=0 n=0
: > "$OUT/r2-report.txt"
while read -r rel; do
  case "$rel" in *.so|*.so.*|"") continue;; esac
  [ -x "$V/$rel" ] || continue
  n=$((n+1))
  a=$(run1 "$V" "$rel"); b=$(run1 "$P" "$rel")
  ra=${a%%$'\t'*}; rb=${b%%$'\t'*}
  ha=$(cut -f2 <<<"$a"); hb=$(cut -f2 <<<"$b")
  if [ "$ra" = "$rb" ] && [ "$ha" = "$hb" ]; then st=SAME; pass=$((pass+1))
  elif [[ "$rb" =~ ^(132|133|134|135|136|139)$ ]] && ! [[ "$ra" =~ ^(132|133|134|135|136|139)$ ]]; then st=NG-CRASH; fail=$((fail+1))
  elif grep -aqiE "can't resolve symbol|undefined symbol|cannot load|not found.*\.so" <<<"$(cut -f3 <<<"$b")"; then st=NG-LOADER; fail=$((fail+1))
  else st=DIFF; diff=$((diff+1)); fi
  printf '%-9s %-38s VEND[%s] NG[%s]\n' "$st" "$rel" "$(cut -f1,3 <<<"$a" | tr '\t' ' ')" "$(cut -f1,3 <<<"$b" | tr '\t' ' ')" >> "$OUT/r2-report.txt"
done < "$LIST"
{ echo; echo "executables=$n SAME=$pass DIFF=$diff FAIL=$fail sandbox=${SB:+netns+tmpfs}"; } >> "$OUT/r2-report.txt"
grep -avE '^SAME' "$OUT/r2-report.txt"
[ $fail -eq 0 ]
