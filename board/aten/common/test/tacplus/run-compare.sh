#!/bin/bash
# Compare the vendor libtacplus.so.0.2 with the aten-libtacplus replacement under qemu-arm.
# Both run the vendor's closed libtacpluscli.so (TacplusCli_authenUser) against
# tacacs-test-server.py in every server mode. The harness output and the de-obfuscated
# packets the server sees must match (results only for the wrong-key case). The only expected difference is "authormsg": the
# vendor parses AUTHOR/RESPONSE lengths in the wrong byte order and drops the AVs.
#
# usage: run-compare.sh <buildroot O dir> [qemu-arm]
#   <O>/target                         image root with aten-libtacplus installed
#   <O>/build/aten-vendor/rootfs       pristine vendor root (for the vendor libtacplus)
set -euo pipefail
O=$(cd "$1" && pwd)
QEMU=${2:-qemu-arm-static}
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/tacplus-cmp.XXXXXX")
trap 'rm -rf "$W"' EXIT
CC=$(ls "$O"/host/bin/*-buildroot-linux-uclibcgnueabi-gcc | head -1)
VROOT=$O/build/aten-vendor/rootfs
PORT=${TACPLUS_TEST_PORT:-4949}

# two roots: the image as built (ours) and the same image with the vendor libtacplus
cp -a "$O/target" "$W/ours"
cp -a "$O/target" "$W/vendor"
rm -f "$W/vendor/lib/libtacplus.so" "$W/vendor/lib/libtacplus.so.0.2" "$W/vendor/usr/lib/libtacplus.so.0.2"
cp -a "$VROOT/lib/libtacplus.so.0.2" "$W/vendor/lib/"
ln -s libtacplus.so.0.2 "$W/vendor/lib/libtacplus.so"

"$CC" -O2 -Wall -Wno-format-security -DUSE_CLI -o "$W/harness" "$HERE/tacplus-harness.c" \
	-L"$O/target/lib" -L"$O/target/usr/lib" -ltacpluscli -ltacplus -Wl,--allow-shlib-undefined
for r in ours vendor; do cp "$W/harness" "$W/$r/harness"; done

run() {	# <root> <mode> <client key> <user> <pass>
	local log=$W/$1-$2-$3.jsonl
	python3 "$HERE/tacacs-test-server.py" --port "$PORT" --key secret --mode "$2" --log "$log" --once 2 >/dev/null 2>&1 &
	local sp=$!
	sleep 0.5
	timeout 30 "$QEMU" -L "$W/$1" "$W/$1/harness" 127.0.0.1 "$PORT" "$3" 5 "$4" "$5" 2>/dev/null || echo "exit=$?"
	kill $sp 2>/dev/null || true
	wait $sp 2>/dev/null || true
	grep -v '"conn"' "$log" 2>/dev/null | python3 -c 'import sys,json
for l in sys.stdin:
    d=json.loads(l); print(d["dir"],d["type"],d["seq"],d["flags"],d["body"])' > "$log.cmp" || true
}

fail=0
for case in "ok secret tacuser tacpass" "badpass secret tacuser tacpass" "ok secret tacuser wrong" \
            "authorfail secret tacuser tacpass" "passrepl secret tacuser tacpass" \
            "authormsg secret tacuser tacpass" "echo secret tacuser tacpass" "noav secret tacuser tacpass" \
            "garbage secret tacuser tacpass" "close secret tacuser tacpass" "ok wrongkey tacuser tacpass"; do
	set -- $case
	a=$(run ours "$@"); b=$(run vendor "$@")
	# With a wrong client key the server decrypts garbage, and that garbage depends on the
	# session id (random in ours, getpid() in the vendor's), so only the results can match.
	pkt_same=1
	[ "$2" = secret ] && ! cmp -s "$W/ours-$1-$2.jsonl.cmp" "$W/vendor-$1-$2.jsonl.cmp" && pkt_same=0
	if [ "$a" = "$b" ] && [ $pkt_same = 1 ]; then
		res=SAME
	elif [ "$1" = authormsg ]; then
		res="EXPECTED-DIFF (vendor drops AVs when a server_msg is present)"
	else
		res=DIFF; fail=1
	fi
	printf '%-11s %-10s %-8s ours:   %s\n%-31s vendor: %s\n' "$1" "$2" "$res" "$a" "" "$b"
	[ "$res" = DIFF ] && diff "$W/vendor-$1-$2.jsonl.cmp" "$W/ours-$1-$2.jsonl.cmp" || true
done
echo "connection refused:"
for r in ours vendor; do printf '  %-7s %s\n' $r "$("$QEMU" -L "$W/$r" "$W/$r/harness" 127.0.0.1 1 secret 3 u p 2>/dev/null)"; done
exit $fail
