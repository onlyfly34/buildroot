#!/bin/sh
# Runs inside fakeroot on the per-image copy of target/.  The vendor rcS copies
# /account.def/{passwd,shadow,group} to /tmp/etc at boot (accountd edits them there),
# and /etc/{passwd,shadow,group} are symlinks into /tmp/etc.  The swap is done here
# rather than in post-build because Buildroot's target-finalize rewrites etc/shadow in
# target/ on every make.
set -e
T=$1
for f in passwd shadow group; do
	rm -f "$T/etc/$f"
	ln -s "/tmp/etc/$f" "$T/etc/$f"
done
