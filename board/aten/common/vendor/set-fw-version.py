#!/usr/bin/env python3
"""Replace the firmware version string compiled into closed vendor binaries.

usage: set-fw-version.py <old> <new> <file>[=<count>] ...

The vendor builds bake the release version (e.g. "1.0.097") into a few executables as a
NUL-terminated string in .rodata: the REST API fwVersion, the web UI FWVersion, the
self-diagnostic page and storaged's "System version". <new> must have the same length as
<old>. Only NUL-delimited occurrences ("\\0" + old + "\\0") are replaced. Each file must
contain exactly <count> of them (default 1); anything else fails, so a new vendor build
that moved or added a string is noticed instead of being half-patched.
"""
import sys


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    old, new = sys.argv[1].encode(), sys.argv[2].encode()
    if len(old) != len(new):
        sys.exit('set-fw-version: "%s" and "%s" differ in length' % (sys.argv[1], sys.argv[2]))
    pat, rep = b'\0' + old + b'\0', b'\0' + new + b'\0'
    for arg in sys.argv[3:]:
        path, _, cnt = arg.partition('=')
        want = int(cnt) if cnt else 1
        data = open(path, 'rb').read()
        have = data.count(pat)
        if have != want:
            sys.exit('set-fw-version: %s: %d occurrence(s) of "%s", expected %d'
                     % (path, have, sys.argv[1], want))
        open(path, 'wb').write(data.replace(pat, rep))
        print('set-fw-version: %s: %s -> %s (%d)' % (path, sys.argv[1], sys.argv[2], have))


if __name__ == '__main__':
    main()
