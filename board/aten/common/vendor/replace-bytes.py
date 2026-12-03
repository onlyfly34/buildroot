#!/usr/bin/env python3
"""Patch machine code in a closed vendor binary by unique byte pattern.

usage: replace-bytes.py <file> <old-hex> <new-hex>

<old-hex> must occur exactly once in <file>. Include enough surrounding instructions
to make it unique. <new-hex> has the same length and replaces it. If <old-hex> is
absent and <new-hex> occurs exactly once, the file is left alone (already patched).
Anything else fails. Locating by pattern instead of offset makes a different vendor
build fail loudly or patch the right place, never a wrong one.
"""
import sys


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    path = sys.argv[1]
    old, new = bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3])
    if len(old) != len(new) or old == new:
        sys.exit('replace-bytes: patterns must differ and have the same length')
    data = open(path, 'rb').read()
    have, done = data.count(old), data.count(new)
    if have == 0 and done == 1:
        print('replace-bytes: %s: already patched' % path)
        return
    if have != 1:
        sys.exit('replace-bytes: %s: pattern found %d times, expected 1' % (path, have))
    off = data.find(old)
    open(path, 'wb').write(data[:off] + new + data[off + len(old):])
    print('replace-bytes: %s: patched %d bytes at 0x%x' % (path, len(old), off))


if __name__ == '__main__':
    main()
