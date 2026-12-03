#!/usr/bin/env python3
"""Replace a NUL-terminated string compiled into closed vendor binaries.

usage: replace-cstring.py <old> <new> <file>[=<count>] ...

<new> must have the same length as <old>. Only NUL-delimited occurrences
("\\0" + old + "\\0") are replaced, and each file must contain exactly <count> of them
(default 1). If a file already holds <count> copies of <new> and none of <old>, it is
left alone (an incremental build re-running the step). Anything else fails, so a new
vendor build that moved or added a string is noticed instead of being half-patched.
Used for the release version string and for vendor bug fixes (see post-build.sh).
"""
import sys


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    old, new = sys.argv[1].encode(), sys.argv[2].encode()
    if len(old) != len(new):
        sys.exit('replace-cstring: "%s" and "%s" differ in length' % (sys.argv[1], sys.argv[2]))
    pat, rep = b'\0' + old + b'\0', b'\0' + new + b'\0'
    for arg in sys.argv[3:]:
        path, _, cnt = arg.partition('=')
        want = int(cnt) if cnt else 1
        data = open(path, 'rb').read()
        have, done = data.count(pat), data.count(rep)
        if have == 0 and done == want:
            print('replace-cstring: %s: already "%s"' % (path, sys.argv[2]))
            continue
        if have != want:
            sys.exit('replace-cstring: %s: %d occurrence(s) of "%s", expected %d'
                     % (path, have, sys.argv[1], want))
        open(path, 'wb').write(data.replace(pat, rep))
        print('replace-cstring: %s: "%s" -> "%s" (%d)' % (path, sys.argv[1], sys.argv[2], have))


if __name__ == '__main__':
    main()
