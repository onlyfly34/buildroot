#!/usr/bin/env python3
"""Give the duplicated ids in the vendor etc/conf/defconfig.xml unique values.

The vendor 1.0.069 schema reuses ids through copy-paste typos (dryContact52/53 reuse
dryContact51's ids, dryContact57 reuses 56's, sensor41 humidity max is 221128110 instead of
221128210, and so on). The closed daemons never hard-code these ids: they address settings by
(key, index). The id is only the merge key of libxmlconfig's xmlConfig_recover() (sysinit at
boot: saved /nv config -> defaults; restore.cgi: backup upload). That function qsorts the
defaults by id and bsearches each saved node, so a saved value under a duplicated id lands on
whichever twin the binary search hits. Which twin that is depends on the node count: adding
the CORS node flipped dryContact59_type from 0 to -3000.

The first occurrence keeps its id; each later twin gets a new id from the unused 261112xxx
range. Idempotent; fails if the vendor schema no longer matches.

Settings saved by older firmware still carry the old ids, so --map writes this table as
"path old new" lines for the on-target boot migration (files/pe-config-idmigrate). That
migration renames the ids in /nv/config{,2}/actconfig.xml before sysinit merges them, so every
renamed node keeps its own saved value.

usage: fix-config-ids.py <defconfig.xml> [--map <out.map>]
"""
import re
import sys

# element path (below <config>) -> (vendor id, new id)
FIX = {
    'sensors/dryContact52/name': (221128099, 261112001),
    'sensors/dryContact52/type': (221128100, 261112002),
    'sensors/dryContact53/name': (221128099, 261112003),
    'sensors/dryContact53/type': (221128100, 261112004),
    'sensors/dryContact57/name': (221128105, 261112005),
    'sensors/dryContact57/type': (221128106, 261112006),
    'sensors/sensor40/thr/humidity/max': (221128197, 261112007),
    'sensors/sensor41/thr/humidity/max': (221128110, 261112008),
    'sensors/sensor53/thr/pressure/min': (221128294, 261112009),
    'net/ipv6/slaacEn/slaacEn2': (250522001, 261112010),
}

TAG = re.compile(r'<(/?)([A-Za-z0-9_]+)([^>]*?)(/?)>')


def main(path):
    lines = open(path, encoding='utf-8').read().split('\n')
    stack, seen = [], {}
    for n, line in enumerate(lines):
        for m in TAG.finditer(line):
            close, tag, attrs, selfclose = m.groups()
            if tag == 'xml' or line.lstrip().startswith('<?'):
                continue
            if close:
                stack.pop()
                continue
            p = '/'.join(stack[1:] + [tag])
            idm = re.search(r' id="(\d+)"', attrs)
            if p in FIX:
                if not idm:
                    sys.exit(f'fix-config-ids: {p} has no id')
                old, new = FIX[p]
                cur = int(idm.group(1))
                if cur not in (old, new):
                    sys.exit(f'fix-config-ids: {p} id {cur}, expected {old} (vendor schema changed?)')
                lines[n] = line.replace(f' id="{cur}"', f' id="{new}"', 1)
                seen[p] = True
            if not selfclose:
                stack.append(tag)
    missing = set(FIX) - set(seen)
    if missing:
        sys.exit(f'fix-config-ids: not found: {sorted(missing)}')
    text = '\n'.join(lines)
    ids = re.findall(r' id="(\d+)"', text)
    dup = sorted({i for i in ids if ids.count(i) > 1})
    if dup:
        sys.exit(f'fix-config-ids: ids still duplicated: {dup}')
    open(path, 'w', encoding='utf-8').write(text)
    print(f'fix-config-ids: {len(FIX)} nodes renumbered, {len(ids)} ids unique')


if __name__ == '__main__':
    main(sys.argv[1])
    if len(sys.argv) == 4 and sys.argv[2] == '--map':
        with open(sys.argv[3], 'w', encoding='utf-8') as fh:
            for p, (old, new) in FIX.items():
                fh.write(f'config/{p} {old} {new}\n')
