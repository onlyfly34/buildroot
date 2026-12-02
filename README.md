# buildroot

Buildroot trees for all my boards. Every board lives on the same work branch, so a
package fix or a Buildroot update is done once for all of them. This `main` branch
only holds this README and the mirror sync job.

## Branches

| Branch | What it is |
|---|---|
| `2026.02.x` | Upstream Buildroot 2026.02 LTS, untouched, with its `2026.02*` tags. Fast-forwarded daily |
| `2026.02-common` | `2026.02.x` + all boards and our own packages |
| `snmp-ng` | Feature branch on `2026.02-common` (net-snmp rework); merged back when done |

The next LTS gets `2027.02.x` and `2027.02-common`, created by rebasing the
previous `-common` branch onto it.

## Boards

| Board | SoC | Kernel |
|---|---|---|
| ATEN PE4102AJ / PE4102G | Nuvoton NUC977 | `onlyfly34/linux`, tag `pe4102aj-rN` |
| ATEN PE8108 | Nuvoton NUC970 family | `onlyfly34/linux` `6.18-for-Nuvoton` (in progress) |

Board files go under `board/<vendor>/<board>/`, shared files under
`board/<vendor>/common/`, defconfigs under `configs/`. A defconfig points at a
kernel **tag**, not a branch, so a rootfs always builds against the kernel it was
tested with.

## Rules

- **Mirror** `2026.02.x` is fast-forwarded by
  [`sync-upstream.yml`](.github/workflows/sync-upstream.yml) ([`mirrors.conf`](mirrors.conf)).
  Nobody commits on it; the job never force-pushes.
- **Work branches** follow their base by rebase, are tested on hardware, then pushed
  with `--force-with-lease`. The job's summary page shows how far each is behind
  ([`report.conf`](report.conf)).
- **Tags**: `<board>-r<N>`, matching the kernel tag of the same name.
  `pe4102aj-r1` = buildroot `b6dcb13` + kernel `5156c2b`.
- **Not committed**: vendor closed binaries and libraries, vendor OTA/firmware images
  (they are extracted at build time from a firmware file you supply), and Synology
  objects under its EULA.
- Commits: `Sky Huang <onlyfly34@gmail.com>` with `Signed-off-by`.
