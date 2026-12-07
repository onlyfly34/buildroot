# ATEN PE4102AJ / PE4102G — Buildroot hybrid rootfs

A [Buildroot](https://buildroot.org) **2026.02.3 LTS** tree that rebuilds the root filesystem of the
ATEN **PE4102AJ / PE4102G eco PDU** (Nuvoton NUC977, ARM926EJ-S, 64 MiB DRAM, 32 MiB SPI-NOR).

The vendor firmware ships an end-of-life userland: BusyBox 1.18.5 from 2011, OpenSSL 1.1.1w, zlib
1.2.8, lighttpd 1.4.71, and others. This tree rebuilds the open-source parts from current sources and
keeps the closed ATEN daemons. The result boots and runs the full vendor stack.

| Layer | Content |
|---|---|
| Built from source | uClibc-ng 1.0.57, BusyBox 1.37, **OpenSSL 3.6**, lighttpd 1.4.82, dropbear 2026.91, dnsmasq 2.92, wpa_supplicant 2.11 (wired 802.1X), net-snmp 5.9.4 (with a reimplemented ATEN PDU MIB), iptables 1.8.11, curl 8.20, libxml2 2.15, cJSON, PCRE, fcgi, freeradius-client |
| Vendor blobs | The closed ATEN daemons, libraries and CGIs (configd, outlet/sensor/event managers, restful.fcgi, …). They are **extracted at build time from the official firmware you supply** and are never stored in this repository |
| Top layer | "Allowed Origins" CORS feature: admin allow-list with single-label wildcards, and a `/cors-api/` REST proxy |

## Branches

| Branch | Content |
|---|---|
| `2026.02-common` | All ATEN PDU work (PE4102AJ, PE8108), as commits on top of the upstream tag `2026.02.3` |
| `2026.02.x` | Mirror of upstream Buildroot 2026.02 LTS, synced automatically (do not commit) |
| `main` | README and the sync workflow only |

Released or flashed builds are tagged `<board>-r<N>`, with the same tag on the kernel repo
([onlyfly34/linux](https://github.com/onlyfly34/linux)). For example, `pe4102aj-r1` = buildroot `b6dcb13` + kernel `5156c2b`, and `pe4102aj-r2` = buildroot
`201b135` + kernel `6af6338`.

Everything board-specific is in **new files** (`board/aten/common/` shared by all boards, `board/aten/pe4102aj/`, `board/aten/pe8108/`, `configs/*_rootfs_defconfig`,
`package/openssl11-compat/`, `package/aten-snmp-mib/`, `package/pe-config-idmigrate/`, `package/aten-libtacplus/`,
this README). The only edits to upstream files are four `source` lines in `package/Config.in`, so moving to a newer
Buildroot is a plain rebase (see [Upgrading Buildroot](#upgrading-buildroot)).

## Status (hardware-validated 2026-11-10/11)

| Check | Result |
|---|---|
| Unattended full boot of the vendor init on **Linux 5.10** and **Linux 6.18** | ✅ both |
| All vendor blobs load on uClibc-ng (no `undefined symbol` / `cannot load`) | ✅ |
| Daemon stack up and stable; `/nv/*` and `/factory` jffs2 mounted rw | ✅ |
| Web 80/443, login, REST API with token, outlet on/off | ✅ |
| CORS allow-list (exact origin plus `Vary`, others denied, preflight) | ✅ |
| SSH: per-IP lockout shared with the web UI, "login failed" events, per-device host key | ✅ |
| SNMP: net-snmp 5.9.4 + ATEN MIB (`aten_pdu.so`): all 491 columns read without error, SET with readback/restore, outlet/bank/device control, reboot, default-password lock | ✅ |
| cramfs fits the 0x900000 rootfs partition | ✅ 8,699,904 B (`pe4102aj-r1`) |
| SoC watchdog guard (`wdt-guard`, 1 s kick; needs the kernel WDT on pclk4096, 3 s timeout) | ✅ |
| Flash install through the vendor OTA path (inactive bank) | ✅ |

## Building

```sh
git clone -b 2026.02-common git@github.com:onlyfly34/buildroot.git   # or a release tag, e.g. -b pe4102aj-r1
cd buildroot

# the official ATEN OTA image the vendor blobs are extracted from (not redistributed here)
mkdir -p ~/pe4102/vendor-fw
cp PE4102G_1.0.069.bin ~/pe4102/vendor-fw/        # or: export PE4102_VENDOR_FW=/path/to/fw.bin

make pe4102aj_rootfs_defconfig
make
```

Output: `output/images/rootfs.cramfs` (for mtd3/mtd5) and `rootfs.tar`.
Host requirements: the usual Buildroot dependencies, plus `python3` and util-linux `fsck.cramfs`.
Under WSL, remove the Windows entries from `PATH` before building: Buildroot rejects `PATH` entries
that contain spaces.

The kernel is **not** built here. Use [onlyfly34/linux](https://github.com/onlyfly34/linux) at the matching
release tag (branches `6.18-for-Nuvoton`, `5.10-for-Nuvoton`, `nuvoton-3.10-pdu`). The rootfs needs these
from the kernel: `CONFIG_COMPAT_32BIT_TIME`, `DEVTMPFS` + `DEVTMPFS_MOUNT`, `/dev/etimer0-3`, GPIO sysfs,
UART6 and AF_ALG. If the kernel provides `/dev/watchdog`, `wdt-guard` arms it.

## How it works

- **libc ABI.** The vendor blobs were built for uClibc-0.9.33.2 with a **32-bit `time_t`**. When the
  kernel headers are 5.1 or newer, Buildroot enables `UCLIBC_USE_TIME64`, which silently breaks every
  blob (vendor lighttpd and burnIn_mgr segfault). `board/aten/common/uclibc-abi.fragment` turns it
  off. Post-build links the 0.9.33 sonames (`libc.so.0`, `libpthread.so.0`, …) to uClibc-ng.
- **OpenSSL 1.1 shim.** `package/openssl11-compat` provides `libcrypto.so.1.1` and `libssl.so.1.1`
  backed by OpenSSL 3. No OpenSSL 1.1 code ships.
- **Vendor integration patches.** `board/aten/common/patches/` holds:
  - dropbear: the four ATEN hooks (per-IP lockout through `liblogin_fail_api`, event log through
    `libevent_api`), loaded with `dlopen()`
  - lighttpd: exports the `CUSTOM_AUTHORIZATION`/`CUSTOM_ORIGIN` headers that the closed
    `restful.fcgi` expects
- **post-build.sh** runs these steps in order:
  1. extracts the vendor rootfs from the OTA image
  2. overlays the blobs, minus everything rebuilt from source
  3. adds compatibility links
  4. hardens the vendor `rcS` (exported `PATH`, tmpfs on `/dev/shm`, `wdt-guard`)
  5. installs per-device SSH host keys under `/nv/data`
  6. applies the CORS layer
  7. runs the build gates

## Build-time gates

| Gate | Where | Fails the build when |
|---|---|---|
| A7 | `post-build.sh` | a `NEEDED` library or ELF interpreter does not resolve inside the image |
| A3 | `post-image.sh` | `rootfs.cramfs` > 0x900000 |
| R2 | `board/aten/common/test/r2-libc-sweep.sh` | a closed executable crashes or fails to load on the new libc, compared with the vendor libc under qemu-arm (CI, no board) |

## Installing

The image is a standard cramfs for the rootfs partitions: mtd3 is bank A and mtd5 is bank B. The
vendor firmware is dual-bank, with `bootsel` 1 = mtd2/mtd3, 2 = mtd4/mtd5, 3 = factory. For RAM
testing, boot it as `root=/dev/ram0` through U-Boot TFTP. For an OTA package accepted by the stock web
upgrade page, use the reversed ATEN OTA codec (`encode_ota.py build` / `build_kernel`) from the
companion `pe4102aj-hack` project. It always writes the **inactive** bank, so the running bank stays as a
fallback.

> ⚠️ **Never run `mtp_tool gen` or `mtp_tool enc`** on the device. They irreversibly program the
> SoC OTP key.

## Known issues / residual risks

- The ATEN PDU MIB (enterprise 21317: ATEN-PE-CFG and the newer `.1.3.2.3` module) is a
  reimplementation (`package/aten-snmp-mib`) of the plugin the vendor compiled into its net-snmp 5.8
  `libnetsnmpmibs`, checked against the vendor snmpd column by column under qemu and on hardware.
  There was no live vendor baseline for SET on hardware; SET behaviour follows the disassembly.
  SNMP stays locked (authorizationError) until the factory SNMP password/community is changed, as on
  the vendor firmware. One deliberate difference: the vendor agent always reported `subnetMask` as
  0.0.0.0, because it validates IpAddress values with a host-address check that rejects every netmask;
  the reimplementation returns the real mask.
  The SNMPv3 engineID matches the vendor byte for byte: `80 00 53 45 03` + the eth0 MAC, stable across
  reboots and the same for `snmptrap -v 3` traps.
- The vendor `defconfig.xml` reuses ten config ids through copy-paste typos (dryContact52/53/57,
  sensor40/41/53 thresholds, `slaacEn2`). The id is the merge key when saved settings are restored at
  boot and when a config backup is restored, so a saved value could land on the wrong twin. The build
  renumbers the later twins (`board/aten/common/vendor/fix-config-ids.py`); the daemons address
  settings by key and index, never by id. Settings saved by older firmware keep their values:
  `/sbin/pe-config-idmigrate` renames the old ids in `/nv/config{,2}/actconfig.xml` (and updates
  the `.sum`) at boot, before `sysinit` merges them. A config backup made by older firmware still
  restores; for those ten fields the device keeps its current values.
- Also kept as vendor blobs: libmodbus 3.0.6 (the 3.1 struct layout is incompatible), libcgic,
  dhcp6c and ntpclient.
- The vendor `restful.fcgi` reflected any `Origin` on `/api/` (with credentials). The build patches
  that header out of `libfcgi_user.so`, so `/api/` is same-origin only; cross-origin clients use
  `/cors-api/`, which answers only the admin's allow-list.
- Inherited from the vendor:
  - the SSH service account `sshadmin` has a default password hash hardcoded in `sysinit` (change it
    in the web UI, User → SSH)
  - the bundled `/etc/server.pem` is shared by every unit and its certificate has expired
  - the serial console has a password-less root shell

## Upgrading Buildroot

```sh
git fetch https://gitlab.com/buildroot.org/buildroot.git --tags
git rebase --onto <new-tag> 2026.02.3 2026.02-common
git push --force-with-lease=2026.02-common:<old-sha> origin 2026.02-common
make pe4102aj_rootfs_defconfig && make          # the A7/A3 gates must pass
board/aten/common/test/r2-libc-sweep.sh …     # the libc ABI gate
```

Watch for upstream package bumps that change sonames or ABIs: libxml2 already moved from `.so.2` to
`.so.16`. Also check that `uclibc.mk` still lets the fragment keep TIME64 off. See
`board/aten/pe4102aj/readme.txt` for details.

## License

Buildroot and the packages it builds keep their own licenses (GPL-2.0+ for Buildroot itself; run
`make legal-info` for the full manifest). The files under `board/aten/pe4102aj/` and
`package/openssl11-compat/` are released under the same terms as Buildroot. The ATEN firmware and the
closed daemons extracted from it are ATEN's property and are not distributed here.
