ATEN PE4102AJ / PE4102G eco PDU — hybrid rootfs
================================================

Target: Nuvoton NUC977 (ARM926EJ-S, ARMv5TE, soft-float EABI), 64 MiB DRAM,
32 MiB SPI-NOR, read-only cramfs root (mtd3 bank A / mtd5 bank B, <= 0x900000 bytes),
/nv/* and /factory are jffs2 created on the device.

The image is a hybrid:
  1. open-source userland rebuilt from source by Buildroot, which replaces the EOL vendor
     versions (busybox 1.18.5, OpenSSL 1.1.1w, zlib 1.2.8, lighttpd 1.4.71, ...);
  2. the closed ATEN daemons, libraries and CGIs, extracted at build time from the
     official firmware image you supply (they are never committed to this tree);
  3. the CORS "Allowed Origins" feature as the top layer (board/aten/common/cors).

The kernel is not built here (BR2_LINUX_KERNEL is off): use the 5.10 or 6.18 PE4102AJ
kernel trees. The rootfs needs these from the kernel: CONFIG_COMPAT_32BIT_TIME,
DEVTMPFS + DEVTMPFS_MOUNT, /dev/etimer0-3, /dev/dma_proxy, GPIO_SYSFS, UART6, AF_ALG.

Build
-----
  mkdir -p ~/pe4102/vendor-fw
  cp PE4102G_1.0.069.bin ~/pe4102/vendor-fw/          # official ATEN OTA image
  make pe4102aj_rootfs_defconfig
  make                                                  # or: PE4102_VENDOR_FW=<path.bin> make

Output: output/images/rootfs.cramfs (flash to mtd3/mtd5, or pack with
encode_ota.py) and rootfs.tar (used by the qemu tests).
Host needs util-linux fsck.cramfs and python3. Under WSL, strip the Windows entries
from PATH first: Buildroot rejects PATH entries that contain spaces.

libc ABI (why the toolchain looks the way it does)
--------------------------------------------------
The vendor blobs link uClibc-0.9.33.2 with a 32-bit time_t. When the kernel headers are
>= 5.1, Buildroot builds uClibc-ng with UCLIBC_USE_TIME64=y. The symbol names stay the
same but timespec/timeval/stat double in size, so every blob call to clock_gettime(),
gettimeofday(), stat() and similar overruns the caller's stack. Under that libc the vendor
lighttpd and burnIn_mgr segfault. uclibc-abi.fragment turns TIME64 off. WCHAR and LOCALE
are on to match the vendor FILE layout. post-build.sh links the 0.9.33 sonames
(libc.so.0, libpthread.so.0, librt.so.0, ...) to the single uClibc-ng libc.

Build-time gates (no board needed)
----------------------------------
  A7  post-build.sh    every NEEDED library and ELF interpreter in the image resolves
                       (symlinks are followed with the image as root)
  A3  post-image.sh    rootfs.cramfs <= 0x900000 (the mtd3/mtd5 partition size)
  R2  test/r2-libc-sweep.sh
      Runs every closed executable twice under qemu-arm-static, once in the vendor rootfs
      and once in the new root, then compares exit code and output. Each run is chroot'ed
      inside an unprivileged user+mount+net namespace, so the vendor's absolute symlinks
      (/lib/libcgic.so -> /web/cgi/..., /etc/passwd -> /tmp/etc/...) resolve as on the
      device and the CGIs really execute.
        MODE=libc  vendor rootfs with only the libc swapped (the R3 libc ABI verdict)
        MODE=image the complete image (OpenSSL 3 through the shims, libxml2.so.16, ...)
        BIND_NOW=1 LD_BIND_NOW=1, so a missing function fails even on paths that never run
      board/aten/common/test/r2-libc-sweep.sh <vendor-rootfs> output/target \
          <closed-blob-list> qemu-arm-static
      On uClibc-ng 1.0.57 with TIME64 off: no crashes and no loader errors. On the time64
      bootlin libc, burnIn_mgr crashes.

OpenSSL
-------
Of the closed blobs, only ecoTCP_mgr, libssl_user_api.so and libMaintenanceID_api.so call
OpenSSL (52 symbols, plus DES_* from the vendor net-snmp). package/openssl11-compat
installs libcrypto.so.1.1 and libssl.so.1.1 shims that forward to OpenSSL 3. Their only
own code is EVP_CIPHER_CTX_block_size, now a macro, and ENGINE_* stubs (no-engine).
No OpenSSL 1.1 code ships.

dropbear
--------
Built from source (2026.91) with patches/dropbear/0001-*.patch, which reproduces the four
ATEN hooks found in the vendor 2024.86 binary. Lockout is per client IP and shared with the
web UI and telnet (liblogin_fail_api Login_isFailLock/addFailCnt/resetMem). Failed logins
go to the event log (libevent_api Event_add, event 9). The vendor libraries are loaded
with dlopen(). They are underlinked, so the vendor dropbear's NEEDED set is preloaded
first. If they are missing, dropbear runs as stock dropbear.
Host keys: the vendor image shipped one static RSA/DSS key that was identical on every
unit. Now /etc/dropbear -> /nv/data/dropbear, and the /sbin/dropbear wrapper runs
'dropbear -R', which generates per-device keys on first use and keeps them across reboots.

Kept as vendor blobs (tracked follow-ups)
-----------------------------------------
  net-snmp      ATEN PDU MIB (1.3.6.1.4.1.21317) is compiled into libnetsnmpmibs.so.35
  libmodbus     modbus_server reads the 3.0.6 modbus_mapping_t layout (3.1 differs)
  libcgic       vendor-modified cgic; the CGIs import main() from it
  dhcp6c, ntpclient, libmultipart_parser   no Buildroot package

Upgrading Buildroot
-------------------
Branch pe4102aj-<release> sits on an upstream tag. Everything PE4102AJ-specific lives in
new files (board/aten/common, board/aten/pe4102aj, configs/pe4102aj_rootfs_defconfig,
package/openssl11-compat). The only edit to an upstream file is one 'source' line in
package/Config.in. To upgrade:
  git fetch origin --tags
  git rebase --onto <new-tag> <old-tag> pe4102aj-<old-release>   # then rename the branch
  make pe4102aj_rootfs_defconfig && make
  board/aten/common/test/r2-libc-sweep.sh ...                    # libc ABI gate
Upstream package bumps can change sonames or ABIs (for example libxml2 went from .so.2 to
.so.16, and OpenSSL renamed symbols). post-build.sh fails the build when a blob NEEDS a
library that is missing (A7), and the R2 sweep catches libc ABI regressions. Also re-check
that uclibc.mk still lets the uclibc-abi.fragment keep TIME64 off.

Never run bin/mtp_tool with gen/enc: it irreversibly programs the SoC OTP key. The R2
sweep runs it only without arguments, which prints usage.
