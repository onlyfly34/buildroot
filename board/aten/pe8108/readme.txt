ATEN PE8108 PDU (PE8208_NUC977 firmware family) — hybrid rootfs
=================================================================

Target: Nuvoton NUC970/NUC977 (ARM926EJ-S), 32 MiB SPI-NOR, read-only cramfs root
(mtd3 bank A / mtd5 bank B, <= 0x900000 bytes). The flash layout is the same as PE4102.

This is the PE4102AJ hybrid rootfs (see board/aten/pe4102aj/readme.txt) built from the
PE8108 vendor firmware:
  1. open-source userland rebuilt from source by Buildroot;
  2. the closed ATEN daemons, libraries and CGIs, extracted at build time from the
     official firmware image you supply (never committed to this tree);
  3. the CORS "Allowed Origins" layer (board/aten/common/cors).

The vendor firmware PE8208_NUC977_1.0.097.bin is one image for 17 models (PE8208/PE6208/
PE8108/PE6108/PE5208/PE5108 A/B/G; /etc/models/61..83). PE8108A/B/G are models 73/74/75.
Its libc ABI (uClibc 0.9.33.2, 32-bit time_t) and the open-source versions it ships are the
same as PE4102G 1.0.069, so the PE4102AJ toolchain pin, vendor-exclude list, compat links,
config-id migration map and CORS anchors apply unchanged. board/aten/pe8108/post-build.sh
runs board/aten/common/post-build.sh with the PE8108 firmware, then the PE8108-only steps.

Build
-----
  mkdir -p ~/pe8108/vendor-fw
  cp PE8208_NUC977_1.0.097.bin ~/pe8108/vendor-fw/     # official ATEN OTA image
  make pe8108_rootfs_defconfig
  make                                                 # or: PE8108_VENDOR_FW=<path.bin> make

Gates: A7 (post-build NEEDED closure) and A3 (rootfs.cramfs <= 0x900000), as for PE4102AJ.

Use a separate output directory (O=) per board. aten-snmp-mib picks its descriptor tables
when the package is built, and a local-site package is not rebuilt when the defconfig
changes. Reusing a PE4102AJ output directory needs 'make aten-snmp-mib-dirclean' first.

Differences from PE4102G 1.0.069 that matter here
-------------------------------------------------
  SNMP   package/aten-snmp-mib with BR2_PACKAGE_ATEN_SNMP_MIB_PE8108: the 097 descriptor
         tables (16 dry contacts; outletConfigTable column 16 "always on", ported hooks
         getOutletAlwaysOn/setOutletAlwaysOn -> liboutlet_always_on_ctrl_api). The MIB
         objects are otherwise identical (208 descriptors, 205 OIDs).
  ecoTCP removed in 097 (ecoTCP_mgr, libecoTCP_api); aten-snmp-mib loads it optionally.

Firmware version
----------------
Our PE8108 release is 1.0.098; the vendor image it is built from is 1.0.097. The vendor
compiles its release into four closed binaries as a NUL-terminated string:
  bin/storaged             "System version" (OTA version check)
  web/cgi/restful.fcgi     REST fwVersion
  web/cgi/xmlRequest.cgi   web UI FWVersion
  web/cgi/selfDiagnostic.cgi
post-build.sh rewrites them with common/vendor/replace-cstring.py. It replaces exactly one
same-length string per file and fails on anything unexpected. Override the version with
PE8108_FW_VERSION=x.y.zzz. SNMP reports BR2_PACKAGE_ATEN_SNMP_MIB_FW_VERSION (defconfig),
and the build fails if the two differ. The OTA header version is set separately
(pe8108-hack tools/set_ota_version.py).

dsPIC33 reflash deferral (off by default)
-----------------------------------------
On the first boot after a firmware upgrade, the vendor ade_init reflashes the dsPIC33 meter
MCU over /dev/ttyS7. The vendor libuart_module treats the first read() after select() as
the complete reply. 6.18 kernels before 6.18-for-Nuvoton 6af6338 return the 11-byte
replies in 4- and 8-byte pieces. The reflash then fails and leaves the MCU stuck in its
bootloader: no relay control, buzzer on. Recovery needs the vendor 3.10 image. The default
build ships the vendor ade_init unchanged and needs a fixed kernel. Build with
PE8108_DSPIC_DEFER=1 to pair the image with an older kernel; that installs the following.

init_task mounts /nv/* itself right before it runs ade_init, so the deferral cannot run
from rcS. /sbin/ade_init is replaced by a wrapper (files/ade_init) that runs
files/pe-dspic-defer around the vendor binary, now /sbin/ade_init.vendor:
  pre    hides /nv/data/first_boot_after_fw_upgrade and creates /nv/data/first_ade_upgrade
         if it is missing; either one would make ade_init reflash
  post   puts the flag back for sysinit (libuser_info device-lock recovery) and rcS, then
         compares the MCU version that ade_init logged with
         /etc/meter_pseudo_ade/version.txt
Skipped reflashes are recorded in /nv/data/first_boot_after_fw_upgrade.deferred and
logged (syslog and /dev/kmsg). To reflash later on a fixed kernel:
  rm /nv/data/first_ade_upgrade; reboot
To remove the deferral, build with PE8108_DSPIC_DEFER=0, or drop the block in post-build.sh.

Test-only switches (on the device; no effect unless the file exists):
  /nv/data/pe-dspic-reflash-once   skip the deferral for the next boot only (deleted first)
  /nv/data/pe-dspic-trace          first line = path of a static strace binary on persistent
                                   storage; ade_init.vendor runs under strace -f -tt -T and the
                                   trace goes to /tmp/ade_init.strace
strace is not part of the image (no room in the cramfs). Use a separately built static
ARMv5TE binary.

Kept as vendor blobs (tracked follow-ups)
-----------------------------------------
Everything listed in board/aten/pe4102aj/readme.txt, plus, new in 097:
  ATEN glue      libldapcli.so, libtacpluscli.so (closed wrappers)

The TACACS+ client library libtacplus.so.0.2 has no public upstream. It is replaced by
package/aten-libtacplus, written from the reverse-engineered ABI
(pe8108-hack docs/tacplus-re.md): the 9 calls libtacpluscli.so makes, same wire format,
without the vendor's buffer overflows, fd-0 close or leaks.
board/aten/common/test/tacplus/run-compare.sh checks it against the vendor library under
qemu with a test TACACS+ server.

OpenLDAP is built from source (2.5, BR2_PACKAGE_OPENLDAP, no client tools) and replaces the
vendor 2.4.53. The 2.4 sonames the blobs NEED (liblber-2.4.so.2, libldap-2.4.so.2,
libldap_r-2.4.so.2) are links to the from-source libraries (2.5: liblber-2.5.so.0 /
libldap-2.5.so.0). post-build.sh fails if they are missing or lack a symbol libldapcli.so
imports.
