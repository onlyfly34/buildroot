board/aten/common: layers shared by the ATEN PE-series hybrid rootfs boards
==========================================================================

Used by board/aten/pe4102aj (PE4102G 1.0.069 firmware) and board/aten/pe8108
(PE8208_NUC977 1.0.097 firmware). Both use NUC970/NUC977 with the same flash layout, the
same vendor uClibc 0.9.33 ABI and the same init/web layout.

  post-build.sh          vendor overlay, compat links, rcS hardening, wdt-guard, config-id
                         fix + migration, CORS layer, A7 gate. Called by each board's
                         post-build.sh wrapper, which sets ATEN_VENDOR_FW (and ATEN_BOARD).
  post-fakeroot.sh       /etc/{passwd,shadow,group} -> /tmp/etc links
  post-image.sh          A3 gate: rootfs.cramfs <= 0x900000 (optional $2 overrides)
  uclibc-abi.fragment    keeps uClibc-ng on the vendor 32-bit time_t ABI
  busybox.config/.fragment, patches/   busybox, dropbear, lighttpd, net-snmp
  cors/                  Allowed-Origins CORS layer (apply-cors.sh + CGIs + UI)
  files/                 wdt-guard, pe-config-idmigrate
  vendor/                extract-vendor-rootfs.py, fix-config-ids.py, vendor-exclude.txt
  test/r2-libc-sweep.sh  R2 libc ABI sweep under qemu

Per-board details and build instructions: board/aten/<board>/readme.txt.
