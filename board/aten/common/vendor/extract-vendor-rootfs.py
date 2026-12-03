#!/usr/bin/env python3
"""Extract the vendor cramfs rootfs from an official ATEN OTA image (ATENPDU container).

usage: extract-vendor-rootfs.py <PE4102G_x.y.zzz.bin> <out.cramfs>

This tree does not redistribute the vendor daemons. post-build.sh extracts them from the
firmware image the user supplies (ATEN_VENDOR_FW, set by the board's post-build wrapper). Format, as reversed from
libupgrade_proto.so / storaged:
  ATENPDU 64-byte header | encoded body | plaintext [SUMMARY-BEGIN:...] trailer
  header: bytes 0x24..0x3d decode as ROL3(b ^ 0x31) ^ hdr[0x23] ^ hdr[0x22]
  key:    k1/k2 = bits of decoded hdr[0x24..0x27] selected by the "aten" bitmask
  body:   per 8-byte block, b = ROR3(c ^ 0x4B) ^ k2 ^ k1, then 2 byte swaps from the header
  decoded body = 2LEP container of chained 0x40-byte records
    [+0x00 md5] [+0x10 size LE u32] [+0x30 data md5] [+0x40 data]
  record @0x00 = container header ("2LEP" @0x10), @0x40 = kernel uImage, then the rootfs cramfs
"""
import hashlib
import os
import struct
import sys

CRAMFS_MAGIC = b'\x45\x3d\xcd\x28'


def ror3(x):
    return ((x >> 3) | (x << 5)) & 0xFF


def rol3(x):
    return ((x << 3) | (x >> 5)) & 0xFF


def decode_header(src):
    dst = bytearray(src[:0x40])
    for i in range(0x24, 0x3e):
        dst[i] = rol3(src[i] ^ 0x31) ^ src[0x23] ^ src[0x22]
    dst[0x3e] = dst[0x3f] = 0
    return bytes(dst)


def external_key(hdr):
    aten = 0x6174656e
    acc = 0
    bitpos = 15
    for aidx in range(4):
        abyte = (aten >> ((3 - aidx) * 8)) & 0xFF
        for b in range(7, -1, -1):
            mask = 1 << b
            if abyte & mask:
                if hdr[0x24 + aidx] & mask:
                    acc |= 1 << bitpos
                bitpos -= 1
    return (acc >> 8) & 0xFF, acc & 0xFF


def decode_body(hdr, body):
    k1, k2 = external_key(hdr)
    if (hdr[0x28] ^ hdr[0x2c]) & 1:
        pairs = [(hdr[0x28], hdr[0x29]), (hdr[0x2a], hdr[0x2b])]
    else:
        pairs = [(hdr[0x2c], hdr[0x2f]), (hdr[0x2d], hdr[0x2e])]
    b = bytearray(body)
    for base in range(0, len(b) - len(b) % 8, 8):
        for j in range(8):
            b[base + j] = ror3(b[base + j] ^ 0x4B) ^ k2 ^ k1
        for p, q in pairs:
            b[base + p], b[base + q] = b[base + q], b[base + p]
    return bytes(b)


def body_end(data):
    for mark in (b'[SUMMARY-BEGIN', b'CCVERSION', b'SUMMARY-END'):
        idx = data.rfind(mark)
        if idx != -1:
            return idx
    return len(data)


def main():
    src, out = sys.argv[1], sys.argv[2]
    data = open(src, 'rb').read()
    if not data.startswith(b'ATENPDU'):
        sys.exit(f"{src}: not an ATENPDU OTA image")
    hdr = decode_header(data[:0x40])
    body = data[0x40:body_end(data)]
    dec = decode_body(hdr, body[:len(body) - len(body) % 8])
    if dec[0x10:0x14] != b'2LEP':
        sys.exit("decoded body has no 2LEP container magic")
    ksize = struct.unpack_from('<I', dec, 0x50)[0]
    if hashlib.md5(dec[0x80:0x80 + ksize]).digest() != dec[0x70:0x80]:
        sys.exit("kernel record md5 mismatch")
    r = 0x80 + ksize
    rsize = struct.unpack_from('<I', dec, r + 0x10)[0]
    rdata = dec[r + 0x40:r + 0x40 + rsize]
    if hashlib.md5(rdata).digest() != dec[r + 0x30:r + 0x40]:
        sys.exit("rootfs record md5 mismatch")
    if rdata[:4] != CRAMFS_MAGIC:
        sys.exit("rootfs record is not a little-endian cramfs")
    with open(out, 'wb') as f:
        f.write(rdata)
    print(f"{os.path.basename(src)}: kernel {ksize} B, rootfs cramfs {rsize} B (md5 ok) -> {out}")


if __name__ == '__main__':
    main()
