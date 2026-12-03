#!/usr/bin/env python3
"""Minimal TACACS+ (RFC 8907) test server for the libtacplus compatibility tests.

Serves the flow libtacpluscli (TacplusCli_authenUser) uses: ASCII login with GETUSER /
GETPASS, then an authorization request for service=groupinfo. Every packet it receives
or sends is logged, de-obfuscated, as one JSON line, so the vendor library and the
replacement can be compared packet by packet. The random session_id is masked.

usage: tacacs-test-server.py --port 4949 --key SECRET --mode ok --log out.jsonl [--once N]
modes:
  ok           GETUSER -> GETPASS -> PASS; author PASS_ADD ["groupinfo=su/admin"]
  badpass      password reply FAIL
  authorfail   author FAIL
  passrepl     author PASS_REPL (the caller only accepts PASS_ADD)
  authormsg    author PASS_ADD with a server_msg and ["priv-lvl=15","groupinfo=su/admin"]
  echo         author PASS_ADD ["service=groupinfo","groupinfo=su/oper"]
  noav         author PASS_ADD without AVs
  close        close the connection right after the first packet
  silent       read the first packet and never answer (client timeout)
  garbage      answer the START with a reply obfuscated with a wrong key
"""
import argparse
import hashlib
import json
import socket
import struct
import sys
import time

USERS = {'tacuser': 'tacpass'}


def pad_stream(sid, key, ver, seq, n):
    out, prev = b'', b''
    while len(out) < n:
        prev = hashlib.md5(sid + key + bytes([ver, seq]) + prev).digest()
        out += prev
    return out[:n]


def crypt(hdr, body, key):
    p = pad_stream(hdr[4:8], key, hdr[0], hdr[2], len(body))
    return bytes(a ^ b for a, b in zip(body, p))


class Conn:
    def __init__(self, sock, key, log, mode):
        self.s, self.key, self.log, self.mode = sock, key, log, mode

    def recv(self):
        hdr = self._read(12)
        if hdr is None:
            return None, None
        ln = struct.unpack('>I', hdr[8:12])[0]
        body = self._read(ln) if ln else b''
        if body is None:
            return None, None
        enc = not (hdr[3] & 1)
        if enc:
            body = crypt(hdr, body, self.key)
        self.log({'dir': 'c2s', 'ver': hdr[0], 'type': hdr[1], 'seq': hdr[2], 'flags': hdr[3],
                  'len': ln, 'body': body.hex()})
        return hdr, body

    def send(self, hdr_in, ptype, body, key=None):
        seq = hdr_in[2] + 1
        hdr = bytes([0xc0, ptype, seq, 0]) + hdr_in[4:8] + struct.pack('>I', len(body))
        self.log({'dir': 's2c', 'ver': 0xc0, 'type': ptype, 'seq': seq, 'flags': 0,
                  'len': len(body), 'body': body.hex()})
        enc = crypt(hdr, body, self.key if key is None else key)
        self.s.sendall(hdr + enc)

    def _read(self, n):
        b = b''
        while len(b) < n:
            c = self.s.recv(n - len(b))
            if not c:
                return None
            b += c
        return b


def authen_reply(status, msg=b'', data=b'', flags=0):
    return bytes([status, flags]) + struct.pack('>HH', len(msg), len(data)) + msg + data


def author_response(status, args, msg=b'', data=b''):
    a = [x.encode() for x in args]
    return (bytes([status, len(a)]) + struct.pack('>HH', len(msg), len(data)) +
            bytes(len(x) for x in a) + msg + data + b''.join(a))


def handle(conn, mode):
    hdr, body = conn.recv()
    if hdr is None:
        return
    if mode == 'close':
        return
    if mode == 'silent':
        time.sleep(600)
        return
    if hdr[1] == 1:  # AUTHEN START
        if mode == 'garbage':
            conn.send(hdr, 1, authen_reply(4, b'Username: '), key=b'wrong-key')
            return
        ul = body[4]
        user = body[8:8 + ul].decode(errors='replace') if ul else ''
        if not user:
            conn.send(hdr, 1, authen_reply(4, b'Username: '))
            hdr, body = conn.recv()
            if hdr is None:
                return
            n = struct.unpack('>H', body[0:2])[0]
            user = body[5:5 + n].decode(errors='replace')
        conn.send(hdr, 1, authen_reply(5, b'Password: ', flags=1))
        hdr, body = conn.recv()
        if hdr is None:
            return
        n = struct.unpack('>H', body[0:2])[0]
        pw = body[5:5 + n].decode(errors='replace')
        ok = USERS.get(user) == pw and mode != 'badpass'
        conn.send(hdr, 1, authen_reply(1 if ok else 2))
    elif hdr[1] == 2:  # AUTHOR REQUEST
        if mode == 'authorfail':
            conn.send(hdr, 2, author_response(0x10, []))
        elif mode == 'passrepl':
            conn.send(hdr, 2, author_response(2, ['groupinfo=su/admin']))
        elif mode == 'authormsg':
            conn.send(hdr, 2, author_response(1, ['priv-lvl=15', 'groupinfo=su/admin'], msg=b'welcome'))
        elif mode == 'echo':
            conn.send(hdr, 2, author_response(1, ['service=groupinfo', 'groupinfo=su/oper']))
        elif mode == 'noav':
            conn.send(hdr, 2, author_response(1, []))
        else:
            conn.send(hdr, 2, author_response(1, ['groupinfo=su/admin']))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', type=int, default=4949)
    ap.add_argument('--key', default='secret')
    ap.add_argument('--mode', default='ok')
    ap.add_argument('--log', required=True)
    ap.add_argument('--once', type=int, default=0, help='exit after N connections')
    a = ap.parse_args()
    lf = open(a.log, 'a')

    def log(d):
        lf.write(json.dumps(d) + '\n')
        lf.flush()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', a.port))
    srv.listen(4)
    print('listening', a.port, a.mode, flush=True)
    n = 0
    while not a.once or n < a.once:
        c, _ = srv.accept()
        n += 1
        log({'conn': n})
        try:
            handle(Conn(c, a.key.encode(), log, a.mode), a.mode)
        finally:
            c.close()


if __name__ == '__main__':
    sys.exit(main())
