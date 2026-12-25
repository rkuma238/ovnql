#!/usr/bin/env python3
"""A tiny IPv6 host on a raw socket, for kernels built without IPv6.

  v6host.py serve IFACE MAC IP[,IP...]            answer neighbour discovery, ping and TCP (refused)
  v6host.py ping  IFACE MAC SRC DST GATEWAY [PORT]   exit 0 on a reply; with PORT, "refused" counts as reached
"""
import ipaddress
import socket
import struct
import sys
import time

A = lambda t: ipaddress.IPv6Address(t).packed
M = lambda t: bytes.fromhex(t.replace(":", ""))


def csum(src, dst, proto, data):
    p = src + dst + struct.pack("!II", len(data), proto) + data
    p += b"\0" * (len(p) % 2)
    s = sum(struct.unpack(f"!{len(p) // 2}H", p))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return struct.pack("!H", ~s & 0xFFFF)


def frame(em, dm, src, dst, proto, data, at, hop=64):
    data = data[:at] + csum(src, dst, proto, data) + data[at + 2:]
    return dm + em + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(data), proto, hop) + src + dst + data


def tcp(sport, dport, seq, ack, flags):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 1000, 0, 0)


def sock(iface, timeout=None):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86DD))
    s.bind((iface, 0x86DD))
    s.settimeout(timeout)
    return s


def packets(s, until=None):
    while until is None or time.time() < until:
        try:
            p, meta = s.recvfrom(4000)
        except TimeoutError:
            continue
        if meta[2] != socket.PACKET_OUTGOING and len(p) >= 62 and p[12:14] == b"\x86\xdd":
            yield p[6:12], p[22:38], p[38:54], p[20], p[54:54 + struct.unpack("!H", p[18:20])[0]]


def serve(iface, mac, ips):
    s, mac, ips = sock(iface), M(mac), {A(i) for i in ips.split(",")}
    for em, src, dst, proto, d in packets(s):
        if proto == 58 and d[0] == 135 and d[8:24] in ips:
            na = b"\x88\0\0\0\x60\0\0\0" + d[8:24] + b"\x02\x01" + mac
            s.send(frame(mac, em, d[8:24], src, 58, na, 2, 255))
        elif dst not in ips:
            continue
        elif proto == 58 and d[0] == 128:
            s.send(frame(mac, em, dst, src, 58, b"\x81\0\0\0" + d[4:], 2))
        elif proto == 6 and d[13] & 0x12 == 2:
            sp, dp, seq = struct.unpack("!HHI", d[:8])
            s.send(frame(mac, em, dst, src, 6, tcp(dp, sp, 0, seq + 1, 0x14), 16))


def ping(iface, mac, src, dst, gw, port=None):
    s, em, a, b = sock(iface, 0.2), M(mac), A(src), A(dst)
    near = A(dst) if ipaddress.ip_address(dst) in ipaddress.ip_network(src + "/64", strict=False) else A(gw)
    ns = b"\x87\0\0\0\0\0\0\0" + near + b"\x01\x01" + em
    s.send(frame(em, b"\x33\x33\xff" + near[-3:], a, A("ff02::1:ff00:0")[:13] + near[-3:], 58, ns, 2, 255))
    hw = next((d[-6:] for _, _, _, p, d in packets(s, time.time() + 1) if p == 58 and d[0] == 136 and d[8:24] == near), None)
    if hw is None:
        print("no neighbour")
        return 1
    if port:
        sp = 20000 + time.time_ns() % 40000
        s.send(frame(em, hw, a, b, 6, tcp(sp, int(port), 7, 0, 2), 16))
        ok = any(p == 6 and x == b and struct.unpack("!HH", d[:4]) == (int(port), sp) and d[13] & 4 for _, x, _, p, d in packets(s, time.time() + 1))
        print("refused" if ok else "timeout")
    else:
        tag = struct.pack("!HH", time.time_ns() & 0xFFFF, 1)
        s.send(frame(em, hw, a, b, 58, b"\x80\0\0\0" + tag + b"ovnql", 2))
        ok = any(p == 58 and d[0] == 129 and d[4:8] == tag for _, x, _, p, d in packets(s, time.time() + 1))
        print("reply" if ok else "timeout")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit({"serve": serve, "ping": ping}[sys.argv[1]](*sys.argv[2:]))
