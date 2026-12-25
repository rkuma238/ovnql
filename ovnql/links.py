"""Which address sets, NAT rules and load balancers cover each port's IP."""
from __future__ import annotations

from .paths import addr, net
from .ranges import split_vip

COLS = {"port": "VARCHAR", "ip": "VARCHAR", "kind": "VARCHAR", "name": "VARCHAR", "entry": "VARCHAR", "detail": "VARCHAR", "uuid": "VARCHAR"}


class Index:
    """IP -> entries containing it, by hashing on prefix length (no pairwise scan)."""

    def __init__(self):
        self.by_len = {}

    def add(self, cidr, item):
        n = net(cidr)
        if n is not None:
            self.by_len.setdefault((n.version, n.prefixlen), {}).setdefault(int(n.network_address), []).append(item)

    def find(self, ip):
        value, bits = int(ip), ip.max_prefixlen
        for (version, plen), nets in self.by_len.items():
            if version == ip.version:
                shift = bits - plen
                yield from nets.get(value >> shift << shift, ())


def build_index(data, names):
    ix = Index()
    for name, entries in names.sets.items():
        for e in entries:
            ix.add(e, ("address set", name, e, None, None))
    for n in data.get(("ovn_nb", "NAT"), []):
        what = f"{n['type']} {n['logical_ip']} <-> {n['external_ip']}"
        ix.add(n["logical_ip"], ("nat", n["external_ip"], n["logical_ip"], what, n["_uuid"]))
        if n["type"] != "snat":
            ix.add(n["external_ip"], ("nat", n["external_ip"], n["external_ip"], what, n["_uuid"]))
    for d in data.get(("ovn_nb", "DNS"), []):
        for name, answer in d["records"].items():
            for x in answer.split():
                ix.add(x, ("dns", name, x, f"{name} resolves to it ({x})", d["_uuid"]))
    for b in data.get(("ovn_nb", "Load_Balancer"), []):
        for vip, backends in b["vips"].items():
            ix.add(split_vip(vip)[0], ("load balancer", b["name"], vip, f"VIP {vip} -> {backends}", b["_uuid"]))
            for x in filter(None, backends.split(",")):
                ix.add(split_vip(x)[0], ("load balancer", b["name"], x.strip(), f"backend {x.strip()} of VIP {vip}", b["_uuid"]))
    return ix


def ip_links(data, names):
    ix, out = build_index(data, names), []
    for port, (_, ips, _) in names.ports.items():
        for ip in ips:
            a = addr(ip)
            if a is not None:
                out += [dict(zip(COLS, (port, ip, *item))) for item in ix.find(a)]
    return out
