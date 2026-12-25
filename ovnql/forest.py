"""The command forest: each leaf names one handler, imported only when invoked.

Adding a command = one leaf here + one `@handler` function in ovnql/handlers/.
"""
from __future__ import annotations

import difflib
import importlib

from .engine import OvnqlError


class Leaf:
    def __init__(self, target, help, needs="", sb="", ic=""):
        # sb: handler to use in --mode sb when the main one needs NB
        # ic: handler to use for OVN-IC databases ("same" reuses target)
        self.target, self.help, self.needs, self.sb, self.ic = target, help, needs.split(), sb, ic

    def load(self, target=None):
        module, func = (target or self.target).split(":")
        return getattr(importlib.import_module(f"ovnql.handlers.{module}"), func)


FOREST = {
    "show": {
        "find": Leaf("reports:find", "what is this IP, subnet, IP range, MAC, name or UUID, and what is it connected to", ic="ic:find"),
        # cloud-style shortcuts
        "vpc": Leaf("reports:vpc", "VPCs (routers and their subnets in OVN; federated transit switches in OVN-IC)", ic="ic:vpc"),
        "subnet": Leaf("reports:subnet", "subnets (switches in OVN; connected routes per AZ in OVN-IC)", ic="ic:subnet"),
        # switching
        "sw": Leaf("reports:sw", "all switches; with a name: its ports, routers, ACLs, groups, address sets", ic="ic:sw"),
        "ports": Leaf("switching:ports", "ports with IPs, MAC, state and chassis", ic="ic:ports"),
        "port": Leaf("reports:port", "one port: switch, gateway, groups, ACLs, address sets, NAT, LB", ic="ic:port"),
        "lineage": Leaf("switching:lineage", "port group -> port -> IP -> switch -> chassis"),
        "port-groups": Leaf("reports:port_groups", "all port groups; with a name: members, ACLs, where used, SB copies"),
        "address-sets": Leaf("reports:address_sets", "all address sets; with a name: matching ports, where used, NB/SB difference", ic="ic:address_sets"),
        "all": Leaf("reports:everything", "one page with every switch, router, LB, PBR, NAT, DNS, DHCP, ACL, ...", ic="ic:everything"),
        "dns": Leaf("switching:dns", "DNS names OVN answers, and what they resolve to"),
        "dhcp": Leaf("switching:dhcp", "DHCP subnets, gateways, DNS, MTU", "nb", sb="sbonly:dhcp"),
        # routing
        "routers": Leaf("reports:routers", "all routers; with a name: neighbors, routes, PBR, NAT, LB", ic="ic:routers"),
        "interfaces": Leaf("routing:interfaces", "router interfaces, their networks and who is behind them", "nb", sb="sbonly:interfaces"),
        "neighbors": Leaf("routing:neighbors", "which router or host sits on each interface", "nb", sb="sbonly:neighbors"),
        "route-chassis": Leaf("routing:route_chassis", "which chassis hosts each gateway"),
        "routes": Leaf("routing:routes", "routing table with next-hop device; --ip does a lookup", ic="ic:routes"),
        "path": Leaf("routing:path", "hop-by-hop path between a port and an IP, with tunnels; a port range shows which ports get through", "nb"),
        "bgp": Leaf("routing:bgp", "routes learned or advertised by dynamic routing", "sb"),
        "pbr": Leaf("routing:pbr", "policy-based routing in plain IPs", "nb", sb="sbonly:pbr"),
        "nat": Leaf("routing:nat", "SNAT, DNAT and floating IPs", "nb", sb="sbonly:nat"),
        "no-nat": Leaf("routing:no_nat", "NAT exemptions and bypasses", "nb", sb="sbonly:nat"),
        "lb": Leaf("routing:lb", "load balancer VIPs and backends", "nb", sb="sbonly:lb"),
        "bfd": Leaf("routing:bfd", "BFD sessions"),
        # security
        "acl": Leaf("security:acl", "ACLs by switch, port, group or action; --compiled reads them from SB"),
        "qos": Leaf("security:qos", "QoS rules", "nb", sb="sbonly:qos"),
        # service function chaining
        "sfc": {
            "groups": Leaf("sfc:groups", "function groups, active function, fallback", "nb", sb="sbonly:sfc_flows"),
            "functions": Leaf("sfc:functions", "network functions, ports, chassis, health", "nb", sb="sbonly:sfc_monitors"),
            "path": Leaf("sfc:path", "which traffic goes through which function, hop by hop", "nb", sb="sbonly:sfc_flows"),
            "flows": Leaf("sfc:flows", "compiled SFC redirect flows", "sb"),
        },
        # flows
        "flows": Leaf("flows:flows", "logical flows with OpenFlow cookies", "sb"),
        "label": Leaf("reports:label", "ACL label, conntrack label or tag -> the ACL, function or object behind it", ic="ic:label"),
        "cookie": Leaf("flows:cookie", "br-int cookie -> flow -> originating NB rule", "sb"),
        "trace": Leaf("flows:trace", "NB rules for a port vs. compiled flows vs. chassis", "nb sb"),
        # overlay
        "macs": Leaf("overlay:macs", "learned MACs (FDB)", "sb"),
        "arp": Leaf("overlay:arp", "IP to MAC bindings"),
        "stretched": Leaf("overlay:stretched", "localnet, vtep, remote and external ports"),
        "physical-switches": Leaf("overlay:physical_switches", "physical networks, bridges, VTEPs"),
        "vpn": Leaf("overlay:vpn", "tunnels between chassis and IPsec state", "sb"),
        "tunnels": Leaf("overlay:tunnels", "VNI to switch/router map with tunnel endpoints", "sb", ic="ic:tunnels"),
        "chassis": Leaf("overlay:chassis", "hypervisors, tunnels, config lag", "sb", ic="ic:gateways"),
        # OVN-IC
        "az": Leaf("ic:az", "OVN-IC availability zones, gateways, ports and routes", "sb", ic="ic:az"),
        "gateways": Leaf("ic:gateways", "OVN-IC gateways, availability zones and tunnel endpoints", "sb", ic="ic:gateways"),
        # system
        "config": Leaf("system:config", "NB_Global and SB_Global settings", ic="ic:config"),
        "sync": Leaf("system:sync", "how far northd and each chassis have caught up", ic="ic:sync"),
        "drift": Leaf("system:drift", "problems: unbound ports, dangling refs, dead SFC", ic="ic:drift"),
        "tables": Leaf("system:tables", "tables and views you can query", ic="same"),
        "schema": Leaf("system:schema", "columns of a table or view", ic="same"),
    },
    "verify": Leaf("security:verify", "verify ACLs (IPv4 & IPv6, src outbound + dst inbound, cookies) between two ports", "nb"),
    "trace": Leaf("trace:trace", "full hop-by-hop trace (switches, routers, hosts, tunnels, ACLs, ECMP/routes, RC HA, NAT, PBR, tcpdump)", "nb"),
    "sql": Leaf("query:sql", "run one SELECT over ovn_nb.*, ovn_sb.*, ovn_views.*", ic="same"),
}
ALIASES = {"sh": "show", "check": "verify", "test": "verify", "acl-check": "verify", "verify-acl": "verify",
           "rc": "route-chassis", "phys": "physical-switches", "switches": "sw", "switch": "sw",
           "vpcs": "vpc", "subnets": "subnet",
           "transit-switches": "sw", "transit-switch": "sw", "ts": "sw",
           "router": "routers", "transit-routers": "routers", "transit-router": "routers", "tr": "routers",
           "acls": "acl", "port-group": "port-groups", "address-set": "address-sets", "address-groups": "address-sets", "address-group": "address-sets", "pg": "port-groups", "as": "address-sets", "labels": "label", "tags": "label", "tag": "label", "route": "routes", "interface": "interfaces", "neighbor": "neighbors",
           "azs": "az", "availability-zone": "az", "availability-zones": "az", "gateway": "gateways", "gw": "gateways"}


def resolve(words):
    """Walk the forest. Returns (path, leaf, remaining words)."""
    node, path, words = FOREST, [], list(words)
    while isinstance(node, dict):
        if not words or words[0].startswith("-"):
            raise OvnqlError(f"incomplete command {' '.join(path) or '(empty)'!r}. Next: {', '.join(node)}")
        w = words.pop(0)
        w = w if w in node else ALIASES.get(w, w)
        if w not in node:
            hint = difflib.get_close_matches(w, node, 3)
            raise OvnqlError(f"unknown command {' '.join([*path, w])!r}. " +
                             (f"Did you mean: {', '.join(hint)}?" if hint else f"Choose from: {', '.join(node)}"))
        path.append(w)
        node = node[w]
    return path, node, words


def leaves(node=None, path=()):
    for k, v in (FOREST if node is None else node).items():
        if isinstance(v, dict):
            yield from leaves(v, (*path, k))
        else:
            yield (*path, k), v


def tree(node=None, pad=""):
    out, items = [], list((FOREST if node is None else node).items())
    for i, (k, v) in enumerate(items):
        last = i == len(items) - 1
        text = "" if isinstance(v, dict) else f"  {v.help}  [{v.target}]"
        out.append(f"{pad}{'└─ ' if last else '├─ '}{k}{text}")
        if isinstance(v, dict):
            out += tree(v, pad + ("   " if last else "│  "))
    return out
