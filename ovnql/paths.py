"""Routing table, router adjacency and hop-by-hop packet path with tunnels.

`walk()` predicts the forward path of a new connection the way OVN compiles it:
switch ACLs (and SFC) -> router DNAT, route lookup, policy -> next device. All
distributed routing happens on the chassis the packet is on, so a tunnel hop
carries the key of the datapath where the *output* port lives.
"""
from __future__ import annotations

import ipaddress as ipa
import re

from .match import resolve
from .ranges import ip_match, ip_norm, port_match, port_spans, split_vip


def addr(text):
    try:
        return ipa.ip_address(text.split("/")[0])
    except (ValueError, AttributeError):
        return None


def net(text):
    try:
        return ipa.ip_network(text, strict=False)
    except ValueError:
        return None


def inside(ip, n):
    return n is not None and ip is not None and ip.version == n.version and ip in n


UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _chassis_label(c):
    return c["hostname"] if UUID_RE.match(c["name"] or "") and c.get("hostname") else c["name"]


class Net:
    """Indexed topology."""

    def __init__(self, data, names):
        self.names, g = names, lambda s, t: data.get((s, t), [])
        self.chassis_by_uuid = {c["_uuid"]: _chassis_label(c) for c in g("ovn_sb", "Chassis")}
        encaps = {e["_uuid"]: e for e in g("ovn_sb", "Encap")}
        self.encap = {_chassis_label(c): next(((encaps[e]["type"], encaps[e]["ip"]) for e in c["encaps"] if e in encaps), (None, None)) for c in g("ovn_sb", "Chassis")}
        self.key, sb_name = {}, {}
        for d in g("ovn_sb", "Datapath_Binding"):
            sb_name[d["_uuid"]] = d["external_ids"].get("name")
            nb = d["nb_uuid"] or d["external_ids"].get("logical-switch") or d["external_ids"].get("logical-router")
            self.key[nb] = d["tunnel_key"]
        self.pb = {p["logical_port"]: p for p in g("ovn_sb", "Port_Binding")}
        pb_uuid = {p["_uuid"]: p["logical_port"] for p in g("ovn_sb", "Port_Binding")}
        lsp = {p["_uuid"]: p for p in g("ovn_nb", "Logical_Switch_Port")}
        lrp = {p["_uuid"]: p for p in g("ovn_nb", "Logical_Router_Port")}
        self.switches = {s["name"]: {**s, "port_rows": [lsp[u] for u in s["ports"] if u in lsp]} for s in g("ovn_nb", "Logical_Switch")}
        self.routers = {r["name"]: {**r, "port_rows": [lrp[u] for u in r["ports"] if u in lrp]} for r in g("ovn_nb", "Logical_Router")}
        self.switch_of = {p["name"]: s for s, v in self.switches.items() for p in v["port_rows"]}
        self.router_of = {p["name"]: r for r, v in self.routers.items() for p in v["port_rows"]}
        self.lsp = {p["name"]: p for p in lsp.values()}
        self.lrp = {p["name"]: p for p in lrp.values()}
        self.attach = {p["options"].get("router-port"): p["name"] for p in lsp.values() if p["type"] == "router"}
        routes = {r["_uuid"]: r for r in g("ovn_nb", "Logical_Router_Static_Route")}
        self.bfd = {b["_uuid"]: b for b in g("ovn_nb", "BFD")}
        self.static = {r: [routes[u] for u in v["static_routes"] if u in routes] for r, v in self.routers.items()}
        self.learned = {}
        for r in g("ovn_sb", "Learned_Route"):
            self.learned.setdefault(sb_name.get(r["datapath"]), []).append({**r, "port": pb_uuid.get(r["logical_port"])})
        self.macs = {}
        for m in g("ovn_sb", "MAC_Binding"):
            self.macs.setdefault(m["logical_port"], {})[ip_norm(m["ip"])] = m["mac"]
        self.data = data
        self.has_sb = bool(self.chassis_by_uuid)

    # -- lookups -----------------------------------------------------------
    def chassis(self, port):
        p = self.pb.get(port)
        return self.chassis_by_uuid.get(p["chassis"]) if p else None

    def port_key(self, port):
        p = self.pb.get(port)
        return p["tunnel_key"] if p else None

    def ips(self, port):
        return self.names.ports.get(port, ([], [], False))[1]

    def lrp_ips(self, p):
        return [ip_norm(n.split("/")[0]) for n in p["networks"]]

    def interface_for(self, router, ip):
        """The router interface whose subnet holds ip."""
        best = None
        for p in self.routers[router]["port_rows"]:
            for n in p["networks"]:
                if inside(ip, net(n)) and (best is None or net(n).prefixlen > best[1]):
                    best = (p["name"], net(n).prefixlen)
        return best[0] if best else None

    def owner(self, lrp_name, ip):
        """Who answers for ip beyond a router interface: (type, device, port)."""
        p = self.lrp.get(lrp_name)
        if not p:
            return None
        peers = [p["peer"]] if p["peer"] else [n for n, q in self.lrp.items() if q["peer"] == lrp_name]
        for q in peers:
            if q in self.lrp and str(ip) in self.lrp_ips(self.lrp[q]):
                return ("router", self.router_of.get(q), q)
        sw = self.switch_of.get(self.attach.get(lrp_name))
        if not sw:
            return None
        external = None
        for port in self.switches[sw]["port_rows"]:
            if port["type"] == "router":
                q = port["options"].get("router-port")
                if q != lrp_name and q in self.lrp and str(ip) in self.lrp_ips(self.lrp[q]):
                    return ("router", self.router_of.get(q), q)
            elif str(ip) in self.ips(port["name"]):
                return ("port", sw, port["name"])
            elif port["type"] in ("localnet", "vtep", "l2gateway", "remote"):
                external = external or ("external", port["options"].get("network_name") or port["type"], port["name"])
        return external

    def routes(self, router, table=None):
        """Every route with northd's own ranking. Highest rank wins."""
        out = []

        def add(origin, prefix, hop, port, policy="dst-ip", rtable="", offset=0, state="active", uuid=None, bfd=None):
            n = net(prefix)
            if n is None:
                return
            ip = addr(hop) if hop else None
            if port is None and ip is not None:
                port = self.interface_for(router, ip)
                if port is None:
                    state = "invalid: next hop not on any interface"
            who = self.owner(port, ip) if ip is not None and port else None
            rank = n.prefixlen * 12 + (0 if policy == "src-ip" else offset)
            out.append({"router": router, "route_table": rtable or "main", "prefix": str(n), "origin": origin, "policy": policy, "next_hop_ip": hop or None, "interface": port,
                        "next_hop_type": "discard" if hop == "discard" else "connected" if origin == "connected" else who[0] if who else "unknown" if hop else "interface",
                        "next_hop_device": who[1] if who else None, "next_hop_port": who[2] if who else None, "rank": rank, "state": state, "bfd": bfd, "uuid": uuid})

        for p in self.routers[router]["port_rows"]:
            if p["enabled"] is not False:
                for n in p["networks"]:
                    add("connected", n, None, p["name"], offset=6, uuid=p["_uuid"])
        for r in self.static[router]:
            b = self.bfd.get(r["bfd"])
            down = b and b["dst_ip"] == r["nexthop"] and (b["status"] or "down") in ("down", "admin_down")
            hop = ip_norm(r["nexthop"])
            add("static", r["ip_prefix"], hop, r["output_port"], r["policy"] or "dst-ip", r["route_table"] or "", 10 if r["options"].get("override-connected") == "true" else 4,
                "inactive: BFD down" if down else "active", r["_uuid"], b and (b["status"] or "down"))
        for r in self.learned.get(router, []):
            add("learned", r["ip_prefix"], ip_norm(r["nexthop"]), r["port"], offset=2, uuid=r["_uuid"])
        groups = {}
        for r in out:
            if r["state"] == "active":
                groups.setdefault((r["route_table"], r["prefix"], r["policy"]), []).append(r)
        for rs in groups.values():
            top = max(r["rank"] for r in rs)
            n = sum(r["rank"] == top for r in rs)
            for r in rs:
                r["ecmp_paths"] = n if r["rank"] == top else 1
                if r["rank"] < top:
                    r["state"] = "shadowed by " + next(x["origin"] for x in rs if x["rank"] == top) + " route"
        for r in out:
            r.setdefault("ecmp_paths", 0)
        return [r for r in out if table is None or r["route_table"] == table]

    def lookup(self, router, dst, src=None, table="main"):
        """Longest-prefix match, as northd orders it. Returns all equal-cost winners."""
        hits = [r for r in self.routes(router, None) if r["state"] == "active" and (r["route_table"] == table or r["origin"] in ("connected", "learned"))
                and inside(dst if r["policy"] == "dst-ip" else src, net(r["prefix"]))]
        top = max((r["rank"] for r in hits), default=None)
        return [r for r in hits if r["rank"] == top]

    def gateway(self, lrp_name):
        """Active chassis if this is a distributed gateway port."""
        return self.chassis("cr-" + lrp_name)

    def is_gateway(self, lrp_name):
        p = self.lrp[lrp_name]
        return bool(p["gateway_chassis"] or p["ha_chassis_group"])


ROUTE_COLS = {"router": "VARCHAR", "route_table": "VARCHAR", "prefix": "VARCHAR", "origin": "VARCHAR", "policy": "VARCHAR", "next_hop_ip": "VARCHAR", "interface": "VARCHAR",
              "next_hop_type": "VARCHAR", "next_hop_device": "VARCHAR", "next_hop_port": "VARCHAR", "ecmp_paths": "BIGINT", "state": "VARCHAR", "bfd": "VARCHAR", "rank": "BIGINT", "uuid": "VARCHAR"}
NEIGHBOR_COLS = {"router": "VARCHAR", "interface": "VARCHAR", "interface_ip": "VARCHAR[]", "neighbor_type": "VARCHAR", "neighbor": "VARCHAR", "neighbor_interface": "VARCHAR",
                 "neighbor_ip": "VARCHAR[]", "neighbor_mac": "VARCHAR", "via": "VARCHAR", "vni": "BIGINT", "neighbor_chassis": "VARCHAR", "tunnel_ip": "VARCHAR", "used_by_routes": "BIGINT"}


def route_table(n):
    return ROUTE_COLS, [r for name in sorted(n.routers) for r in n.routes(name)]


def router_neighbors(n):
    rows = []
    for rname, r in sorted(n.routers.items()):
        routes = n.routes(rname)
        for p in r["port_rows"]:
            hops = {x["next_hop_ip"] for x in routes if x["interface"] == p["name"] and x["next_hop_ip"] and x["next_hop_ip"] != "discard"}
            known = set()

            def add(kind, who, port, ips, mac, via, key, ch):
                rows.append({"router": rname, "interface": p["name"], "interface_ip": p["networks"], "neighbor_type": kind, "neighbor": who, "neighbor_interface": port, "neighbor_ip": ips,
                             "neighbor_mac": mac, "via": via, "vni": key, "neighbor_chassis": ch, "tunnel_ip": n.encap.get(ch, (None, None))[1], "used_by_routes":
                             sum(x["next_hop_ip"] in ips and x["interface"] == p["name"] and x["state"] == "active" for x in routes)})

            def router(q, via, key):
                o = n.lrp[q]
                known.update(n.lrp_ips(o))
                owner = n.router_of.get(q)
                ch = n.chassis(q) or n.gateway(q) or n.routers[owner]["options"].get("chassis")
                add("router", owner, q, n.lrp_ips(o), o["mac"], via, key, ch)

            for q, o in n.lrp.items():
                if p["peer"] == q or o["peer"] == p["name"]:
                    router(q, "direct link", None)
            sw = n.switch_of.get(n.attach.get(p["name"]))
            if sw:
                s = n.switches[sw]
                key, via, phys = n.key.get(s["_uuid"]), f"switch {sw}", None
                for port in s["port_rows"]:
                    q = port["options"].get("router-port")
                    if port["type"] == "router" and q in n.lrp and q != p["name"]:
                        router(q, via, key)
                    elif port["type"] in ("localnet", "vtep", "l2gateway", "remote"):
                        tag = f" vlan {port['tag']}" if port["tag"] else ""
                        phys = (port["options"].get("network_name") or port["type"]) + tag
                    else:
                        known.update(n.ips(port["name"]))
                learned = n.macs.get(p["name"], {})
                if phys:
                    out = sorted((hops | {i for i in learned if addr(i) and not addr(i).is_link_local}) - known - set(n.lrp_ips(p)))
                    for ip in out:
                        add("external router" if ip in hops else "external host", phys, port=None, ips=[ip], mac=learned.get(ip), via=via, key=key, ch=None)
                    if not out:
                        add("physical network", phys, None, [], None, via, key, None)
    return NEIGHBOR_COLS, rows


# ---------------------------------------------------------------- packet walk
def num_match(value, items):
    if not items or items == ["any"]:
        return True
    return None if value is None else port_match(items, value)


ICMP = re.compile(r"icmp[46]?\.(type|code) (==|!=) (\d+|\{[\d, ]+\})")
FAMILY = {"icmp": {"icmp4", "icmp6", "icmp"}, "icmp4": {"icmp4", "icmp"}, "icmp6": {"icmp6", "icmp"}}


def term_match(t, pkt, port=None, side=None):
    """True, False or None (depends on something not given or not modelled)."""
    if t["resolution"] == "unparsed":
        return None
    checks = [t["ip_version"] in (None, pkt["dst"].version)]
    if side and t[side + "_bound"]:
        checks.append(port in t[side] or (None if any(x[0] == "@" for x in t[side]) else False))
        skip = "src" if side == "inport" else "dst"
    else:
        skip = None
    for f, k in (("src_ip", "src"), ("dst_ip", "dst")):
        if not (t["ip_from_port"] and k in t["ip_from_port"] and k == skip):
            checks.append(ip_match(t[f], pkt[k]) if t[f] else True)
    if t["proto"] not in ("ip", "any"):
        if pkt["proto"] is None:
            checks.append(None)
        elif pkt["proto"] != t["proto"] and t["proto"] not in FAMILY.get(pkt["proto"], ()):
            checks.append(False)
    other = t["other"]
    if pkt["proto"] == "icmp" and other:
        rest = []
        for part in other.split(" && "):
            m = ICMP.fullmatch(part)
            want = (128 if pkt["dst"].version == 6 else 8) if m and m[1] == "type" else 0
            if m:
                checks.append((want in {int(x) for x in re.findall(r"\d+", m[3])}) == (m[2] == "=="))
            else:
                rest.append(part)
        other = " && ".join(rest)
    checks += [num_match(pkt["dport"], t["port"]), num_match(pkt["sport"], t["src_port"])]
    if False in checks:
        return False
    return None if None in checks or other or t["missing_refs"] else True


HOP_COLS = {"step": "BIGINT", "device_type": "VARCHAR", "device": "VARCHAR", "in_port": "VARCHAR", "out_port": "VARCHAR", "action": "VARCHAR", "detail": "VARCHAR",
            "chassis": "VARCHAR", "src_ip": "VARCHAR", "dst_ip": "VARCHAR", "conditional": "BOOLEAN", "datapath": "VARCHAR", "ovs_metadata": "VARCHAR", "in_key": "VARCHAR", "out_key": "VARCHAR", "label": "BIGINT", "rules": "VARCHAR[]", "routes": "VARCHAR[]", "tunnel": "STRUCT(type VARCHAR, from_chassis VARCHAR, to_chassis VARCHAR, local_ip VARCHAR, remote_ip VARCHAR, vni BIGINT, in_port_key BIGINT, out_port_key BIGINT, geneve_option VARCHAR)"}


class Walk:
    def __init__(self, n, port, dst, proto=None, dport=None, sport=None, cache=None, src_ip=None, dst_port=None, gw_override=None, ecmp_index=0, lb_index=0):
        self.n, self.rows, self.cache = n, [], {} if cache is None else cache
        g = lambda t: {r["_uuid"]: r for r in n.data.get(("ovn_nb", t), [])}
        self.acl, self.pol, self.nat, self.pg, self.nfg, self.nf, self.lb, self.aset, self.lbg = map(g, (
            "ACL", "Logical_Router_Policy", "NAT", "Port_Group", "Network_Function_Group", "Network_Function", "Load_Balancer", "Address_Set", "Load_Balancer_Group"))
        self.svc_mon = {(m.get("ip"), m.get("port"), (m.get("protocol") or "tcp")): m.get("status") for m in n.data.get(("ovn_sb", "Service_Monitor"), [])}
        self.lsp_uuid = {p["_uuid"]: p["name"] for p in n.lsp.values()}
        self.pkt = {"src": addr(src_ip) if src_ip else None, "dst": addr(dst), "proto": proto, "dport": dport, "sport": sport}
        self.at = n.chassis(port) if port else None
        self.port = self.from_port = port
        self.dst_port = dst_port
        self.gw_override = gw_override or {}
        self.ecmp_index = ecmp_index
        self.lb_index = lb_index
        self.lb_hits = []
        self.here = n.switch_of.get(port) if port else None  # datapath the packet is in

    def _gw_for(self, lrp):
        return self.gw_override.get(lrp) or self.n.gateway(lrp)

    def terms(self, match):
        if match not in self.cache:
            self.cache[match] = resolve(match, self.n.names)
        return self.cache[match]

    # -- output ------------------------------------------------------------
    def hop(self, kind, device, i, o, action, detail="", rules=(), routes=()):
        inside_ovn = kind not in ("tunnel", "external")
        key = self.n.key.get((self.n.switches.get(self.here) or self.n.routers.get(self.here) or {}).get("_uuid")) if inside_ovn else None
        hexed = lambda p: None if (k := self.n.port_key(p)) is None else hex(k)
        self.rows.append({"step": len(self.rows) + 1, "device_type": kind, "device": device, "in_port": i, "out_port": o, "action": action, "detail": detail, "chassis": self.at,
                          "src_ip": str(self.pkt["src"]), "dst_ip": str(self.pkt["dst"]), "conditional": "may instead hit" in detail,
                          "datapath": self.here if inside_ovn else None, "ovs_metadata": None if key is None else hex(key), "in_key": hexed(i) if inside_ovn else None, "out_key": hexed(o) if inside_ovn else None,
                          "label": next((r["label"] for r in rules if r and r.get("label")), None), "rules": [r["_uuid"][:8] for r in rules if r], "routes": [f"{r['uuid'][:8]} {r['prefix']}" for r in routes if r["uuid"]], "tunnel": None})

    def tunnel(self, to, dp_uuid, dp_name, inkey, outkey, why, stay=False):
        """Record the encapsulation if the packet has to change chassis."""
        if not self.at or not to or to == self.at:
            return
        kind, lip = self.n.encap.get(self.at, (None, None))
        rip = self.n.encap.get(to, (None, None))[1]
        self.hop("tunnel", f"{self.at} -> {to}", None, None, "encapsulate", why)
        self.rows[-1]["tunnel"] = {"type": kind, "from_chassis": self.at, "to_chassis": to, "local_ip": lip, "remote_ip": rip, "vni": self.n.key.get(dp_uuid), "in_port_key": inkey, "out_port_key": outkey,
                                    "geneve_option": None if inkey is None or outkey is None else f"0x{(inkey << 16) | outkey:08x}"}
        if not stay:
            self.at = to

    # -- switch side -------------------------------------------------------
    def acl_eval(self, sw, port, direction):
        """First matching ACL. Returns (verdict, acl row or None, text)."""
        s = self.n.switches[sw]
        uuids = set(s["acls"])
        for g in self.pg.values():
            if any(self.n.switch_of.get(self.lsp_uuid.get(u)) == sw for u in g["ports"]):
                uuids |= set(g["acls"])
        want, side = ("from-lport", "inport") if direction == "out" else ("to-lport", "outport")
        rules = sorted((a for u in uuids if (a := self.acl.get(u)) and a["direction"] == want), key=lambda a: (a["tier"] or 0, -a["priority"]))
        skip_tier, maybe = None, []
        for a in rules:
            tier = a["tier"] or 0
            if tier == skip_tier:
                continue
            got = [term_match(t, self.pkt, port, side) for t in self.terms(a["match"])]
            if True in got:
                if a["action"] == "pass":
                    skip_tier = tier
                    continue
                text = f"ACL {direction} priority {a['priority']} {a['action']}" + (f" ({a['name']})" if a["name"] else "") + (f" label {a['label']}" if a["label"] else "") + f" [{a['_uuid'][:8]}]"
                return a["action"], a, text + self._maybe(maybe)
            if None in got:
                maybe.append(a)
        glob = next(iter(self.n.data.get(("ovn_nb", "NB_Global"), [])), {"options": {}})
        # northd drops unmatched traffic only when default_acl_drop is set.
        drop = glob["options"].get("default_acl_drop") == "true" and bool(rules)
        return ("drop" if drop else "allow"), None, f"no {direction} ACL matched, default {'drop' if drop else 'allow'}" + self._maybe(maybe)

    def _maybe(self, rules):
        if not rules:
            return ""
        return "; may instead hit " + ", ".join(f"priority {a['priority']} {a['action']} [{a['_uuid'][:8]}]" for a in rules[:3]) + (f" (+{len(rules) - 3} more)" if len(rules) > 3 else "") + ": needs --proto/--dport or packet state"

    def sfc(self, sw, acl, port, direction):
        """Follow the ACL's network function group. False = dropped."""
        g = self.nfg.get(acl["network_function_group"]) if acl else None
        if not g:
            return True
        dp = self.n.switches[sw]["_uuid"]
        members = [self.nf[u] for u in (g.get("network_function") or []) if u in self.nf]
        f = self.nf.get(g.get("network_function_active"))
        if not f and not self.n.has_sb and members:
            f = members[0]
        if not f:
            bypass = g.get("mode") == "vtap" or g.get("fallback") == "fail-open"
            mnames = ", ".join(m["name"] for m in members) if members else "none configured"
            self.hop("sfc", g["name"], None, None, "bypass" if bypass else "drop",
                     f"no active network function (members: {mnames}), " + ("fail-open" if bypass else "fail-close"), [acl])
            return bypass
        i, o = self.lsp_uuid.get(f["inport"]), self.lsp_uuid.get(f["outport"])
        nf_sw_i = self.n.switch_of.get(i)
        if g.get("mode") == "vtap":
            self.tunnel(self.n.chassis(i), dp, sw, self.n.port_key(port), self.n.port_key(i), f"mirrored copy for {f['name']}", stay=True)
            self.hop("sfc", f["name"], i, None, "mirror copy",
                     f"group {g['name']} (vtap, fallback={g.get('fallback') or 'fail-open'}) on {self.n.chassis(i) or 'unbound'}"
                     + (f", switch {nf_sw_i}" if nf_sw_i else "") + "; original continues", [acl])
            self.rows[-1]["chassis"] = self.n.chassis(i)
            return True
        first, second = (i, o) if direction == "out" else (o, i)
        self.tunnel(self.n.chassis(first), dp, sw, self.n.port_key(port), self.n.port_key(first), f"to network function {f['name']}")
        m_other = [m["name"] for m in members if m["_uuid"] != f["_uuid"]]
        extra = f", standby={','.join(m_other)}" if m_other else ""
        self.hop("sfc", f["name"], first, second, "redirect",
                 f"group {g['name']} (inline, fallback={g.get('fallback') or 'fail-close'}{extra})", [acl])
        if self.n.chassis(second):
            self.at = self.n.chassis(second)
        self.from_port = second  # OVN re-injects the packet from the function's other port
        return True

    def deliver(self, sw, in_port, port):
        """Hand the packet to a port on this switch, crossing chassis if needed."""
        self.here = sw
        s = self.n.switches[sw]
        if self.n.lsp.get(port, {}).get("enabled") is False:
            self.hop("switch", sw, in_port, port, "drop", f"port {port} is administratively disabled (enabled=false)")
            return False
        to = self.n.chassis(port)
        if self.n.has_sb and not to:
            self.hop("switch", sw, in_port, port, "drop", f"port {port} is not bound to any chassis")
            return False
        self.tunnel(to, s["_uuid"], sw, self.n.port_key(in_port), self.n.port_key(port), f"{port} lives on {to}")
        verdict, acl, text = self.acl_eval(sw, port, "in")
        if verdict in ("drop", "reject"):
            self.hop("switch", sw, in_port, port, verdict, text, [acl])
            return False
        if acl and acl["network_function_group"] and not self.sfc(sw, acl, in_port, "in"):
            return False
        self.tunnel(to, s["_uuid"], sw, self.n.port_key(self.from_port), self.n.port_key(port), f"back to {port}")
        self.hop("switch", sw, in_port, port, "deliver", text, [acl])
        self.hop("endpoint", port, port, None, "arrived", f"{self.pkt['dst']}")
        return True

    # -- the walk ----------------------------------------------------------
    def _ext_port_on(self, sw):
        for p in self.n.switches[sw]["port_rows"]:
            if p["type"] in ("localnet", "vtep", "l2gateway", "remote"):
                phys = p["options"].get("network_name") or p["type"]
                return p["name"], phys, p.get("tag")
        return None, None, None

    def _find_ingress(self):
        """Find where an external src_ip enters OVN to reach dst_port / dst_ip.
        Returns (mode, info_dict) where mode is 'router', 'switch_l2', 'router_direct', or 'switch_direct'."""
        n = self.n
        src, dst = self.pkt["src"], self.pkt["dst"]
        dp = self.dst_port
        if not dp:
            dp = next((p["name"] for p in n.lsp.values() if p["type"] != "router" and str(dst) in n.ips(p["name"])), None)
        sw_dst = n.switch_of.get(dp) if dp else None

        # Case 1: dst_port's own switch has an external/localnet port and src_ip is on its subnet (or no router)
        if sw_dst:
            ep, phys, tag = self._ext_port_on(sw_dst)
            r_ports = [p["options"].get("router-port") for p in n.switches[sw_dst]["port_rows"] if p["type"] == "router" and p["options"].get("router-port") in n.lrp]
            same_net = any(inside(src, net(x)) for rp in r_ports for x in n.lrp[rp]["networks"])
            if ep and (same_net or not r_ports):
                return "switch_l2", {"sw": sw_dst, "ext_port": ep, "phys": phys, "tag": tag, "dst_port": dp}

        # Case 2: walk outward from dst's router toward src_ip to locate the edge router + external switch
        r_start = None
        if sw_dst:
            r_ports = [p["options"].get("router-port") for p in n.switches[sw_dst]["port_rows"] if p["type"] == "router" and p["options"].get("router-port") in n.lrp]
            own = [rp for rp in r_ports if any(inside(dst, net(x)) for x in n.lrp[rp]["networks"])]
            lrp_dst = (own or r_ports or [None])[0]
            if lrp_dst:
                r_start = n.router_of.get(lrp_dst)
        if not r_start:
            # Check if dst is a DNAT/FIP or Load Balancer VIP on some router or switch
            for rname, r in n.routers.items():
                for u in r["nat"]:
                    x = self.nat.get(u)
                    if x and x["type"] != "snat" and addr(x["external_ip"]) == dst:
                        r_start = rname
                        break
                if r_start:
                    break
                for u in self.lbs(r):
                    b = self.lb.get(u)
                    if b and any(addr(split_vip(v)[0]) == dst for v in b["vips"]):
                        r_start = rname
                        break
                if r_start:
                    break
        if not r_start:
            for sw_name, sw_row in n.switches.items():
                for u in self.lbs(sw_row):
                    b = self.lb.get(u)
                    if b and any(addr(split_vip(v)[0]) == dst for v in b["vips"]):
                        r_ports = [p["options"].get("router-port") for p in sw_row["port_rows"] if p["type"] == "router" and p["options"].get("router-port") in n.lrp]
                        if r_ports:
                            r_start = n.router_of.get(r_ports[0])
                            break
                if r_start:
                    break

        if r_start:
            cur, seen = r_start, set()
            for _ in range(8):
                if cur in seen:
                    break
                seen.add(cur)
                best = n.lookup(cur, src, dst)
                if not best:
                    break
                out = best[0]["interface"]
                if not out or out not in n.lrp:
                    break
                sw = n.switch_of.get(n.attach.get(out))
                if sw:
                    ep, phys, tag = self._ext_port_on(sw)
                    if ep:
                        return "router", {"sw": sw, "ext_port": ep, "phys": phys, "tag": tag, "router": cur, "lrp": out}
                # Check if next hop is another OVN router
                peers = [n.lrp[out]["peer"]] if n.lrp[out]["peer"] else [q for q, v in n.lrp.items() if v["peer"] == out]
                if peers and peers[0] in n.lrp:
                    cur = n.router_of[peers[0]]
                    continue
                hop = addr(best[0]["next_hop_ip"]) if best[0]["next_hop_ip"] else src
                who = n.owner(out, hop)
                if who and who[0] == "router":
                    cur = who[1]
                    continue
                break

            # Fallback on r_start: any gateway LRP or LRP attached to an external switch
            for p in n.routers[r_start]["port_rows"]:
                sw = n.switch_of.get(n.attach.get(p["name"]))
                if sw:
                    ep, phys, tag = self._ext_port_on(sw)
                    if ep:
                        return "router", {"sw": sw, "ext_port": ep, "phys": phys, "tag": tag, "router": r_start, "lrp": p["name"]}
            for p in n.routers[r_start]["port_rows"]:
                if n.is_gateway(p["name"]):
                    return "router_direct", {"router": r_start, "lrp": p["name"]}

        # Case 3: scan all switches with an external port attached to any router that can route to dst
        for sw_name, sw_row in sorted(n.switches.items()):
            ep, phys, tag = self._ext_port_on(sw_name)
            if not ep:
                continue
            for p in sw_row["port_rows"]:
                if p["type"] == "router":
                    rp = p["options"].get("router-port")
                    if rp in n.lrp:
                        rname = n.router_of[rp]
                        if n.lookup(rname, dst, src):
                            return "router", {"sw": sw_name, "ext_port": ep, "phys": phys, "tag": tag, "router": rname, "lrp": rp}

        # Case 4: isolated VPC (no external/localnet port) — inject at dst's router or switch
        if r_start:
            r_ports = n.routers[r_start]["port_rows"]
            pick = next((p["name"] for p in r_ports if n.switch_of.get(n.attach.get(p["name"])) != sw_dst), r_ports[0]["name"] if r_ports else None)
            if pick:
                return "router_direct", {"router": r_start, "lrp": pick}
        if sw_dst and dp:
            return "switch_direct", {"sw": sw_dst, "dst_port": dp}
        return None, {}

    def _run_from_ip(self):
        n = self.n
        mode, info = self._find_ingress()
        if not mode:
            self.hop("external", str(self.pkt["src"]), None, None, "drop", f"no ingress path in OVN from {self.pkt['src']} to {self.pkt['dst']}")
            return self.rows

        if mode == "switch_l2":
            sw, ep, phys, tag, dp = info["sw"], info["ext_port"], info["phys"], info["tag"], info["dst_port"]
            self.at = n.chassis(dp)
            tstr = f" vlan {tag}" if tag else ""
            self.hop("external", f"{phys}{tstr}", None, ep, "enter", f"external IP {self.pkt['src']} enters switch {sw} via {ep}")
            self.from_port = ep
            self.deliver(sw, ep, dp)
            return self.rows

        if mode == "router":
            sw, ep, phys, tag, rname, lrp = info["sw"], info["ext_port"], info["phys"], info["tag"], info["router"], info["lrp"]
            r = n.routers[rname]
            gw = self._gw_for(lrp) if n.is_gateway(lrp) else (self.gw_override.get(lrp) or n.chassis(lrp) or r["options"].get("chassis"))
            ep_row = n.lsp.get(ep) or {}
            remote_ch = n.chassis(ep) if ep_row.get("type") == "remote" else None
            tstr = f" vlan {tag}" if tag else ""
            self.here = sw
            lsp_r = n.attach.get(lrp)
            if remote_ch and gw and remote_ch != gw:
                self.at = remote_ch
                self.hop("external", f"{phys}{tstr}", None, ep, "enter", f"external IP {self.pkt['src']} arrives from remote AZ chassis {remote_ch} via {ep} on {sw} -> local RC node {gw}")
                verdict, acl, text = self.acl_eval(sw, ep, "out")
                if verdict in ("drop", "reject"):
                    self.hop("switch", sw, ep, lsp_r, verdict, text, [acl])
                    return self.rows
                self.hop("switch", sw, ep, lsp_r, "forward", text, [acl])
                if acl and acl.get("network_function_group") and not self.sfc(sw, acl, ep, "out"):
                    return self.rows
                self.tunnel(gw, n.switches[sw]["_uuid"], sw, n.port_key(ep), n.port_key(lsp_r), f"transit switch to local RC node {gw}")
            else:
                self.at = gw
                self.hop("external", f"{phys}{tstr}", None, ep, "enter", f"external IP {self.pkt['src']} enters OVN at RC/gateway node {gw or 'unbound'} via {ep} on switch {sw}")
                verdict, acl, text = self.acl_eval(sw, ep, "out")
                if verdict in ("drop", "reject"):
                    self.hop("switch", sw, ep, lsp_r, verdict, text, [acl])
                    return self.rows
                self.hop("switch", sw, ep, lsp_r, "forward", text, [acl])
                if acl and acl.get("network_function_group") and not self.sfc(sw, acl, ep, "out"):
                    return self.rows
            self.from_port = ep
            self.route(lrp, n.port_key(ep))
            return self.rows

        if mode == "router_direct":
            rname, lrp = info["router"], info["lrp"]
            r = n.routers[rname]
            gw = self._gw_for(lrp) if n.is_gateway(lrp) else (self.gw_override.get(lrp) or n.chassis(lrp) or r["options"].get("chassis"))
            self.at = gw
            self.hop("external", str(self.pkt["src"]), None, lrp, "enter", f"no external/localnet switch configured; entering router {rname} on {lrp}")
            self.route(lrp, None)
            return self.rows

        # switch_direct
        sw, dp = info["sw"], info["dst_port"]
        self.at = n.chassis(dp)
        self.hop("external", str(self.pkt["src"]), None, None, "enter", f"no external/localnet switch configured; entering switch {sw}")
        self.deliver(sw, None, dp)
        return self.rows

    def run(self):
        n = self.n
        if self.port is None and self.pkt["src"] is not None:
            return self._run_from_ip()
        if self.port not in n.switch_of:
            raise KeyError(self.port)
        ips = [i for i in map(addr, n.ips(self.port)) if i and i.version == self.pkt["dst"].version]
        self.pkt["src"] = ips[0] if ips else None
        sw = n.switch_of[self.port]
        self.hop("endpoint", self.port, None, self.port, "send", f"switch {sw}")
        if not ips:
            self.rows[-1].update(action="drop", detail=f"port has no IPv{self.pkt['dst'].version} address")
            return self.rows
        if self.n.lsp.get(self.port, {}).get("enabled") is False:
            self.rows[-1].update(action="drop", detail=f"port {self.port} is administratively disabled (enabled=false)")
            return self.rows
        if n.has_sb and not self.at:
            self.rows[-1].update(action="drop", detail="port is not bound to any chassis")
            return self.rows
        verdict, acl, text = self.acl_eval(sw, self.port, "out")
        if verdict in ("drop", "reject"):
            self.hop("switch", sw, self.port, None, verdict, text, [acl])
            return self.rows
        if self.vip([self.lb[u] for u in self.lbs(n.switches[sw]) if u in self.lb], "switch " + sw, sw) is False:
            return self.rows
        local = next((p["name"] for p in n.switches[sw]["port_rows"] if p["type"] != "router" and str(self.pkt["dst"]) in n.ips(p["name"])), None)
        gw = None if local else self.pick_router(sw)
        out = local or (n.attach.get(gw) if gw else None)
        if not out:
            unknown = [p["name"] for p in n.switches[sw]["port_rows"] if p["type"] in ("localnet", "vtep") or n.names.ports.get(p["name"], (0, 0, False))[2]]
            sw_dst = n.switch_of.get(self.dst_port) if self.dst_port else None
            if sw_dst and sw_dst != sw:
                why_disc = f"disconnected subnet: switch {sw} has no router attached to reach {self.pkt['dst']} on switch {sw_dst}"
            else:
                why_disc = f"disconnected subnet: switch {sw} has no router attached and no local port owns {self.pkt['dst']}"
            self.hop("switch", sw, self.port, ",".join(unknown) or None, "flood" if unknown else "drop", why_disc)
            return self.rows
        self.hop("switch", sw, self.port, out, "forward", text, [acl])
        if not self.sfc(sw, acl, self.port, "out"):
            return self.rows
        if local:
            self.deliver(sw, self.from_port, local)
            return self.rows
        self.route(gw, self.n.port_key(self.from_port))
        return self.rows

    def lbs(self, row):
        out = list(row["load_balancer"])
        for g in row["load_balancer_group"]:
            out += self.lbg[g]["load_balancer"] if g in self.lbg else []
        return out

    def unanswered(self, sw, host):
        """A VIP on the sender's subnet needs an owner: a port, or a router that has the same load balancer."""
        near = [p for p in self.n.switches[sw]["port_rows"] if p["type"] == "router" and p["options"].get("router-port") in self.n.lrp]
        lrps = [self.n.lrp[p["options"]["router-port"]] for p in near]
        if not any(inside(addr(host), net(x)) for p in lrps for x in p["networks"]):
            return False
        if any(host in self.n.ips(p["name"]) for p in self.n.switches[sw]["port_rows"]):
            return False
        vips = [split_vip(v)[0] for p in lrps for u in self.lbs(self.n.routers[self.n.router_of[p["name"]]]) if u in self.lb for v in self.lb[u]["vips"]]
        return host not in vips

    def vip(self, lbs, where, switch=None):
        for b in lbs:
            proto_b = b.get("protocol") or "tcp"
            opts = b.get("options") or {}
            for vip, backends in b["vips"].items():
                host, port = split_vip(vip)
                if addr(host) != self.pkt["dst"] or (port and self.pkt["dport"] is not None and int(port) != self.pkt["dport"]):
                    continue
                if port and self.pkt["proto"] not in (None, proto_b):
                    continue
                if switch and self.unanswered(switch, host):
                    self.hop("load-balancer", b["name"], None, None, "drop", f"{vip} is inside the sender's own subnet and nothing answers {'ND' if ':' in host else 'ARP'} for it; use a VIP outside the subnet or attach the load balancer to the router")
                    return False
                all_be = [x.strip() for x in (backends or "").split(",") if x.strip()]
                if not all_be:
                    act = "reject" if opts.get("reject") == "true" else "drop"
                    self.hop("load-balancer", b["name"], None, None, act, f"{vip} on {where} has no backends ({act})", [b])
                    return False
                # Check SB Service_Monitor health status per backend if present
                be_info = []
                for be in all_be:
                    bh, bp = split_vip(be)
                    st = self.svc_mon.get((bh, int(bp) if bp.isdigit() else None, proto_b))
                    be_info.append({"addr": be, "ip": bh, "port": int(bp) if bp.isdigit() else None, "health": st})
                healthy = [x for x in be_info if x["health"] != "offline"]
                pool = healthy or be_info
                chosen = pool[self.lb_index % len(pool)]
                bh, bp = split_vip(chosen["addr"])
                self.lb_hits.append({
                    "name": b["name"], "where": where, "vip": vip, "protocol": proto_b,
                    "backends": be_info, "active_count": len(pool), "chosen": chosen["addr"],
                    "chosen_index": (self.lb_index % len(pool)) + 1,
                    "options": opts,
                    "hairpin": addr(bh) == self.pkt["src"],
                    "all_offline": not healthy,
                })
                if not healthy:
                    act = "reject" if opts.get("reject") == "true" else "drop"
                    self.hop("load-balancer", b["name"], None, None, act, f"{vip} on {where} -> all {len(be_info)} backend(s) OFFLINE ({', '.join(all_be)})", [b])
                    return False
                extra = []
                if len(pool) > 1:
                    extra.append(f"backend {(self.lb_index % len(pool)) + 1}/{len(pool)} -> {chosen['addr']}")
                else:
                    extra.append(f"-> {chosen['addr']}")
                if addr(bh) == self.pkt["src"]:
                    extra.append("HAIRPIN (src == backend; OVN applies ls_in_hairpin SNAT)")
                self.hop("load-balancer", b["name"], None, None, "translate", f"{vip} ({proto_b}) on {where} {'; '.join(extra)}", [b])
                self.pkt["dst"] = addr(bh)
                self.pkt["dport"] = int(bp) if bp.isdigit() else self.pkt["dport"]
                return

    def pick_router(self, sw):
        """The guest's default gateway: the attached router on its own subnet."""
        ports = [p["options"].get("router-port") for p in self.n.switches[sw]["port_rows"] if p["type"] == "router"]
        ports = [p for p in ports if p in self.n.lrp]
        own = [p for p in ports if any(inside(self.pkt["src"], net(x)) for x in self.n.lrp[p]["networks"])]
        return (own or ports or [None])[0]

    def route(self, lrp_in, entered):
        n = self.n
        for _ in range(16):
            rname = n.router_of[lrp_in]
            r = n.routers[rname]
            self.here = rname
            if n.lrp.get(lrp_in, {}).get("enabled") is False:
                self.hop("router", rname, lrp_in, None, "drop", f"router port {lrp_in} is administratively disabled (enabled=false)")
                return
            attached = n.attach.get(lrp_in)
            host = r["options"].get("chassis") and (n.chassis(lrp_in) or r["options"]["chassis"])
            if host and attached:  # gateway router: lives on one chassis
                s = n.switches[n.switch_of[attached]]
                self.tunnel(host, s["_uuid"], s["name"], entered, n.port_key(attached), f"router {rname} is hosted on {host}")
            # 1. DNAT / load balancer on the way in
            nats = [self.nat[u] for u in r["nat"] if u in self.nat]
            for x in nats:
                if x["type"] != "snat" and addr(x["external_ip"]) == self.pkt["dst"]:
                    self.hop("nat", rname, lrp_in, None, "dnat", f"{x['external_ip']} -> {x['logical_ip']} [{x['_uuid'][:8]}]", [x])
                    self.pkt["dst"] = addr(x["logical_ip"])
            self.vip([self.lb[u] for u in self.lbs(r) if u in self.lb], "router " + rname)
            if any(str(self.pkt["dst"]) in n.lrp_ips(p) for p in r["port_rows"]):
                self.hop("router", rname, lrp_in, None, "arrived", f"{self.pkt['dst']} is this router")
                return
            # 2. route lookup, 3. policy
            table = (n.lrp[lrp_in]["options"].get("route_table") or "main")
            best = n.lookup(rname, self.pkt["dst"], self.pkt["src"], table)
            if not best:
                sw_dst = n.switch_of.get(self.dst_port) if self.dst_port else None
                extra = ""
                if sw_dst:
                    dst_r = self.pick_router(sw_dst)
                    if not dst_r:
                        extra = f" — destination switch {sw_dst} is a disconnected subnet (no router attached)"
                    elif n.router_of.get(dst_r) != rname:
                        extra = f" — destination switch {sw_dst} is on router {n.router_of.get(dst_r)} with no route from {rname}"
                self.hop("router", rname, lrp_in, None, "drop", f"no route to {self.pkt['dst']}{extra}")
                return
            b = best[self.ecmp_index % len(best)]
            via = f"{b['origin']} {b['prefix']}" + (f" ({b['policy']})" if b["policy"] == "src-ip" else "") + (f" via {b['next_hop_ip']}" if b["next_hop_ip"] else " directly connected")
            if len(best) > 1:
                others = [str(x["next_hop_ip"]) for x in best if x is not b]
                via += f"; path {(self.ecmp_index % len(best)) + 1} of {len(best)} equal paths, others via " + ", ".join(others)
            if b["next_hop_type"] == "discard":
                self.hop("router", rname, lrp_in, None, "drop", via)
                return
            out, hop = b["interface"], addr(b["next_hop_ip"]) if b["next_hop_ip"] else self.pkt["dst"]
            pol, maybe = None, []
            for p in sorted((self.pol[u] for u in r["policies"] if u in self.pol), key=lambda p: -p["priority"]):
                got = [term_match(t, self.pkt, lrp_in, "inport") for t in self.terms(p["match"])]
                if True in got:
                    pol = p
                    break
                if None in got:
                    maybe.append(p)
            if pol:
                via += f"; PBR priority {pol['priority']} {pol['action']} [{pol['_uuid'][:8]}]"
                if pol["action"] == "drop":
                    self.hop("router", rname, lrp_in, None, "drop", via + self._maybe(maybe), [pol], [b])
                    return
                if pol["action"] == "reroute":
                    hops = pol["nexthops"] or [pol["nexthop"]]
                    hop = addr(hops[0])
                    out = pol["output_port"] and next((q["name"] for q in n.lrp.values() if q["_uuid"] == pol["output_port"]), None) or n.interface_for(rname, hop)
                    via += f" to {hop}" + (f" (1 of {len(hops)})" if len(hops) > 1 else "")
            if out and n.lrp.get(out, {}).get("enabled") is False:
                self.hop("router", rname, lrp_in, out, "drop", f"egress router port {out} is administratively disabled (enabled=false)")
                return
            self.hop("router", rname, lrp_in, out, "route", via + self._maybe(maybe), [pol], [b])
            # 4. gateway redirect and SNAT
            fip = next((x for x in nats if x["type"] == "dnat_and_snat" and addr(x["logical_ip"]) == self.pkt["src"]), None)
            gw = self._gw_for(out) if n.is_gateway(out) else None
            if n.is_gateway(out):
                if not self.gw_override.get(out) and fip and fip["logical_port"] and fip["external_mac"]:
                    gw = n.chassis(fip["logical_port"])
                if n.has_sb and not gw:
                    self.hop("router", rname, lrp_in, out, "drop", "no active gateway chassis")
                    return
                self.tunnel(gw, r["_uuid"], rname, n.port_key(lrp_in), n.port_key("cr-" + out), f"{out} is routed via RC/gateway {gw}")
            if n.is_gateway(out) or r["options"].get("chassis"):
                self.snat(rname, out, nats, fip)
            # 5. next device
            peers = [n.lrp[out]["peer"]] if n.lrp[out]["peer"] else [q for q, v in n.lrp.items() if v["peer"] == out]
            if peers and peers[0] in n.lrp:
                lrp_in = peers[0]
                continue
            who = n.owner(out, hop)
            sw = n.switch_of.get(n.attach.get(out))
            if sw:
                self.here = sw
            if who and who[0] == "router":
                self.hop("switch", sw, n.attach.get(out), n.attach.get(who[2]), "forward", f"next hop {hop} is router {who[1]}")
                entered, lrp_in = n.port_key(n.attach.get(out)), who[2]
                continue
            if who and who[0] == "port":
                self.deliver(sw, n.attach.get(out), who[2])
                return
            if who:
                port = n.lsp[who[2]]
                mac = n.macs.get(out, {}).get(str(hop))
                self.hop("switch", sw, n.attach.get(out), who[2], "exit", f"{who[1]}" + (f" vlan {port['tag']}" if port["tag"] else "") + f", next hop {hop} " + (f"at {mac}" if mac else "(MAC not learned yet)"))
                self.hop("external", who[1], who[2], None, "left OVN", "physical network, not tunneled")
                return
            self.hop("switch" if sw else "router", sw or rname, n.attach.get(out), None, "drop", f"nothing in OVN answers for {hop}")
            return
        self.hop("router", n.router_of[lrp_in], lrp_in, None, "drop", "routing loop (16 hops)")

    def snat(self, rname, out, nats, fip):
        pick = fip
        if not pick:
            c = [x for x in nats if x["type"] == "snat" and inside(self.pkt["src"], net(x["logical_ip"]))]
            pick = max(c, key=lambda x: net(x["logical_ip"]).prefixlen, default=None)
        if not pick:
            return
        for col, skip in (("exempted_ext_ips", True), ("allowed_ext_ips", False)):
            s = self.aset.get(pick[col])
            if s and any(inside(self.pkt["dst"], net(a)) for a in s["addresses"]) == skip:
                self.hop("nat", rname, None, out, "no-nat", f"{self.pkt['dst']} is excluded from {pick['type']} [{pick['_uuid'][:8]}]", [pick])
                return
        old = self.pkt["src"]
        self.pkt["src"] = addr(pick["external_ip"])
        self.hop("nat", rname, None, out, "snat", f"{old} -> {pick['external_ip']} [{pick['_uuid'][:8]}]", [pick])


WALK_TABLES = [("ovn_nb", t) for t in ("ACL", "Logical_Router_Policy", "NAT", "Load_Balancer", "Load_Balancer_Group", "Network_Function_Group", "Network_Function")]


SWEEP_COLS = {"port_number": "VARCHAR", "result": "VARCHAR", "reachable": "BOOLEAN", "conditional": "BOOLEAN", "stops_at": "VARCHAR", "reason": "VARCHAR"}


def sweep(n, src, dst, proto, ports, sport=None, detail=False, src_ip=None, dst_port=None):
    """Try a whole port range: walk once per stretch where no rule can change its mind."""
    cache, edges = {}, set()
    probe = Walk(n, src, dst, proto, None, sport, cache, src_ip=src_ip, dst_port=dst_port)
    for r in [*probe.acl.values(), *probe.pol.values()]:
        for t in probe.terms(r["match"]):
            for p in t["port"]:
                for _, lo, hi in (port_spans(p.lstrip("!")) if p.lstrip("!")[:1].isdigit() else ()):
                    edges |= {lo, hi + 1}
    for b in probe.lb.values():
        for x in (*b["vips"], *",".join(b["vips"].values()).split(",")):
            p = split_vip(x)[1]
            if p.isdigit():
                edges |= {int(p), int(p) + 1}
    rows = []
    for _, lo, hi in sorted(port_spans(ports)):
        cuts = sorted({lo, *(e for e in edges if lo < e <= hi)})
        for a, b in zip(cuts, [c - 1 for c in cuts[1:]] + [hi]):
            w = Walk(n, src, dst, proto, a, sport, cache, src_ip=src_ip, dst_port=dst_port).run()
            end, ok = w[-1], w[-1]["action"] in ("arrived", "left OVN")
            last = next((r for r in reversed(w) if "ACL" in r["detail"]), end) if ok else end
            row = {"result": "reachable" if ok else end["action"], "reachable": ok, "conditional": any(r["conditional"] for r in w), "stops_at": None if ok else f"{end['device_type']} {end['device']}", "reason": last["detail"]}
            if detail:
                row.update({
                    "host": last.get("chassis"),
                    "datapath": last.get("datapath") or last.get("device"),
                    "ovs_metadata": last.get("ovs_metadata"),
                    "reg14": last.get("in_key"),
                    "reg15": last.get("out_key"),
                    "rules": list(last.get("rules") or []),
                })
            prev = rows[-1] if rows else None
            if prev and prev["_hi"] == a - 1 and all(prev[k] == v for k, v in row.items()):
                prev["_hi"] = b
            else:
                rows.append({**row, "_lo": a, "_hi": b})
    for r in rows:
        lo, hi = r.pop("_lo"), r.pop("_hi")
        r["port_number"] = str(lo) if lo == hi else f"{lo}-{hi}"
    return rows
