"""End-to-end packet trace between two endpoints: all switches, routers, hosts,
tunnels, ACL filters (with cookies & labels), route selection & ECMP, RC/gateway
HA endpoints, NAT, PBR, and stage-by-stage tcpdump capture commands."""
from __future__ import annotations

from .. import labels, paths
from ..engine import OvnqlError
from . import PORTNO, PROTO, SPORT, arg, handler, rows_query
from .routing import load_net, need_ip
from .security import _resolve_port

EXTRA_TABLES = [
    *paths.WALK_TABLES,
    ("ovn_nb", "Gateway_Chassis"),
    ("ovn_nb", "HA_Chassis_Group"),
    ("ovn_nb", "HA_Chassis"),
    ("ovn_sb", "Service_Monitor"),
]


def _is_ovn_vip_or_nat(n, ips):
    ip_set = {str(paths.addr(i)) for i in ips if paths.addr(i)}
    for b in n.data.get(("ovn_nb", "Load_Balancer"), []):
        for v in (b.get("vips") or {}):
            h, _ = paths.split_vip(v)
            if str(paths.addr(h)) in ip_set:
                return True
    for x in n.data.get(("ovn_nb", "NAT"), []):
        if x.get("type") != "snat" and x.get("external_ip") and str(paths.addr(x["external_ip"])) in ip_set:
            return True
    return False


def _iface_details(n, device_type, port_name):
    """Build concise interface details (type, IP/CIDR, MAC, tag, peer, key, chassis) for an LSP or LRP."""
    if not port_name:
        return None
    bits = [port_name]
    if device_type == "router" or port_name in n.lrp:
        p = n.lrp.get(port_name)
        if not p:
            return port_name
        nets = ", ".join(p.get("networks") or [])
        if nets:
            bits.append(f"ip={nets}")
        if p.get("mac"):
            bits.append(f"mac={p['mac']}")
        pk = n.port_key(port_name)
        if pk is not None:
            bits.append(f"key={hex(pk)}")
        opts = p.get("options") or {}
        if opts.get("route_table"):
            bits.append(f"table={opts['route_table']}")
        if opts.get("gateway_mtu"):
            bits.append(f"mtu={opts['gateway_mtu']}")
        if n.is_gateway(port_name):
            gw = n.gateway(port_name)
            bits.append(f"cr=cr-{port_name}@{gw or 'unbound'}")
        sw = n.switch_of.get(n.attach.get(port_name))
        if sw:
            bits.append(f"switch={sw}")
        elif p.get("peer"):
            bits.append(f"peer={p['peer']}")
        return "  ".join(bits)

    p = n.lsp.get(port_name)
    if not p:
        return port_name
    ptype = p.get("type") or "vm"
    bits.append(f"type={ptype}")
    opts = p.get("options") or {}
    if opts.get("hostname"):
        bits.append(f"host={opts['hostname']}")
    macs, ips, unk = n.names.ports.get(port_name, ([], [], False))
    if ips:
        bits.append(f"ip={','.join(ips)}")
    if macs:
        bits.append(f"mac={','.join(macs)}")
    elif unk:
        bits.append("mac=unknown")
    if p.get("tag"):
        bits.append(f"vlan={p['tag']}")
    pk = n.port_key(port_name)
    if pk is not None:
        bits.append(f"key={hex(pk)}")
    if ptype == "router" and opts.get("router-port"):
        rp = opts["router-port"]
        bits.append(f"peer={rp}")
        if rp in n.lrp and n.lrp[rp].get("mac"):
            bits.append(f"peer_mac={n.lrp[rp]['mac']}")
    elif opts.get("network_name"):
        bits.append(f"physnet={opts['network_name']}")
    ch = n.chassis(port_name)
    if ch:
        tip = n.encap.get(ch, (None, None))[1]
        bits.append(f"chassis={ch}" + (f"({tip})" if tip else ""))
    if p.get("up") is False:
        bits.append("state=DOWN")
    return "  ".join(bits)


def _switch_subnet(n, sw_name):
    sw = n.switches.get(sw_name)
    if not sw:
        return None
    oc = sw.get("other_config") or {}
    sub = oc.get("subnet") or oc.get("ipv6_prefix")
    if sub:
        return sub
    cidrs = []
    for p in sw.get("port_rows") or []:
        if p.get("type") == "router":
            rp = n.lrp.get((p.get("options") or {}).get("router-port"))
            if rp:
                for net_s in rp.get("networks") or []:
                    try:
                        c = str(paths.net(net_s))
                    except ValueError:
                        c = net_s
                    if c not in cidrs:
                        cidrs.append(c)
    return ", ".join(cidrs) if cidrs else None


def _chassis_label_map(n):
    out = {}
    for c in n.data.get(("ovn_sb", "Chassis"), []):
        lbl = paths._chassis_label(c)
        out[c["name"]] = lbl
        out[lbl] = lbl
    return out


def _rc_endpoints(n, rname, lrp_out):
    """All configured Route-Chassis / Gateway HA endpoints for router/port."""
    r = n.routers.get(rname)
    if not r:
        return []
    ch_map = _chassis_label_map(n)
    gwc = {g["_uuid"]: g for g in n.data.get(("ovn_nb", "Gateway_Chassis"), [])}
    hcg = {h["_uuid"]: h for h in n.data.get(("ovn_nb", "HA_Chassis_Group"), [])}
    hc = {c["_uuid"]: c for c in n.data.get(("ovn_nb", "HA_Chassis"), [])}
    out = []
    if lrp_out and lrp_out in n.lrp:
        p = n.lrp[lrp_out]
        active = n.gateway(lrp_out)
        for u in p.get("gateway_chassis") or []:
            g = gwc.get(u)
            if g:
                ch = ch_map.get(g["chassis_name"], g["chassis_name"])
                out.append({
                    "chassis": ch, "priority": g["priority"], "source": "gateway_chassis",
                    "ha_group": None, "state": "active" if ch == active else ("unbound" if not active else "standby"),
                    "tunnel_ip": n.encap.get(ch, (None, None))[1],
                })
        h = hcg.get(p.get("ha_chassis_group"))
        if h:
            for u in h.get("ha_chassis") or []:
                c = hc.get(u)
                if c:
                    ch = ch_map.get(c["chassis_name"], c["chassis_name"])
                    out.append({
                        "chassis": ch, "priority": c["priority"], "source": "ha_chassis_group",
                        "ha_group": h["name"], "state": "active" if ch == active else ("unbound" if not active else "standby"),
                        "tunnel_ip": n.encap.get(ch, (None, None))[1],
                    })
    if not out and r.get("options", {}).get("chassis"):
        raw = r["options"]["chassis"]
        ch = ch_map.get(raw, raw)
        out.append({
            "chassis": ch, "priority": None, "source": "options:chassis",
            "ha_group": None, "state": "active",
            "tunnel_ip": n.encap.get(ch, (None, None))[1],
        })
    out.sort(key=lambda x: (x["state"] != "active", -(x["priority"] if x["priority"] is not None else -1), x["chassis"] or ""))
    return out


def _route_explanation(n, rname, lrp_in, dst_ip, src_ip):
    """Explain winning route(s), ECMP siblings, and shadowed/runner-up candidates."""
    table = (n.lrp[lrp_in]["options"].get("route_table") or "main") if lrp_in in n.lrp else "main"
    dst, src = paths.addr(dst_ip), paths.addr(src_ip)
    all_r = n.routes(rname, None)
    matching = [
        r for r in all_r
        if (r["route_table"] == table or r["origin"] in ("connected", "learned"))
        and paths.inside(dst if r["policy"] == "dst-ip" else src, paths.net(r["prefix"]))
    ]
    active = [r for r in matching if r["state"] == "active"]
    top = max((r["rank"] for r in active), default=None)
    winners = [r for r in active if r["rank"] == top]
    others = [r for r in matching if r not in winners]
    others.sort(key=lambda r: (-r["rank"], r["prefix"]))

    why = []
    if winners:
        w0 = winners[0]
        plen = paths.net(w0["prefix"]).prefixlen
        if len(winners) > 1:
            why.append(f"ECMP across {len(winners)} equal-cost active paths (/{plen}, {w0['origin']}, rank {w0['rank']})")
        else:
            why.append(f"longest-prefix /{plen} {w0['origin']} route ({w0['policy']}, rank {w0['rank']}, table {w0['route_table']})")
        if others:
            why.append(f"beat {len(others)} other matching route(s)")
    else:
        why.append(f"no active route matched {dst_ip} in table {table}")

    def fmt_r(r):
        reason = None
        if r not in winners:
            if r["state"] != "active":
                reason = r["state"]
            elif winners:
                wplen = paths.net(winners[0]["prefix"]).prefixlen
                rplen = paths.net(r["prefix"]).prefixlen
                if rplen < wplen:
                    reason = f"shorter prefix (/{rplen} < /{wplen})"
                elif r["rank"] < winners[0]["rank"]:
                    reason = f"lower rank ({r['origin']} {r['rank']} < {winners[0]['origin']} {winners[0]['rank']})"
                else:
                    reason = "not selected"
        return {
            "prefix": r["prefix"], "origin": r["origin"], "policy": r["policy"], "route_table": r["route_table"],
            "next_hop_ip": r["next_hop_ip"], "interface": r["interface"], "next_hop_device": r["next_hop_device"],
            "rank": r["rank"], "state": r["state"], "bfd": r["bfd"], "why_not": reason,
        }

    return {
        "route_table": table,
        "why": "; ".join(why),
        "ecmp_count": len(winners),
        "selected": [fmt_r(r) for r in winners],
        "candidates": [fmt_r(r) for r in others[:6]],
    }


def _pbr_details(n, rname, lrp_in, pkt_src, pkt_dst, proto, dport, sport, cache):
    r = n.routers.get(rname)
    if not r or not r.get("policies"):
        return None
    pols = {p["_uuid"]: p for p in n.data.get(("ovn_nb", "Logical_Router_Policy"), [])}
    probe = paths.Walk(n, next(iter(n.switch_of), ""), pkt_dst, proto, dport, sport, cache)
    probe.pkt["src"] = paths.addr(pkt_src)
    ordered = sorted((pols[u] for u in r["policies"] if u in pols), key=lambda p: -p["priority"])
    for p in ordered:
        got = [paths.term_match(t, probe.pkt, lrp_in, "inport") for t in probe.terms(p["match"])]
        if True in got:
            hops = list(p.get("nexthops") or ([p["nexthop"]] if p.get("nexthop") else []))
            return {
                "matched": True, "total_policies": len(ordered),
                "priority": p["priority"], "action": p["action"], "match": p["match"],
                "nexthops": hops, "hint": p["_uuid"][:8],
            }
    return {"matched": False, "total_policies": len(ordered)}


def _pkt_bpf(src_ip, dst_ip, proto, dport, sport):
    """Build a tcpdump BPF filter expression for the inner packet."""
    parts = [f"host {src_ip} and host {dst_ip}"]
    if proto in ("tcp", "udp", "sctp"):
        parts.append(proto)
        if dport is not None:
            parts.append(f"port {dport}")
        if sport is not None:
            parts.append(f"port {sport}")
    elif proto == "icmp4":
        parts.append("icmp")
    elif proto == "icmp6":
        parts.append("icmp6")
    elif proto == "icmp":
        parts.append("icmp6" if ":" in dst_ip else "icmp")
    return " and ".join(parts)


def _arp_l2_info(n, rname, lrp_in, lrp_out, dst_ip, route_info):
    """L2 header mangle (MAC rewrite + TTL) and ARP/ND resolution state for a router hop."""
    if not lrp_out or lrp_out not in n.lrp:
        return None
    r = n.routers.get(rname) or {}
    out_p = n.lrp[lrp_out]
    src_mac = out_p.get("mac") or "-"
    sel = (route_info or {}).get("selected") or []
    picked = next((s for s in sel if s.get("interface") == lrp_out), sel[0] if sel else None)
    hop_ip = picked["next_hop_ip"] if picked and picked.get("next_hop_ip") else dst_ip
    is_v6 = ":" in str(hop_ip)

    # Determine next-hop MAC: static OVN port/router MAC vs SB MAC_Binding vs ARP/ND pending
    dst_mac, arp_status, arp_cmd = None, None, None
    who = n.owner(lrp_out, paths.addr(hop_ip))
    if who and who[0] == "router" and who[2] in n.lrp:
        dst_mac = n.lrp[who[2]].get("mac")
        arp_status = f"static OVN peer router MAC ({dst_mac}) — no wire {'ND' if is_v6 else 'ARP'} needed"
    elif who and who[0] == "port":
        macs = n.names.ports.get(who[2], ([], [], False))[0]
        dst_mac = macs[0] if macs else None
        arp_status = f"static OVN port MAC ({dst_mac or 'dynamic'}) — resolved by lr_in_arp_resolve, no wire {'ND' if is_v6 else 'ARP'}"
    else:
        learned = n.macs.get(lrp_out, {}).get(str(hop_ip))
        if learned:
            dst_mac = learned
            arp_status = f"learned via SB MAC_Binding ({hop_ip} -> {learned})"
        else:
            arp_status = f"{'ND' if is_v6 else 'ARP'} PENDING: {hop_ip} not in SB MAC_Binding on {lrp_out} — OVN sends {'NS' if is_v6 else 'ARP'} on gateway and buffers/drops until reply"
            arp_cmd = (
                f'tcpdump -i any -nn -e "icmp6 and (ip6[40] == 135 or ip6[40] == 136) and host {hop_ip}"'
                if is_v6 else
                f'tcpdump -i any -nn -e "arp and host {hop_ip}"'
            )

    opts = []
    ro = r.get("options") or {}
    po = out_p.get("options") or {}
    if ro.get("always_learn_from_arp_request"):
        opts.append(f"always_learn_from_arp_request={ro['always_learn_from_arp_request']}")
    if ro.get("dynamic_neigh_routers"):
        opts.append(f"dynamic_neigh_routers={ro['dynamic_neigh_routers']}")
    if po.get("nat-addresses"):
        opts.append(f"nat-addresses={po['nat-addresses']}")
    if po.get("gateway_mtu"):
        opts.append(f"gateway_mtu={po['gateway_mtu']}")

    return {
        "mangle": f"eth.src -> {src_mac}, eth.dst -> {dst_mac or 'ARP/ND-pending'}, {'ip6.hlim' if is_v6 else 'ip4.ttl'} - 1",
        "arp_status": arp_status,
        "arp_cmd": arp_cmd,
        "options": ", ".join(opts) if opts else None,
    }


def _switch_arp_info(n, sw_name, in_port, out_port):
    notes = []
    for p in (in_port, out_port):
        if not p or p not in n.lsp:
            continue
        po = n.lsp[p].get("options") or {}
        if po.get("arp_proxy"):
            notes.append(f"arp_proxy on {p}: {po['arp_proxy']} (OVN answers ARP locally)")
    if out_port and n.names.ports.get(out_port, ([], [], False))[2]:
        notes.append(f"port {out_port} has 'unknown' MAC — switch floods unknown unicast/ARP")
    return notes


def _tcpdump_plan(hops, src_port, dst_port, proto, dport, sport):
    """Generate stage-by-stage tcpdump commands for every host along the path."""
    stages = []
    if not hops:
        return stages
    first = hops[0]
    src_host = first.get("chassis") or "<src-host>"
    bpf_in = _pkt_bpf(first["src_ip"], first["dst_ip"], proto, dport, sport)
    if first["device_type"] == "external" or not src_port:
        stages.append({
            "stage": f"1. External / physical network ingress ({first['device']})",
            "host": src_host,
            "commands": [
                f'tcpdump -i any -nn -vv "{bpf_in}"   # incoming packet entering OVN on {first["device"]}',
            ],
        })
    else:
        stages.append({
            "stage": "1. Source host (VM ingress to br-int)",
            "host": src_host,
            "commands": [
                f'ovs-vsctl --columns=name,ofport find Interface external_ids:iface-id="{src_port}"',
                f'tcpdump -i <vm-iface> -nn -vv "{bpf_in}"',
            ],
        })

    idx = 2
    for h in hops[1:]:
        t = h.get("tunnel")
        if t:
            tport = 4789 if t["type"] == "vxlan" else 6081
            vni = t["vni"]
            vni_hex = f"0x{vni:x}" if vni is not None else "-"
            cmds = [
                f'tcpdump -i any -nn -vv -e "udp port {tport} and host {t["local_ip"]} and host {t["remote_ip"]}"   # {t["type"].upper()} outer + inner headers',
            ]
            if vni is not None:
                vni_shift = vni << 8
                cmds.append(
                    f'tcpdump -i any -nn -vv -e "udp port {tport} and host {t["local_ip"]} and host {t["remote_ip"]} and (udp[12:4] & 0xffffff00 == 0x{vni_shift:x})"   # filter VNI {vni} ({vni_hex}) only'
                )
                gopt = f", geneve_opt={t['geneve_option']}" if t.get("geneve_option") else ""
                cmds.append(
                    f'ovs-dpctl dump-flows | grep "tun_id={vni_hex}"   # kernel tunnel flow (src={t["local_ip"]}, dst={t["remote_ip"]}{gopt})'
                )
            stages.append({
                "stage": f"{idx}. Tunnel ({t['type'].upper()} VNI {vni} / {vni_hex}): {t['from_chassis']} -> {t['to_chassis']}",
                "host": f"{t['from_chassis']} (tx) & {t['to_chassis']} (rx)",
                "commands": cmds,
            })
            idx += 1
        elif h.get("arp_info") and h["arp_info"].get("arp_cmd"):
            stages.append({
                "stage": f"{idx}. ARP/ND resolution on router {h['device']} ({h['out_port']})",
                "host": h.get("chassis") or "<gateway-host>",
                "commands": [
                    f"{h['arp_info']['arp_cmd']}   # verify next-hop ARP/ND reply",
                ],
            })
            idx += 1
        elif h["device_type"] == "sfc" and (h.get("in_port") or h.get("out_port")):
            bpf_nf = _pkt_bpf(h["src_ip"], h["dst_ip"], proto, dport, sport)
            cmds = []
            if h.get("in_port"):
                cmds.append(f'ovs-vsctl --columns=name,ofport find Interface external_ids:iface-id="{h["in_port"]}"')
                cmds.append(f'tcpdump -i <nf-in-iface> -nn -vv "{bpf_nf}"   # packet entering network function {h["device"]}')
            if h.get("out_port"):
                cmds.append(f'ovs-vsctl --columns=name,ofport find Interface external_ids:iface-id="{h["out_port"]}"')
                cmds.append(f'tcpdump -i <nf-out-iface> -nn -vv "{bpf_nf}"   # packet re-injected from network function {h["device"]}')
            stages.append({
                "stage": f"{idx}. Network Function ({h['action']}): {h['device']}",
                "host": h.get("chassis") or "<nf-host>",
                "commands": cmds,
            })
            idx += 1
        elif h["device_type"] == "external":
            bpf_ext = _pkt_bpf(h["src_ip"], h["dst_ip"], proto, dport, sport)
            stages.append({
                "stage": f"{idx}. External / physical network exit ({h['device']})",
                "host": h.get("chassis") or "<gateway-host>",
                "commands": [
                    f'tcpdump -i any -nn -vv "{bpf_ext}"   # post-NAT packet leaving OVN on {h["device"]}',
                ],
            })
            idx += 1

    last = hops[-1]
    if last["device_type"] == "endpoint":
        ep_port = dst_port or last["device"]
        lb_dport = dport
        for h in hops:
            if h.get("lb_info"):
                _, bp = paths.split_vip(h["lb_info"]["chosen"])
                if bp.isdigit():
                    lb_dport = int(bp)
        bpf_dst = _pkt_bpf(last["src_ip"], last["dst_ip"], proto, lb_dport, sport)
        stages.append({
            "stage": f"{idx}. Destination host (VM egress from br-int)",
            "host": last.get("chassis") or "<dst-host>",
            "commands": [
                f'ovs-vsctl --columns=name,ofport find Interface external_ids:iface-id="{ep_port}"',
                f'tcpdump -i <dst-iface> -nn -vv "{bpf_dst}"',
            ],
        })
    return stages


def _m_esc(text):
    """Sanitize text for quoted Mermaid node/edge labels."""
    return str(text).replace('"', "'").replace("\n", " ")


def _trace_mermaid(reports):
    """Render a Mermaid flowchart mental model for every traced path (hosts, VNI, interfaces, routes, ACLs)."""
    out = ["", "--- Mental Model (Mermaid Diagram — paste into mermaid.live, GitHub, or Obsidian) ---"]
    for ri, rep in enumerate(reports, 1):
        fam, d = rep["ip_family"], rep["direction"]
        end = rep["hops"][-1]
        ok = end["action"] in ("arrived", "left OVN")
        status = end["action"].upper() if ok else f"DROP ({end['action']})"
        pp = f"{rep['proto']}/{rep['dport']}" if rep["dport"] is not None else rep["proto"]
        out.append(f"  # Path {ri}: [{fam}] ({d}) {rep['from_port']} ({rep['from_ip']}) -> {rep['to_port']} ({rep['to_ip']}) [{pp}] => {status}")
        out.append("```mermaid")
        out.append("flowchart LR")

        # Group non-tunnel hops by host into subgraphs
        host_nodes = {}
        node_ids = {}
        styles = []
        seq = []
        for idx, h in enumerate(rep["hops"]):
            if h.get("tunnel"):
                seq.append(("tunnel", h["tunnel"], h["step"]))
                continue
            nid = f"p{ri}_s{h['step']}"
            node_ids[h["step"]] = nid
            host = h.get("chassis") or "unknown-host"
            lines = [f"{h['step']}. {h['device_type'].upper()}: {h['device']}"]
            if h.get("subnet"):
                lines.append(f"Subnet: {h['subnet']}")
            if h.get("ovs_metadata"):
                vni_dec = int(h["ovs_metadata"], 16)
                reg = []
                if h.get("in_key"):
                    reg.append(f"reg14={h['in_key']}")
                if h.get("out_key"):
                    reg.append(f"reg15={h['out_key']}")
                lines.append(f"VNI {vni_dec} / metadata={h['ovs_metadata']}" + (f" ({', '.join(reg)})" if reg else ""))
            if h.get("in_port") or h.get("out_port"):
                ip_p = " -> ".join(p for p in (h.get("in_port"), h.get("out_port")) if p)
                lines.append(f"if: {ip_p}")
            if h.get("route_info") and h["route_info"].get("selected"):
                w0 = h["route_info"]["selected"][0]
                nh = f"via {w0['next_hop_ip']}" if w0.get("next_hop_ip") else "connected"
                lines.append(f"Route: {w0['prefix']} ({nh})")
            if h.get("pbr_info") and h["pbr_info"].get("matched"):
                pb = h["pbr_info"]
                lines.append(f"PBR: prio {pb['priority']} {pb['action']}")
            if h.get("rc_endpoints"):
                rcs = ", ".join(f"{r['chassis']}[{r['state'].upper()}]" for r in h["rc_endpoints"])
                lines.append(f"RC: {rcs}")
            if h.get("lb_info"):
                lb = h["lb_info"]
                lines.append(f"LB: {lb['vip']} -> {lb['chosen']}")
            if h.get("detail") and (h["device_type"] in ("switch", "nat", "sfc", "endpoint", "external") or h["action"] in ("drop", "reject")):
                det = h["detail"]
                if len(det) > 72:
                    det = det[:69] + "..."
                lines.append(det)
            if h.get("label"):
                lines.append(f"ACL label={h['label']}")

            label = _m_esc("<br/>".join(lines))
            host_nodes.setdefault(host, []).append(f'    {nid}["{label}"]')
            if h["action"] in ("drop", "reject"):
                styles.append(f"  style {nid} fill:#5c1a1a,stroke:#ff6b6b,color:#fff")
            elif h["device_type"] == "sfc":
                styles.append(f"  style {nid} fill:#4a2b6b,stroke:#c084fc,color:#fff")
            elif h["action"] in ("arrived", "left OVN"):
                styles.append(f"  style {nid} fill:#144a2a,stroke:#4ade80,color:#fff")
            seq.append(("node", nid, h["action"], h["step"]))

        host_ips = {h: ip for h, ip in rep["hosts"]}
        for hi, (host, nlines) in enumerate(host_nodes.items(), 1):
            tip = host_ips.get(host)
            htitle = _m_esc(f"Host: {host} ({tip})" if tip else f"Host: {host}")
            out.append(f'  subgraph p{ri}_h{hi} ["{htitle}"]')
            out.extend(nlines)
            out.append("  end")

        # Connect sequential nodes (with thick arrows for tunnels)
        prev_nid = None
        pending_tunnel = None
        for item in seq:
            if item[0] == "tunnel":
                pending_tunnel = item[1]
                continue
            _, nid, act, st = item
            if prev_nid is not None:
                if pending_tunnel:
                    t = pending_tunnel
                    vni_hex = f"0x{t['vni']:x}" if t.get("vni") is not None else "-"
                    elbl = _m_esc(f"{t['type'].upper()} VNI {t['vni']} ({vni_hex}) {t['local_ip']}->{t['remote_ip']}")
                    out.append(f'  {prev_nid} ==>|"{elbl}"| {nid}')
                    pending_tunnel = None
                else:
                    elbl = _m_esc(f"{st}. {act}")
                    out.append(f'  {prev_nid} -->|"{elbl}"| {nid}')
            prev_nid = nid

        out.extend(styles)
        out.append("```")

    out.append("")
    out.append("Mental-model prompt (copy-paste into any AI/Mermaid viewer with the output above):")
    out.append('  "Render the Mermaid diagram above and summarize the end-to-end packet path: hosts, VNI/OVS metadata, all in/out interfaces (IP/MAC/keys), route/ECMP/PBR/RC/LB/NAT decisions, and ACL verdicts/cookies."')
    return out


def _format_trace(reports, missing_notes):
    def show(rows, full=False):
        # rows is a single-row JSON carrier or structured list; we render from `reports` enriched with cookies from rows
        cookie_map = {}
        for r in rows:
            cookie_map[r["trace_key"], r["step"]] = r.get("cookies") or []

        out = []
        for rep in reports:
            fam, d = rep["ip_family"], rep["direction"]
            end = rep["hops"][-1]
            ok = end["action"] in ("arrived", "left OVN")
            status = end["action"].upper() if ok else f"DROPPED at {end['device_type']} {end['device']} ({end['action']})"
            pp = f"{rep['proto']}/{rep['dport']}" if rep["dport"] is not None else rep["proto"]
            out.append(f"TRACE [{fam}] ({d}): {rep['from_port']} ({rep['from_ip']}) -> {rep['to_port']} ({rep['to_ip']})  [{pp}]  =>  {status}")
            if rep["hosts"]:
                out.append("  hosts: " + " -> ".join(f"{h} ({ip})" if ip else h for h, ip in rep["hosts"]))
            tuns = [h["tunnel"] for h in rep["hops"] if h.get("tunnel")]
            if tuns:
                tdesc = ", ".join(f"{t['type'].upper()} {t['from_chassis']}->{t['to_chassis']} VNI {t['vni']}" for t in tuns)
                out.append(f"  tunnels: {len(tuns)} ({tdesc})")
            elif len(rep["hosts"]) == 1:
                h0 = rep["hosts"][0][0]
                routed = any(h["device_type"] == "router" for h in rep["hops"])
                ext_in = rep["hops"] and rep["hops"][0]["device_type"] == "external"
                ext_out = rep["hops"] and rep["hops"][-1]["device_type"] == "external"
                if ext_in or ext_out:
                    out.append(f"  tunnels: none (RC/gateway node and VM are on the same host {h0} — local routing inside br-int)")
                else:
                    why_local = "local distributed L3 routing inside br-int" if routed else "local L2 switching inside br-int"
                    out.append(f"  tunnels: none (both endpoints on same host {h0} — {why_local})")
            if rep["conditional"]:
                out.append("  NOTE: some rules depend on protocol/port/conntrack state; pass --proto and --dport for an exact match.")
            out.append("")

            for h in rep["hops"]:
                cks = cookie_map.get((rep["key"], h["step"]), [])
                if h["tunnel"]:
                    t = h["tunnel"]
                    keys = f"out_key={t['out_port_key']}" + (f", in_key={t['in_port_key']}" if t["in_port_key"] is not None else "")
                    out.append(f" {h['step']:>2}  ==== {t['type'].upper()} TUNNEL  {t['from_chassis']} ({t['local_ip']}) ==> {t['to_chassis']} ({t['remote_ip']})  VNI {t['vni']} (0x{t['vni']:x}), {keys}" + (f", geneve_opt={t['geneve_option']}" if t["geneve_option"] else ""))
                    out.append(f"            {h['detail']}")
                    continue

                ports = " -> ".join(p for p in (h["in_port"], h["out_port"]) if p)
                sub = f" ({h['subnet']})" if h.get("subnet") else ""
                out.append(f" {h['step']:>2}  {h['device_type'].upper()} {h['device']}{sub}" + (f" [{h['chassis']}]" if h["chassis"] else "") + (f"  {ports}" if ports and h["device_type"] != "endpoint" else "") + f"  [{h['action']}]")
                if h["detail"]:
                    out.append(f"        detail: {h['detail']}")
                if h.get("in_iface") and h["device_type"] in ("endpoint", "external"):
                    out.append(f"        iface:  {h['in_iface']}")
                elif h.get("out_iface") and h["device_type"] in ("endpoint", "external"):
                    out.append(f"        iface:  {h['out_iface']}")
                else:
                    if h.get("in_iface"):
                        out.append(f"        in  if: {h['in_iface']}")
                    if h.get("out_iface"):
                        out.append(f"        out if: {h['out_iface']}")
                if h["device_type"] != "endpoint":
                    ovs = [f"metadata={h['ovs_metadata']}"] if h["ovs_metadata"] else []
                    if h["in_key"]:
                        ovs.append(f"reg14={h['in_key']}")
                    if h["out_key"]:
                        ovs.append(f"reg15={h['out_key']}")
                    if h.get("label"):
                        ovs.append(f"label={h['label']} (ct_label={labels.ct_label(h['label'])})")
                    if cks:
                        ovs.append("cookies=" + ", ".join(cks))
                    if ovs:
                        out.append("        ovs:    " + "  ".join(ovs))
                    for c in cks[:3]:
                        meta = f" metadata={h['ovs_metadata']}" if h["ovs_metadata"] else ""
                        out.append(f"        ofctl:  ovs-ofctl dump-flows br-int cookie={c}/-1{meta}")

                # Extra router diagnostics: route selection, ECMP, PBR, RC/gateway HA
                rexp = h.get("route_info")
                if rexp:
                    out.append(f"        route selection: {rexp['why']}")
                    for sr in rexp["selected"]:
                        nh = f"via {sr['next_hop_ip']}" if sr["next_hop_ip"] else "directly connected"
                        dev = f" -> {sr['next_hop_device']}" if sr["next_hop_device"] else ""
                        bfd = f" [BFD {sr['bfd']}]" if sr["bfd"] else ""
                        out.append(f"          * WINNER: {sr['prefix']} ({sr['origin']}, {sr['policy']}, rank {sr['rank']}) {nh} on {sr['interface']}{dev}{bfd}")
                    for cr in rexp["candidates"]:
                        nh = f"via {cr['next_hop_ip']}" if cr["next_hop_ip"] else "directly connected"
                        out.append(f"          - not chosen: {cr['prefix']} ({cr['origin']}, rank {cr['rank']}) {nh} — {cr['why_not']}")

                pbr = h.get("pbr_info")
                if pbr:
                    if pbr["matched"]:
                        nh = f" nexthops={', '.join(pbr['nexthops'])}" if pbr["nexthops"] else ""
                        out.append(f"        PBR matched: priority {pbr['priority']} {pbr['action']}{nh} [{pbr['hint']}]  match: {pbr['match']}")
                    else:
                        out.append(f"        PBR: 0 of {pbr['total_policies']} policies matched")

                rcs = h.get("rc_endpoints")
                if rcs:
                    out.append(f"        Route-Chassis / Gateway HA ({len(rcs)} endpoints):")
                    for rc in rcs:
                        prio = f"priority {rc['priority']}" if rc["priority"] is not None else "static"
                        tip = f" tunnel {rc['tunnel_ip']}" if rc["tunnel_ip"] else ""
                        grp = f" ({rc['ha_group']})" if rc["ha_group"] else ""
                        out.append(f"          - {rc['chassis']}  [{rc['state'].upper()}, {prio}{tip}]{grp}")

                arp = h.get("arp_info")
                if arp:
                    out.append(f"        L2 mangle: {arp['mangle']}")
                    out.append(f"        ARP/ND:    {arp['arp_status']}")
                    if arp.get("options"):
                        out.append(f"        ARP opts:  {arp['options']}")
                for sn in h.get("sw_arp_notes") or []:
                    out.append(f"        ARP/L2:    {sn}")

                lbi = h.get("lb_info")
                if lbi:
                    out.append(f"        LB VIP:    {lbi['vip']} ({lbi['protocol']}) on {lbi['where']} -> selected {lbi['chosen']} ({lbi['chosen_index']}/{lbi['active_count']})")
                    for be in lbi["backends"]:
                        mark = "*" if be["addr"] == lbi["chosen"] else "-"
                        hlth = f" [{be['health']}]" if be["health"] else ""
                        out.append(f"          {mark} backend: {be['addr']}{hlth}")
                    lopts = [f"{k}={v}" for k, v in (lbi.get("options") or {}).items() if k in ("selection_fields", "affinity_timeout", "hairpin_snat_ip", "skip_snat", "reject", "event")]
                    if lopts:
                        out.append(f"        LB opts:   {', '.join(lopts)}")
                    if lbi.get("hairpin"):
                        out.append("        LB note:   hairpin traffic (source IP == selected backend; OVN performs ls_in_hairpin SNAT)")

            # tcpdump plan
            out.append("")
            out.append(f"  tcpdump capture plan [{fam}] ({d}):")
            for st in rep["tcpdump"]:
                out.append(f"    {st['stage']}  [host: {st['host']}]")
                for cmd in st["commands"]:
                    out.append(f"      $ {cmd}")
            out.append("")

        for note in missing_notes:
            out.append(note)
        out += _trace_mermaid(reports)
        return "\n".join(out).rstrip()
    return show


TRACE_ROW_COLS = {
    "row_id": "BIGINT", "trace_key": "VARCHAR", "direction": "VARCHAR", "ip_family": "VARCHAR",
    "step": "BIGINT", "device_type": "VARCHAR", "device": "VARCHAR", "chassis": "VARCHAR",
    "in_port": "VARCHAR", "out_port": "VARCHAR", "action": "VARCHAR", "detail": "VARCHAR",
    "src_ip": "VARCHAR", "dst_ip": "VARCHAR", "datapath": "VARCHAR", "ovs_metadata": "VARCHAR",
    "in_key": "VARCHAR", "out_key": "VARCHAR", "label": "BIGINT", "rules": "VARCHAR[]", "routes": "VARCHAR[]",
}


@handler(
    arg("src_pos", nargs="?", metavar="FROM", help="source port name, hostname, UUID or IP"),
    arg("dst_pos", nargs="?", metavar="TO", help="destination port name, hostname, UUID or IP"),
    arg("--from", dest="src", metavar="PORT|IP", help="source port name, hostname, UUID or IP"),
    arg("--to", dest="dst", metavar="PORT|IP", help="destination port name, hostname, UUID or IP"),
    PROTO,
    PORTNO,
    SPORT,
    arg("--both", action="store_true", help="trace both directions (default)"),
    arg("--one-way", action="store_true", help="trace only the forward direction (from -> to)"),
)
def trace(ctx, a):
    src_arg = a.src or a.src_pos
    dst_arg = a.dst or a.dst_pos
    if not src_arg or not dst_arg:
        raise OvnqlError("specify two endpoints: trace PORT1|IP1 PORT2|IP2 [--proto tcp --dport 443]")
    n = load_net(ctx.engine, EXTRA_TABLES)
    src_port, src_ips = _resolve_port(n, src_arg, allow_ip=True)
    dst_port, dst_ips = _resolve_port(n, dst_arg, allow_ip=True)
    if not src_port and not dst_port and not (_is_ovn_vip_or_nat(n, src_ips) or _is_ovn_vip_or_nat(n, dst_ips)):
        raise OvnqlError("at least one endpoint must be an OVN port, Load Balancer VIP, or NAT IP")

    sport = None
    if a.from_port:
        if not a.from_port.isdigit():
            raise OvnqlError("--from-port takes a single port number")
        sport = int(a.from_port)
    dport = None
    if a.port_number:
        if not a.port_number.isdigit():
            raise OvnqlError("trace takes a single --dport number (use `verify` for port ranges)")
        dport = int(a.port_number)

    want_fams = [4] if a.proto == "icmp4" else [6] if a.proto == "icmp6" else [4, 6]
    proto = "icmp" if a.proto in ("icmp", "icmp4", "icmp6") else a.proto
    if dport is not None and not proto:
        raise OvnqlError("--dport requires --proto (tcp, udp, or sctp)")

    d1, d2 = ("incoming", "outgoing") if (not src_port and dst_port) else ("outgoing", "incoming")
    dir_pairs = [(d1, src_port, src_ips, dst_port, dst_ips)]
    if not a.one_way:
        dir_pairs.append((d2, dst_port, dst_ips, src_port, src_ips))

    reports, flat_rows, missing_notes, cache = [], [], [], {}

    def _run_path(direction_label, tkey, sp, sip, dp, dip, ver, gw_override=None, ecmp_index=0, lb_index=0):
        fam = f"IPv{ver}"
        walk = paths.Walk(n, sp, dip, proto, dport, sport, cache, src_ip=sip, dst_port=dp, gw_override=gw_override, ecmp_index=ecmp_index, lb_index=lb_index)
        hops = walk.run()
        hosts = []
        lb_iter = iter(walk.lb_hits)
        for h in hops:
            if h.get("chassis"):
                tip = n.encap.get(h["chassis"], (None, None))[1]
                if not hosts or hosts[-1][0] != h["chassis"]:
                    hosts.append((h["chassis"], tip))
            if h["device_type"] in ("endpoint", "switch", "router", "sfc", "external"):
                h["in_iface"] = _iface_details(n, h["device_type"], h.get("in_port"))
                h["out_iface"] = _iface_details(n, h["device_type"], h.get("out_port"))
            if h["device_type"] == "switch":
                h["subnet"] = _switch_subnet(n, h["device"])
                h["sw_arp_notes"] = _switch_arp_info(n, h["device"], h["in_port"], h["out_port"])
            elif h["device_type"] == "load-balancer" and h["action"] == "translate":
                h["lb_info"] = next(lb_iter, None)
            elif h["device_type"] == "router":
                h["route_info"] = _route_explanation(n, h["device"], h["in_port"], h["dst_ip"], h["src_ip"])
                h["pbr_info"] = _pbr_details(n, h["device"], h["in_port"], h["src_ip"], h["dst_ip"], proto, dport, sport, cache)
                out_rc = _rc_endpoints(n, h["device"], h["out_port"])
                in_rc = _rc_endpoints(n, h["device"], h["in_port"])
                h["rc_endpoints"] = out_rc or in_rc
                h["rc_lrp"] = h["out_port"] if out_rc else (h["in_port"] if in_rc else None)
                h["arp_info"] = _arp_l2_info(n, h["device"], h["in_port"], h["out_port"], h["dst_ip"], h["route_info"])
        disp_proto = ("icmp6" if ver == 6 else "icmp4") if proto == "icmp" else (proto or "any")
        reports.append({
            "key": tkey, "direction": direction_label, "ip_family": fam,
            "from_port": sp or sip, "from_ip": sip, "to_port": dp or dip, "to_ip": dip,
            "proto": disp_proto, "dport": dport, "hosts": hosts,
            "conditional": any(h["conditional"] for h in hops),
            "hops": hops,
            "tcpdump": _tcpdump_plan(hops, sp, dp, disp_proto, dport, sport),
        })
        for h in hops:
            flat_rows.append({
                "row_id": len(flat_rows) + 1, "trace_key": tkey, "direction": direction_label, "ip_family": fam,
                "step": h["step"], "device_type": h["device_type"], "device": h["device"], "chassis": h["chassis"],
                "in_port": h["in_port"], "out_port": h["out_port"], "action": h["action"], "detail": h["detail"],
                "src_ip": h["src_ip"], "dst_ip": h["dst_ip"], "datapath": h["datapath"], "ovs_metadata": h["ovs_metadata"],
                "in_key": h["in_key"], "out_key": h["out_key"], "label": h["label"],
                "rules": list(h["rules"] or []), "routes": list(h["routes"] or []),
            })
        return hops

    for direction, sp, sips, dp, dips in dir_pairs:
        for ver in want_fams:
            fam = f"IPv{ver}"
            sip = next((i for i in sips if (":" in i) == (ver == 6)), None)
            dip = next((i for i in dips if (":" in i) == (ver == 6)), None)
            if not sip or not dip:
                if direction == d1:
                    who = []
                    if not sip:
                        who.append(f"{sp or src_arg} has no {fam}")
                    if not dip:
                        who.append(f"{dp or dst_arg} has no {fam}")
                    missing_notes.append(f"{fam}: skipped ({', '.join(who)})")
                continue
            need_ip(dip)
            primary_hops = _run_path(direction, f"{direction}:{fam}", sp, sip, dp, dip, ver)

            # Trace all additional Load Balancer backends (if any LB VIP has >1 healthy backend)
            max_lb = max(((h.get("lb_info") or {}).get("active_count", 1) for h in primary_hops if h.get("lb_info")), default=1)
            for idx in range(1, min(max_lb, 6)):
                _run_path(f"{direction} | LB backend {idx + 1}/{max_lb}", f"{direction}:{fam}:lb{idx}", sp, sip, dp, dip, ver, lb_index=idx)

            # Trace all additional ECMP paths (if any router hop has >1 equal-cost route)
            max_ecmp = max(((h.get("route_info") or {}).get("ecmp_count", 1) for h in primary_hops if h["device_type"] == "router"), default=1)
            for idx in range(1, min(max_ecmp, 4)):
                _run_path(f"{direction} | ECMP path {idx + 1}/{max_ecmp}", f"{direction}:{fam}:ecmp{idx}", sp, sip, dp, dip, ver, ecmp_index=idx)

            # Trace all additional Route-Chassis / Gateway HA paths (standby / failover RCs)
            seen_rc = set()
            alt_rc_count = 0
            for h in primary_hops:
                if h["device_type"] != "router" or not h.get("rc_endpoints") or len(h["rc_endpoints"]) <= 1:
                    continue
                rc_lrp = h.get("rc_lrp")
                if not rc_lrp:
                    continue
                active_ch = next((r["chassis"] for r in h["rc_endpoints"] if r["state"] == "active"), h["rc_endpoints"][0]["chassis"])
                for rc in h["rc_endpoints"]:
                    ch = rc.get("chassis")
                    if not ch or ch == active_ch or (rc_lrp, ch) in seen_rc:
                        continue
                    seen_rc.add((rc_lrp, ch))
                    alt_rc_count += 1
                    if alt_rc_count > 4:
                        break
                    prio = f", priority {rc['priority']}" if rc.get("priority") is not None else ""
                    lbl = f"{direction} | RC path via {ch} [{rc['state'].upper()}{prio}]"
                    _run_path(lbl, f"{direction}:{fam}:rc:{ch}", sp, sip, dp, dip, ver, gw_override={rc_lrp: ch})

    if not reports:
        raise OvnqlError("no common IP family between source and destination (" + "; ".join(missing_notes) + ")")

    q = rows_query(
        TRACE_ROW_COLS,
        flat_rows,
        columns="direction ip_family step device_type device chassis in_port out_port action ovs_metadata cookies detail",
        text=_format_trace(reports, missing_notes),
    )
    if ctx.engine.mode == "both":
        q.sql = f"""WITH p AS ({q.sql}),
c AS (SELECT row_id, list(DISTINCT ck ORDER BY ck) AS cookies FROM (
  SELECT x.row_id, unnest(h.cookies) AS ck FROM (SELECT row_id, datapath, unnest(rules) AS hint FROM p) x JOIN ovn_x.hint_flows h ON h.nb_hint = x.hint AND h.datapath = x.datapath
  UNION ALL SELECT x.row_id, unnest(h.cookies) AS ck FROM (SELECT row_id, datapath, unnest(routes) AS hint FROM p) x JOIN ovn_x.route_flows h ON h.nb_hint = left(x.hint, 8) AND h.prefix IN (substr(x.hint, 10), '') AND h.datapath = x.datapath
) GROUP BY 1)
SELECT p.* EXCLUDE (row_id), coalesce(c.cookies, []) AS cookies FROM p LEFT JOIN c USING (row_id) ORDER BY p.row_id"""
    else:
        q.sql = f"SELECT * EXCLUDE (row_id), []::VARCHAR[] AS cookies FROM ({q.sql}) ORDER BY row_id"
    return q
