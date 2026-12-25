"""Router-style text layouts. JSON, CSV, --fields and --wide skip these."""
from __future__ import annotations

from itertools import groupby

CODE = {"connected": "C", "static": "S", "learned": "B", "advertised": "A"}


def _via(r):
    if r["origin"] == "connected":
        return f"is directly connected, {r['interface']}"
    if r["next_hop_type"] == "discard":
        return "is discarded"
    s = f"via {r['next_hop_ip']}, {r['interface'] or 'no interface'}" if r["next_hop_ip"] else f"via interface {r['interface']}"
    if r["next_hop_type"] == "router":
        s += f"  -> router {r['next_hop_device']} ({r['next_hop_port']})"
    elif r["next_hop_type"] == "external":
        s += f"  -> external, {r['next_hop_device']}"
    elif r["next_hop_type"] == "port":
        s += f"  -> port {r['next_hop_port']} on switch {r['next_hop_device']}"
    return s


def routes(rows, full=False):
    out = ["Codes: C connected, S static, B learned by dynamic routing, * default, ! not in use"]
    for (router, table), group in groupby(rows, key=lambda r: (r["router"], r["route_table"])):
        rs = list(group)
        out += ["", f"Router {router}, table {table}"]
        default = [r for r in rs if r["prefix"] in ("0.0.0.0/0", "::/0") and r["state"] == "active" and r["policy"] == "dst-ip"]
        if default:
            out.append("Default gateway: " + ", ".join(f"{r['next_hop_ip']} on {r['interface']}" for r in default))
        w = max(len(r["prefix"]) for r in rs)
        last = None
        for r in rs:
            flag = "!" if r["state"] != "active" else "*" if r in default else " "
            key = (r["prefix"], r["policy"], r["origin"], r["state"])
            head = " " * (w + 6) if key == last else f"{CODE[r['origin']]}{flag}   {r['prefix'].ljust(w)} "
            last = key
            note = (" [match on source]" if r["policy"] == "src-ip" else "") + (f"  ({r['state']})" if r["state"] != "active" else "")
            sb = r.get("sb_state")
            note += "  ** NOT IN SB **" if sb == "NOT COMPILED" and r["state"] == "active" else ""
            note += f"  cookie {', '.join(r['cookies'])}" if r.get("cookies") else ""
            out.append(f"{head} {_via(r)}{note}")
        if any(r.get("sb_state") for r in rs):
            live = [r for r in rs if r["state"] == "active" and r["sb_state"] != "from SB"]
            ok = sum(r["sb_state"] == "compiled" for r in live)
            out.append(f"NB vs SB: {ok} of {len(live)} active routes compiled into flows" + (f", {n} learned from SB" if (n := sum(r["sb_state"] == "from SB" for r in rs)) else ""))
    return "\n".join(out)


def neighbors(rows, full=False):
    out = []
    for (router, iface), group in groupby(rows, key=lambda r: (r["router"], r["interface"])):
        rs = list(group)
        out.append(f"{router}  {iface}  {', '.join(rs[0]['interface_ip'])}  ({rs[0]['via']}" + (f", VNI {rs[0]['vni']}" if rs[0]["vni"] is not None else "") + ")")
        for r in rs:
            line = f"    {r['neighbor_type']}: {r['neighbor']}"
            if r["neighbor_interface"]:
                line += f" {r['neighbor_interface']}"
            if r["neighbor_ip"]:
                line += f"  {', '.join(r['neighbor_ip'])}"
            line += f"  mac {r['neighbor_mac']}" if r["neighbor_mac"] else "  mac not learned" if r["neighbor_type"].startswith("external") else ""
            if r["neighbor_chassis"]:
                line += f"  on {r['neighbor_chassis']} (tunnel {r['tunnel_ip']})"
            if r["used_by_routes"]:
                line += f"  next hop of {r['used_by_routes']} route{'s' if r['used_by_routes'] > 1 else ''}"
            out.append(line)
    return "\n".join(out)


def interfaces(rows, full=False):
    out = []
    for r in rows:
        out.append(f"{r['port']} is {'enabled' if r['enabled'] else 'administratively disabled'}, router {r['router']}")
        lines = [("address", ", ".join(r["networks"])), ("mac", r["mac"]), ("connects to", f"switch {r['peer_switch']} port {r['peer']}" + (f", VNI {r['vni']}" if r["vni"] is not None else "") if r["peer_switch"] else f"peer {r['peer']}" if r["peer"] else "nothing"),
                 ("gateway on", r["gateway_chassis"] or "distributed (every chassis)"), ("ovs", f"metadata {r['ovs_metadata']}, port key {hex(r['sb_port_key'])}" if r["ovs_metadata"] and r["sb_port_key"] else "-"), ("databases", r["seen_in"] + (f", SB port key {r['sb_port_key']}" if r["sb_port_key"] else ""))]
        lines += [("neighbor" if i == 0 else "", n) for i, n in enumerate(r["neighbors"] or [])]
        out += [f"  {k.ljust(12)} {v}" for k, v in lines] + [""]
    return "\n".join(out).rstrip()


def path(rows, full=False):
    first, end = rows[0], rows[-1]
    ok = end["action"] in ("arrived", "left OVN")
    out = [f"{first['device']} ({first['src_ip']}) to {first['dst_ip']}: " + ("reachable, " + end["action"] if ok else f"STOPS at {end['device_type']} {end['device']}, {end['action']}")]
    if any(r["conditional"] for r in rows):
        out.append("NOTE: this depends on protocol, port or connection state (see \"may instead hit\" below). Add --proto and --dport for a firm answer.")
    out.append("")
    for r in rows:
        if r["tunnel"]:
            t = r["tunnel"]
            keys = f"out-port key {t['out_port_key']}" + (f", in-port key {t['in_port_key']}" if t["in_port_key"] is not None else "")
            out.append(f" {r['step']:>2}  ==== {t['type']} tunnel  {t['from_chassis']} {t['local_ip']} ==> {t['to_chassis']} {t['remote_ip']}  VNI {t['vni']} (0x{t['vni']:x}), {keys}" + (f", geneve option {t['geneve_option']}" if t["geneve_option"] else ""))
            out.append(f"            {r['detail']}")
            continue
        ports = " -> ".join(p for p in (r["in_port"], r["out_port"]) if p)
        out.append(f" {r['step']:>2}  {r['device_type']} {r['device']}" + (f" [{r['chassis']}]" if r["chassis"] else "") + (f"  {ports}" if ports and r["device_type"] != "endpoint" else "") + f"  {r['action']}")
        if r["detail"]:
            out.append(f"        {r['detail']}")
        ovs = [f"metadata={r['ovs_metadata']}"] if r["ovs_metadata"] else []
        ovs += [f"{reg}={r[k]}" for reg, k in (("reg14", "in_key"), ("reg15", "out_key")) if r[k] and r["ovs_metadata"]]
        ovs += ["cookie=" + ",".join(r["cookies"])] if r.get("cookies") else []
        if ovs and r["device_type"] != "endpoint":
            out.append("        ovs: " + "  ".join(ovs))
        for f in r.get("registers") or []:
            if f["if"] or f["set"] or f["result"] != "continue":
                out.append(f"        {f['cookie']} {f['result']} ({f['applies_to']}) in {f['stage']}: " + "; ".join(filter(None, [f["if"] and "if " + ", ".join(f["if"]), f["set"] and "set " + ", ".join(f["set"])])))
        notes = list(dict.fromkeys(n for f in r.get("registers") or [] for n in f["meaning"]))
        out += ["          " + n for n in notes]
    return "\n".join(out)


def sweep(src, dst, proto):
    def show(rows, full=False):
        from .render import table
        head = [f"{proto} from {src} to {dst}, by destination port", ""]
        body = table(["port number", "result", "stops at", "because"], [{"port number": r["port_number"], "result": r["result"] + (" (conditional)" if r["conditional"] else ""), "stops at": r["stops_at"], "because": r["reason"]} for r in rows], full)
        return "\n".join(head + ["  " + x for x in body.split("\n")])
    return show
