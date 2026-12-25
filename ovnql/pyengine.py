"""Zero-dependency pure-Python execution engine for ovnql (no duckdb/numpy required).

Used automatically when `duckdb` is not installed (or when `OVNQL_NO_DUCKDB=1`).
Supports live OVN/OVN-IC OVSDB sockets, offline `ovsdb-client dump` files,
snapshots, `--demo`, interactive shell + pipes, `trace`, `verify`, and core
`show` commands using Python's standard library only.
"""
from __future__ import annotations

import ipaddress as ipa
import re
from . import labels, paths, report
from .engine import Flows, OvnqlError
from .handlers.routing import load_net
from .handlers.security import _acl_sides, _eval_one, _eval_sweep, _resolve_port, _verify_text
from .handlers.trace import (
    EXTRA_TABLES as TRACE_TABLES,
    _arp_l2_info,
    _format_trace,
    _is_ovn_vip_or_nat,
    _iface_details,
    _pbr_details,
    _rc_endpoints,
    _route_explanation,
    _switch_arp_info,
    _switch_subnet,
    _tcpdump_plan,
)
from .match import Names, resolve

PREFIX_RE = re.compile(r"ip[46]\.(?:dst|src)\s*==\s*([0-9a-fA-F.:/]+)")


def _cookie_hex(uuid_str):
    return "0x" + (uuid_str[:8].lstrip("0") or "0")


def _sb_cookie_maps(engine):
    """Build (hint_cookies, route_cookies) maps directly from SB Logical_Flow in pure Python."""
    if engine.mode != "both":
        return {}, {}
    data = engine.fetch(
        [("ovn_sb", "Logical_Flow"), ("ovn_sb", "Datapath_Binding"), ("ovn_sb", "Logical_DP_Group")],
        Flows(hints=True),
    )
    dp_name = {}
    for d in data.get(("ovn_sb", "Datapath_Binding"), []):
        ext = d.get("external_ids") or {}
        dp_name[d["_uuid"]] = ext.get("name") or d.get("nb_uuid") or d["_uuid"]
    dp_groups = {g["_uuid"]: g.get("datapaths") or [] for g in data.get(("ovn_sb", "Logical_DP_Group"), [])}

    hint_map = {}
    route_map = {}
    for f in data.get(("ovn_sb", "Logical_Flow"), []):
        ext = f.get("external_ids") or {}
        hint = ext.get("stage-hint")
        if not hint:
            continue
        ck = _cookie_hex(f["_uuid"])
        dps = []
        if f.get("logical_datapath"):
            dps.append(f["logical_datapath"])
        if f.get("logical_dp_group") and f["logical_dp_group"] in dp_groups:
            dps.extend(dp_groups[f["logical_dp_group"]])
        dp_names = [dp_name[u] for u in dps if u in dp_name] or [None]
        match_s = f.get("match") or ""
        m = PREFIX_RE.search(match_s)
        pref = m.group(1) if m else ""
        stage = ext.get("stage-name") or ""
        for dn in dp_names:
            hint_map.setdefault((dn, hint), set()).add(ck)
            if stage == "lr_in_ip_routing":
                route_map.setdefault((dn, hint, pref), set()).add(ck)
    return (
        {k: sorted(v) for k, v in hint_map.items()},
        {k: sorted(v) for k, v in route_map.items()},
    )


def _attach_trace_cookies(engine, flat_rows):
    hint_map, route_map = _sb_cookie_maps(engine)
    for r in flat_rows:
        cks = set()
        dp = r.get("datapath")
        for h in r.get("rules") or []:
            cks.update(hint_map.get((dp, h), ()))
        for rt in r.get("routes") or []:
            h8 = rt[:8]
            pref = rt[9:] if len(rt) > 9 else ""
            cks.update(route_map.get((dp, h8, pref), ()))
            cks.update(route_map.get((dp, h8, ""), ()))
        r["cookies"] = sorted(cks)


def _attach_verify_cookies(engine, rows):
    hint_map, _ = _sb_cookie_maps(engine)
    for r in rows:
        sh, ssw = r.get("src_out_hint"), r.get("src_switch")
        dh, dsw = r.get("dst_in_hint"), r.get("dst_switch")
        r["src_out_cookies"] = hint_map.get((ssw, sh), []) if (ssw and sh) else []
        r["dst_in_cookies"] = hint_map.get((dsw, dh), []) if (dsw and dh) else []


def _run_trace(engine, a):
    src_arg = a.src or a.src_pos
    dst_arg = a.dst or a.dst_pos
    if not src_arg or not dst_arg:
        raise OvnqlError("specify two endpoints: trace PORT1|IP1 PORT2|IP2 [--proto tcp --dport 443]")
    n = load_net(engine, TRACE_TABLES)
    src_port, src_ips = _resolve_port(n, src_arg, allow_ip=True)
    dst_port, dst_ips = _resolve_port(n, dst_arg, allow_ip=True)
    if not src_port and not dst_port and not (_is_ovn_vip_or_nat(n, src_ips) or _is_ovn_vip_or_nat(n, dst_ips)):
        raise OvnqlError("at least one endpoint must be an OVN port, Load Balancer VIP, or NAT IP")

    sport = int(a.from_port) if a.from_port and a.from_port.isdigit() else None
    if a.from_port and sport is None:
        raise OvnqlError("--from-port takes a single port number")
    dport = int(a.port_number) if a.port_number and a.port_number.isdigit() else None
    if a.port_number and dport is None:
        raise OvnqlError("trace takes a single --dport number (use `verify` for port ranges)")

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
                "trace_key": tkey, "direction": direction_label, "ip_family": fam,
                "step": h["step"], "device_type": h["device_type"], "device": h["device"], "chassis": h["chassis"],
                "in_port": h["in_port"], "out_port": h["out_port"], "action": h["action"], "detail": h["detail"],
                "src_ip": h["src_ip"], "dst_ip": h["dst_ip"], "datapath": h["datapath"], "ovs_metadata": h["ovs_metadata"],
                "in_key": h["in_key"], "out_key": h["out_key"], "label": h["label"],
                "rules": list(h["rules"] or []), "routes": list(h["routes"] or []), "cookies": [],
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
            primary_hops = _run_path(direction, f"{direction}:{fam}", sp, sip, dp, dip, ver)
            max_lb = max(((h.get("lb_info") or {}).get("active_count", 1) for h in primary_hops if h.get("lb_info")), default=1)
            for idx in range(1, min(max_lb, 6)):
                _run_path(f"{direction} | LB backend {idx + 1}/{max_lb}", f"{direction}:{fam}:lb{idx}", sp, sip, dp, dip, ver, lb_index=idx)
            max_ecmp = max(((h.get("route_info") or {}).get("ecmp_count", 1) for h in primary_hops if h["device_type"] == "router"), default=1)
            for idx in range(1, min(max_ecmp, 4)):
                _run_path(f"{direction} | ECMP path {idx + 1}/{max_ecmp}", f"{direction}:{fam}:ecmp{idx}", sp, sip, dp, dip, ver, ecmp_index=idx)
            seen_rc, alt_rc_count = set(), 0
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
                    _run_path(f"{direction} | RC path via {ch} [{rc['state'].upper()}{prio}]", f"{direction}:{fam}:rc:{ch}", sp, sip, dp, dip, ver, gw_override={rc_lrp: ch})

    if not reports:
        raise OvnqlError("no common IP family between source and destination (" + "; ".join(missing_notes) + ")")
    _attach_trace_cookies(engine, flat_rows)
    cols = ["direction", "ip_family", "step", "device_type", "device", "chassis", "in_port", "out_port", "action", "ovs_metadata", "cookies", "detail"]
    return {"names": cols, "rows": flat_rows, "text": _format_trace(reports, missing_notes), "record": False, "empty": "no trace hops"}


def _run_verify(engine, a):
    src_arg = a.src or a.src_pos
    dst_arg = a.dst or a.dst_pos
    if not src_arg or not dst_arg:
        raise OvnqlError("specify two endpoints: verify PORT1|IP1 PORT2|IP2 [--proto tcp --dport 443]")
    n = load_net(engine, paths.WALK_TABLES)
    src_port, src_ips = _resolve_port(n, src_arg, allow_ip=True)
    dst_port, dst_ips = _resolve_port(n, dst_arg, allow_ip=True)
    if not src_port and not dst_port:
        raise OvnqlError("at least one endpoint must be an OVN port (or an IP owned by an OVN port)")

    sport = int(a.from_port) if a.from_port and a.from_port.isdigit() else None
    if a.from_port and sport is None:
        raise OvnqlError("--from-port takes a single port number")
    want_fams = [4] if a.proto == "icmp4" else [6] if a.proto == "icmp6" else [4, 6]
    proto = "icmp" if a.proto in ("icmp", "icmp4", "icmp6") else a.proto
    if a.port_number and not proto:
        raise OvnqlError("--dport/--port-number requires --proto (tcp, udp, or sctp)")
    if a.port_number and proto == "icmp":
        raise OvnqlError("icmp does not take --dport/--port-number")

    d1, d2 = ("incoming", "outgoing") if (not src_port and dst_port) else ("outgoing", "incoming")
    dir_pairs = [(d1, src_port, src_ips, dst_port, dst_ips)]
    if not a.one_way:
        dir_pairs.append((d2, dst_port, dst_ips, src_port, src_ips))

    rows, missing_notes, cache = [], [], {}
    single_query = bool(proto and (not a.port_number or a.port_number.isdigit()))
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
            if proto:
                if proto == "icmp":
                    rows.append(_eval_one(n, sp, sip, dp, dip, "icmp", None, sport, direction, fam, cache))
                elif a.port_number and a.port_number.isdigit():
                    rows.append(_eval_one(n, sp, sip, dp, dip, proto, int(a.port_number), sport, direction, fam, cache))
                else:
                    rows += _eval_sweep(n, sp, sip, dp, dip, proto, a.port_number or "1-65535", sport, direction, fam, cache)
            else:
                rows.append(_eval_one(n, sp, sip, dp, dip, "icmp", None, sport, direction, fam, cache))
                rows += _eval_sweep(n, sp, sip, dp, dip, "tcp", "1-65535", sport, direction, fam, cache)
                rows += _eval_sweep(n, sp, sip, dp, dip, "udp", "1-65535", sport, direction, fam, cache)

    if not rows:
        raise OvnqlError("no common IP family between source and destination (" + "; ".join(missing_notes) + ")")
    _attach_verify_cookies(engine, rows)
    cols = ["direction", "ip_family", "from_port", "to_port", "proto", "port_number", "verdict", "src_host", "src_switch", "src_metadata", "src_out_verdict", "src_out_label", "src_out_cookies", "dst_host", "dst_switch", "dst_metadata", "dst_in_verdict", "dst_in_label", "dst_in_cookies"]
    return {"names": cols, "rows": rows, "text": _verify_text(single_query, missing_notes), "record": False, "empty": "no results"}


def _show_std(engine, sub, a):
    """Pure-Python implementations of core standard-OVN `show` commands."""
    n = load_net(engine, TRACE_TABLES)
    if sub in ("vpc", "vpcs", "routers", "router"):
        rows = []
        target = getattr(a, "name", None)
        for rname, r in sorted(n.routers.items()):
            if target and not (rname == target or rname == f"router_{target}" or r["_uuid"].startswith(target) or (len(target) >= 8 and target in rname)):
                continue
            subs = []
            ports_up = ports_total = 0
            gws = []
            for lrp in r["port_rows"]:
                sw = n.switch_of.get(n.attach.get(lrp["name"]))
                if sw and sw not in subs:
                    subs.append(sw)
                    for sp in n.switches[sw]["port_rows"]:
                        if sp["type"] != "router":
                            ports_total += 1
                            if sp.get("up"):
                                ports_up += 1
                for rc in _rc_endpoints(n, rname, lrp["name"]):
                    s = f"{rc['chassis']}:{rc['priority'] if rc['priority'] is not None else '-'} {rc['state']}"
                    if s not in gws:
                        gws.append(s)
            if getattr(a, "active", False) and not (subs or ports_total or gws or len(r.get("static_routes") or [])):
                continue
            rows.append({
                "vpc": rname, "router": rname, "subnets": subs, "ports_up": ports_up, "ports_total": ports_total,
                "gateway_chassis": gws, "static_routes_count": len(r.get("static_routes") or []),
                "nat_summary": f"{len(r.get('nat') or [])} NAT" if r.get("nat") else None,
                "load_balancers": [b["name"] for b in n.data.get(("ovn_nb", "Load_Balancer"), []) if b["_uuid"] in (r.get("load_balancer") or [])],
                "seen_in": "nb+sb" if (engine.mode == "both" and r["_uuid"] in n.key) else engine.mode,
                "ovs_metadata": hex(n.key[r["_uuid"]]) if r["_uuid"] in n.key else None,
                "external_ids": r.get("external_ids") or {},
            })
        cols = ["vpc", "subnets", "ports_up", "ports_total", "gateway_chassis", "static_routes_count", "ovs_metadata"]
        return {"names": cols, "rows": rows, "text": report.vpcs if sub in ("vpc", "vpcs") else None, "record": False, "empty": "no VPCs/routers found"}

    if sub in ("subnet", "subnets", "sw", "switches"):
        rows = []
        target = getattr(a, "name", None)
        ip_f = getattr(a, "ip", None)
        for sw_name, s in sorted(n.switches.items()):
            if target and not (sw_name == target or sw_name == f"network_{target}" or s["_uuid"].startswith(target) or (len(target) >= 8 and target in sw_name)):
                continue
            cidr = _switch_subnet(n, sw_name)
            if ip_f and cidr:
                want_ip = paths.addr(ip_f)
                if not any(paths.inside(want_ip, paths.net(c.strip())) for c in cidr.split(",")):
                    continue
            elif ip_f:
                continue
            routers = sorted({n.router_of[p["options"]["router-port"]] for p in s["port_rows"] if p["type"] == "router" and p["options"].get("router-port") in n.router_of})
            up = sum(1 for p in s["port_rows"] if p["type"] != "router" and p.get("up"))
            tot = sum(1 for p in s["port_rows"] if p["type"] != "router")
            rows.append({
                "switch": sw_name, "subnet": cidr, "vpc": ", ".join(routers) or None,
                "ports_up": up, "ports_total": tot,
                "tunnel_key": n.key.get(s["_uuid"]),
                "ovs_metadata": hex(n.key[s["_uuid"]]) if s["_uuid"] in n.key else None,
            })
        cols = ["switch", "subnet", "vpc", "ports_up", "ports_total", "ovs_metadata"]
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no switches/subnets found"}

    if sub == "ports":
        rows = []
        sw_f = getattr(a, "sw", None)
        ip_f = getattr(a, "ip", None)
        for pname, p in sorted(n.lsp.items()):
            sw = n.switch_of.get(pname)
            if sw_f and sw != sw_f:
                continue
            ips = n.ips(pname)
            if ip_f and ip_f not in ips and not any(paths.inside(paths.addr(i), paths.net(ip_f)) for i in ips if paths.net(ip_f)):
                continue
            ch = n.chassis(pname)
            rows.append({
                "port": pname, "hostname": (p.get("options") or {}).get("hostname"),
                "switch": sw, "type": p.get("type") or "vm", "up": p.get("up"),
                "plain_ips": ips, "mac": n.names.ports.get(pname, ([], [], False))[0],
                "chassis": ch, "tunnel_ip": n.encap.get(ch, (None, None))[1] if ch else None,
                "ovs_port_key": hex(n.port_key(pname)) if n.port_key(pname) is not None else None,
            })
        cols = ["port", "hostname", "switch", "type", "up", "plain_ips", "mac", "chassis", "tunnel_ip", "ovs_port_key"]
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no ports found"}

    if sub == "port":
        target = getattr(a, "name", None)
        pname, _ = _resolve_port(n, target, allow_ip=False)
        p = n.lsp[pname]
        sw = n.switch_of.get(pname)
        ch = n.chassis(pname)
        row = {
            "port": pname, "hostname": (p.get("options") or {}).get("hostname"),
            "switch": sw, "type": p.get("type") or "vm", "up": p.get("up"),
            "ips": n.ips(pname), "mac": n.names.ports.get(pname, ([], [], False))[0],
            "chassis": ch, "tunnel_ip": n.encap.get(ch, (None, None))[1] if ch else None,
            "ovs_metadata": hex(n.key[n.switches[sw]["_uuid"]]) if sw in n.switches and n.switches[sw]["_uuid"] in n.key else None,
            "ovs_port_key": hex(n.port_key(pname)) if n.port_key(pname) is not None else None,
            "options": p.get("options") or {}, "external_ids": p.get("external_ids") or {},
            "uuid": p["_uuid"],
        }
        return {"names": list(row.keys()), "rows": [row], "text": None, "record": True, "empty": "port not found"}

    if sub in ("rc", "route-chassis", "gateway-chassis"):
        rows = []
        for rname, r in sorted(n.routers.items()):
            for lrp in r["port_rows"]:
                for rc in _rc_endpoints(n, rname, lrp["name"]):
                    rows.append({
                        "router": rname, "port": lrp["name"], "source": rc["source"],
                        "ha_group": rc["ha_group"], "chassis": rc["chassis"],
                        "priority": rc["priority"], "state": rc["state"],
                        "chassisredirect_port": f"cr-{lrp['name']}", "tunnel_ip": rc["tunnel_ip"],
                    })
        cols = ["router", "port", "source", "ha_group", "chassis", "priority", "state", "chassisredirect_port", "tunnel_ip"]
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no Route-Chassis / gateway HA endpoints"}

    if sub == "routes":
        target = getattr(a, "router", None)
        ip_f = getattr(a, "ip", None)
        rows = []
        for rname in sorted(n.routers):
            if target and rname != target:
                continue
            rlist = n.lookup(rname, paths.addr(ip_f)) if ip_f else n.routes(rname)
            for rt in rlist:
                rows.append({
                    "router": rname, "prefix": rt["prefix"], "origin": rt["origin"],
                    "policy": rt["policy"], "route_table": rt["route_table"],
                    "next_hop_ip": rt["next_hop_ip"], "interface": rt["interface"],
                    "next_hop_device": rt["next_hop_device"], "state": rt["state"],
                })
        cols = ["router", "prefix", "origin", "policy", "route_table", "next_hop_ip", "interface", "next_hop_device", "state"]
        return {"names": cols, "rows": rows, "text": None, "record": False, "empty": "no routes found"}

    if sub in ("chassis", "tunnels"):
        rows = []
        for c in sorted(n.data.get(("ovn_sb", "Chassis"), []), key=lambda x: paths._chassis_label(x)):
            lbl = paths._chassis_label(c)
            enc = n.encap.get(lbl, (None, None))
            rows.append({"chassis": lbl, "hostname": c.get("hostname"), "encap_type": enc[0], "tunnel_ip": enc[1]})
        return {"names": ["chassis", "hostname", "encap_type", "tunnel_ip"], "rows": rows, "text": None, "record": False, "empty": "no chassis"}

    if sub == "tables":
        rows = [{"schema": s, "table": t} for s in ("ovn_nb", "ovn_sb") for t in engine.tables(s)]
        return {"names": ["schema", "table"], "rows": rows, "text": None, "record": False, "empty": "no tables"}

    raise OvnqlError(
        f"`show {sub}` requires duckdb (`pip install duckdb`). "
        "Without duckdb, pure-Python mode supports: trace, verify, show vpc/subnet/sw/routers/ports/port/rc/routes/chassis/tunnels/tables, and snapshot."
    )


def _show_ic(engine, sub, a):
    """Pure-Python implementations of core OVN-IC `show` commands."""
    need = []
    if engine.active("ovn_nb"):
        need += [("ovn_nb", "Transit_Switch"), ("ovn_nb", "Transit_Router")]
    if engine.active("ovn_sb"):
        need += [("ovn_sb", "Availability_Zone"), ("ovn_sb", "Gateway"), ("ovn_sb", "Encap"), ("ovn_sb", "Datapath_Binding"), ("ovn_sb", "Port_Binding"), ("ovn_sb", "Route")]
    data = engine.fetch(need)
    az_by_u = {z["_uuid"]: z["name"] for z in data.get(("ovn_sb", "Availability_Zone"), [])}
    enc_by_u = {e["_uuid"]: e for e in data.get(("ovn_sb", "Encap"), [])}

    if sub == "az":
        rows = []
        for z in sorted(data.get(("ovn_sb", "Availability_Zone"), []), key=lambda x: x["name"]):
            u = z["_uuid"]
            gws = sum(1 for g in data.get(("ovn_sb", "Gateway"), []) if g.get("availability_zone") == u)
            pts = sum(1 for p in data.get(("ovn_sb", "Port_Binding"), []) if p.get("availability_zone") == u)
            rts = sum(1 for r in data.get(("ovn_sb", "Route"), []) if r.get("availability_zone") == u)
            rows.append({"availability_zone": z["name"], "nb_ic_cfg": z.get("nb_ic_cfg"), "gateways": gws, "ports": pts, "routes": rts})
        return {"names": ["availability_zone", "nb_ic_cfg", "gateways", "ports", "routes"], "rows": rows, "text": None, "record": False, "empty": "no availability zones"}

    if sub in ("sw", "switches", "vpc", "vpcs"):
        dp_by_ts = {d.get("transit_switch"): d for d in data.get(("ovn_sb", "Datapath_Binding"), [])}
        rows = []
        for ts in sorted(data.get(("ovn_nb", "Transit_Switch"), []), key=lambda x: x["name"]):
            d = dp_by_ts.get(ts["name"]) or {}
            tk = d.get("tunnel_key")
            pts = [p for p in data.get(("ovn_sb", "Port_Binding"), []) if p.get("transit_switch") == ts["name"]]
            rts = [r for r in data.get(("ovn_sb", "Route"), []) if r.get("transit_switch") == ts["name"]]
            if getattr(a, "active", False) and not (pts or rts):
                continue
            rows.append({
                "transit_switch": ts["name"], "tunnel_key": tk, "ovs_metadata": hex(tk) if tk is not None else None,
                "ports": len(pts), "routes": len(rts),
                "federation_name": (ts.get("external_ids") or {}).get("federation-name"),
            })
        return {"names": ["transit_switch", "tunnel_key", "ovs_metadata", "ports", "routes", "federation_name"], "rows": rows, "text": None, "record": False, "empty": "no transit switches"}

    if sub in ("subnet", "subnets", "routes"):
        rows = []
        for r in data.get(("ovn_sb", "Route"), []):
            if sub in ("subnet", "subnets") and not getattr(a, "all", False) and r.get("origin") != "connected":
                continue
            rows.append({
                "prefix": r.get("ip_prefix"), "origin": r.get("origin"),
                "availability_zone": az_by_u.get(r.get("availability_zone")),
                "transit_switch": r.get("transit_switch"), "nexthop": r.get("nexthop"),
            })
        return {"names": ["prefix", "origin", "availability_zone", "transit_switch", "nexthop"], "rows": rows, "text": None, "record": False, "empty": "no routes/subnets"}

    if sub in ("gateways", "chassis", "tunnels"):
        rows = []
        for g in data.get(("ovn_sb", "Gateway"), []):
            enc = next((enc_by_u[u] for u in (g.get("encaps") or []) if u in enc_by_u), {})
            rows.append({
                "gateway": g.get("hostname") or g.get("name"),
                "availability_zone": az_by_u.get(g.get("availability_zone")),
                "encap_type": enc.get("type"), "tunnel_ip": enc.get("ip"),
            })
        return {"names": ["gateway", "availability_zone", "encap_type", "tunnel_ip"], "rows": rows, "text": None, "record": False, "empty": "no gateways"}

    if sub == "ports":
        rows = []
        for p in data.get(("ovn_sb", "Port_Binding"), []):
            rows.append({
                "port": p.get("logical_port"), "transit_switch": p.get("transit_switch"),
                "availability_zone": az_by_u.get(p.get("availability_zone")),
                "address": p.get("address"), "gateway": p.get("gateway"), "tunnel_key": p.get("tunnel_key"),
            })
        return {"names": ["port", "transit_switch", "availability_zone", "address", "gateway", "tunnel_key"], "rows": rows, "text": None, "record": False, "empty": "no IC ports"}

    if sub == "tables":
        rows = [{"schema": s, "table": t} for s in ("ovn_nb", "ovn_sb") for t in engine.tables(s)]
        return {"names": ["schema", "table"], "rows": rows, "text": None, "record": False, "empty": "no tables"}

    raise OvnqlError(
        f"`show {sub}` requires duckdb (`pip install duckdb`). "
        "Without duckdb, OVN-IC pure-Python mode supports: show az/sw/vpc/subnet/routes/gateways/ports/tables."
    )


def run_pure(path, args, opts, engine):
    """Execute a command without DuckDB using pure Python stdlib."""
    p = tuple(path)
    if p == ("trace",):
        res = _run_trace(engine, args)
    elif p == ("verify",):
        res = _run_verify(engine, args)
    elif p and p[0] == "show" and len(p) >= 2:
        sub = p[1]
        res = _show_ic(engine, sub, args) if engine.is_ic else _show_std(engine, sub, args)
    else:
        raise OvnqlError(
            f"`{' '.join(path)}` requires duckdb (`pip install duckdb`). "
            "Core commands (trace, verify, show vpc/subnet/sw/routers/ports/port/rc/routes/chassis/tunnels/az/gateways) run in pure Python without duckdb."
        )

    rows = res["rows"]
    names = res["names"]
    if opts.sort:
        col, _, way = opts.sort.partition(":")
        rows = sorted(rows, key=lambda r: (r.get(col) is None, str(r.get(col) or "")), reverse=(way == "desc"))
    if opts.limit is not None:
        rows = rows[:opts.limit]
    if opts.fields:
        want = [f.strip() for f in opts.fields.split(",")]
        names = want
    return {
        "names": names, "rows": rows, "sql": "-- pure-python mode (duckdb not installed)",
        "warnings": engine.warnings, "mode": engine.mode, "inline_regs": True,
        "record": res["record"] and not opts.fields, "empty": res["empty"],
        "text": res["text"] if not (opts.fields or opts.wide or opts.raw) else None,
    }
