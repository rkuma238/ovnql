from .. import labels, paths, report
from ..engine import Flows, OvnqlError
from . import DIR, PORTNO, PROTO, SPORT, SW, TRAFFIC, Query, Where, add_traffic, arg, handler, rows_query, with_sb
from .routing import load_net, need_ip

COLS = "dir tier priority action src_ip dst_ip proto port other uses sfc_group resolution nb_hint"
STAGES = ["ls_in_acl_eval", "ls_in_acl_after_lb_eval", "ls_out_acl_eval", "ls_in_acl", "ls_in_acl_after_lb", "ls_out_acl"]


def layout(ctx, a):
    everything = not (a.dir or a.action or a.from_ip or a.to_ip or a.port_number or a.from_port or a.proto or ctx.opts.match or ctx.limit)
    what = f"port {a.port}" if a.port else f"ports on switch {a.sw}" if a.sw else f"port group {a.group}" if a.group else "the ports"
    return lambda rows, full=False: "\n".join(report.acl_tables(rows, full, what, empty=everything)).rstrip()


@handler(SW, arg("--port"), arg("--group", metavar="PG"), DIR, arg("--direct", action="store_true", help="with --sw: leave out ACLs that come from port groups"),
         arg("--compiled", action="store_true", help="read the ACLs from SB logical flows (default in --mode sb)"),
         arg("--action", choices=["allow", "allow-related", "allow-stateless", "drop", "reject", "pass"]), *TRAFFIC)
def acl(ctx, a):
    if sum(map(bool, (a.sw, a.port, a.group))) > 1:
        raise OvnqlError("use only one of --sw, --port, --group")
    w = Where()
    if a.compiled or ctx.engine.mode == "sb":
        if a.port or a.group:
            raise OvnqlError("SB stores ACLs per switch: use --sw, or drop --compiled/--mode sb")
        w.add(a.sw, "switch = ?").add(a.dir, "dir = ?").add(a.action and a.action.split("-")[0], "verdict = ?")
        add_traffic(w, a)
        dps = ctx.engine.datapath_uuids([a.sw]) if a.sw else None
        return Query(f"SELECT * FROM ovn_views.compiled_acls{w} ORDER BY switch, dir, priority DESC, cookie", w.params, "switch dir priority verdict src_ip dst_ip proto port other cookie nb_hint",
                     flows=Flows(datapaths=dps, stages=STAGES), empty="SB has no ACL flows here", text=layout(ctx, a))
    if not ctx.engine.active("ovn_nb"):
        raise OvnqlError("this needs the NB database")
    known = {"sw": ("Logical_Switch", "switch"), "port": ("Logical_Switch_Port", "port"), "group": ("Port_Group", "port group")}
    for k, (table, what) in known.items():
        v = getattr(a, k)
        if v and not ctx.engine.query(f"SELECT 1 FROM ovn_nb.{table} WHERE name = ?", [v])[1]:
            raise OvnqlError(f"no {what} named {v!r}")
    cols = "scope entity " + COLS
    if a.port:
        w.add(a.port, "lport = ?")
        src = "ovn_views.effective_acls"
    elif a.sw and not a.direct:
        w.add(a.sw, "switch = ?")
        src, cols = "ovn_views.switch_acls", cols + " applies_to"
    else:
        w.add(a.sw, "scope = 'switch' AND entity = ?").add(a.group, "scope = 'group' AND entity = ?")
        src = "ovn_views.acls"
    add_traffic(w.add(a.dir, "dir = ?").add(a.action, "action = ?"), a)
    q = Query(f"SELECT * FROM {src}{w} ORDER BY dir, tier, priority DESC, scope, entity, nb_hint, term", w.params, cols, empty="no ACLs here", text=layout(ctx, a))
    return with_sb(q, "switch" if a.port or (a.sw and not a.direct) else "entity" if a.sw else None) if ctx.engine.mode == "both" else q


@handler(SW, *TRAFFIC)
def qos(ctx, a):
    w = add_traffic(Where().add(a.sw, "switch = ?"), a)
    q = Query(f"SELECT * FROM ovn_views.qos_rules{w} ORDER BY switch, dir, priority DESC, uuid", w.params, "switch dir priority src_ip dst_ip proto port bandwidth action other")
    return with_sb(q, "switch", "uuid") if ctx.engine.mode == "both" else q


VERIFY_COLS = {
    "row_id": "BIGINT", "direction": "VARCHAR", "ip_family": "VARCHAR", "from_port": "VARCHAR", "from_ip": "VARCHAR", "to_port": "VARCHAR", "to_ip": "VARCHAR",
    "proto": "VARCHAR", "port_number": "VARCHAR", "verdict": "VARCHAR", "allowed": "BOOLEAN", "conditional": "BOOLEAN",
    "src_host": "VARCHAR", "src_switch": "VARCHAR", "src_metadata": "VARCHAR", "src_reg14": "VARCHAR",
    "src_out_verdict": "VARCHAR", "src_out_label": "BIGINT", "src_out_ct_label": "VARCHAR", "src_out_reason": "VARCHAR", "src_out_hint": "VARCHAR",
    "dst_host": "VARCHAR", "dst_switch": "VARCHAR", "dst_metadata": "VARCHAR", "dst_reg15": "VARCHAR",
    "dst_in_verdict": "VARCHAR", "dst_in_label": "BIGINT", "dst_in_ct_label": "VARCHAR", "dst_in_reason": "VARCHAR", "dst_in_hint": "VARCHAR",
    "stops_at": "VARCHAR", "reason": "VARCHAR",
}


def _resolve_port(n, text, allow_ip=False):
    """Resolve port name, VM hostname, bare UUID, 8+ char prefix, or IP -> (port_name_or_None, [ips])."""
    if text in n.switch_of:
        ips = n.ips(text)
        if not ips:
            raise OvnqlError(f"port {text!r} has no IP address")
        return text, ips
    matches = []
    for pname, row in n.lsp.items():
        if pname not in n.switch_of:
            continue
        if (
            row.get("options", {}).get("hostname") == text
            or pname == "port_" + text
            or row.get("_uuid") == text
            or (len(text) >= 8 and (row.get("_uuid", "").startswith(text) or text in pname))
        ):
            matches.append(pname)
    if len(matches) == 1:
        ips = n.ips(matches[0])
        if not ips:
            raise OvnqlError(f"port {matches[0]!r} has no IP address")
        return matches[0], ips
    if len(matches) > 1:
        raise OvnqlError(f"{text!r} matches multiple ports: {', '.join(matches[:5])}")
    ip_obj = paths.addr(text) if "/" not in text else None
    if ip_obj is not None:
        ip_s = str(ip_obj)
        by_ip = [p for p in n.switch_of if ip_s in n.ips(p)]
        if len(by_ip) == 1:
            return by_ip[0], n.ips(by_ip[0])
        if allow_ip:
            return None, [ip_s]
    raise OvnqlError(f"no port named {text!r}")


def _acl_sides(n, src_port, src_ip, dst_port, dst_ip, proto, dport, sport, cache):
    """Evaluate BOTH source outbound (from-lport) and destination inbound (to-lport) ACLs."""
    probe = paths.Walk(n, src_port, dst_ip, proto, dport, sport, cache, src_ip=src_ip, dst_port=dst_port)
    probe.pkt["src"] = paths.addr(src_ip)
    src_sw = n.switch_of.get(src_port) if src_port else None
    src_meta = n.key.get(n.switches[src_sw]["_uuid"]) if src_sw in n.switches else None
    src_k = n.port_key(src_port) if src_port else None
    if src_sw and src_port:
        sv, sacl, stext = probe.acl_eval(src_sw, src_port, "out")
    else:
        sv, sacl, stext = None, None, f"external IP {src_ip} (outside OVN — no source VM ACL)"

    dst_sw = n.switch_of.get(dst_port) if dst_port else None
    dst_meta = n.key.get(n.switches[dst_sw]["_uuid"]) if dst_sw in n.switches else None
    dst_k = n.port_key(dst_port) if dst_port else None
    if dst_sw and dst_port:
        dv, dacl, dtext = probe.acl_eval(dst_sw, dst_port, "in")
    else:
        dv, dacl, dtext = None, None, f"external IP {dst_ip} (outside OVN — no destination VM ACL)"

    slabel = sacl["label"] if sacl and sacl.get("label") else None
    dlabel = dacl["label"] if dacl and dacl.get("label") else None

    return {
        "src_host": n.chassis(src_port) if src_port else None,
        "src_switch": src_sw,
        "src_metadata": None if src_meta is None else hex(src_meta),
        "src_reg14": None if src_k is None else hex(src_k),
        "src_out_verdict": sv.upper() if sv else "EXTERNAL",
        "src_out_label": slabel,
        "src_out_ct_label": labels.ct_label(slabel) if slabel else None,
        "src_out_reason": stext,
        "src_out_hint": sacl["_uuid"][:8] if sacl else None,
        "dst_host": n.chassis(dst_port) if dst_port else None,
        "dst_switch": dst_sw,
        "dst_metadata": None if dst_meta is None else hex(dst_meta),
        "dst_reg15": None if dst_k is None else hex(dst_k),
        "dst_in_verdict": dv.upper() if dv else "EXTERNAL",
        "dst_in_label": dlabel,
        "dst_in_ct_label": labels.ct_label(dlabel) if dlabel else None,
        "dst_in_reason": dtext,
        "dst_in_hint": dacl["_uuid"][:8] if dacl else None,
    }


def _eval_one(n, src_port, src_ip, dst_port, dst_ip, proto, dport, sport, direction, family, cache=None):
    cache = {} if cache is None else cache
    w = paths.Walk(n, src_port, dst_ip, proto, dport, sport, cache, src_ip=src_ip, dst_port=dst_port).run()
    end = w[-1]
    ok = end["action"] in ("arrived", "left OVN")
    hop = next((r for r in reversed(w) if "ACL" in r["detail"]), end) if ok else end
    verdict = "ALLOWED" if ok else f"DENIED ({end['action']})"
    sides = _acl_sides(n, src_port, src_ip, dst_port, dst_ip, proto, dport, sport, cache)
    return {
        "row_id": 0,
        "direction": direction,
        "ip_family": family,
        "from_port": src_port or src_ip,
        "from_ip": src_ip,
        "to_port": dst_port or dst_ip,
        "to_ip": dst_ip,
        "proto": ("icmp6" if family == "IPv6" else "icmp4") if proto == "icmp" else (proto or "any"),
        "port_number": str(dport) if dport is not None else "-",
        "verdict": verdict,
        "allowed": ok,
        "conditional": any(r["conditional"] for r in w),
        **sides,
        "stops_at": None if ok else f"{end['device_type']} {end['device']}",
        "reason": hop["detail"] if ok else end["detail"],
    }


def _eval_sweep(n, src_port, src_ip, dst_port, dst_ip, proto, port_range, sport, direction, family, cache=None):
    cache = {} if cache is None else cache
    out = []
    for r in paths.sweep(n, src_port, dst_ip, proto, port_range, sport, src_ip=src_ip, dst_port=dst_port):
        ok = r["reachable"]
        sample_port = int(r["port_number"].split("-", 1)[0])
        sides = _acl_sides(n, src_port, src_ip, dst_port, dst_ip, proto, sample_port, sport, cache)
        out.append({
            "row_id": 0,
            "direction": direction,
            "ip_family": family,
            "from_port": src_port or src_ip,
            "from_ip": src_ip,
            "to_port": dst_port or dst_ip,
            "to_ip": dst_ip,
            "proto": proto,
            "port_number": r["port_number"],
            "verdict": "ALLOWED" if ok else f"DENIED ({r['result']})",
            "allowed": ok,
            "conditional": r["conditional"],
            **sides,
            "stops_at": r["stops_at"],
            "reason": r["reason"],
        })
    return out


def _side_block(title, verdict, host, switch, metadata, reg_label, reg_val, label, ct_label, cookies, reason):
    out = [f"{title}: {verdict or '-'}"]
    if host:
        out.append(f"  host:         {host}")
    if switch:
        bits = [f"metadata={metadata}"] if metadata else []
        if reg_val:
            bits.append(f"{reg_label}={reg_val}")
        extra = f" ({', '.join(bits)})" if bits else ""
        out.append(f"  switch:       {switch}{extra}")
    if label:
        out.append(f"  label:        {label} (ct_label={ct_label})")
    if cookies:
        out.append(f"  cookies:      {', '.join(cookies)}")
        for c in cookies:
            meta = f" metadata={metadata}" if metadata else ""
            out.append(f"  check in OVS: ovs-ofctl dump-flows br-int cookie={c}/-1{meta}")
    if reason:
        out.append(f"  rule:         {reason}")
    return out


def _verify_mermaid(rows, groups, single_query):
    """Render a Mermaid flowchart mental model for ACL verification (hosts, VNI/metadata, interfaces, ACL verdicts)."""
    esc = lambda s: str(s).replace('"', "'").replace("\n", " ")
    out = ["", "--- Mental Model (Mermaid Diagram — paste into mermaid.live, GitHub, or Obsidian) ---"]
    out.append("```mermaid")
    out.append("flowchart LR")
    styles = []
    for gi, (d, fam) in enumerate(groups, 1):
        group = [r for r in rows if r["direction"] == d and r["ip_family"] == fam]
        if not group:
            continue
        r0 = group[0]
        src_nid, dst_nid = f"g{gi}_src", f"g{gi}_dst"
        src_sw_nid, dst_sw_nid = f"g{gi}_ssw", f"g{gi}_dsw"

        if single_query and len(group) == 1:
            pp = f"{r0['proto']}/{r0['port_number']}" if r0["port_number"] != "-" else r0["proto"]
            edge_lbl = f"{fam} {d}: {pp} => {r0['verdict']}"
            ok = r0["allowed"]
        else:
            ok_cnt = sum(1 for r in group if r["allowed"])
            dn_cnt = len(group) - ok_cnt
            edge_lbl = f"{fam} {d}: {ok_cnt} allowed, {dn_cnt} denied"
            ok = ok_cnt > 0 and dn_cnt == 0

        # Source side
        shost = r0.get("src_host") or "external"
        src_title = esc(f"Source Host: {shost}")
        src_lbl = esc(f"{r0['from_port']}<br/>IP: {r0['from_ip']}")
        out.append(f'  subgraph g{gi}_sh ["{src_title}"]')
        out.append(f'    {src_nid}["{src_lbl}"]')
        if r0.get("src_switch"):
            smeta = r0.get("src_metadata")
            svni = f"VNI {int(smeta, 16)} / metadata={smeta}" if smeta else "metadata=-"
            sreg = f"reg14={r0.get('src_reg14') or '-'}"
            sver = r0.get("src_out_verdict") or "-"
            slbl = f"<br/>label={r0['src_out_label']}" if r0.get("src_out_label") else ""
            sck = f"<br/>cookies={', '.join(r0['src_out_cookies'])}" if r0.get("src_out_cookies") else ""
            srule = r0.get("src_out_reason") or ""
            if len(srule) > 64:
                srule = srule[:61] + "..."
            ssw_lbl = esc(f"SWITCH: {r0['src_switch']}<br/>{svni}, {sreg}<br/>OUT ACL: {sver} ({srule}){slbl}{sck}")
            out.append(f'    {src_sw_nid}["{ssw_lbl}"]')
            out.append(f'    {src_nid} --> {src_sw_nid}')
            left_end = src_sw_nid
        else:
            left_end = src_nid
        out.append("  end")

        # Destination side
        dhost = r0.get("dst_host") or "external"
        dst_title = esc(f"Dest Host: {dhost}")
        dst_lbl = esc(f"{r0['to_port']}<br/>IP: {r0['to_ip']}")
        out.append(f'  subgraph g{gi}_dh ["{dst_title}"]')
        if r0.get("dst_switch"):
            dmeta = r0.get("dst_metadata")
            dvni = f"VNI {int(dmeta, 16)} / metadata={dmeta}" if dmeta else "metadata=-"
            dreg = f"reg15={r0.get('dst_reg15') or '-'}"
            dver = r0.get("dst_in_verdict") or "-"
            dlbl = f"<br/>label={r0['dst_in_label']}" if r0.get("dst_in_label") else ""
            dck = f"<br/>cookies={', '.join(r0['dst_in_cookies'])}" if r0.get("dst_in_cookies") else ""
            drule = r0.get("dst_in_reason") or ""
            if len(drule) > 64:
                drule = drule[:61] + "..."
            dsw_lbl = esc(f"SWITCH: {r0['dst_switch']}<br/>{dvni}, {dreg}<br/>IN ACL: {dver} ({drule}){dlbl}{dck}")
            out.append(f'    {dst_sw_nid}["{dsw_lbl}"]')
            out.append(f'    {dst_nid}["{dst_lbl}"]')
            out.append(f'    {dst_sw_nid} --> {dst_nid}')
            right_start = dst_sw_nid
        else:
            out.append(f'    {dst_nid}["{dst_lbl}"]')
            right_start = dst_nid
        out.append("  end")

        arrow = "==>" if shost != dhost else "-->"
        out.append(f'  {left_end} {arrow}|"{esc(edge_lbl)}"| {right_start}')
        if ok:
            styles.append(f"  style {dst_nid} fill:#144a2a,stroke:#4ade80,color:#fff")
        elif single_query and len(group) == 1:
            styles.append(f"  style {right_start} fill:#5c1a1a,stroke:#ff6b6b,color:#fff")

    out.extend(styles)
    out.append("```")
    out.append("")
    out.append("Mental-model prompt (copy-paste into any AI/Mermaid viewer with the output above):")
    out.append('  "Render the Mermaid diagram above and explain the source outbound (from-lport) and destination inbound (to-lport) ACL verdicts with hosts, VNI/OVS metadata, reg14/reg15, labels, and OVS flow cookies."')
    return out


def _verify_text(single_query, missing_notes):
    def show(rows, full=False):
        out = []
        groups = list(dict.fromkeys((r["direction"], r["ip_family"]) for r in rows))
        for d, fam in groups:
            group = [r for r in rows if r["direction"] == d and r["ip_family"] == fam]
            if single_query and len(group) == 1:
                r = group[0]
                cond = " (conditional)" if r["conditional"] else ""
                proto_port = f"{r['proto']}/{r['port_number']}" if r["port_number"] != "-" else r["proto"]
                out.append(f"VERDICT [{fam}]: {r['verdict']}{cond}   [{d}: {r['from_port']} ({r['from_ip']}) -> {r['to_port']} ({r['to_ip']}), {proto_port}]")
                out.append("")
                out += _side_block(
                    "Source Outbound (from-lport)",
                    r["src_out_verdict"], r["src_host"], r["src_switch"], r["src_metadata"],
                    "reg14", r["src_reg14"], r["src_out_label"], r["src_out_ct_label"], r.get("src_out_cookies"), r["src_out_reason"],
                )
                out.append("")
                out += _side_block(
                    "Destination Inbound (to-lport)",
                    r["dst_in_verdict"], r["dst_host"], r["dst_switch"], r["dst_metadata"],
                    "reg15", r["dst_reg15"], r["dst_in_label"], r["dst_in_ct_label"], r.get("dst_in_cookies"), r["dst_in_reason"],
                )
                if r["stops_at"]:
                    out += ["", f"Stops at: {r['stops_at']} — {r['reason']}"]
                out.append("")
            else:
                first = group[0]
                out.append(f"ACL verification [{fam}] ({d}): {first['from_port']} ({first['from_ip']}) -> {first['to_port']} ({first['to_ip']})")
                if first["src_switch"]:
                    out.append(f"  src outbound: host {first['src_host'] or '-'}, switch {first['src_switch']} (metadata={first['src_metadata'] or '-'}, reg14={first['src_reg14'] or '-'})")
                else:
                    out.append(f"  src outbound: external IP {first['from_ip']} (outside OVN)")
                if first["dst_switch"]:
                    out.append(f"  dst inbound:  host {first['dst_host'] or '-'}, switch {first['dst_switch']} (metadata={first['dst_metadata'] or '-'}, reg15={first['dst_reg15'] or '-'})")
                else:
                    out.append(f"  dst inbound:  external IP {first['to_ip']} (outside OVN)")
                out.append("")
                allowed = [r for r in group if r["allowed"]]
                denied = [r for r in group if not r["allowed"]]
                cols = [
                    report.col("proto", "protocol"),
                    report.col("port_number", "ports"),
                    ("verdict", lambda r: r["verdict"] + (" (conditional)" if r["conditional"] else "")),
                    report.col("src_out_reason", "src outbound"),
                    report.col("src_out_label", "src label"),
                    report.col("src_out_cookies", "src cookies"),
                    report.col("dst_in_reason", "dst inbound"),
                    report.col("dst_in_label", "dst label"),
                    report.col("dst_in_cookies", "dst cookies"),
                ]
                out += report.section("ALLOWED", allowed, cols, full, "ALLOWED: none")
                out += report.section("DENIED", denied, cols, full, "DENIED: none")
        for note in missing_notes:
            out.append(note)
        out += _verify_mermaid(rows, groups, single_query)
        return "\n".join(out).rstrip()
    return show


@handler(
    arg("src_pos", nargs="?", metavar="FROM", help="source port name, hostname, UUID or IP"),
    arg("dst_pos", nargs="?", metavar="TO", help="destination port name, hostname, UUID or IP"),
    arg("--from", dest="src", metavar="PORT|IP", help="source port name, hostname, UUID or IP"),
    arg("--to", dest="dst", metavar="PORT|IP", help="destination port name, hostname, UUID or IP"),
    PROTO,
    PORTNO,
    SPORT,
    arg("--both", action="store_true", help="check both directions (default)"),
    arg("--one-way", action="store_true", help="check only the forward direction (from -> to)"),
)
def verify(ctx, a):
    src_arg = a.src or a.src_pos
    dst_arg = a.dst or a.dst_pos
    if not src_arg or not dst_arg:
        raise OvnqlError("specify two endpoints: verify PORT1|IP1 PORT2|IP2 [--proto tcp --dport 443]")
    n = load_net(ctx.engine, paths.WALK_TABLES)
    src_port, src_ips = _resolve_port(n, src_arg, allow_ip=True)
    dst_port, dst_ips = _resolve_port(n, dst_arg, allow_ip=True)
    if not src_port and not dst_port:
        raise OvnqlError("at least one endpoint must be an OVN port (or an IP owned by an OVN port)")

    sport = None
    if a.from_port:
        if not a.from_port.isdigit():
            raise OvnqlError("--from-port takes a single port number")
        sport = int(a.from_port)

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
            need_ip(dip)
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

    for idx, r in enumerate(rows, 1):
        r["row_id"] = idx

    q = rows_query(
        VERIFY_COLS,
        rows,
        columns="direction ip_family from_port to_port proto port_number verdict src_host src_switch src_metadata src_out_verdict src_out_label src_out_cookies dst_host dst_switch dst_metadata dst_in_verdict dst_in_label dst_in_cookies",
        text=_verify_text(single_query, missing_notes),
    )
    if ctx.engine.mode == "both":
        q.sql = f"""WITH v AS ({q.sql})
SELECT v.* EXCLUDE (row_id),
       coalesce(sh.cookies, []) AS src_out_cookies,
       coalesce(dh.cookies, []) AS dst_in_cookies,
       list_sort(list_distinct(list_concat(coalesce(sh.cookies, []), coalesce(dh.cookies, [])))) AS cookies
FROM v
LEFT JOIN ovn_x.hint_flows sh ON sh.nb_hint = v.src_out_hint AND sh.datapath = v.src_switch
LEFT JOIN ovn_x.hint_flows dh ON dh.nb_hint = v.dst_in_hint AND dh.datapath = v.dst_switch
ORDER BY v.row_id"""
    else:
        q.sql = f"SELECT * EXCLUDE (row_id), []::VARCHAR[] AS src_out_cookies, []::VARCHAR[] AS dst_in_cookies, []::VARCHAR[] AS cookies FROM ({q.sql}) ORDER BY row_id"
    return q

