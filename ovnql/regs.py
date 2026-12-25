"""What OVN's logical registers mean. From northd.c in current OVN; bits can
differ in older releases. OVN reg0-reg9 are the same registers in OVS, where
reg10 = flags, reg11/12/13 = conntrack zones, reg14/15 = in/out port key."""
from __future__ import annotations

import re

NAME = r"(?:(?:xx|x)?reg[0-9]+(?:\[[0-9.]+\])?|flags\.[a-z_]+|ct_(?:mark|label)(?:\.[a-z_]+)?)"
MATCH = NAME + r" (?:==|!=|<=|>=|<|>) [^ &|)]+"
SET = NAME + r" = [^;}]+"

SWITCH = {
    "reg0[0]": "send through conntrack", "reg0[1]": "commit the connection to conntrack", "reg0[2]": "needs load-balancer NAT", "reg0[3]": "DHCP reply was built", "reg0[4]": "DNS reply was built", "reg0[5]": "router advertisement was built",
    "reg0[6]": "hairpin (load balancer back to the sender)", "reg0[7]": "ACL hint: new connection, can be allowed", "reg0[8]": "ACL hint: established connection, can be allowed", "reg0[9]": "ACL hint: not in an allowed connection, can be dropped",
    "reg0[10]": "ACL hint: allowed connection that can now be blocked", "reg0[11]": "source MAC already learned", "reg0[12]": "hairpin reply", "reg0[13]": "ACL has a label or sampling", "reg0[14]": "came from a VTEP", "reg0[15]": "failed port security",
    "reg0[16]": "stateless ACL, skip conntrack", "reg0[17]": "related traffic allowed", "reg0[18]": "came from a router port", "reg0[19]": "IP fragment", "reg0[20]": "ACL keeps established connections", "reg0[21]": "allowed because the connection is established",
    "reg0[22]": "inner MAC lookup result", "reg0[22..29]": "network function (SFC) id", "reg1[0..15]": "original destination port", "reg1[16..23]": "IP protocol", "reg2[0..15]": "original load-balancer port", "reg2[16..31]": "ACL id",
    "reg3": "ACL label (new connection)", "reg9": "ACL label (established connection)", "reg4": "load-balancer IP", "xxreg1": "load-balancer IPv6", "reg4[0..7]": "conntrack state", "reg5[16..31]": "tunnel port to reply through",
    "reg8[0..7]": "sampling collector (new)", "reg8[8..15]": "sampling collector (established)", "reg8[16]": "ACL verdict: allow", "reg8[17]": "ACL verdict: drop", "reg8[18]": "ACL verdict: reject", "reg8[19..20]": "sampling stage",
    "reg8[21]": "send to a network function (SFC)", "reg8[22]": "network function: original direction", "reg8[23]": "network function: loop back from egress", "reg8[24]": "network function: tunnel lookup hit", "reg8[30..31]": "ACL tier being checked",
}
ROUTER = {
    "reg0": "next-hop IP", "xxreg0": "next-hop IPv6", "reg5": "router's own IP on the way out", "xxreg1": "router's own IPv6 on the way out", "reg7": "route table id", "reg8[0..15]": "ECMP group id (0 = single path)", "reg8[16..31]": "ECMP path chosen",
    "xreg0[0..47]": "interface MAC", "reg1[0..15]": "original destination port", "reg1[16..23]": "IP protocol", "reg2": "DHCP relay address", "reg9[0]": "looped back from egress", "reg9[1]": "packet larger than the MTU", "reg9[2]": "neighbour already known",
    "reg9[3]": "neighbour IP already known", "reg9[4]": "destination NAT IP is local", "reg9[5]": "EVPN MAC lookup", "reg9[6]": "known load-balancer session", "reg9[7]": "DHCP relay request checked", "reg9[8]": "DHCP relay reply checked",
    "reg9[9]": "next hop is IPv4", "reg9[10]": "ECMP reply must be committed", "reg9[16..31]": "policy chain id",
}
COMMON = {
    "flags.loopback": "may leave by the port it came in", "flags.force_snat_for_lb": "force SNAT after load balancing", "flags.force_snat_for_dnat": "force SNAT after DNAT", "flags.skip_snat_for_lb": "skip SNAT after load balancing", "flags.localnet": "came from the physical network",
    "flags.tunnel_rx": "came from a tunnel", "flags.network_id": "which interface subnet is used", "flags.pkt_sampled": "already sampled", "flags.unsnat_new": "un-SNAT of a new connection", "flags.unsnat_not_tracked": "un-SNAT without conntrack",
    "ct_mark.blocked": "connection is blocked by an ACL", "ct_mark.natted": "connection is load-balanced", "ct_mark.allow_established": "connection stays allowed", "ct_mark.obs_stage": "sampling stage", "ct_mark.obs_collector_id": "sampling collector",
    "ct_mark.skip_snat": "skip SNAT for this connection", "ct_mark.force_snat": "force SNAT for this connection", "ct_mark.ecmp_reply_port": "port to reply through", "ct_label.ecmp_reply_eth": "MAC to reply to", "ct_label.label": "ACL label in conntrack",
    "ct_label.obs_point_id": "ACL label in conntrack", "ct_label.acl_id": "ACL id in conntrack", "ct_label.nf": "connection uses a network function (SFC)", "ct_label.nf_id": "network function id in conntrack", "ct_label.tun_if": "reply uses a saved tunnel",
    "ct_label.tun_if_id": "saved tunnel interface",
}


def meaning(statement, kind):
    m = re.match(NAME, statement)
    if not m:
        return None
    table = SWITCH if "switch" in (kind or "") else ROUTER
    return table.get(m[0]) or COMMON.get(m[0])


def explain(statements, kind):
    """['reg8[16] = 1'] -> ['reg8[16]: ACL verdict: allow'], each register once."""
    out = {}
    for s in statements or []:
        text, name = meaning(s, kind), re.match(NAME, s)
        if text and name:
            out[name[0]] = f"{name[0]}: {text}"
    return list(out.values())


RESULTS = [  # first hit wins
    (r"reg8\[18\] = 1|\breject\b", "REJECT"), (r"reg8\[17\] = 1|^\s*drop\b|; drop;", "DROP"), (r"reg8\[16\] = 1", "ALLOW"),
    (r"\bct_lb(_mark)?\b", "load balance"), (r"\bct_dnat\b\(", "DNAT"), (r"\bct_snat\b(_to_vip)?\(|\bct_snat_in_czone\(", "SNAT"), (r"\bct_(snat|dnat)\b", "undo NAT"), (r"ip[46]\.dst ?= ?[0-9a-f]", "DNAT"), (r"ip[46]\.src ?= ?[0-9a-f]", "SNAT"),
    (r"put_dhcp", "answer DHCP"), (r"dns_lookup", "answer DNS"), (r"set_meter|\bpkt\.mark|ip\.dscp", "QoS"),
]


def result(stage, actions):
    """In one word, what a packet hitting this flow gets."""
    stage, actions = stage or "", actions or ""
    for pat, word in RESULTS:
        if re.search(pat, actions):
            return word
    if stage.startswith("lr_in_ip_routing"):
        return "route"
    if stage.startswith("lr_in_policy"):
        return "REROUTE" if re.search(r"\b(xx)?reg0 = [0-9a-f]", actions) else "ALLOW"
    if "network_function" in stage and re.search(r"outport = ", actions):
        return "send to network function"
    return "continue"


WHEN = [("reg0[7] == 1", "new connection"), ("reg0[8] == 1", "established connection"), ("reg0[9] == 1", "not allowed so far"), ("reg0[10] == 1", "was allowed, now blocked"), ("reg0[16] == 1", "stateless rule"),
        ("ct.new", "new connection"), ("ct.est", "established connection")]


def applies_to(stage, match):
    """Which packets, in words. The reg0 hints exist only in switch ACL stages."""
    for text, words in WHEN:
        if text in (match or "") and (text.startswith("ct.") and "!" + text not in match or "_acl" in (stage or "")):
            return words
    return "every packet"


def rule_name(row):
    """How a person would name the listed rule."""
    if row.get("prefix") and row.get("origin"):
        return f"{row['origin']} route {row['prefix']}"
    if row.get("external_ip"):
        return f"{row['type']} {row['external_ip']}"
    if row.get("vip"):
        return f"{row['lb']} {row['vip']}"
    if row.get("subnet"):
        return f"DHCP {row['subnet']}"
    if row.get("step"):
        return f"step {row['step']}"
    if row.get("priority") is not None:
        svc = " ".join([row["proto"]] * bool(row.get("proto")) + [p for p in row.get("port") or [] if p != "any"])
        return " ".join(filter(None, [str(row["priority"]), row.get("action") if isinstance(row.get("action"), str) else None, row.get("name") or svc]))
    return row.get("name") or ""


def split(match, actions):
    uniq = lambda pat, text: list(dict.fromkeys(x.strip() for x in re.findall(pat, text or "")))
    return uniq(MATCH, match), uniq(SET, actions)


LIMIT = 500


def attach(engine, rows, force=False):
    """Give every row that lists cookies (also inside reports) its `registers`: one
    entry per flow with stage, reg conditions, reg assignments and meanings."""
    holders = []

    def walk(v):
        if isinstance(v, dict):
            if isinstance(v.get("cookies"), list) and v["cookies"]:
                holders.append(v)
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    walk(rows)
    want = {c.lower().removeprefix("0x").zfill(8) for h in holders for c in h["cookies"]}
    if not want:
        return False
    if len(want) > LIMIT and not force:
        engine.warnings.append(f"registers left out: {len(want)} flows. Narrow the command or add --regs.")
        return False
    flows = {}
    for u, stage, table, match, actions in engine.flow_bodies(want):
        kind = "switch" if (stage or "").startswith("ls_") else "router"
        cond, sets = split(match, actions)
        flows.setdefault(u[:8], []).append({"cookie": hex(int(u[:8], 16)), "stage": stage, "table_id": table, "applies_to": applies_to(stage, match), "result": result(stage, actions), "if": cond, "set": sets, "meaning": explain(cond + sets, kind)})
    for h in holders:
        name = rule_name(h)
        h["registers"] = [{"rule": name, **f} for c in h["cookies"] for f in flows.get(c.lower().removeprefix("0x").zfill(8), [])]
    return True
