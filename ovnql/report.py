"""Readable layouts for the one-object reports."""
from __future__ import annotations

from .render import cell, table


def both(row):
    return {"nb+sb": "in NB and SB", "nb-only": "in NB, MISSING in SB", "sb-only": "in SB, MISSING in NB",
            "nb (sb not read)": "NB view (SB not read)", "sb (nb not read)": "SB view (NB not read)"}[row["seen_in"]]


def tags(r):
    return [f"  tags {cell(r['external_ids'], True)}"] if r["external_ids"] else []


def same(v):
    return "-" if v is None else "same" if v else "DIFFERENT"


def flows(r):
    """The rule's OpenFlow cookies, or why there are none."""
    return r["cookies"] or r["sb_state"]


def section(title, rows, cols, full, none=None):
    """cols: [(heading, function of row)]"""
    if not rows:
        return [none, ""] if none else []
    if any(r.get("src_port") not in (None, [], ["any"]) for r in rows) and "from port" not in [h for h, _ in cols]:  # never hide a source-port condition
        cols = [x for h, f in cols for x in (([("from port", lambda r: r["src_port"])] if h == "to" else []) + [(h, f)])]
    names = [h for h, _ in cols]
    body = table(names, [{h: f(r) for h, f in cols} for r in rows], full)
    return [f"{title} ({len(rows)})", *("  " + line for line in body.split("\n")), ""]


def col(name, heading=None):
    return heading or name.replace("_", " "), lambda r: r[name]


def ports(rows, full, title="Ports", extra=()):
    state = lambda r: "disabled" if r["enabled"] is False else "up" if r["up"] else "-" if r["type"] in ("patch", "localnet", "l3gateway") else "down"
    cols = [col("port"), *extra]
    if rows and any(r.get("hostname") for r in rows):
        cols.append(col("hostname"))
    cols += [col("type"), col("plain_ips", "ip"), col("mac"), ("state", state), col("chassis"), ("port key", lambda r: r["ovs_port_key"]), col("port_groups"), ("nb/sb", lambda r: r["seen_in"])]
    return section(title, rows, cols, full)


TITLES = {"in": "INCOMING ACLs, traffic to {}", "out": "OUTGOING ACLs, traffic from {}"}


def acl_tables(rows, full, what="the ports", empty=True, by_switch=False):
    """Incoming and outgoing ACLs as two tables. Works for NB rules and for SB compiled ACLs."""
    out = []
    has = lambda rs, k: any(r.get(k) for r in rs)
    for d in ("in", "out"):
        rs, title = [r for r in rows if r["dir"] == d], TITLES[d].format(what)
        if not rs:
            out += [f"{title}: none", ""] if empty else []
            continue
        cols = [("priority", lambda r: r["priority"] if not r.get("tier") else f"{r['priority']} tier {r['tier']}"), ("action", lambda r: r.get("action") or r["verdict"]), col("src_ip", "from ip")]
        if any(r["src_port"] not in (None, [], ["any"]) for r in rs):
            cols.append(col("src_port", "from port"))
        cols += [col("dst_ip", "to ip"), col("proto", "protocol"), col("port", "port number")]
        if by_switch:
            cols.insert(0, col("switch"))
        if has(rs, "other"):
            cols.append(col("other", "also requires"))
        if has(rs, "entity"):
            cols.append(("set on", lambda r: f"{r['scope']} {r['entity']}"))
        for key, name in (("name", "name"), ("label", "label"), ("external_ids", "tags"), ("uses", "uses"), ("sfc_group", "sfc"), ("applies_to", "hits ports"), ("cookie", "cookie")):
            if has(rs, key):
                cols.append(col(key, name))
        if has(rs, "sb_state"):
            cols.append(("cookies", flows))
        out += section(title, rs, cols, full)
    bad = sorted({r["nb_hint"] for r in rows if r.get("sb_state") == "NOT COMPILED"})
    if bad:
        out.insert(0, f"WARNING: {len(bad)} ACLs have no flows in SB: {', '.join(bad)}")
    return out


def acls(rows, full, who, port=False, by_switch=False):
    if not rows:
        return [f"ACLs: none on {who}, so OVN's default applies (allow unless default_acl_drop is set)", ""]
    return acl_tables(rows, full, "this port" if port else "the ports", by_switch=by_switch)


def switch(rows, full=False):
    r = rows[0]
    out = [f"Switch {r['switch']}: {both(r)}", f"  subnet {cell(r['subnet'])}, VNI {cell(r['tunnel_key'])}, OVS metadata {cell(r['ovs_metadata'])}, {r['ports_up']} of {r['ports_total']} ports up", f"  uuid {cell(r['uuid'])}", f"  sb datapath {cell(r['sb_datapath_uuid'])}", *tags(r), ""]
    out += ports(r["ports"], full)
    if "compiled_acls" in r:
        out += ["ACLs as compiled in SB:", "", *acl_tables(r["compiled_acls"] or [], full)]
        out += section("Port groups with members here", r["port_groups"], [col("port_group"), col("ports", "members"), col("plain_ips", "ip")], full)
        out += section("Learned MACs", r["learned_macs"], [col("mac"), col("port"), col("learned_on_chassis", "chassis")], full)
        return "\n".join(out).rstrip()
    out += section("Routers on this switch", r["routers"], [col("router"), col("interface"), col("networks", "address"), col("mac"), col("switch_port"), col("ovs_metadata")], full)
    out += section("Other switches one router away", r["next_switches"], [col("switch"), ("through", lambda x: x["router"]), col("networks", "gateway address")], full)
    if not r["seen_in"].startswith("sb"):
        out += acls(r["acls"], full, "this switch")
    out += section("Port groups with members here", r["port_groups"], [col("port_group"), col("ports", "all members"), col("plain_ips", "ip"), col("acl_count", "acls"), ("nb vs sb", lambda x: same(x["nb_sb_match"]))], full)
    out += section("Address sets used by these ACLs", r["address_sets"], [col("address_set"), col("size"), col("addresses"), col("source"), ("nb vs sb", lambda x: same(x["nb_sb_match"]))], full)
    out += section("Network functions (SFC)", r["network_functions"], [col("network_function"), col("inport"), col("inport_key"), col("outport"), col("outport_key"), col("inport_chassis", "chassis"), col("health"), col("active_in")], full)
    out += section("Load balancers", r["load_balancer_vips"], [col("lb"), col("proto"), col("vip"), col("backends")], full)
    out += section("PBR on its routers", r["pbr"], [col("router"), col("priority"), col("action"), col("src_ip", "from"), col("dst_ip", "to"), col("proto"), col("port", "port number"), col("next_hop_ip", "next hop")], full)
    out += section("DNS names answered here", r["dns"], [col("name"), col("answer"), ("nb vs sb", lambda x: x["sb_state"])], full)
    out += section("DHCP", r["dhcp"], [col("subnet"), col("gateway"), col("dns"), col("mtu"), col("ports")], full)
    out += section("QoS", r["qos"], [col("dir"), col("priority"), col("src_ip", "from"), col("dst_ip", "to"), col("proto"), col("bandwidth")], full)
    out += section("Learned MACs (SB)", r["learned_macs"], [col("mac"), col("port"), col("learned_on_chassis", "chassis")], full)
    return "\n".join(out).rstrip()


def vpcs(rows, full=False):
    out = []
    for r in rows:
        meta = [f"{r['ports_up']}/{r['ports_total']} ports up", f"{r['static_routes_count']} routes"]
        if r["gateway_chassis"]:
            meta.append("gw " + cell(r["gateway_chassis"], full))
        if r["nat_summary"]:
            meta.append("nat " + cell(r["nat_summary"], full))
        if r["load_balancers"]:
            meta.append("lb " + cell(r["load_balancers"], full))
        meta.append(r["seen_in"])
        out.append(f"VPC {r['vpc']}  ({', '.join(meta)})")
        subs = r["subnets"] or []
        if subs:
            out.append(f"  subnets ({len(subs)}):")
            for s in subs:
                out.append(f"    {s}")
        else:
            out.append("  subnets: none")
        out.append("")
    return "\n".join(out).rstrip()


def port(rows, full=False):
    r = rows[0]
    state = "disabled" if r["enabled"] is False else "up" if r["up"] else "down"
    facts = [("hostname", r.get("hostname")), ("ip", r["plain_ips"]), ("mac", r["mac"]), ("switch", f"{r['switch']} (VNI {cell(r['dp_tunnel_key'])})"), ("runs on", f"{r['chassis']}, tunnel {cell(r['tunnel_ip'])}" if r["chassis"] else "no chassis"), ("ovs", f"metadata {r['ovs_metadata']}, port key {r['ovs_port_key']} (reg14 when sending, reg15 when receiving), cookie {r['cookie']}" if r["ovs_metadata"] else None),
             ("floating ip", r["nat_floating_ip"]), ("port security", r["security_mode"]), ("dhcp", r["dhcp_cidr"]), ("dhcpv6", r["dhcpv6_cidr"]), ("vlan tag", r["vlan_tag"]), ("options", r["options"]), ("tags", r["external_ids"]), ("nb uuid", r["uuid"]), ("sb uuid", r["sb_port_uuid"])]
    out = [f"Port {r['port']} ({r['type']}) is {state}: {both(r)}", *(f"  {k.ljust(14)} {cell(v, True)}" for k, v in facts if v not in (None, [], {}, "")), ""]
    out += section("Routers on its switch", r["gateways"], [col("router"), col("interface"), col("networks", "address"), col("mac")], full)
    out += section("Port groups", r["groups"], [col("port_group"), col("ports", "all members"), col("acl_count", "acls"), ("nb vs sb", lambda x: same(x["nb_sb_match"]))], full)
    if r["type"] == "router":
        out += ["ACLs: OVN does not apply ACLs to router ports", ""]
    elif not r["seen_in"].startswith("sb"):
        out += acls(r["acls"], full, "this port", port=True)
    if r.get("address_set_acls"):
        out += ["Policies via address sets (address groups)", ""]
        out += acl_tables(r["address_set_acls"], full, "address sets containing this port", empty=False)
    if r.get("address_set_policies"):
        out += section("Other policies via address sets (PBR, QoS, NAT)", r["address_set_policies"], [col("used_by", "policy type"), col("owner"), col("rule"), col("address_set")], full)
    links = r["ip_links"] or []
    out += section("Address sets that contain it", [x for x in links if x["kind"] == "address set"], [col("name", "address_set"), col("entry", "matching entry"), col("ip")], full)
    out += section("NAT, load balancers and DNS", [x for x in links if x["kind"] != "address set"], [col("kind"), col("name"), col("detail")], full)
    return "\n".join(out).rstrip()


def port_group(rows, full=False):
    r = rows[0]
    where = "SB copy (no NB row read)" if r["uuid"] is None else "NB view (SB not read)" if r["nb_sb_match"] is None else "same members in NB and SB" if r["nb_sb_match"] else "NB and SB members are DIFFERENT"
    out = [f"Port group {r['port_group']}: {where}", f"  ip       {cell(r['plain_ips'], full)}", f"  sb names {cell(r['sb_names'], full)}", ""] + ([*tags(r), ""] if r["external_ids"] else [])
    if r["nb_sb_match"] is False:
        out[3:] = [f"  only in NB: {cell(sorted(set(r['ports']) - set(r['sb_ports'] or [])), full)}", f"  only in SB: {cell(sorted(set(r['sb_ports'] or []) - set(r['ports'])), full)}", ""]
    out += ports(r["members"], full, "Members", [col("switch")]) or ["Members: none, so rules that use this group match nothing", ""]
    if r["uuid"]:
        out += acls(r["acls"], full, "this group", by_switch=True)
    out += section("Used by", r["used_by"], [("rule type", lambda x: x["used_by"]), col("owner"), col("rule"), ("as", lambda x: ("@" if x["kind"] == "port group" else "$") + x["name"])], full, "Used by: no rule refers to it")
    return "\n".join(out).rstrip()


def address_set(rows, full=False):
    r = rows[0]
    where = r["source"] if r["uuid"] is None else "NB view (SB not read)" if r["nb_sb_match"] is None else "same in NB and SB" if r["nb_sb_match"] else "NB and SB are DIFFERENT"
    out = [f"Address set {r['address_set']}: {where}", f"  {r['size']} entries: {cell(r['addresses'], full)}", *tags(r)]
    if r["nb_sb_match"] is False:
        out += [f"  only in NB: {cell(r['only_in_nb'], full)}", f"  only in SB: {cell(r['only_in_sb'], full)}"]
    out.append("")
    out += section("Ports it covers", r["matching_ports"], [col("port"), col("switch"), col("ip"), col("entry", "matching entry"), ("state", lambda x: "up" if x["up"] else "down"), col("chassis")], full, "Ports it covers: none")
    out += section("Used by", r["used_by"], [("rule type", lambda x: x["used_by"]), col("owner"), col("rule")], full, "Used by: no rule refers to it")
    return "\n".join(out).rstrip()


def router(rows, full=False):
    from .text import neighbors, routes
    r = rows[0]
    indent = lambda text: ["  " + x if x else x for x in text.split("\n")]
    sb = ("cookies", flows)
    out = [f"Router {r['router']}: {both(r)}", f"  datapath key {cell(r['tunnel_key'])}, OVS metadata {cell(r['ovs_metadata'])}, {r['interface_count']} interfaces" + ("" if r["enabled"] else ", DISABLED"), f"  gateway      {cell(r['gateway_chassis'])}", f"  uuid         {cell(r['uuid'])}", f"  sb datapath  {cell(r['sb_datapath_uuid'])}", *tags(r), ""]
    if r["neighbors"]:
        out += ["Interfaces and neighbours", *indent(neighbors([{"router": r["router"], **n} for n in r["neighbors"]])), ""]
    if r["routes"]:
        out += ["Routing table", *indent(routes(r["routes"])), ""]
    out += section("PBR", r["pbr"], [col("priority"), col("action"), col("src_ip", "from"), col("dst_ip", "to"), col("proto"), col("port"), col("next_hop_ip", "next hop"), col("uses"), sb], full)
    out += section("NAT", r["nat"], [col("type"), col("external_ip", "outside"), col("logical_ip", "inside"), col("port"), col("exempted_external_ips", "not for"), sb], full)
    out += section("Load balancers", r["load_balancer_vips"], [col("lb"), col("proto"), col("vip"), col("backends")], full)
    return "\n".join(out).rstrip()


def everything(sections):
    def show(rows, full=False):
        out = []
        for name, cols, _ in sections:
            rs = rows[0][name.replace(" ", "_")]
            title = {"acls": "ACLs", "qos": "QoS"}.get(name) or (name.upper() if len(name) < 5 else name.capitalize())
            if not rs:
                out += [f"{title}: none", ""]
                continue
            keep = [c for c in cols.split() if c != "src_port" or any(r[c] not in (None, [], ["any"]) for r in rs)]
            out += section(title, rs, [(c.replace("_", " "), lambda r, c=c: r[c]) for c in keep], full)
        return "\n".join(out).rstrip()
    return show
