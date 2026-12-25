"""Handlers for OVN-IC (OVN_IC_Northbound and OVN_IC_Southbound)."""
from __future__ import annotations

import re

from .. import ic_views, report
from ..engine import OvnqlError
from ..paths import addr, inside, net
from ..ranges import ip_match, ip_norm, ip_span
from ..render import cell
from . import IPS, SW, Query, Where, arg, handler, rows_query

MAC_RE = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")


def _need_ic(ctx, cmd):
    if not ctx.engine.is_ic:
        raise OvnqlError(f"`{cmd}` is for OVN-IC databases")


def _nested(name, select, order):
    return f"(SELECT list(t ORDER BY {order}) FROM ({select}) t) AS {name}"


# -- text report renderers -------------------------------------------------
UUID_RE = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
AZ_NOTE = ("An availability zone (AZ) is one OVN deployment (one NB/SB pair, e.g. one cluster) taking part in the interconnect. "
           "It is not a VPC. A transit switch is the shared link between the routers of different AZs.")


def _short(v, full):
    """UUIDs inside names are cut to their first 8 characters unless --full."""
    if full or v is None:
        return v
    if isinstance(v, list):
        return [_short(x, full) for x in v]
    return UUID_RE.sub(lambda m: m.group(0)[:8], v) if isinstance(v, str) else v


def _sc(name, heading=None):
    """Column that shortens UUIDs."""
    return heading or name.replace("_", " "), lambda r, f=None: r[name]


def _section(title, rows, cols, full, none=None):
    shaped = [(h, (lambda r, fn=fn: _short(fn(r), full))) for h, fn in cols]
    return report.section(title, rows, shaped, full, none)


def _globals(ctx):
    e = ctx.engine
    nb = e.query("SELECT nb_ic_cfg, sb_ic_cfg FROM ovn_nb.IC_NB_Global")[1] if e.active("ovn_nb") else None
    sb = e.query("SELECT nb_ic_cfg FROM ovn_sb.IC_SB_Global")[1] if e.active("ovn_sb") else None
    return nb, sb


def _az_list_text(nb, sb):
    def show(rows, full=False):
        out = ["NB (IC northbound)"]
        if nb is None:
            out.append("  not read (--mode sb)")
        else:
            out.append("  availability zones are not stored in the northbound database; it holds only transit switches and routers.")
            if nb:
                out.append(f"  config generation: nb_ic_cfg={nb[0]['nb_ic_cfg']}, sb_ic_cfg={nb[0]['sb_ic_cfg']}")
        out += ["", "SB (IC southbound): each AZ registers itself here"]
        if sb:
            out.append(f"  config generation: nb_ic_cfg={sb[0]['nb_ic_cfg']}")
        out.append("")
        out += _section("Availability zones", rows, [
            _sc("availability_zone", "az"), _sc("nb_ic_cfg", "nb_ic_cfg"), _sc("gateways_count", "gateways"), _sc("ports_count", "ports"),
            _sc("routes_count", "routes"), _sc("address_sets_count", "address sets"), _sc("transit_switches", "transit switches")], full, "Availability zones: none")
        out += [AZ_NOTE] + ([] if full else ["UUIDs are shortened to 8 characters; add --full for the whole value."])
        return "\n".join(out).rstrip()
    return show


def _sw_list_text(mode):
    def show(rows, full=False):
        in_nb = [r for r in rows if r["seen_in"] in ("nb+sb", "nb-only", "nb (sb not read)")]
        in_sb = [r for r in rows if r["seen_in"] in ("nb+sb", "sb-only", "sb (nb not read)")]
        sb_state = {"nb+sb": "yes", "nb-only": "MISSING in SB", "nb (sb not read)": "not read"}
        nb_state = {"nb+sb": "yes", "sb-only": "MISSING in NB", "sb (nb not read)": "not read"}
        out = ["NB (IC northbound): what is configured"]
        out += _section("Transit switches", in_nb, [
            _sc("transit_switch", "name"), _sc("uuid", "uuid"), _sc("requested_tunnel_key", "requested VNI"), _sc("federation_name", "federation"),
            ("in SB", lambda r: sb_state[r["seen_in"]])], full, "Transit switches: none (NB not read)" if mode == "sb" else "Transit switches: none")
        out += ["SB (IC southbound): what is allocated and advertised"]
        out += _section("Transit switches", in_sb, [
            _sc("transit_switch", "name"), _sc("tunnel_key", "VNI"), _sc("ovs_metadata", "ovs metadata"), _sc("ports_count", "ports"), _sc("routes_count", "routes"),
            _sc("availability_zones", "AZs"), ("in NB", lambda r: nb_state[r["seen_in"]])], full, "Transit switches: none (SB not read)" if mode == "nb" else "Transit switches: none")
        out += [AZ_NOTE] + ([] if full else ["UUIDs are shortened to 8 characters; add --full for the whole value."])
        return "\n".join(out).rstrip()
    return show


def _vpc_list_text(mode):
    def show(rows, full=False):
        in_nb = [r for r in rows if r["seen_in"] in ("nb+sb", "nb-only", "nb (sb not read)")]
        in_sb = [r for r in rows if r["seen_in"] in ("nb+sb", "sb-only", "sb (nb not read)")]
        sb_state = {"nb+sb": "yes", "nb-only": "MISSING in SB", "nb (sb not read)": "not read"}
        nb_state = {"nb+sb": "yes", "sb-only": "MISSING in NB", "sb (nb not read)": "not read"}
        out = ["NB (IC northbound): configured transit switches (interconnected VPCs)"]
        out += _section("VPCs / Transit switches", in_nb, [
            _sc("vpc", "vpc / transit switch"), _sc("federation_name", "federation"), _sc("requested_tunnel_key", "requested VNI"),
            ("in SB", lambda r: sb_state[r["seen_in"]])], full, "VPCs: none (NB not read)" if mode == "sb" else "VPCs: none")
        out += ["SB (IC southbound): allocated VNIs, connected AZs and advertised subnets"]
        out += _section("VPCs / Transit switches", in_sb, [
            _sc("vpc", "vpc / transit switch"), _sc("tunnel_key", "VNI"), _sc("availability_zones", "AZs"),
            _sc("subnets_count", "subnets"), _sc("subnets", "subnet cidrs"), _sc("lb_vips_count", "lb vips"),
            _sc("ports_count", "ports"), ("in NB", lambda r: nb_state[r["seen_in"]])], full, "VPCs: none (SB not read)" if mode == "nb" else "VPCs: none")
        out += ["In OVN-IC, each transit switch interconnects the VPC routers across AZs; their subnets appear in IC-SB as connected routes."]
        if not full:
            out.append("UUIDs are shortened to 8 characters; add --full for the whole value.")
        return "\n".join(out).rstrip()
    return show


def _subnet_list_text(include_all, mode):
    def show(rows, full=False):
        out = [
            "NB (IC northbound)",
            "  not read (--mode sb)" if mode == "sb" else "  subnets are not stored in IC northbound (it holds only transit switches and routers). Local/external subnets live in each AZ's local OVN_Northbound DB.",
            "",
            "SB (IC southbound): subnets advertised across availability zones",
        ]
        out += _section("Subnets", rows, [
            _sc("subnet", "subnet"), _sc("origin", "origin"), _sc("availability_zone", "az"),
            _sc("vpc", "vpc / transit switch"), _sc("next_hop_ip", "next hop"),
            _sc("next_hop_gateway", "gateway"), _sc("next_hop_tunnel_ip", "tunnel ip"), _sc("lr_id", "router id")], full, "Subnets: none")
        if not include_all:
            out.append("Showing connected subnets advertised in IC-SB; add --all to also include static and /32 loadbalancer routes.")
        if not full:
            out.append("UUIDs are shortened to 8 characters; add --full for the whole value.")
        return "\n".join(out).rstrip()
    return show


def _ports_list_text(mode):
    def show(rows, full=False):
        out = [
            "NB (IC northbound)",
            "  not read (--mode sb)" if mode == "sb" else "  port bindings are not stored in IC northbound (it holds only transit switches and routers). VM/local ports live in each AZ's local OVN_Northbound DB.",
            "",
            "SB (IC southbound): transit-switch router ports",
        ]
        out += _section("Ports", rows, [
            _sc("port", "port"), _sc("transit_switch", "vpc / transit switch"), _sc("availability_zone", "az"),
            _sc("plain_ips", "ip"), _sc("mac", "mac"), _sc("gateway_hostname", "gateway"),
            _sc("tunnel_ip", "tunnel ip"), _sc("ovs_port_key", "port key"), _sc("type", "type")], full, "Ports: none")
        if not full:
            out.append("UUIDs are shortened to 8 characters; add --full for the whole value.")
        return "\n".join(out).rstrip()
    return show


def _report_ts(rows, full=False):
    r = rows[0]
    sv = lambda v: cell(_short(v, full), True)
    out = [
        f"Transit switch {sv(r['transit_switch'])}: {report.both(r)}",
        "",
        "NB (IC northbound): what is configured",
        f"  uuid           {sv(r['uuid'])}",
        f"  requested VNI  {sv(r['requested_tunnel_key'])}",
        f"  federation     {sv(r['federation_name'])}",
        *(f"  {line.strip()}" for line in report.tags(r)),
        "",
        "SB (IC southbound): what is allocated and advertised",
        f"  datapath       {sv(r['sb_datapath_uuid'])}",
        f"  VNI            {sv(r['tunnel_key'])} (OVS metadata {sv(r['ovs_metadata'])})",
        f"  AZs            {sv(r['availability_zones'])}",
        f"  ports, routes  {r['ports_count']}, {r['routes_count']}",
        "",
    ]
    out += _section(
        "Ports",
        r["ports"],
        [
            _sc("port"),
            _sc("availability_zone", "az"),
            _sc("plain_ips", "ip"),
            _sc("mac"),
            _sc("gateway_hostname", "gateway"),
            _sc("tunnel_ip"),
            _sc("ovs_port_key", "port key"),
            _sc("type"),
        ],
        full,
        "Ports: none",
    )
    out += _section(
        "Routes",
        r["routes"],
        [
            _sc("availability_zone", "az"),
            _sc("origin"),
            _sc("prefix"),
            _sc("next_hop_ip", "next hop"),
            _sc("next_hop_gateway", "gateway"),
            _sc("next_hop_tunnel_ip", "tunnel ip"),
            _sc("lr_id"),
        ],
        full,
        "Routes: none",
    )
    return "\n".join(out).rstrip()


def _report_az(rows, full=False):
    r = rows[0]
    out = [
        f"Availability zone {_short(r['availability_zone'], full)}  (IC southbound; the northbound database does not store AZs)",
        f"  uuid         {cell(r['uuid'])}",
        f"  nb_ic_cfg    {cell(r['nb_ic_cfg'])}",
        f"  counts       {r['gateways_count']} gateways, {r['ports_count']} ports, {r['routes_count']} routes, {r['address_sets_count']} address sets",
        f"  transit sw   {cell(_short(r['transit_switches'], full), True)}",
        "",
    ]
    out += _section(
        "Gateways",
        r["gateways_detail"],
        [
            _sc("hostname"),
            _sc("tunnel_ip"),
            _sc("encap_type"),
            _sc("bound_ports"),
            _sc("gateway"),
        ],
        full,
        "Gateways: none",
    )
    out += _section(
        "Ports",
        r["ports"],
        [
            _sc("port"),
            _sc("transit_switch"),
            _sc("plain_ips", "ip"),
            _sc("mac"),
            _sc("gateway_hostname", "gateway"),
            _sc("ovs_port_key", "port key"),
        ],
        full,
        "Ports: none",
    )
    out += _section(
        "Routes summary",
        r["route_summary"],
        [
            _sc("transit_switch"),
            _sc("origin"),
            _sc("routes"),
            _sc("nexthops"),
        ],
        full,
        "Routes: none",
    )
    return "\n".join(out).rstrip()


def _report_port(rows, full=False):
    r = rows[0]
    facts = [
        ("transit switch", f"{r['transit_switch']} (VNI {cell(r['dp_tunnel_key'])})"),
        ("az", r["availability_zone"]),
        ("ip", r["cidrs"] or r["plain_ips"]),
        ("mac", r["mac"]),
        ("gateway", f"{r['gateway_hostname']} ({r['gateway']}), tunnel {cell(r['tunnel_ip'])}" if r["gateway_hostname"] else r["gateway"]),
        ("ovs", f"metadata {r['ovs_metadata']}, port key {r['ovs_port_key']}" if r["ovs_metadata"] else None),
        ("type", r["type"]),
        ("router id", r["router_id"]),
        ("tags", r["external_ids"]),
        ("nb ic uuid", r["nb_ic_uuid"]),
        ("sb uuid", r["uuid"]),
    ]
    out = [
        f"IC Port {r['port']}",
        *(f"  {k.ljust(15)} {cell(v, True)}" for k, v in facts if v not in (None, [], {}, "")),
        "",
    ]
    out += _section(
        "Routes via this port",
        r["routes"],
        [
            _sc("availability_zone", "az"),
            _sc("origin"),
            _sc("prefix"),
            _sc("next_hop_ip", "next hop"),
            _sc("lr_id"),
        ],
        full,
        "Routes via this port: none",
    )
    return "\n".join(out).rstrip()


# -- handlers --------------------------------------------------------------
@handler(arg("name", nargs="?", help="availability zone name or UUID"))
def az(ctx, a):
    _need_ic(ctx, "show az")
    if not a.name:
        nb, sb = _globals(ctx)
        return Query(
            "SELECT * FROM ovn_views.availability_zones ORDER BY availability_zone",
            (),
            "availability_zone nb_ic_cfg gateways_count ports_count routes_count address_sets_count transit_switches",
            text=_az_list_text(nb, sb),
        )
    mine = "availability_zone IN (SELECT availability_zone FROM me)"
    pfx = " OR starts_with(uuid, ?) OR starts_with(availability_zone, ?)" if len(a.name) >= 8 else ""
    params = [a.name, a.name, a.name, a.name] if pfx else [a.name, a.name]
    sql = f"""WITH me AS (SELECT * FROM ovn_views.availability_zones WHERE availability_zone = ? OR uuid = ?{pfx})
SELECT me.*,
{_nested('gateways_detail', f"SELECT hostname, gateway, tunnel_ip, encap_type, bound_ports FROM ovn_views.gateways WHERE {mine}", 't.hostname, t.gateway')},
{_nested('ports', f"SELECT port, transit_switch, plain_ips, mac, gateway_hostname, tunnel_ip, ovs_port_key FROM ovn_views.ic_ports WHERE {mine}", 't.transit_switch, t.port')},
{_nested('route_summary', f"SELECT transit_switch, origin, count(*) AS routes, list(DISTINCT next_hop_ip ORDER BY next_hop_ip) AS nexthops FROM ovn_views.ic_routes WHERE {mine} GROUP BY 1, 2", 't.transit_switch, t.origin')}
FROM me"""
    return Query(sql, params, record=True, text=_report_az)


@handler(arg("name", nargs="?", help="gateway hostname, name or UUID"), arg("--az", metavar="AZ", help="filter by availability zone"))
def gateways(ctx, a):
    _need_ic(ctx, "show gateways")
    cond = "hostname = ? OR gateway = ? OR uuid = ?" + (" OR starts_with(gateway, ?) OR starts_with(uuid, ?)" if a.name and len(a.name) >= 8 else "")
    w = Where().add(a.name, cond).add(a.az, "availability_zone = ?")
    return Query(
        f"SELECT * FROM ovn_views.gateways{w} ORDER BY availability_zone, hostname, gateway",
        w.params,
        "hostname availability_zone tunnel_ip encap_type bound_ports transit_switches gateway",
        record=bool(a.name),
    )


@handler(arg("name", nargs="?", help="transit switch name, federation-name or UUID"), arg("--active", action="store_true", help="only transit switches with ports or routes"))
def sw(ctx, a):
    if not a.name:
        w = Where().add(a.active, "ports_count > 0 OR routes_count > 0")
        return Query(
            f"SELECT * FROM ovn_views.transit_switches{w} ORDER BY ports_count DESC, routes_count DESC, transit_switch",
            w.params,
            "transit_switch tunnel_key ovs_metadata requested_tunnel_key federation_name ports_count routes_count availability_zones seen_in",
            text=_sw_list_text(ctx.engine.mode),
        )
    me = "(SELECT transit_switch FROM me)"
    pfx = " OR starts_with(uuid, ?) OR starts_with(sb_datapath_uuid, ?) OR starts_with(federation_name, ?)" if len(a.name) >= 8 else ""
    params = [a.name] * (7 if pfx else 4)
    sql = f"""WITH me AS (SELECT * FROM ovn_views.transit_switches WHERE transit_switch = ? OR uuid = ? OR sb_datapath_uuid = ? OR federation_name = ?{pfx})
SELECT me.*,
{_nested('ports', f"SELECT port, availability_zone, plain_ips, mac, gateway_hostname, tunnel_ip, ovs_port_key, type FROM ovn_views.ic_ports WHERE transit_switch IN {me}", 't.availability_zone, t.port')},
{_nested('routes', f"SELECT availability_zone, route_table, origin, prefix, next_hop_ip, next_hop_port, next_hop_gateway, next_hop_tunnel_ip, lr_id FROM ovn_views.ic_routes WHERE transit_switch IN {me}", "t.availability_zone, t.origin, split_part(t.prefix, '/', 2)::INT DESC, t.prefix")}
FROM me"""
    return Query(sql, params, record=True, text=_report_ts)


@handler(arg("name", nargs="?", help="transit router name or UUID"))
def routers(ctx, a):
    w = Where().add(a.name, "transit_router = ? OR uuid = ?")
    return Query(
        f"SELECT * FROM ovn_views.transit_routers{w} ORDER BY transit_router",
        w.params,
        "transit_router tunnel_key ovs_metadata ports_count seen_in",
        record=bool(a.name),
        empty="no transit routers configured",
    )


@handler(arg("name", nargs="?", help="VPC / transit switch name, federation-name or UUID"), arg("--active", action="store_true", help="only VPCs with bound ports or routes"))
def vpc(ctx, a):
    if a.name:
        return sw(ctx, a)
    w = Where().add(a.active, "t.ports_count > 0 OR t.routes_count > 0")
    sql = f"""WITH r AS (
  SELECT transit_switch,
         count(*) FILTER (origin = 'connected') AS subnets_count,
         list(DISTINCT prefix ORDER BY prefix) FILTER (origin = 'connected') AS subnets,
         count(*) FILTER (origin = 'loadbalancer') AS lb_vips_count
  FROM ovn_views.ic_routes GROUP BY 1)
SELECT t.transit_switch AS vpc, t.uuid, t.sb_datapath_uuid, t.tunnel_key, t.ovs_metadata,
       t.requested_tunnel_key, t.federation_name, t.availability_zones,
       coalesce(r.subnets_count, 0) AS subnets_count, coalesce(r.subnets, []) AS subnets,
       coalesce(r.lb_vips_count, 0) AS lb_vips_count,
       t.ports_count, t.routes_count, t.seen_in
FROM ovn_views.transit_switches t LEFT JOIN r ON r.transit_switch = t.transit_switch{w}
ORDER BY t.ports_count DESC, t.routes_count DESC, t.transit_switch"""
    return Query(
        sql,
        w.params,
        "vpc tunnel_key ovs_metadata federation_name availability_zones subnets_count subnets lb_vips_count ports_count seen_in",
        text=_vpc_list_text(ctx.engine.mode),
    )


@handler(
    arg("target", nargs="?", help="subnet CIDR, IP, VPC/transit switch or AZ"),
    arg("--vpc", "--sw", dest="sw", metavar="VPC", help="filter by VPC (transit switch)"),
    arg("--az", metavar="AZ", help="filter by availability zone"),
    arg("--ip", help="find the subnet containing this IP"),
    arg("--all", action="store_true", help="also include static and /32 loadbalancer routes"),
)
def subnet(ctx, a):
    w = Where().add(a.sw, "transit_switch = ?").add(a.az, "availability_zone = ?")
    if not a.all:
        w.parts.append("origin = 'connected'")
    lookup_ip = a.ip
    if a.target:
        if "/" in a.target:
            w.add(a.target, "prefix = ? OR ip_match([prefix], ?)")
        elif addr(a.target) is not None and not lookup_ip:
            lookup_ip = a.target
        else:
            pfx = " OR starts_with(transit_switch, ?) OR starts_with(availability_zone, ?)" if len(a.target) >= 8 else ""
            w.add(a.target, f"transit_switch = ? OR availability_zone = ?{pfx}")
    if lookup_ip:
        target = addr(lookup_ip)
        if target is None or "/" in lookup_ip:
            raise OvnqlError(f"{lookup_ip!r} is not an IP address")
        all_rows = ctx.engine.query(f"SELECT uuid, prefix FROM ovn_views.ic_routes{w}", w.params)[1]
        uuids = [r["uuid"] for r in all_rows if inside(target, net(r["prefix"]))]
        if uuids:
            w.parts.append("uuid IN (" + ", ".join(["?"] * len(uuids)) + ")")
            w.params += uuids
        else:
            w.parts.append("false")
    sql = (
        f"SELECT prefix AS subnet, origin, availability_zone, transit_switch AS vpc, next_hop_ip, "
        f"next_hop_gateway, next_hop_tunnel_ip, next_hop_port, lr_id, dp_tunnel_key, uuid "
        f"FROM ovn_views.ic_routes{w} "
        f"ORDER BY transit_switch, availability_zone, origin, split_part(prefix, '/', 2)::INT DESC, prefix"
    )
    return Query(
        sql,
        w.params,
        "subnet origin availability_zone vpc next_hop_ip next_hop_gateway next_hop_tunnel_ip lr_id",
        empty="no matching subnet" if (lookup_ip or a.target) else "no subnets",
        text=_subnet_list_text(a.all, ctx.engine.mode),
    )


@handler(arg("--sw", "--vpc", dest="sw", metavar="SWITCH"), arg("--az", metavar="AZ"), arg("--gateway", metavar="GW"), arg("--ip", type=IPS, metavar="IP|CIDR|A-B"))
def ports(ctx, a):
    w = (
        Where()
        .add(a.sw, "transit_switch = ?")
        .add(a.az, "availability_zone = ?")
        .add(a.gateway, "gateway_hostname = ? OR gateway = ?")
        .add(a.ip, "ip_match(plain_ips, ?)")
    )
    return Query(
        f"SELECT * FROM ovn_views.ic_ports{w} ORDER BY transit_switch, availability_zone, port",
        w.params,
        "port transit_switch availability_zone plain_ips mac gateway_hostname tunnel_ip ovs_metadata ovs_port_key type",
        text=_ports_list_text(ctx.engine.mode),
    )


@handler(arg("name"))
def port(ctx, a):
    pfx = " OR starts_with(uuid, ?)" if len(a.name) >= 8 else ""
    params = [a.name] * (3 if pfx else 2)
    sql = f"""WITH me AS (SELECT * FROM ovn_views.ic_ports WHERE port = ? OR uuid = ?{pfx})
SELECT me.*,
{_nested('routes', "SELECT availability_zone, route_table, origin, prefix, next_hop_ip, lr_id FROM ovn_views.ic_routes WHERE transit_switch IN (SELECT transit_switch FROM me) AND next_hop_port IN (SELECT port FROM me)", "t.origin, split_part(t.prefix, '/', 2)::INT DESC, t.prefix")}
FROM me"""
    return Query(sql, params, record=True, text=_report_port)


@handler(
    arg("ts", nargs="?", help="transit switch name"),
    SW,
    arg("--az", metavar="AZ", help="filter by availability zone"),
    arg("--ip", help="longest-prefix lookup for this destination IP"),
    arg("--table", metavar="NAME", help="filter by route table"),
    arg("--source", choices=["all", "connected", "static", "loadbalancer"], default="all"),
)
def routes(ctx, a):
    ts = a.ts or a.sw
    w = Where().add(ts, "transit_switch = ?").add(a.az, "availability_zone = ?").add(a.table, "route_table = ?")
    if a.source != "all":
        w.add(a.source, "origin = ?")
    if a.ip:
        target = addr(a.ip)
        if target is None or "/" in a.ip:
            raise OvnqlError(f"{a.ip!r} is not an IP address")
        all_rows = ctx.engine.query(f"SELECT uuid, transit_switch, route_table, prefix FROM ovn_views.ic_routes{w}", w.params)[1]
        best: dict[tuple, tuple[int, list[str]]] = {}
        for r in all_rows:
            n = net(r["prefix"])
            if inside(target, n):
                key = (r["transit_switch"], r["route_table"])
                cur = best.get(key)
                if cur is None or n.prefixlen > cur[0]:
                    best[key] = (n.prefixlen, [r["uuid"]])
                elif n.prefixlen == cur[0]:
                    cur[1].append(r["uuid"])
        uuids = [u for _, us in best.values() for u in us]
        if uuids:
            w.parts.append("uuid IN (" + ", ".join(["?"] * len(uuids)) + ")")
            w.params += uuids
        else:
            w.parts.append("false")
    return Query(
        f"SELECT * FROM ovn_views.ic_routes{w} ORDER BY transit_switch, availability_zone, origin, split_part(prefix, '/', 2)::INT DESC, prefix",
        w.params,
        "transit_switch availability_zone origin prefix next_hop_ip next_hop_gateway next_hop_tunnel_ip next_hop_port lr_id",
        empty="no matching route" if a.ip else "no routes",
    )


@handler(arg("name", nargs="?", help="transit switch or VNI"))
def tunnels(ctx, a):
    w = Where().add(a.name, "datapath = ? OR vni::VARCHAR = ? OR vni_hex = lower(?)")
    return Query(
        f"SELECT * FROM ovn_views.tunnel_map{w} ORDER BY vni",
        w.params,
        "vni vni_hex datapath kind bound_ports crosses_az availability_zones encap_type tunnel_endpoints",
    )


@handler(arg("name", nargs="?"), arg("--az", metavar="AZ"))
def address_sets(ctx, a):
    name = a.name.lstrip("$") if a.name else None
    w = Where().add(name, "address_set = ? OR uuid = ?").add(a.az, "availability_zone = ?")
    return Query(
        f"SELECT * FROM ovn_views.address_sets{w} ORDER BY availability_zone, address_set",
        w.params,
        "address_set availability_zone size addresses",
        record=bool(a.name),
        empty="no address sets",
    )


@handler()
def config(ctx, a):
    return Query("SELECT * FROM ovn_views.global_config ORDER BY db, section, key")


@handler()
def sync(ctx, a):
    return Query("SELECT * FROM ovn_views.sync_status")


@handler()
def drift(ctx, a):
    return Query("SELECT * FROM ovn_views.drift ORDER BY CASE level WHEN 'error' THEN 1 WHEN 'warning' THEN 2 ELSE 3 END, problem, object", empty="no problems found")


ALL = [
    ("availability zones", "availability_zone nb_ic_cfg gateways_count ports_count routes_count address_sets_count", "ovn_views.availability_zones ORDER BY availability_zone"),
    ("transit switches", "transit_switch tunnel_key ovs_metadata federation_name ports_count routes_count availability_zones seen_in", "ovn_views.transit_switches ORDER BY ports_count DESC, transit_switch"),
    ("transit routers", "transit_router tunnel_key ovs_metadata ports_count seen_in", "ovn_views.transit_routers ORDER BY transit_router"),
    ("gateways", "hostname availability_zone tunnel_ip encap_type bound_ports", "ovn_views.gateways ORDER BY availability_zone, hostname"),
    ("ports", "port transit_switch availability_zone plain_ips mac gateway_hostname tunnel_ip ovs_port_key", "ovn_views.ic_ports ORDER BY transit_switch, availability_zone, port"),
    ("routes summary", "transit_switch availability_zone origin routes nexthops", "(SELECT transit_switch, availability_zone, origin, count(*) AS routes, list(DISTINCT next_hop_ip ORDER BY next_hop_ip) AS nexthops FROM ovn_views.ic_routes GROUP BY 1, 2, 3) ORDER BY 1, 2, 3"),
    ("address sets", "address_set availability_zone size addresses", "ovn_views.address_sets ORDER BY availability_zone, address_set"),
    ("service monitors", "logical_port type protocol ip port status source_availability_zone target_availability_zone", "ovn_views.service_monitors ORDER BY logical_port"),
]


@handler()
def everything(ctx, a):
    parts = [f"(SELECT list(t) FROM (SELECT {cols.replace(' ', ', ')} FROM {src}) t) AS \"{name.replace(' ', '_')}\"" for name, cols, src in ALL]
    return Query("SELECT " + ",\n".join(parts), text=report.everything(ALL))


FIND_COLS = {"found_in": "VARCHAR", "kind": "VARCHAR", "name": "VARCHAR", "relation": "VARCHAR", "detail": "VARCHAR", "next_command": "VARCHAR", "uuid": "VARCHAR"}


@handler(arg("value", help="IP, subnet, IP range (a-b), MAC, hostname, name, tag value or UUID"))
def find(ctx, a):
    engine = ctx.engine
    base = {(s, t) for s in ("ovn_nb", "ovn_sb") if engine.active(s) for t in engine.tables(s)}
    data = engine.fetch(base)
    get = lambda side, t: data.get((side, t), [])

    az_by_uuid = {r["_uuid"]: r["name"] for r in get("ovn_sb", "Availability_Zone")}
    encap_by_uuid = {r["_uuid"]: r for r in get("ovn_sb", "Encap")}
    gw_by_name = {r["name"]: r for r in get("ovn_sb", "Gateway")}

    rows, seen_keys = [], set()

    def add(side, kind, name, relation, detail="", cmd="", uuid=None):
        key = (side, kind, name, relation, detail)
        if key not in seen_keys:
            seen_keys.add(key)
            rows.append(dict(zip(FIND_COLS, (side, kind, name, relation, detail, cmd and "show " + cmd, uuid))))

    text = a.value.strip().lstrip("$@")
    ip = addr(text) if "/" not in text else None
    low = text.lower()
    span = ip_span(text) if ip is None and ("/" in text or "-" in text or ".." in text) else None

    if ip is not None:
        ip_text = str(ip)
        for p in get("ovn_sb", "Port_Binding"):
            mac, ips, cidrs = ic_views.split_ic_address(p.get("address") or "")
            az_name = az_by_uuid.get(p.get("availability_zone"), "")
            gw = gw_by_name.get(p.get("gateway") or "")
            gw_label = gw["hostname"] if gw else (p.get("gateway") or "")
            if ip_text in ips:
                add("SB", "ic port", p["logical_port"], "has this IP", f"{p['transit_switch']}, AZ {az_name}, gw {gw_label}", f"port {p['logical_port']}", p["_uuid"])
            elif any(inside(ip, net(c)) for c in cidrs):
                add("SB", "ic port", p["logical_port"], "is on the same subnet", f"{p['transit_switch']}, {', '.join(cidrs)}, AZ {az_name}", f"port {p['logical_port']}", p["_uuid"])
        for g in get("ovn_sb", "Gateway"):
            az_name = az_by_uuid.get(g.get("availability_zone"), "")
            for eu in g.get("encaps") or []:
                e = encap_by_uuid.get(eu)
                if e and ip_norm(e["ip"]) == ip_text:
                    add("SB", "gateway", g["hostname"] or g["name"], "uses it as tunnel endpoint", f"{e['type']}, AZ {az_name}", f"gateways {g['hostname'] or g['name']}", g["_uuid"])
        for r in get("ovn_sb", "Route"):
            az_name = az_by_uuid.get(r.get("availability_zone"), "")
            if inside(ip, net(r["ip_prefix"])):
                add("SB", "route", r["ip_prefix"], f"{r['origin']} route covers it", f"via {r['nexthop']} on {r['transit_switch']} (AZ {az_name})", f"routes {r['transit_switch']} --ip {ip_text}", r["_uuid"])
            if ip_norm(r["nexthop"]) == ip_text:
                add("SB", "route", r["ip_prefix"], "uses it as next hop", f"{r['origin']} on {r['transit_switch']} (AZ {az_name})", f"routes {r['transit_switch']}", r["_uuid"])
        for s in get("ovn_sb", "Address_Set"):
            az_name = az_by_uuid.get(s.get("availability_zone"), "")
            for entry in s.get("addresses") or []:
                if inside(ip, net(entry)):
                    add("SB", "address set", s["name"], f"covers it with {entry}", f"AZ {az_name}", f"address-sets {s['name']}", s["_uuid"])
    elif span:
        for p in get("ovn_sb", "Port_Binding"):
            _, ips, cidrs = ic_views.split_ic_address(p.get("address") or "")
            if ip_match(ips + cidrs, text):
                add("SB", "ic port", p["logical_port"], "overlaps this range", f"{p['transit_switch']}, {p['address']}", f"port {p['logical_port']}", p["_uuid"])
        for g in get("ovn_sb", "Gateway"):
            az_name = az_by_uuid.get(g.get("availability_zone"), "")
            for eu in g.get("encaps") or []:
                e = encap_by_uuid.get(eu)
                if e and ip_match([e["ip"]], text):
                    add("SB", "gateway", g["hostname"] or g["name"], "tunnel IP in this range", f"{e['ip']} ({e['type']}), AZ {az_name}", f"gateways {g['hostname'] or g['name']}", g["_uuid"])
        for r in get("ovn_sb", "Route"):
            az_name = az_by_uuid.get(r.get("availability_zone"), "")
            if ip_match([r["ip_prefix"]], text):
                add("SB", "route", r["ip_prefix"], "overlaps this range", f"{r['origin']} via {r['nexthop']} on {r['transit_switch']} (AZ {az_name})", f"routes {r['transit_switch']}", r["_uuid"])
        for s in get("ovn_sb", "Address_Set"):
            hit = [e for e in s.get("addresses") or [] if ip_match([e], text)]
            if hit:
                add("SB", "address set", s["name"], "overlaps this range", ", ".join(hit[:4]), f"address-sets {s['name']}", s["_uuid"])
    elif MAC_RE.fullmatch(low):
        for p in get("ovn_sb", "Port_Binding"):
            mac, _, _ = ic_views.split_ic_address(p.get("address") or "")
            if mac and mac.lower() == low:
                az_name = az_by_uuid.get(p.get("availability_zone"), "")
                add("SB", "ic port", p["logical_port"], "has this MAC", f"{p['transit_switch']}, AZ {az_name}", f"port {p['logical_port']}", p["_uuid"])
    else:
        show_cmd = {
            "Transit_Switch": "sw",
            "Transit_Router": "routers",
            "Availability_Zone": "az",
            "Gateway": "gateways",
            "Port_Binding": "port",
            "Address_Set": "address-sets",
            "Datapath_Binding": "sw",
            "Route": "routes",
        }

        def row_label(t, r):
            if t == "Gateway":
                return r.get("hostname") or r.get("name") or r["_uuid"][:8]
            if t == "Datapath_Binding":
                return r.get("transit_switch") or r["_uuid"][:8]
            if t == "Route":
                return r.get("ip_prefix") or r["_uuid"][:8]
            return r.get("name") or r.get("logical_port") or r.get("transit_switch") or r["_uuid"][:8]

        def row_cmd(t, r, name):
            c = show_cmd.get(t)
            if not c:
                return ""
            if t == "Route":
                return f"routes {r['transit_switch']}"
            return f"{c} {name}"

        def sweep(test, relation):
            for (side, t), rs in sorted(data.items()):
                for r in rs:
                    if not test(r):
                        continue
                    name = str(row_label(t, r))
                    detail = ""
                    if t == "Route":
                        detail = f"{r['origin']} via {r['nexthop']} on {r['transit_switch']}"
                    elif t == "Port_Binding":
                        detail = f"{r['transit_switch']} ({r['address']})"
                    elif t == "Gateway":
                        detail = f"AZ {az_by_uuid.get(r.get('availability_zone'), '?')}"
                    elif t == "Transit_Switch":
                        detail = (r.get("external_ids") or {}).get("federation-name", "")
                    add(side[4:].upper(), t.replace("_", " ").lower(), name, relation, detail, row_cmd(t, r, name), r["_uuid"])

        sweep(
            lambda r: text in (r.get("name"), r.get("logical_port"), r.get("hostname"), r.get("transit_switch"), r.get("gateway"))
            or text in (r.get("external_ids") or {}).values(),
            "matches exactly",
        )
        if not rows and re.fullmatch(r"[0-9a-f]{8}[0-9a-f-]*", low):
            sweep(lambda r: r["_uuid"].startswith(low) or str(r.get("nb_ic_uuid") or "").startswith(low), "has this UUID")
        if not rows:
            sweep(
                lambda r: any(
                    low in str(v).lower()
                    for v in (r.get("name"), r.get("logical_port"), r.get("hostname"), r.get("transit_switch"), r.get("gateway"), *(r.get("external_ids") or {}).values())
                    if v
                ),
                "contains it",
            )

    if not rows:
        raise OvnqlError(f"nothing in {'IC-NB or IC-SB' if engine.mode == 'both' else engine.mode.upper()} matches {a.value!r}")
    return rows_query(FIND_COLS, rows, columns="found_in kind name relation detail next_command")


LABEL_COLS = {"found_in": "VARCHAR", "kind": "VARCHAR", "value": "VARCHAR", "object": "VARCHAR", "name": "VARCHAR", "detail": "VARCHAR", "next_command": "VARCHAR", "uuid": "VARCHAR"}


@handler(arg("value", nargs="?", help="tag (federation-name=... or key); nothing lists all tags"))
def label(ctx, a):
    engine = ctx.engine
    base = {(s, t) for s in ("ovn_nb", "ovn_sb") if engine.active(s) for t in engine.tables(s)}
    data = engine.fetch(base)
    key, _, want = (a.value or "").partition("=")
    show_cmd = {"Transit_Switch": "sw", "Transit_Router": "routers", "Gateway": "gateways", "Port_Binding": "port", "Address_Set": "address-sets"}
    rows = []
    for (side, t), rs in sorted(data.items()):
        for r in rs:
            for k, v in (r.get("external_ids") or {}).items():
                if a.value and (k != key or (want and v != want)):
                    continue
                name = str(r.get("name") or r.get("logical_port") or r.get("hostname") or r.get("ip_prefix") or r["_uuid"][:8])
                cmd = f"show {show_cmd[t]} {name}" if t in show_cmd else ""
                detail = r.get("transit_switch") or ""
                rows.append(dict(zip(LABEL_COLS, (side[4:].upper(), "tag", f"{k}={v}", t, name, detail, cmd, r["_uuid"]))))
    if a.value and not rows:
        raise OvnqlError(f"nothing carries the tag {a.value!r}")
    rows.sort(key=lambda r: (r["value"], r["object"], r["name"]))
    return rows_query(LABEL_COLS, rows, columns="found_in kind value object name detail next_command", empty="no tags are set")
