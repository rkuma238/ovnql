from .. import paths, text
from ..engine import OvnqlError, build_names
from ..views import NAME_TABLES, NET_TABLES, seen
from . import IPS, PORTNO, RTR, SPORT, SW, TRAFFIC, Query, Where, add_traffic, arg, handler, rows_query, with_sb


def load_net(engine, extra=()):
    data = engine.fetch({*NET_TABLES, *NAME_TABLES, *extra})
    return paths.Net(data, build_names(data))


def need_ip(value):
    ip = paths.addr(value)
    if ip is None or "/" in value:
        raise OvnqlError(f"{value!r} is not an IP address or a known port")
    return ip


@handler(arg("name", nargs="?", help="interface or router"), RTR)
def interfaces(ctx, a):
    w = Where().add(a.rtr, "i.router = ?").add(a.name, "i.port = ? OR i.router = ?")
    return Query(f"""SELECT i.*, d.tunnel_key AS vni, g.active_chassis AS gateway_chassis, b.tunnel_key AS sb_port_key, (SELECT '0x' || lower(to_hex(tunnel_key)) FROM ovn_x.dp r WHERE r.name = i.router AND r.kind = 'logical-router') AS ovs_metadata, b._uuid AS sb_port_uuid, """ + seen("i.uuid", "b._uuid") + f""" AS seen_in, coalesce(nb.neighbors, []) AS neighbors
FROM ovn_views.router_interfaces i LEFT JOIN ovn_sb.Port_Binding b ON b.logical_port = i.port LEFT JOIN ovn_x.dp d ON d.name = i.peer_switch AND d.kind = 'logical-switch'
LEFT JOIN (SELECT router, port, any_value(active_chassis) AS active_chassis FROM ovn_views.route_chassis GROUP BY ALL) g ON g.router = i.router AND (g.port = i.port OR g.port IS NULL)
LEFT JOIN (SELECT router, interface, list(neighbor_type || ' ' || coalesce(neighbor, '?') || coalesce(' ' || nullif(array_to_string(neighbor_ip, ','), ''), '')) AS neighbors FROM ovn_views.router_neighbors GROUP BY ALL) nb
  ON nb.router = i.router AND nb.interface = i.port{w} ORDER BY i.router, i.port""", w.params, "router port networks mac peer_switch vni gateway_chassis enabled neighbors seen_in", text=text.interfaces)


@handler(RTR)
def route_chassis(ctx, a):
    w = Where().add(a.rtr, "router = ?")
    return Query(f"SELECT * FROM ovn_views.route_chassis{w} ORDER BY router, port, priority DESC", w.params,
                 "router port source ha_group chassis priority state chassisredirect_port tunnel_ip")


@handler(arg("router", nargs="?"), RTR, arg("--ip", help="longest-prefix lookup for this destination"), arg("--from-ip", help="source IP, for src-ip routes"),
         arg("--table", metavar="NAME", help="one route table (default: all)"), arg("--source", choices=["all", "connected", "static", "bgp"], default="all"))
def routes(ctx, a):
    rtr = a.router or a.rtr
    if ctx.engine.mode == "sb":
        w = Where().add(rtr, "router = ?")
        return Query(f"SELECT * FROM ovn_views.all_routes{w} ORDER BY router, origin, prefix", w.params, "router origin prefix next_hop_ip logical_port dp_tunnel_key",
                     empty="SB holds only learned and advertised routes, and there are none")
    w = Where().add(rtr, "router = ?").add(a.table, "route_table = ?")
    if a.source != "all":
        w.parts.append(f"origin = '{'learned' if a.source == 'bgp' else a.source}'")
    if a.ip:
        n = load_net(ctx.engine)
        dst, src = need_ip(a.ip), need_ip(a.from_ip) if a.from_ip else None
        if rtr and rtr not in n.routers:
            raise OvnqlError(f"no router named {rtr!r}")
        keys = [(r["router"], r["prefix"], r["next_hop_ip"] or "", r["uuid"]) for x in ([rtr] if rtr else n.routers) for r in n.lookup(x, dst, src, a.table or "main")]
        w.parts.append("(router, prefix, coalesce(next_hop_ip, ''), uuid) IN (" + ", ".join(["(?, ?, ?, ?)"] * len(keys)) + ")" if keys else "false")
        w.params += [v for k in keys for v in k]
    q = Query(f"SELECT * FROM ovn_views.route_table{w} ORDER BY router, route_table <> 'main', route_table, policy, contains(prefix, ':'), split_part(prefix, '/', 2)::INT DESC, prefix, rank DESC, next_hop_ip", w.params,
                 "router route_table origin prefix policy next_hop_ip interface next_hop_type next_hop_device state", text=text.routes, empty="no matching route" if a.ip else "no routes")
    return with_sb(q, "router", "uuid", "route_flows", "WHEN origin = 'learned' THEN 'from SB'", " AND _h.prefix IN (_q.prefix, '')") if ctx.engine.mode == "both" else q


@handler(arg("router", nargs="?"), RTR, arg("--interface", metavar="IF"))
def neighbors(ctx, a):
    w = Where().add(a.router or a.rtr, "router = ?").add(a.interface, "interface = ?")
    return Query(f"SELECT * FROM ovn_views.router_neighbors{w} ORDER BY router, interface, neighbor_type DESC, neighbor", w.params,
                 "router interface neighbor_type neighbor neighbor_interface neighbor_ip via neighbor_chassis", text=text.neighbors, empty="no neighbours on that interface")


@handler(arg("--from", dest="src", metavar="PORT", required=True), arg("--to", metavar="IP|PORT", required=True), arg("--proto", choices=["tcp", "udp", "icmp", "sctp"]),
         PORTNO, SPORT)
def path(ctx, a):
    n = load_net(ctx.engine, paths.WALK_TABLES)
    if a.src not in n.switch_of:
        raise OvnqlError(f"no port named {a.src!r}")
    dst = a.to
    if dst in n.switch_of:
        if not n.ips(dst):
            raise OvnqlError(f"port {dst} has no IP address")
        dst = n.ips(dst)[0]
    need_ip(dst)
    sport = int(a.from_port) if a.from_port and a.from_port.isdigit() else None
    if a.from_port and sport is None:
        raise OvnqlError("--from-port takes one port number here; --port-number may be a range")
    if a.port_number and not a.port_number.isdigit():
        if a.proto not in ("tcp", "udp", "sctp"):
            raise OvnqlError("a port range needs --proto tcp, udp or sctp")
        rows = paths.sweep(n, a.src, dst, a.proto, a.port_number, sport)
        return rows_query(paths.SWEEP_COLS, rows, columns="port_number result stops_at reason", text=text.sweep(a.src, dst, a.proto))
    rows = paths.Walk(n, a.src, dst, a.proto, int(a.port_number) if a.port_number else None, sport).run()
    q = rows_query(paths.HOP_COLS, rows, columns="step device_type device in_port out_port action detail chassis ovs_metadata cookies src_ip dst_ip", text=text.path, inline_regs=True)
    if ctx.engine.mode == "both":  # name the OpenFlow cookies behind each decision
        q.sql = f"""WITH p AS ({q.sql}),
c AS (SELECT step, list(DISTINCT c ORDER BY c) AS cookies FROM (
  SELECT x.step, unnest(h.cookies) AS c FROM (SELECT step, datapath, unnest(rules) AS hint FROM p) x JOIN ovn_x.hint_flows h ON h.nb_hint = x.hint AND h.datapath = x.datapath
  UNION ALL SELECT x.step, unnest(h.cookies) FROM (SELECT step, datapath, unnest(routes) AS hint FROM p) x JOIN ovn_x.route_flows h ON h.nb_hint = left(x.hint, 8) AND h.prefix IN (substr(x.hint, 10), '') AND h.datapath = x.datapath) GROUP BY 1)
SELECT p.*, c.cookies FROM p LEFT JOIN c USING (step) ORDER BY step"""
    return q


@handler(RTR, arg("--advertised", action="store_true"))
def bgp(ctx, a):
    w = Where().add(a.rtr, "router = ?")
    w.parts.append("origin = 'advertised'" if a.advertised else "origin <> 'static'")
    return Query(f"SELECT * FROM ovn_views.all_routes{w} ORDER BY router, origin, prefix", w.params,
                 "router origin prefix next_hop_ip logical_port dp_tunnel_key", empty="no learned or advertised routes (needs OVN 25.03+ with dynamic-routing enabled)")


@handler(RTR, arg("--priority", type=int), *TRAFFIC)
def pbr(ctx, a):
    w = add_traffic(Where().add(a.rtr, "router = ?").add(a.priority, "priority = ?"), a)
    q = Query(f"SELECT * FROM ovn_views.router_pbr{w} ORDER BY router, priority DESC", w.params,
                 "router priority action src_ip dst_ip proto port next_hop_ip other resolution nb_hint")
    return with_sb(q, "router") if ctx.engine.mode == "both" else q


@handler(RTR, arg("--type", choices=["snat", "dnat", "dnat_and_snat"]), arg("--ip", type=IPS, metavar="IP|CIDR|A-B", help="inside or outside address, subnet or range"))
def nat(ctx, a):
    w = Where().add(a.ip, "ip_match([logical_ip], ?) OR ip_match([external_ip], ?)").add(a.rtr, "router = ?").add(a.type, "type = ?")
    q = Query(f"SELECT * FROM ovn_views.nat_rules{w} ORDER BY router, type, external_ip", w.params,
                 "router type external_ip external_port_range logical_ip port distributed stateless exempted_external_ips nb_hint")
    return with_sb(q, "router") if ctx.engine.mode == "both" else q


@handler(RTR)
def no_nat(ctx, a):
    w = Where().add(a.rtr, "router = ?")
    q = Query(f"SELECT * FROM ovn_views.no_nat_rules{w} ORDER BY router, reason", w.params, "router reason type src_ip dst_ip nat_ip_skipped nb_hint")
    return with_sb(q, "router") if ctx.engine.mode == "both" else q


@handler(SW, RTR, arg("--ip", type=IPS, metavar="IP|CIDR|A-B", help="VIP or backend"), PORTNO)
def lb(ctx, a):
    w = Where().add(a.ip, "ip_match(list_transform(list_prepend(vip, backends), lambda x: lb_host(x)), ?)").add(a.port_number, "port_match(list_transform(list_prepend(vip, backends), lambda x: lb_port(x)), ?)").add(a.sw, "list_contains(switches, ?)").add(a.rtr, "list_contains(routers, ?)")
    q = Query(f"SELECT * FROM ovn_views.load_balancers{w} ORDER BY lb, vip", w.params, "lb proto vip backends switches routers via_group health_check")
    return with_sb(q, hint="uuid") if ctx.engine.mode == "both" else q


@handler()
def bfd(ctx, a):
    return Query("SELECT * FROM ovn_views.bfd_sessions ORDER BY 1, 2", columns="logical_port dst_ip nb_status sb_status chassis min_tx min_rx detect_mult")
