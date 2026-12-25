from . import IPS, SW, Query, Where, arg, handler, with_sb


@handler(SW, arg("--unbound", action="store_true", help="only VM ports that no chassis has claimed"), arg("--ip", type=IPS, metavar="IP|CIDR|A-B"))
def ports(ctx, a):
    w = Where().add(a.sw, "switch = ?").add(a.unbound, "type = 'vm' AND NOT coalesce(up, false)").add(a.ip, "ip_match(plain_ips, ?)")
    return Query(f"SELECT * FROM ovn_views.port_meta{w} ORDER BY switch, port", w.params,
                 "port switch type plain_ips mac up chassis tunnel_ip ovs_metadata ovs_port_key port_groups nat_floating_ip seen_in")


@handler(arg("--group", metavar="PG"), arg("--port"), arg("--ip", type=IPS, metavar="IP|CIDR|A-B"))
def lineage(ctx, a):
    w = Where().add(a.group, "port_group_name = ?").add(a.port, "port_name = ?").add(a.ip, "ip_match([plain_ip], ?)")
    return Query(f"SELECT * FROM ovn_views.port_lineage{w} ORDER BY port_group_name, port_name, plain_ip", w.params,
                 "port_group_name port_name plain_ip mac switch dp_tunnel_key port_tunnel_key up chassis tunnel_ip attached_acl_count")


@handler(SW)
def dhcp(ctx, a):
    w = Where().add(a.sw, "list_contains(switches, ?)")
    q = Query(f"SELECT * FROM ovn_views.dhcp{w} ORDER BY 1", w.params, "subnet ip_version gateway dns domain mtu lease_time switches ports")
    return with_sb(q, hint="uuid") if ctx.engine.mode == "both" else q



@handler(arg("name", nargs="?", help="host name, or part of it"), SW, arg("--ip", type=IPS, metavar="IP|CIDR|A-B", help="names that resolve to this"))
def dns(ctx, a):
    w = Where().add(a.name, "contains(lower(name), lower(?))").add(a.sw, "list_contains(switches, ?)").add(a.ip, "ip_match(answer, ?)")
    return Query(f"SELECT * FROM ovn_views.dns_records{w} ORDER BY name", w.params, "name answer switches sb_state", empty="no DNS records")
