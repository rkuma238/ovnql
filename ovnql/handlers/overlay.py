from . import RTR, SW, Query, Where, arg, handler


@handler(SW, arg("--port"))
def macs(ctx, a):
    w = Where().add(a.sw, "switch = ?").add(a.port, "port = ?")
    return Query(f"SELECT * FROM ovn_views.learned_macs{w} ORDER BY switch, mac", w.params, "switch mac port dp_tunnel_key port_tunnel_key learned_on_chassis remote_tunnel_ip encap_type last_seen",
                 empty="no learned MACs (OVN only learns on ports with 'unknown' addresses)")


@handler(RTR)
def arp(ctx, a):
    w = Where().add(a.rtr, "router = ?")
    return Query(f"SELECT * FROM ovn_views.neighbors{w} ORDER BY router, ip", w.params, "router port ip mac source dp_tunnel_key last_seen")


@handler(SW)
def stretched(ctx, a):
    w = Where().add(a.sw, "switch = ?")
    return Query(f"SELECT * FROM ovn_views.stretched_ports{w} ORDER BY switch, port", w.params, "switch port type vlan_tag physnet chassis tunnel_ip switch_spans_chassis transit_switch ha_group")


@handler(arg("--summary", action="store_true"))
def physical_switches(ctx, a):
    if a.summary:
        return Query("SELECT kind, count(*) AS count, sum(chassis_count) AS chassis_mappings, list(name) AS names FROM ovn_views.physical_switches GROUP BY 1 ORDER BY 1")
    return Query("SELECT * FROM ovn_views.physical_switches ORDER BY kind, name")


@handler(RTR)
def vpn(ctx, a):
    w = Where().add(a.rtr, "list_contains(router, ?)")
    return Query(f"SELECT * FROM ovn_views.vpn_tunnels{w} ORDER BY 1, 2", w.params)


@handler(arg("name", nargs="?"))
def chassis(ctx, a):
    w = Where().add(a.name, "chassis = ? OR hostname = ?")
    return Query(f"SELECT * FROM ovn_views.chassis{w} ORDER BY chassis", w.params, "chassis hostname tunnel_ip encap_type bound_ports is_active_gw nb_cfg config_lag last_sync", record=bool(a.name))


@handler(arg("name", nargs="?", help="switch, router or VNI"))
def tunnels(ctx, a):
    w = Where().add(a.name, "datapath = ? OR vni::VARCHAR = ? OR vni_hex = lower(?)")
    return Query(f"SELECT * FROM ovn_views.tunnel_map{w} ORDER BY vni", w.params, "vni vni_hex datapath kind bound_ports crosses_chassis encap_type tunnel_endpoints")
