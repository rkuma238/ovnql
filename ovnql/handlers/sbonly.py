"""--mode sb versions of commands whose rules are configured in NB: show the
compiled flows (or SB rows) instead. They take the same arguments."""
from ..engine import Flows
from . import Query, Where, add_traffic


def compiled(ctx, stages, name=None, only_rules=True, traffic=None):
    w = Where().add(name, "datapath = ?")
    if traffic:
        add_traffic(w, traffic)
    w.parts.append("stage_name IN (" + ", ".join(f"'{s}'" for s in stages) + ")")
    if only_rules:
        w.parts.append("nb_hint IS NOT NULL")
    dps = ctx.engine.datapath_uuids([name]) if name else None
    return Query(f"SELECT * FROM ovn_views.flows_with_cookie{w} ORDER BY datapath, pipeline DESC, table_id, priority DESC, sb_flow_uuid, term", w.params,
                 "cookie datapath stage_name priority src_ip dst_ip proto port applies_to result other actions reg_match reg_set nb_hint", flows=Flows(datapaths=dps, stages=stages, unlimited=True), empty="SB has no such flows")


def pbr(ctx, a):
    return compiled(ctx, ["lr_in_policy"], a.rtr, traffic=a)


def nat(ctx, a):
    q = compiled(ctx, ["lr_in_unsnat", "lr_in_dnat", "lr_out_undnat", "lr_out_snat"], a.rtr)
    if getattr(a, "ip", None):
        q.sql = f"SELECT * FROM ({q.sql}) WHERE (src_ip <> ['any'] AND ip_match(src_ip, ?)) OR (dst_ip <> ['any'] AND ip_match(dst_ip, ?))"
        q.params += [a.ip, a.ip]
    return q


def qos(ctx, a):
    return compiled(ctx, ["ls_in_qos", "ls_out_qos", "ls_in_qos_mark", "ls_in_qos_meter", "ls_out_qos_mark", "ls_out_qos_meter"], a.sw, traffic=a)


def dhcp(ctx, a):
    return compiled(ctx, ["ls_in_dhcp_options"], a.sw)


def sfc_flows(ctx, a):
    from .sfc import STAGES
    return compiled(ctx, STAGES, only_rules=False)


def sfc_monitors(ctx, a):
    return Query("SELECT logical_input_port AS inport, logical_port AS outport, status AS health, chassis_name AS chassis, options FROM ovn_sb.Service_Monitor WHERE type = 'network-function' ORDER BY 1",
                 empty="SB has no network function health monitors")


def lb(ctx, a):
    x = "list_transform(list_prepend(e.key, string_split(e.value, ',')), lambda x: {}(x))"
    w = Where().add(a.ip, f"ip_match({x.format('lb_host')}, ?)").add(a.port_number, f"port_match({x.format('lb_port')}, ?)")
    return Query("""SELECT b.name AS lb, coalesce(b.protocol, 'tcp') AS proto, e.key AS vip, string_split(e.value, ',') AS backends, b.options, b._uuid AS uuid
FROM (SELECT *, unnest(map_entries(vips)) AS e FROM ovn_sb.Load_Balancer) b""" + str(w) + " ORDER BY 1, 3", w.params, columns="lb proto vip backends")


def interfaces(ctx, a):
    w = Where().add(a.rtr, "dp_name = ?").add(a.name, "logical_port = ? OR dp_name = ?")
    w.parts.append("dp_kind = 'logical-router'")
    return Query(f"SELECT dp_name AS router, logical_port AS port, type, mac, options['peer'] AS peer, tunnel_key, dp_tunnel_key, chassis_name AS chassis, tunnel_ip, _uuid AS sb_port_uuid FROM ovn_x.pb{w} ORDER BY 1, 2", w.params,
                 "router port type mac peer tunnel_key chassis tunnel_ip")


def neighbors(ctx, a):
    """Follow patch ports: router port -> switch port -> other router ports there."""
    w = Where().add(a.router or a.rtr, "router = ?").add(a.interface, "interface = ?")
    return Query(f"""SELECT * FROM (
SELECT r.dp_name AS router, r.logical_port AS interface, 'router' AS neighbor_type, o.dp_name AS neighbor, o.logical_port AS neighbor_interface, o.mac AS neighbor_address, s.dp_name AS via_switch, s.dp_tunnel_key AS vni, o.chassis_name AS neighbor_chassis, o.tunnel_ip
FROM ovn_x.pb r JOIN ovn_x.pb s ON s.logical_port = r.options['peer'] JOIN ovn_x.pb t ON t.datapath = s.datapath AND t.logical_port <> s.logical_port JOIN ovn_x.pb o ON o.logical_port = t.options['peer'] AND o.dp_kind = 'logical-router'
WHERE r.dp_kind = 'logical-router'
UNION ALL SELECT d.name, m.logical_port, 'learned host', NULL, NULL, [m.mac || ' ' || m.ip], s.dp_name, s.dp_tunnel_key, NULL, NULL
FROM ovn_sb.MAC_Binding m JOIN ovn_x.dp d ON d.sb_datapath_uuid = m.datapath LEFT JOIN ovn_x.pb r ON r.logical_port = m.logical_port LEFT JOIN ovn_x.pb s ON s.logical_port = r.options['peer']){w} ORDER BY 1, 2, 3 DESC, 4""", w.params,
                 "router interface neighbor_type neighbor neighbor_interface neighbor_address via_switch vni neighbor_chassis", empty="SB knows no neighbours there")
