"""Every operational view, as DuckDB SQL over ovn_nb.* and ovn_sb.*.

`ovn_views.*` is the public surface; `ovn_x.*` are building blocks. Views use
outer joins, so in --mode nb or --mode sb the missing side is NULL instead of
an error. A few tables that need Python (match parsing) are callables.
"""
from __future__ import annotations

from . import regs

REFS = r"regexp_extract_all({}, '[$@][A-Za-z_.][A-Za-z0-9_.\-]*')"
TERM = {"match": "VARCHAR", "term": "BIGINT", "ip_version": "BIGINT", "src_ip": "VARCHAR[]", "dst_ip": "VARCHAR[]",
        "proto": "VARCHAR", "src_port": "VARCHAR[]", "port": "VARCHAR[]", "inport": "VARCHAR[]", "outport": "VARCHAR[]",
        "inport_bound": "BOOLEAN", "outport_bound": "BOOLEAN", "ip_from_port": "VARCHAR", "other": "VARCHAR",
        "missing_refs": "VARCHAR[]", "resolution": "VARCHAR"}
NAME_TABLES = [("ovn_nb", "Address_Set"), ("ovn_nb", "Port_Group"), ("ovn_nb", "Logical_Switch_Port"),
               ("ovn_nb", "Logical_Router_Port"), ("ovn_sb", "Address_Set"), ("ovn_sb", "Port_Group"),
               ("ovn_sb", "Port_Binding")]


def seen(nb, sb):
    """nb-only/sb-only mean "missing from the other side", so they need both sides read."""
    return (f"CASE WHEN {nb} IS NOT NULL AND {sb} IS NOT NULL THEN 'nb+sb' WHEN {nb} IS NULL THEN CASE WHEN EXISTS (SELECT 1 FROM ovn_nb.NB_Global) THEN 'sb-only' ELSE 'sb (nb not read)' END "
            f"ELSE CASE WHEN EXISTS (SELECT 1 FROM ovn_sb.SB_Global) THEN 'nb-only' ELSE 'nb (sb not read)' END END")


def _terms(side, table):
    def run(data, names):
        from .engine import match_terms
        return TERM, match_terms(sorted({r["match"] or "" for r in data[side, table]}), names)
    return run


def _ip_links(data, names):
    from .links import COLS, ip_links
    return COLS, ip_links(data, names)


def _port_addrs(data, names):
    return ({"port": "VARCHAR", "macs": "VARCHAR[]", "ips": "VARCHAR[]", "has_unknown": "BOOLEAN"},
            [{"port": p, "macs": m, "ips": i, "has_unknown": u} for p, (m, i, u) in names.ports.items()])


V, DERIVED_NEEDS = {}, {}


def derived(name, fn, *needs):
    V["ovn_x", name] = fn
    DERIVED_NEEDS["ovn_x", name] = [*needs, *NAME_TABLES]


derived("port_addrs", _port_addrs)
derived("acl_terms", _terms("ovn_nb", "ACL"), ("ovn_nb", "ACL"))
derived("pbr_terms", _terms("ovn_nb", "Logical_Router_Policy"), ("ovn_nb", "Logical_Router_Policy"))
derived("flow_terms", _terms("ovn_sb", "Logical_Flow"), ("ovn_sb", "Logical_Flow"))
V["ovn_views", "ip_links"] = _ip_links
DERIVED_NEEDS["ovn_views", "ip_links"] = [("ovn_nb", "DNS"), ("ovn_nb", "NAT"), ("ovn_nb", "Load_Balancer"), *NAME_TABLES]
derived("qos_terms", _terms("ovn_nb", "QoS"), ("ovn_nb", "QoS"))


NET_TABLES = [("ovn_nb", t) for t in ("Logical_Router", "Logical_Router_Static_Route", "Logical_Switch", "BFD", "NB_Global")] + [
    ("ovn_sb", t) for t in ("Datapath_Binding", "Chassis", "Encap", "Learned_Route", "MAC_Binding")]


def _paths(func):
    def run(data, names):
        from . import paths
        return getattr(paths, func)(paths.Net(data, names))
    return run


V["ovn_views", "route_table"] = _paths("route_table")
V["ovn_views", "router_neighbors"] = _paths("router_neighbors")
DERIVED_NEEDS["ovn_views", "route_table"] = DERIVED_NEEDS["ovn_views", "router_neighbors"] = [*NET_TABLES, *NAME_TABLES]


def x(name, sql):
    V["ovn_x", name] = sql


def view(name, sql):
    V["ovn_views", name] = sql


# ------------------------------------------------------------ building blocks
x("dp", """
SELECT _uuid AS sb_datapath_uuid, tunnel_key, external_ids['name'] AS name,
       coalesce(type, CASE WHEN external_ids['logical-router'] IS NOT NULL THEN 'logical-router' ELSE 'logical-switch' END) AS kind,
       coalesce(nb_uuid, external_ids['logical-switch'], external_ids['logical-router']) AS nb_uuid
FROM ovn_sb.Datapath_Binding""")
x("sw_ports", "SELECT _uuid AS switch_uuid, name AS switch, unnest(ports) AS port_uuid FROM ovn_nb.Logical_Switch")
x("rtr_ports", "SELECT _uuid AS router_uuid, name AS router, unnest(ports) AS port_uuid FROM ovn_nb.Logical_Router")
x("chassis_ip", """
SELECT c._uuid AS chassis_uuid, c.name AS chassis, c.hostname,
       CASE WHEN regexp_matches(c.name, '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
                 AND nullif(c.hostname, '') IS NOT NULL
            THEN c.hostname ELSE c.name END AS display_name,
       list(DISTINCT e.ip ORDER BY e.ip) FILTER (e.ip IS NOT NULL) AS tunnel_ip,
       list(DISTINCT e.type ORDER BY e.type) FILTER (e.type IS NOT NULL) AS encap_type
FROM ovn_sb.Chassis c LEFT JOIN (SELECT _uuid, unnest(encaps) AS encap FROM ovn_sb.Chassis) l USING (_uuid)
LEFT JOIN ovn_sb.Encap e ON e._uuid = l.encap GROUP BY ALL""")
x("pb", """
SELECT p.*, c.display_name AS chassis_name, c.chassis AS chassis_id, c.hostname AS chassis_hostname, c.tunnel_ip, c.encap_type, d.name AS dp_name, d.tunnel_key AS dp_tunnel_key, d.kind AS dp_kind, d.nb_uuid AS dp_nb_uuid
FROM ovn_sb.Port_Binding p LEFT JOIN ovn_x.chassis_ip c ON c.chassis_uuid = p.chassis
LEFT JOIN ovn_x.dp d ON d.sb_datapath_uuid = p.datapath""")
x("pg_members", """
SELECT g._uuid AS group_uuid, g.name AS port_group, p._uuid AS port_uuid, p.name AS port, s.switch, s.switch_uuid
FROM (SELECT _uuid, name, unnest(ports) AS port_uuid FROM ovn_nb.Port_Group) g
JOIN ovn_nb.Logical_Switch_Port p ON p._uuid = g.port_uuid LEFT JOIN ovn_x.sw_ports s ON s.port_uuid = p._uuid""")
x("lb_attach", """
SELECT unnest(load_balancer) AS lb_uuid, 'switch' AS kind, name AS owner, NULL AS via_group FROM ovn_nb.Logical_Switch
UNION ALL SELECT unnest(load_balancer), 'router', name, NULL FROM ovn_nb.Logical_Router
UNION ALL SELECT unnest(g.load_balancer), o.kind, o.name, g.name FROM (
  SELECT 'switch' AS kind, name, unnest(load_balancer_group) AS g_uuid FROM ovn_nb.Logical_Switch
  UNION ALL SELECT 'router', name, unnest(load_balancer_group) FROM ovn_nb.Logical_Router) o
JOIN ovn_nb.Load_Balancer_Group g ON g._uuid = o.g_uuid""")
x("acl_owner", """
SELECT 'switch' AS scope, name AS entity, unnest(acls) AS acl_uuid FROM ovn_nb.Logical_Switch
UNION ALL SELECT 'group', name, unnest(acls) FROM ovn_nb.Port_Group""")

# ------------------------------------------------------------ switches, ports
view("switch_meta", """
WITH ports AS (
  SELECT s.switch_uuid, count(*) AS ports_total, count(*) FILTER (p.up) AS ports_up,
         count(*) FILTER (coalesce(p.type, '') = '' AND NOT coalesce(p.up, false)) AS ports_unbound,
         list(p.options['router-port'] ORDER BY p.name) FILTER (p.type = 'router') AS router_ports
  FROM ovn_x.sw_ports s JOIN ovn_nb.Logical_Switch_Port p ON p._uuid = s.port_uuid GROUP BY 1),
sbports AS (SELECT dp_nb_uuid, count(*) AS n, count(*) FILTER (up) AS n_up FROM ovn_x.pb GROUP BY 1),
acls AS (SELECT o.entity, count(*) FILTER (a.direction = 'to-lport') AS n_in, count(*) FILTER (a.direction = 'from-lport') AS n_out
         FROM ovn_x.acl_owner o JOIN ovn_nb.ACL a ON a._uuid = o.acl_uuid WHERE o.scope = 'switch' GROUP BY 1),
lbs AS (SELECT owner, list(DISTINCT b.name ORDER BY b.name) AS names FROM ovn_x.lb_attach t JOIN ovn_nb.Load_Balancer b ON b._uuid = t.lb_uuid WHERE kind = 'switch' GROUP BY 1)
SELECT coalesce(s.name, d.name) AS switch, coalesce(s._uuid, d.nb_uuid) AS uuid, d.sb_datapath_uuid, d.tunnel_key,
       '0x' || lower(to_hex(d.tunnel_key)) AS ovs_metadata,
       coalesce(s.other_config['subnet'], s.external_ids['subnet']) AS subnet, s.other_config['ipv6_prefix'] AS ipv6_prefix,
       s.other_config['exclude_ips'] AS exclude_ips,
       coalesce(p.ports_total, b.n, 0) AS ports_total, coalesce(p.ports_up, b.n_up, 0) AS ports_up, p.ports_unbound, p.router_ports,
       CASE WHEN s._uuid IS NOT NULL THEN coalesce(a.n_in, 0) END AS acl_count_in, CASE WHEN s._uuid IS NOT NULL THEN coalesce(a.n_out, 0) END AS acl_count_out,
       lbs.names AS load_balancers, len(s.dns_records) AS dns_records, len(s.qos_rules) AS qos_rules, s.external_ids, s.other_config,
       """ + seen("s._uuid", "d.sb_datapath_uuid") + """ AS seen_in
FROM ovn_nb.Logical_Switch s FULL JOIN (SELECT * FROM ovn_x.dp WHERE kind = 'logical-switch') d ON d.nb_uuid = s._uuid
LEFT JOIN ports p ON p.switch_uuid = s._uuid LEFT JOIN sbports b ON b.dp_nb_uuid = d.nb_uuid
LEFT JOIN acls a ON a.entity = s.name LEFT JOIN lbs ON lbs.owner = s.name""")
view("port_meta", """
WITH grp AS (SELECT port_uuid, list(port_group ORDER BY port_group) AS port_groups FROM ovn_x.pg_members GROUP BY 1),
sgrp AS (SELECT port, list(DISTINCT port_group ORDER BY port_group) AS port_groups FROM (SELECT port_group, unnest(sb_ports) AS port FROM ovn_x.sb_groups) GROUP BY 1),
fip AS (SELECT p.port, list(DISTINCT n.external_ip) AS ips FROM ovn_nb.NAT n JOIN ovn_x.port_addrs p
        ON n.logical_port = p.port OR (n.logical_port IS NULL AND list_contains(p.ips, ip_norm(n.logical_ip))) WHERE n.type = 'dnat_and_snat' GROUP BY 1)
SELECT coalesce(p.name, b.logical_port) AS port, nullif(p.options['hostname'], '') AS hostname, p._uuid AS uuid, coalesce(s.switch, b.dp_name) AS switch,
       CASE coalesce(p.type, b.type) WHEN '' THEN 'vm' ELSE coalesce(p.type, b.type) END AS type,
       a.ips AS plain_ips, a.macs AS mac, a.has_unknown AS accepts_unknown, coalesce(p.enabled, true) AS enabled, coalesce(p.up, b.up) AS up,
       b._uuid AS sb_port_uuid, b.tunnel_key, '0x' || lower(to_hex(b.tunnel_key)) AS ovs_port_key, b.dp_tunnel_key, '0x' || lower(to_hex(b.dp_tunnel_key)) AS ovs_metadata, '0x' || ltrim(left(b._uuid, 8), '0') AS cookie, b.chassis_name AS chassis, b.tunnel_ip, coalesce(g.port_groups, sg.port_groups) AS port_groups,
       d4.cidr AS dhcp_cidr, d6.cidr AS dhcpv6_cidr, d4.options AS dhcp_options, p.port_security AS security_mode, f.ips AS nat_floating_ip,
       coalesce(p.tag, b.tag) AS vlan_tag, p.parent_name, coalesce(p.options, b.options) AS options, p.external_ids, b.external_ids AS sb_external_ids,
       """ + seen("p._uuid", "b._uuid") + """ AS seen_in
FROM ovn_nb.Logical_Switch_Port p
FULL JOIN (SELECT * FROM ovn_x.pb WHERE dp_kind = 'logical-switch') b ON b.logical_port = p.name
LEFT JOIN ovn_x.sw_ports s ON s.port_uuid = p._uuid LEFT JOIN ovn_x.port_addrs a ON a.port = coalesce(p.name, b.logical_port)
LEFT JOIN grp g ON g.port_uuid = p._uuid LEFT JOIN sgrp sg ON p._uuid IS NULL AND sg.port = b.logical_port LEFT JOIN ovn_nb.DHCP_Options d4 ON d4._uuid = p.dhcpv4_options LEFT JOIN ovn_nb.DHCP_Options d6 ON d6._uuid = p.dhcpv6_options LEFT JOIN fip f ON f.port = p.name""")
view("port_lineage", """
WITH acl AS (SELECT name, len(acls) AS n FROM ovn_nb.Port_Group)
SELECT m.port_group AS port_group_name, m.group_uuid AS port_group_uuid, p.port AS port_name, p.uuid AS port_uuid, i.ip AS plain_ip,
       p.mac, p.switch, p.dp_tunnel_key, p.tunnel_key AS port_tunnel_key, p.up, p.chassis, p.tunnel_ip, acl.n AS attached_acl_count
FROM ovn_views.port_meta p LEFT JOIN ovn_x.pg_members m ON m.port_uuid = p.uuid
LEFT JOIN (SELECT port, unnest(ips) AS ip FROM ovn_x.port_addrs) i ON i.port = p.port LEFT JOIN acl ON acl.name = m.port_group
WHERE p.type <> 'router'""")
x("sb_groups", """
SELECT regexp_replace(name, '^[0-9]+_', '') AS port_group, list(name ORDER BY name) AS sb_names, list_sort(list_distinct(flatten(list(ports)))) AS sb_ports
FROM ovn_sb.Port_Group GROUP BY 1""")
view("port_groups", """
WITH ips AS (SELECT m.group_uuid, list(DISTINCT m.port ORDER BY m.port) AS ports, list(DISTINCT m.switch ORDER BY m.switch) FILTER (m.switch IS NOT NULL) AS switches FROM ovn_x.pg_members m GROUP BY 1),
addr AS (SELECT m.group_uuid, list(DISTINCT i.ip ORDER BY i.ip) AS plain_ips FROM ovn_x.pg_members m JOIN (SELECT port, unnest(ips) AS ip FROM ovn_x.port_addrs) i ON i.port = m.port GROUP BY 1)
SELECT coalesce(g.name, s.port_group) AS port_group, g._uuid AS uuid, coalesce(i.ports, CASE WHEN g._uuid IS NULL THEN s.sb_ports END, []) AS ports, a.plain_ips, i.switches, len(g.acls) AS acl_count,
       s.sb_names, s.sb_ports, CASE WHEN g._uuid IS NOT NULL AND EXISTS (SELECT 1 FROM ovn_sb.SB_Global) THEN coalesce(i.ports, []) = coalesce(s.sb_ports, []) END AS nb_sb_match, g.external_ids
FROM ovn_nb.Port_Group g FULL JOIN ovn_x.sb_groups s ON s.port_group = g.name LEFT JOIN ips i ON i.group_uuid = g._uuid LEFT JOIN addr a ON a.group_uuid = g._uuid""")
view("address_sets", """
SELECT coalesce(n.name, s.name) AS address_set, n._uuid AS uuid, coalesce(n.addresses, s.addresses) AS addresses, len(coalesce(n.addresses, s.addresses)) AS size,
       CASE WHEN n._uuid IS NULL THEN 'northd-generated' ELSE 'configured' END AS source,
       CASE WHEN n._uuid IS NOT NULL AND EXISTS (SELECT 1 FROM ovn_sb.SB_Global) THEN list_sort(n.addresses) = list_sort(coalesce(s.addresses, [])) END AS nb_sb_match,
       list_filter(n.addresses, lambda v: NOT list_contains(coalesce(s.addresses, []), v)) AS only_in_nb, CASE WHEN n._uuid IS NOT NULL THEN list_filter(s.addresses, lambda v: NOT list_contains(n.addresses, v)) END AS only_in_sb, n.external_ids
FROM ovn_nb.Address_Set n FULL JOIN ovn_sb.Address_Set s ON s.name = n.name
UNION ALL SELECT port_group || '_ip' || v, NULL, a, len(a), 'derived from port group', NULL, NULL, NULL, NULL
FROM (SELECT port_group, v, list_filter(coalesce(plain_ips, []), lambda i: contains(i, ':') = (v = '6')) AS a FROM ovn_views.port_groups CROSS JOIN (VALUES ('4'), ('6')) t(v))
WHERE NOT EXISTS (SELECT 1 FROM ovn_sb.SB_Global)""")
view("dhcp", """
SELECT d.cidr AS subnet, CASE WHEN contains(d.cidr, ':') THEN 6 ELSE 4 END AS ip_version, d._uuid AS uuid, d.options['router'] AS gateway, d.options['server_id'] AS server_id,
       string_split(replace(trim(d.options['dns_server'], '{}'), ' ', ''), ',') AS dns, trim(d.options['domain_name'], '"') AS domain, d.options['mtu'] AS mtu, d.options['lease_time'] AS lease_time,
       list(DISTINCT s.switch ORDER BY s.switch) FILTER (s.switch IS NOT NULL) AS switches, list(DISTINCT p.name ORDER BY p.name) FILTER (p.name IS NOT NULL) AS ports, d.options, d.external_ids
FROM ovn_nb.DHCP_Options d LEFT JOIN ovn_nb.Logical_Switch_Port p ON d._uuid IN (p.dhcpv4_options, p.dhcpv6_options)
LEFT JOIN ovn_x.sw_ports s ON s.port_uuid = p._uuid GROUP BY d._uuid, d.cidr, d.options, d.external_ids""")
x("dns_nb", """
SELECT d._uuid, e.key AS name, e.value AS answer, CASE WHEN s.name IS NULL THEN lower(e.key) ELSE e.key END AS sb_name FROM (SELECT _uuid, unnest(map_entries(records)) AS e FROM ovn_nb.DNS) d LEFT JOIN ovn_x.dns_sb s ON s.nb_uuid = d._uuid AND s.name = e.key""")
x("dns_sb", """
SELECT d._uuid, d.nb_uuid, d.datapaths, e.key AS name, e.value AS answer FROM (SELECT _uuid, coalesce(external_ids['dns_id'], _uuid) AS nb_uuid, datapaths, unnest(map_entries(records)) AS e FROM ovn_sb.DNS) d""")
# DNS names are case-insensitive, and some OVN versions lower-case them in SB
view("dns_records", """
WITH sw AS (SELECT u, list(name ORDER BY name) AS switches FROM (SELECT name, unnest(dns_records) AS u FROM ovn_nb.Logical_Switch) GROUP BY 1),
sbsw AS (SELECT u, list(DISTINCT d.name ORDER BY d.name) AS switches FROM (SELECT _uuid AS u, unnest(datapaths) AS dp FROM ovn_sb.DNS) x JOIN ovn_x.dp d ON d.sb_datapath_uuid = x.dp GROUP BY 1)
SELECT coalesce(n.name, s.name) AS name, string_split(coalesce(n.answer, s.answer), ' ') AS answer, coalesce(sw.switches, sbsw.switches) AS switches,
       CASE WHEN NOT EXISTS (SELECT 1 FROM ovn_sb.SB_Global) THEN NULL WHEN NOT EXISTS (SELECT 1 FROM ovn_nb.NB_Global) THEN 'from SB' WHEN s._uuid IS NULL AND sw.switches IS NULL THEN 'unused (no switch)' WHEN s._uuid IS NULL THEN 'MISSING in SB'
            WHEN n._uuid IS NULL THEN 'MISSING in NB' WHEN n.answer = s.answer THEN 'same' ELSE 'DIFFERENT' END AS sb_state, n._uuid AS uuid, s._uuid AS sb_uuid
FROM ovn_x.dns_nb n FULL JOIN ovn_x.dns_sb s ON s.nb_uuid = n._uuid AND s.name = n.sb_name LEFT JOIN sw ON sw.u = n._uuid LEFT JOIN sbsw ON sbsw.u = s._uuid""")
view("load_balancers", """
SELECT b.name AS lb, b._uuid AS uuid, coalesce(b.protocol, 'tcp') AS proto, v.vip, string_split(v.backends, ',') AS backends,
       list(DISTINCT t.owner ORDER BY t.owner) FILTER (t.kind = 'switch') AS switches, list(DISTINCT t.owner ORDER BY t.owner) FILTER (t.kind = 'router') AS routers,
       list(DISTINCT t.via_group) FILTER (t.via_group IS NOT NULL) AS via_group,
       (SELECT list(h.options) FROM ovn_nb.Load_Balancer_Health_Check h WHERE list_contains(b.health_check, h._uuid) AND h.vip = v.vip) AS health_check, b.options, b.external_ids
FROM ovn_nb.Load_Balancer b LEFT JOIN (SELECT _uuid, e.key AS vip, e.value AS backends FROM (SELECT _uuid, unnest(map_entries(vips)) AS e FROM ovn_nb.Load_Balancer)) v ON v._uuid = b._uuid
LEFT JOIN ovn_x.lb_attach t ON t.lb_uuid = b._uuid GROUP BY b._uuid, b.name, b.protocol, v.vip, v.backends, b.health_check, b.options, b.external_ids""")

# ------------------------------------------------------------ routers
view("route_chassis", """
WITH cfg AS (
  SELECT r.router, p.name AS port, 'gateway_chassis' AS source, NULL AS ha_group, g.chassis_name AS chassis, g.priority
  FROM ovn_nb.Logical_Router_Port p JOIN ovn_x.rtr_ports r ON r.port_uuid = p._uuid JOIN ovn_nb.Gateway_Chassis g ON list_contains(p.gateway_chassis, g._uuid)
  UNION ALL
  SELECT r.router, p.name, 'ha_chassis_group', h.name, c.chassis_name, c.priority
  FROM ovn_nb.Logical_Router_Port p JOIN ovn_x.rtr_ports r ON r.port_uuid = p._uuid JOIN ovn_nb.HA_Chassis_Group h ON h._uuid = p.ha_chassis_group
  JOIN ovn_nb.HA_Chassis c ON list_contains(h.ha_chassis, c._uuid)
  UNION ALL SELECT name, NULL, 'options:chassis', NULL, options['chassis'], NULL FROM ovn_nb.Logical_Router WHERE options['chassis'] IS NOT NULL),
cr AS (SELECT dp_name, options['distributed-port'] AS port, logical_port AS cr_port, chassis_name, chassis_id FROM ovn_x.pb WHERE type = 'chassisredirect'),
gw AS (SELECT DISTINCT dp_name, chassis_name, chassis_id FROM ovn_x.pb WHERE type = 'l3gateway' AND dp_kind = 'logical-router')
SELECT coalesce(c.router, cr.dp_name, gw.dp_name) AS router, coalesce(c.port, cr.port) AS port, coalesce(c.source, 'sb only') AS source, c.ha_group,
       coalesce(i.display_name, c.chassis, cr.chassis_name, gw.chassis_name) AS chassis, c.priority,
       CASE WHEN coalesce(cr.chassis_id, gw.chassis_id) IS NULL THEN 'unbound' WHEN coalesce(c.chassis, cr.chassis_id, gw.chassis_id) = coalesce(cr.chassis_id, gw.chassis_id) THEN 'active' ELSE 'standby' END AS state,
       cr.cr_port AS chassisredirect_port, coalesce(cr.chassis_name, gw.chassis_name) AS active_chassis, i.tunnel_ip
FROM cfg c FULL JOIN cr ON cr.port = c.port LEFT JOIN gw ON gw.dp_name = c.router AND c.port IS NULL
LEFT JOIN ovn_x.chassis_ip i ON i.chassis = coalesce(c.chassis, cr.chassis_id, gw.chassis_id)
UNION ALL SELECT gw.dp_name, NULL, 'sb only', NULL, coalesce(i.display_name, gw.chassis_name), NULL, 'active', NULL, coalesce(i.display_name, gw.chassis_name), i.tunnel_ip
FROM gw LEFT JOIN ovn_x.chassis_ip i ON i.chassis = gw.chassis_id WHERE gw.dp_name NOT IN (SELECT name FROM ovn_nb.Logical_Router)""")
view("router_interfaces", """
SELECT r.router, p.name AS port, p._uuid AS uuid, p.mac, p.networks, coalesce(p.peer, l.name) AS peer, s.switch AS peer_switch, coalesce(p.enabled, true) AS enabled, p.options, p.external_ids
FROM ovn_nb.Logical_Router_Port p JOIN ovn_x.rtr_ports r ON r.port_uuid = p._uuid
LEFT JOIN ovn_nb.Logical_Switch_Port l ON l.type = 'router' AND l.options['router-port'] = p.name LEFT JOIN ovn_x.sw_ports s ON s.port_uuid = l._uuid""")
view("router_meta", """
WITH ifs AS (SELECT router, list({'name': port, 'mac': mac, 'networks': networks, 'peer': peer} ORDER BY port) AS interfaces, count(*) AS n FROM ovn_views.router_interfaces GROUP BY 1),
sbifs AS (SELECT dp_name, count(*) AS n FROM ovn_x.pb WHERE dp_kind = 'logical-router' AND type <> 'chassisredirect' GROUP BY 1),
gw AS (SELECT router, list(chassis || coalesce(':' || priority, '') || ' ' || state ORDER BY priority DESC NULLS LAST) AS chassis FROM ovn_views.route_chassis GROUP BY 1),
nat AS (SELECT r.name, histogram(n.type) AS counts FROM (SELECT name, unnest(nat) AS u FROM ovn_nb.Logical_Router) r JOIN ovn_nb.NAT n ON n._uuid = r.u GROUP BY 1),
lbs AS (SELECT owner, list(DISTINCT b.name ORDER BY b.name) AS names FROM ovn_x.lb_attach t JOIN ovn_nb.Load_Balancer b ON b._uuid = t.lb_uuid WHERE kind = 'router' GROUP BY 1),
bfd AS (SELECT r.router, list(b.dst_ip || ' ' || coalesce(b.status, 'unknown') ORDER BY b.dst_ip) AS sessions FROM ovn_nb.BFD b JOIN ovn_nb.Logical_Router_Port p ON p.name = b.logical_port JOIN ovn_x.rtr_ports r ON r.port_uuid = p._uuid GROUP BY 1)
SELECT coalesce(r.name, d.name) AS router, coalesce(r._uuid, d.nb_uuid) AS uuid, d.sb_datapath_uuid, d.tunnel_key, '0x' || lower(to_hex(d.tunnel_key)) AS ovs_metadata,
       coalesce(r.enabled, true) AS enabled, coalesce(ifs.n, sbifs.n) AS interface_count, ifs.interfaces, gw.chassis AS gateway_chassis, len(r.static_routes) AS static_routes_count,
       len(r.policies) AS pbr_count, nat.counts AS nat_summary, lbs.names AS load_balancers, bfd.sessions AS bfd_sessions, r.options['snat-ct-zone'] AS snat_ct_zone, r.options, r.external_ids,
       """ + seen("r._uuid", "d.sb_datapath_uuid") + """ AS seen_in
FROM ovn_nb.Logical_Router r FULL JOIN (SELECT * FROM ovn_x.dp WHERE kind = 'logical-router') d ON d.nb_uuid = r._uuid
LEFT JOIN ifs ON ifs.router = r.name LEFT JOIN sbifs ON sbifs.dp_name = d.name LEFT JOIN gw ON gw.router = coalesce(r.name, d.name) LEFT JOIN nat ON nat.name = r.name
LEFT JOIN lbs ON lbs.owner = r.name LEFT JOIN bfd ON bfd.router = r.name""")
view("all_routes", """
SELECT r.name AS router, 'static' AS origin, s.ip_prefix AS prefix, s.nexthop AS next_hop_ip, s.output_port AS logical_port, coalesce(s.policy, 'dst-ip') AS policy,
       nullif(s.route_table, '') AS route_table, b.status AS bfd, d.tunnel_key AS dp_tunnel_key, s.external_ids, s._uuid AS uuid
FROM (SELECT _uuid, name, unnest(static_routes) AS u FROM ovn_nb.Logical_Router) r JOIN ovn_nb.Logical_Router_Static_Route s ON s._uuid = r.u
LEFT JOIN ovn_nb.BFD b ON b._uuid = s.bfd LEFT JOIN ovn_x.dp d ON d.nb_uuid = r._uuid
UNION ALL SELECT d.name, 'learned', l.ip_prefix, l.nexthop, p.logical_port, NULL, NULL, NULL, d.tunnel_key, l.external_ids, l._uuid
FROM ovn_sb.Learned_Route l LEFT JOIN ovn_x.dp d ON d.sb_datapath_uuid = l.datapath LEFT JOIN ovn_sb.Port_Binding p ON p._uuid = l.logical_port
UNION ALL SELECT d.name, 'advertised', a.ip_prefix, NULL, p.logical_port, NULL, NULL, NULL, d.tunnel_key, a.external_ids, a._uuid
FROM ovn_sb.Advertised_Route a LEFT JOIN ovn_x.dp d ON d.sb_datapath_uuid = a.datapath LEFT JOIN ovn_sb.Port_Binding p ON p._uuid = a.logical_port""")
view("router_pbr", """
SELECT r.name AS router, p.priority, p.action, t.src_ip, t.dst_ip, t.proto, t.src_port, t.port, CASE WHEN len(p.nexthops) > 0 THEN p.nexthops WHEN p.nexthop IS NOT NULL THEN [p.nexthop] ELSE [] END AS next_hop_ip,
       CASE t.resolution WHEN 'unparsed' THEN t.match ELSE nullif(t.other, '') END AS other, t.resolution, t.missing_refs, list_distinct(""" + REFS.format("p.match") + """) AS uses, p.chain, p.jump_chain, p.match, left(p._uuid, 8) AS nb_hint, p._uuid AS uuid, d.tunnel_key AS dp_tunnel_key, p.options, p.external_ids
FROM (SELECT _uuid, name, unnest(policies) AS u FROM ovn_nb.Logical_Router) r JOIN ovn_nb.Logical_Router_Policy p ON p._uuid = r.u
JOIN ovn_x.pbr_terms t ON t.match = p.match LEFT JOIN ovn_x.dp d ON d.nb_uuid = r._uuid""")
view("nat_rules", """
SELECT r.name AS router, n.type, n.external_ip, n.logical_ip, n.external_port_range, coalesce(n.logical_port, (SELECT min(a.port) FROM ovn_x.port_addrs a WHERE list_contains(a.ips, ip_norm(n.logical_ip)))) AS port,
       n.external_mac, n.logical_port IS NOT NULL AND n.external_mac IS NOT NULL AS distributed, n.options['stateless'] = 'true' AS stateless,
       al.addresses AS only_for_external_ips, ex.addresses AS exempted_external_ips, nullif(n.match, '') AS match, n.priority, left(n._uuid, 8) AS nb_hint, n._uuid AS uuid, d.tunnel_key AS dp_tunnel_key, n.options, n.external_ids
FROM (SELECT _uuid, name, unnest(nat) AS u FROM ovn_nb.Logical_Router) r JOIN ovn_nb.NAT n ON n._uuid = r.u
LEFT JOIN ovn_nb.Address_Set al ON al._uuid = n.allowed_ext_ips LEFT JOIN ovn_nb.Address_Set ex ON ex._uuid = n.exempted_ext_ips LEFT JOIN ovn_x.dp d ON d.nb_uuid = r._uuid""")
view("no_nat_rules", """
SELECT router, 'exempted destination' AS reason, type, [logical_ip] AS src_ip, exempted_external_ips AS dst_ip, external_ip AS nat_ip_skipped, nb_hint, uuid FROM ovn_views.nat_rules WHERE exempted_external_ips IS NOT NULL
UNION ALL SELECT router, 'NAT limited to listed destinations', type, [logical_ip], list_transform(only_for_external_ips, lambda i: '!' || i), external_ip, nb_hint, uuid FROM ovn_views.nat_rules WHERE only_for_external_ips IS NOT NULL
UNION ALL SELECT router, 'stateless (no conntrack)', type, [logical_ip], ['any'], external_ip, nb_hint, uuid FROM ovn_views.nat_rules WHERE stateless
UNION ALL SELECT router, 'policy tagged as NAT bypass', action, src_ip, dst_ip, NULL, nb_hint, uuid FROM ovn_views.router_pbr WHERE external_ids::VARCHAR ILIKE '%nat%'""")
view("bfd_sessions", """
SELECT coalesce(n.logical_port, s.logical_port) AS logical_port, coalesce(n.dst_ip, s.dst_ip) AS dst_ip, n.status AS nb_status, s.status AS sb_status, coalesce(i.display_name, s.chassis_name) AS chassis, coalesce(n.min_tx, s.min_tx) AS min_tx,
       coalesce(n.min_rx, s.min_rx) AS min_rx, coalesce(n.detect_mult, s.detect_mult) AS detect_mult, n._uuid AS uuid
FROM ovn_nb.BFD n FULL JOIN ovn_sb.BFD s ON s.logical_port = n.logical_port AND s.dst_ip = n.dst_ip
LEFT JOIN ovn_x.chassis_ip i ON i.chassis = s.chassis_name""")

# ------------------------------------------------------------ ACLs
view("acls", """
SELECT o.scope, o.entity, CASE a.direction WHEN 'to-lport' THEN 'in' ELSE 'out' END AS dir, a.tier, a.priority, a.action, t.src_ip, t.dst_ip, t.proto, t.src_port, t.port, CASE t.resolution WHEN 'unparsed' THEN t.match ELSE nullif(t.other, '') END AS other, t.resolution,
       g.name AS sfc_group, a.name, nullif(a.label, 0) AS label, CASE WHEN a.label > 0 THEN '0x' || lower(to_hex(a.label)) || repeat('0', 24) END AS ct_label, a.log, a.severity, t.inport, t.outport, t.inport_bound, t.outport_bound, t.ip_from_port, t.missing_refs, list_distinct(""" + REFS.format("a.match") + """) AS uses, a.match, t.term, a.direction,
       CASE a.direction WHEN 'to-lport' THEN 'egress' ELSE 'ingress' END AS sb_pipeline, left(a._uuid, 8) AS nb_hint, a._uuid AS uuid, a.options, a.external_ids
FROM ovn_x.acl_owner o JOIN ovn_nb.ACL a ON a._uuid = o.acl_uuid JOIN ovn_x.acl_terms t ON t.match = a.match
LEFT JOIN ovn_nb.Network_Function_Group g ON g._uuid = a.network_function_group""")
# A port-group ACL is installed on every switch that has a member, so it also
# reaches non-member ports there unless its match names inport/outport.
view("effective_acls", """
WITH reach AS (SELECT DISTINCT 'group' AS scope, port_group AS entity, switch FROM ovn_x.pg_members UNION ALL SELECT 'switch', name, name FROM ovn_nb.Logical_Switch)
SELECT p.name AS lport, s.switch, a.*, a.scope = 'group' AND NOT EXISTS (SELECT 1 FROM ovn_x.pg_members m WHERE m.port = p.name AND m.port_group = a.entity) AS via_non_member
FROM ovn_nb.Logical_Switch_Port p JOIN ovn_x.sw_ports s ON s.port_uuid = p._uuid JOIN reach r ON r.switch = s.switch JOIN ovn_views.acls a ON a.scope = r.scope AND a.entity = r.entity
WHERE CASE a.dir WHEN 'in' THEN NOT a.outport_bound OR list_contains(a.outport, p.name) ELSE NOT a.inport_bound OR list_contains(a.inport, p.name) END""")
# Everything enforced on a switch: its own ACLs plus those of every port group with a member there.
view("switch_acls", """
WITH hit AS (SELECT switch, scope, entity, uuid, term, list(DISTINCT lport ORDER BY lport) AS applies_to FROM ovn_views.effective_acls
             WHERE lport IN (SELECT name FROM ovn_nb.Logical_Switch_Port WHERE type <> 'router') GROUP BY ALL),
reach AS (SELECT DISTINCT 'group' AS scope, port_group AS entity, switch FROM ovn_x.pg_members WHERE switch IS NOT NULL UNION ALL SELECT 'switch', name, name FROM ovn_nb.Logical_Switch)
SELECT r.switch, a.*, coalesce(h.applies_to, []) AS applies_to FROM reach r JOIN ovn_views.acls a ON a.scope = r.scope AND a.entity = r.entity
LEFT JOIN hit h ON h.switch = r.switch AND h.scope = a.scope AND h.entity = a.entity AND h.uuid = a.uuid AND h.term = a.term""")
view("qos_rules", """
SELECT s.name AS switch, CASE q.direction WHEN 'to-lport' THEN 'in' ELSE 'out' END AS dir, q.priority, t.src_ip, t.dst_ip, t.proto, t.src_port, t.port, q.bandwidth, q.action, CASE t.resolution WHEN 'unparsed' THEN t.match ELSE nullif(t.other, '') END AS other, t.resolution, q.match, q._uuid AS uuid
FROM (SELECT name, unnest(qos_rules) AS u FROM ovn_nb.Logical_Switch) s JOIN ovn_nb.QoS q ON q._uuid = s.u JOIN ovn_x.qos_terms t ON t.match = q.match""")

# ------------------------------------------------------------ flows
x("flow_dp", """
SELECT _uuid AS flow_uuid, logical_datapath AS dp_uuid, false AS shared FROM ovn_sb.Logical_Flow WHERE logical_datapath IS NOT NULL
UNION ALL SELECT f._uuid, unnest(g.datapaths), true FROM ovn_sb.Logical_Flow f JOIN ovn_sb.Logical_DP_Group g ON g._uuid = f.logical_dp_group""")
view("flows_with_cookie", """
SELECT '0x' || ltrim(left(f._uuid, 8), '0') AS cookie, d.name AS datapath, d.kind AS datapath_kind, d.tunnel_key AS dp_tunnel_key, '0x' || lower(to_hex(d.tunnel_key)) AS ovs_metadata, f.pipeline, f.table_id,
       f.external_ids['stage-name'] AS stage_name, f.priority, t.src_ip, t.dst_ip, t.proto, t.src_port, t.port, CASE t.resolution WHEN 'unparsed' THEN t.match ELSE nullif(t.other, '') END AS other, t.resolution, flow_applies_to(f.external_ids['stage-name'], f.match) AS applies_to, flow_result(f.external_ids['stage-name'], f.actions) AS result, f.actions,
       list_distinct(regexp_extract_all(f.match, '""" + regs.MATCH + """')) AS reg_match, list_distinct(regexp_extract_all(f.actions, '""" + regs.SET + """')) AS reg_set,
       reg_explain(list_concat(regexp_extract_all(f.match, '""" + regs.MATCH + """'), regexp_extract_all(f.actions, '""" + regs.SET + """')), d.kind) AS reg_meaning,
       f.external_ids['source'] AS northd_source, f.external_ids['stage-hint'] AS nb_hint, x.shared AS shared_flow, t.inport, t.outport, t.term, f.match AS raw_match, f._uuid AS sb_flow_uuid
FROM ovn_sb.Logical_Flow f JOIN ovn_x.flow_terms t ON t.match = f.match LEFT JOIN ovn_x.flow_dp x ON x.flow_uuid = f._uuid LEFT JOIN ovn_x.dp d ON d.sb_datapath_uuid = x.dp_uuid""")
view("nb_objects", """
SELECT 'ACL' AS nb_table, uuid, nb_hint, scope || ' ' || entity || ': ' || dir || ' priority ' || priority || ' ' || action AS rule, src_ip, dst_ip, proto, port, match FROM ovn_views.acls
UNION ALL SELECT 'Logical_Router_Policy', uuid, nb_hint, 'router ' || router || ': PBR priority ' || priority || ' ' || action || coalesce(' via ' || nullif(array_to_string(next_hop_ip, ','), ''), ''), src_ip, dst_ip, proto, port, match FROM ovn_views.router_pbr
UNION ALL SELECT 'Logical_Router_Static_Route', uuid, left(uuid, 8), 'router ' || router || ': route ' || prefix || ' via ' || next_hop_ip, NULL, [prefix], NULL, NULL, NULL FROM ovn_views.all_routes WHERE origin = 'static'
UNION ALL SELECT 'NAT', uuid, nb_hint, 'router ' || router || ': ' || type || ' ' || logical_ip || ' <-> ' || external_ip, [logical_ip], NULL, NULL, NULL, match FROM ovn_views.nat_rules
UNION ALL SELECT DISTINCT 'Load_Balancer', uuid, left(uuid, 8), 'load balancer ' || lb, NULL, [vip], proto, NULL, NULL FROM ovn_views.load_balancers
UNION ALL SELECT 'QoS', uuid, left(uuid, 8), 'switch ' || switch || ': QoS priority ' || priority, src_ip, dst_ip, proto, port, match FROM ovn_views.qos_rules
UNION ALL SELECT 'Logical_Switch_Port', p._uuid, left(p._uuid, 8), 'port ' || p.name, a.ips, NULL, NULL, NULL, NULL FROM ovn_nb.Logical_Switch_Port p LEFT JOIN ovn_x.port_addrs a ON a.port = p.name
UNION ALL SELECT 'Logical_Router_Port', uuid, left(uuid, 8), 'router ' || router || ': port ' || port, networks, NULL, NULL, NULL, NULL FROM ovn_views.router_interfaces
UNION ALL SELECT 'Logical_Switch', _uuid, left(_uuid, 8), 'switch ' || name, NULL, NULL, NULL, NULL, NULL FROM ovn_nb.Logical_Switch
UNION ALL SELECT 'Logical_Router', _uuid, left(_uuid, 8), 'router ' || name, NULL, NULL, NULL, NULL, NULL FROM ovn_nb.Logical_Router""")

HINTS = """
SELECT d.name AS datapath, f.external_ids['stage-hint'] AS nb_hint, count(DISTINCT f._uuid) AS sb_flows, list(DISTINCT '0x' || ltrim(left(f._uuid, 8), '0') ORDER BY '0x' || ltrim(left(f._uuid, 8), '0')) AS cookies
FROM ovn_sb.Logical_Flow f JOIN ovn_x.flow_dp x ON x.flow_uuid = f._uuid JOIN ovn_x.dp d ON d.sb_datapath_uuid = x.dp_uuid WHERE f.external_ids['stage-hint'] IS NOT NULL {} GROUP BY 1, 2"""
x("hint_flows", HINTS.format(""))
# prefix '' = ECMP member flows, which carry the hint of one route and no prefix
x("route_flows", """
SELECT d.name AS datapath, f.external_ids['stage-hint'] AS nb_hint, coalesce(ip_norm(nullif(regexp_extract(f.match, 'ip[46]\\.(?:src|dst) == ([0-9a-fA-F:./]+)', 1), '')), '') AS prefix, count(DISTINCT f._uuid) AS sb_flows,
       list(DISTINCT '0x' || ltrim(left(f._uuid, 8), '0') ORDER BY '0x' || ltrim(left(f._uuid, 8), '0')) AS cookies
FROM ovn_sb.Logical_Flow f JOIN ovn_x.flow_dp x ON x.flow_uuid = f._uuid JOIN ovn_x.dp d ON d.sb_datapath_uuid = x.dp_uuid
WHERE f.external_ids['stage-hint'] IS NOT NULL AND f.external_ids['stage-name'] IN ('lr_in_ip_routing', 'lr_in_ip_routing_ecmp') GROUP BY 1, 2, 3""")
view("rule_sync", "SELECT * FROM ovn_x.hint_flows")
# ACLs as SB sees them. Stage names changed over releases; verdict bits are reg8[16..18].
view("compiled_acls", """
SELECT datapath AS switch, CASE pipeline WHEN 'egress' THEN 'in' ELSE 'out' END AS dir, priority, CASE WHEN actions LIKE '%reg8[18] = 1%' OR actions LIKE '%reject%' THEN 'reject' WHEN actions LIKE '%reg8[17] = 1%' OR actions LIKE 'drop%' THEN 'drop'
       WHEN actions LIKE '%reg8[16] = 1%' THEN 'allow' ELSE 'next' END AS verdict, src_ip, dst_ip, proto, src_port, port, other, resolution, cookie, nb_hint, stage_name, table_id, actions, reg_match, reg_set, reg_meaning, raw_match, sb_flow_uuid
FROM ovn_views.flows_with_cookie WHERE nb_hint IS NOT NULL AND regexp_matches(stage_name, '^ls_(in|out)_acl(_after_lb)?(_eval)?$')""")
view("name_usage", """
WITH r AS (
  SELECT 'ACL' AS used_by, scope || ' ' || entity AS owner, dir || ' priority ' || priority || ' ' || action AS rule, unnest(uses) AS ref, uuid FROM ovn_views.acls
  UNION SELECT 'PBR', 'router ' || router, 'priority ' || priority || ' ' || action, unnest(uses), uuid FROM ovn_views.router_pbr
  UNION SELECT 'QoS', 'switch ' || switch, dir || ' priority ' || priority, unnest(""" + REFS.format("match") + """), uuid FROM ovn_views.qos_rules
  UNION SELECT 'NAT', 'router ' || r.name, n.type || ' ' || n.external_ip || ' exempted', '$' || s.name, n._uuid FROM (SELECT name, unnest(nat) AS u FROM ovn_nb.Logical_Router) r JOIN ovn_nb.NAT n ON n._uuid = r.u JOIN ovn_nb.Address_Set s ON s._uuid = n.exempted_ext_ips
  UNION SELECT 'NAT', 'router ' || r.name, n.type || ' ' || n.external_ip || ' only for', '$' || s.name, n._uuid FROM (SELECT name, unnest(nat) AS u FROM ovn_nb.Logical_Router) r JOIN ovn_nb.NAT n ON n._uuid = r.u JOIN ovn_nb.Address_Set s ON s._uuid = n.allowed_ext_ips)
SELECT CASE WHEN starts_with(ref, '@') THEN 'port group' ELSE 'address set' END AS kind, substr(ref, 2) AS name,
       CASE WHEN starts_with(ref, '@') THEN substr(ref, 2) WHEN regexp_replace(substr(ref, 2), '_ip[46]$', '') IN (SELECT name FROM ovn_nb.Port_Group) THEN regexp_replace(substr(ref, 2), '_ip[46]$', '') END AS port_group, used_by, owner, rule, uuid FROM r""")

# ------------------------------------------------------------ overlay
view("learned_macs", """
SELECT p.dp_name AS switch, f.mac, p.logical_port AS port, f.dp_key AS dp_tunnel_key, f.port_key AS port_tunnel_key, p.chassis_name AS learned_on_chassis, p.tunnel_ip AS remote_tunnel_ip, p.encap_type,
       make_timestamp(f.timestamp * 1000) AS last_seen
FROM ovn_sb.FDB f LEFT JOIN ovn_x.pb p ON p.dp_tunnel_key = f.dp_key AND p.tunnel_key = f.port_key""")
view("neighbors", """
SELECT d.name AS router, m.logical_port AS port, m.ip, m.mac, 'learned' AS source, d.tunnel_key AS dp_tunnel_key, make_timestamp(m.timestamp * 1000) AS last_seen
FROM ovn_sb.MAC_Binding m LEFT JOIN ovn_x.dp d ON d.sb_datapath_uuid = m.datapath
UNION ALL SELECT r.router, s.logical_port, s.ip, s.mac, 'static', d.tunnel_key, NULL FROM ovn_nb.Static_MAC_Binding s
LEFT JOIN ovn_nb.Logical_Router_Port p ON p.name = s.logical_port LEFT JOIN ovn_x.rtr_ports r ON r.port_uuid = p._uuid LEFT JOIN ovn_x.dp d ON d.nb_uuid = r.router_uuid""")
view("stretched_ports", """
WITH span AS (SELECT dp_name, list(DISTINCT chassis_name ORDER BY chassis_name) FILTER (chassis_name IS NOT NULL) AS chassis FROM ovn_x.pb WHERE dp_kind = 'logical-switch' GROUP BY 1)
SELECT p.switch, p.port, p.type, p.vlan_tag, p.options['network_name'] AS physnet, p.options['vtep-physical-switch'] AS vtep_physical_switch, p.options['vtep-logical-switch'] AS vtep_logical_switch, p.plain_ips, p.mac,
       p.chassis, p.tunnel_ip, s.chassis AS switch_spans_chassis, coalesce(l.other_config['interconn-ts'], l.other_config['ts']) AS transit_switch, h.name AS ha_group
FROM ovn_views.port_meta p LEFT JOIN span s ON s.dp_name = p.switch LEFT JOIN ovn_nb.Logical_Switch l ON l.name = p.switch
LEFT JOIN ovn_nb.Logical_Switch_Port n ON n._uuid = p.uuid LEFT JOIN ovn_nb.HA_Chassis_Group h ON h._uuid = n.ha_chassis_group
WHERE p.type IN ('localnet', 'vtep', 'remote', 'external', 'l2gateway')""")
view("physical_switches", """
WITH raw AS (SELECT coalesce(i.display_name, c.name) AS name, unnest(string_split(coalesce(c.other_config['ovn-bridge-mappings'], c.external_ids['ovn-bridge-mappings'], ''), ',')) AS m FROM ovn_sb.Chassis c LEFT JOIN ovn_x.chassis_ip i ON i.chassis_uuid = c._uuid),
maps AS (SELECT name, trim(split_part(m, ':', 1)) AS physnet, trim(split_part(m, ':', 2)) AS bridge FROM raw WHERE m <> ''),
nets AS (SELECT physnet, list(DISTINCT bridge) AS ovs_bridge, count(DISTINCT name) AS chassis_count, list(DISTINCT name ORDER BY name) AS chassis FROM maps GROUP BY 1),
ln AS (SELECT physnet, list(DISTINCT switch ORDER BY switch) AS sw, list(DISTINCT vlan_tag ORDER BY vlan_tag) FILTER (vlan_tag IS NOT NULL) AS tags FROM ovn_views.stretched_ports WHERE type IN ('localnet', 'l2gateway') GROUP BY 1)
SELECT 'physnet' AS kind, coalesce(n.physnet, l.physnet) AS name, n.ovs_bridge, coalesce(n.chassis_count, 0) AS chassis_count, n.chassis, l.sw AS attached_logical_switches, l.tags AS vlan_tags FROM nets n FULL JOIN ln l ON l.physnet = n.physnet
UNION ALL SELECT 'vtep', vtep_physical_switch, NULL, count(DISTINCT chassis), list(DISTINCT chassis) FILTER (chassis IS NOT NULL), list(DISTINCT switch), NULL FROM ovn_views.stretched_ports WHERE type = 'vtep' GROUP BY vtep_physical_switch""")
view("vpn_tunnels", """
WITH nets AS (
  SELECT DISTINCT b.chassis_name, unnest(i.networks) AS cidr, i.router FROM ovn_x.pb b JOIN ovn_views.router_interfaces i ON i.peer_switch = b.dp_name WHERE b.chassis_name IS NOT NULL AND b.type = ''),
agg AS (SELECT chassis_name, list(DISTINCT cidr ORDER BY cidr) AS cidrs, list(DISTINCT router ORDER BY router) AS routers FROM nets GROUP BY 1),
g AS (SELECT coalesce((SELECT bool_or(ipsec) FROM ovn_nb.NB_Global), (SELECT bool_or(ipsec) FROM ovn_sb.SB_Global)) AS ipsec),
e AS (SELECT i.display_name AS chassis, e.ip, e.type FROM ovn_sb.Chassis c JOIN ovn_x.chassis_ip i ON i.chassis_uuid = c._uuid JOIN ovn_sb.Encap e ON list_contains(c.encaps, e._uuid))
SELECT a.chassis AS local_chassis, b.chassis AS remote_chassis, a.ip AS local_ip, b.ip AS remote_ip, a.type AS encap_type, g.ipsec AS ipsec_enabled, l.routers AS router, l.cidrs AS local_cidrs, r.cidrs AS remote_cidrs
FROM e a JOIN e b ON a.chassis < b.chassis AND a.type = b.type CROSS JOIN g LEFT JOIN agg l ON l.chassis_name = a.chassis LEFT JOIN agg r ON r.chassis_name = b.chassis""")
view("tunnel_map", """
SELECT d.tunnel_key AS vni, '0x' || lower(to_hex(d.tunnel_key)) AS vni_hex, d.name AS datapath, d.kind, count(*) FILTER (p.chassis_name IS NOT NULL) AS bound_ports,
       list(DISTINCT p.chassis_name || '=' || array_to_string(p.tunnel_ip, '/') ORDER BY p.chassis_name || '=' || array_to_string(p.tunnel_ip, '/')) FILTER (p.chassis_name IS NOT NULL) AS tunnel_endpoints,
       flatten(list(DISTINCT p.encap_type) FILTER (p.encap_type IS NOT NULL)) AS encap_type, count(DISTINCT p.chassis_name) > 1 AS crosses_chassis
FROM ovn_x.dp d LEFT JOIN ovn_x.pb p ON p.datapath = d.sb_datapath_uuid GROUP BY ALL""")
view("chassis", """
WITH g AS (SELECT coalesce((SELECT max(nb_cfg) FROM ovn_nb.NB_Global), (SELECT max(nb_cfg) FROM ovn_sb.SB_Global)) AS want),
ports AS (SELECT chassis, count(*) AS n FROM ovn_sb.Port_Binding WHERE chassis IS NOT NULL GROUP BY 1),
act AS (SELECT chassis_id, list(DISTINCT logical_port) AS gw FROM ovn_x.pb WHERE type = 'chassisredirect' AND chassis_id IS NOT NULL GROUP BY 1),
ha AS (SELECT c.chassis, list(DISTINCT h.name || ':' || c.priority) AS m FROM ovn_sb.HA_Chassis_Group h JOIN ovn_sb.HA_Chassis c ON list_contains(h.ha_chassis, c._uuid) GROUP BY 1)
SELECT i.display_name AS chassis, i.chassis AS chassis_id, i.hostname, i.tunnel_ip, i.encap_type, p.nb_cfg, g.want - p.nb_cfg AS config_lag, make_timestamp(p.nb_cfg_timestamp * 1000) AS last_sync, coalesce(ports.n, 0) AS bound_ports,
       ha.m AS ha_groups, act.gw IS NOT NULL AS is_active_gw, act.gw AS active_gw_ports, c.other_config, c.external_ids, c._uuid AS uuid
FROM ovn_x.chassis_ip i JOIN ovn_sb.Chassis c ON c._uuid = i.chassis_uuid CROSS JOIN g LEFT JOIN ovn_sb.Chassis_Private p ON p.name = i.chassis
LEFT JOIN ports ON ports.chassis = c._uuid LEFT JOIN act ON act.chassis_id = i.chassis LEFT JOIN ha ON ha.chassis = c._uuid""")

# ------------------------------------------------------------ system
view("global_config", """
WITH kv AS (
  SELECT 'nb' AS db, unnest(map_entries(options)) AS e, 'options' AS col FROM ovn_nb.NB_Global UNION ALL SELECT 'nb', unnest(map_entries(external_ids)), 'external_ids' FROM ovn_nb.NB_Global
  UNION ALL SELECT 'sb', unnest(map_entries(options)), 'options' FROM ovn_sb.SB_Global UNION ALL SELECT 'sb', unnest(map_entries(external_ids)), 'external_ids' FROM ovn_sb.SB_Global)
SELECT db, col AS section, e.key AS key, e.value AS value FROM kv
UNION ALL SELECT 'nb', 'column', unnest(['nb_cfg', 'sb_cfg', 'hv_cfg', 'ipsec']), unnest([nb_cfg::VARCHAR, sb_cfg::VARCHAR, hv_cfg::VARCHAR, ipsec::VARCHAR]) FROM ovn_nb.NB_Global
UNION ALL SELECT 'sb', 'column', unnest(['nb_cfg', 'ipsec']), unnest([nb_cfg::VARCHAR, ipsec::VARCHAR]) FROM ovn_sb.SB_Global""")
view("sync_status", """
SELECT 'northd' AS component, n.nb_cfg AS wanted, n.sb_cfg AS applied, n.nb_cfg - n.sb_cfg AS lag, make_timestamp(n.sb_cfg_timestamp * 1000) AS applied_at FROM ovn_nb.NB_Global n
UNION ALL SELECT 'all chassis', n.nb_cfg, n.hv_cfg, n.nb_cfg - n.hv_cfg, make_timestamp(n.hv_cfg_timestamp * 1000) FROM ovn_nb.NB_Global n
UNION ALL SELECT 'southbound', coalesce(n.nb_cfg, s.nb_cfg), s.nb_cfg, coalesce(n.nb_cfg, s.nb_cfg) - s.nb_cfg, make_timestamp(s.nb_cfg_timestamp * 1000) FROM ovn_sb.SB_Global s LEFT JOIN ovn_nb.NB_Global n ON true
UNION ALL SELECT 'chassis ' || chassis, nb_cfg + config_lag, nb_cfg, config_lag, last_sync FROM ovn_views.chassis""")

# ------------------------------------------------------------ SFC (Network_Function*)
view("sfc_functions", """
WITH grp AS (SELECT u, list(name ORDER BY name) AS groups FROM (SELECT name, unnest(network_function) AS u FROM ovn_nb.Network_Function_Group) GROUP BY 1),
act AS (SELECT network_function_active AS u, list(name ORDER BY name) AS groups FROM ovn_nb.Network_Function_Group WHERE network_function_active IS NOT NULL GROUP BY 1),
mon AS (SELECT logical_input_port, logical_port, max(status) AS status, max(chassis_name) AS chassis FROM ovn_sb.Service_Monitor WHERE type = 'network-function' GROUP BY 1, 2)
SELECT f.name AS network_function, f.id, i.name AS inport, o.name AS outport, s.switch, pi.chassis_name AS inport_chassis, po.chassis_name AS outport_chassis, pi.tunnel_key AS inport_key, po.tunnel_key AS outport_key, '0x' || lower(to_hex(pi.dp_tunnel_key)) AS ovs_metadata, coalesce(pi.up, i.up, false) AS inport_up,
       CASE WHEN o._uuid IS NOT NULL THEN coalesce(po.up, o.up, false) END AS outport_up, CASE WHEN f.health_check IS NULL THEN 'no check' ELSE coalesce(m.status, 'unknown') END AS health,
       h.options AS health_check, g.groups, a.groups AS active_in,
       coalesce(i.options['is-nf'], i.options['network-function']) = 'true' AND (o._uuid IS NULL OR (coalesce(o.options['is-nf'], o.options['network-function']) = 'true' AND coalesce(i.options['nf-linked-port'], i.options['network-function-linked-port']) = o.name AND coalesce(o.options['nf-linked-port'], o.options['network-function-linked-port']) = i.name)) AS ports_configured,
       coalesce(i.options['lsp_learn_fdb'], '') = 'false' AND (o._uuid IS NULL OR coalesce(o.options['lsp_learn_fdb'], '') = 'false') AS fdb_disabled,
       coalesce(i.options['receive_multicast'], '') = 'false' AND (o._uuid IS NULL OR coalesce(o.options['receive_multicast'], '') = 'false') AS mcast_disabled,
       f._uuid AS uuid, f.external_ids
FROM ovn_nb.Network_Function f LEFT JOIN ovn_nb.Logical_Switch_Port i ON i._uuid = f.inport LEFT JOIN ovn_nb.Logical_Switch_Port o ON o._uuid = f.outport
LEFT JOIN ovn_x.sw_ports s ON s.port_uuid = i._uuid LEFT JOIN ovn_x.pb pi ON pi.logical_port = i.name LEFT JOIN ovn_x.pb po ON po.logical_port = o.name
LEFT JOIN ovn_nb.Network_Function_Health_Check h ON h._uuid = f.health_check LEFT JOIN mon m ON m.logical_port = o.name AND coalesce(m.logical_input_port, i.name) IN (i.name, '')
LEFT JOIN grp g ON g.u = f._uuid LEFT JOIN act a ON a.u = f._uuid""")
view("sfc_groups", """
WITH mem AS (SELECT g._uuid, f.name FROM (SELECT _uuid, unnest(network_function) AS u FROM ovn_nb.Network_Function_Group) g JOIN ovn_nb.Network_Function f ON f._uuid = g.u),
rules AS (SELECT network_function_group AS u, count(*) AS n FROM ovn_nb.ACL WHERE network_function_group IS NOT NULL GROUP BY 1)
SELECT g.name AS sfc_group, g.id, g.mode, (SELECT list(name ORDER BY name) FROM mem WHERE mem._uuid = g._uuid) AS network_functions, a.network_function AS active_function, a.inport_chassis AS active_chassis, a.health AS active_health,
       CASE WHEN g.mode = 'vtap' THEN 'fail-open' ELSE coalesce(g.fallback, 'fail-close') END AS fallback,
       CASE WHEN a.network_function IS NOT NULL AND g.mode = 'vtap' THEN 'mirroring' WHEN a.network_function IS NOT NULL THEN 'redirecting' WHEN g.mode = 'vtap' OR g.fallback = 'fail-open' THEN 'BYPASSED (no active function)' ELSE 'DROPPING (no active function)' END AS state,
       coalesce(r.n, 0) AS acl_count, g._uuid AS uuid, g.external_ids
FROM ovn_nb.Network_Function_Group g LEFT JOIN ovn_views.sfc_functions a ON a.uuid = g.network_function_active LEFT JOIN rules r ON r.u = g._uuid""")
# Upstream semantics: inline from-lport requests enter inport; to-lport enter outport.
view("sfc_paths", """
SELECT a.sfc_group, g.mode, a.scope, a.entity, a.dir, a.priority, a.src_ip, a.dst_ip, a.proto, a.src_port, a.port, a.other, a.resolution, g.active_function, g.state,
       CASE WHEN f.network_function IS NULL THEN NULL WHEN g.mode = 'vtap' THEN ['source', 'copy to ' || f.inport || '@' || coalesce(f.inport_chassis, 'unbound'), 'destination']
            WHEN a.dir = 'out' THEN ['source', f.inport || '@' || coalesce(f.inport_chassis, 'unbound'), f.outport || '@' || coalesce(f.outport_chassis, 'unbound'), 'destination']
            ELSE ['source', f.outport || '@' || coalesce(f.outport_chassis, 'unbound'), f.inport || '@' || coalesce(f.inport_chassis, 'unbound'), 'destination'] END AS request_path,
       CASE WHEN f.network_function IS NULL THEN NULL WHEN g.mode = 'vtap' THEN ['destination', 'copy to ' || f.inport || '@' || coalesce(f.inport_chassis, 'unbound'), 'source']
            WHEN a.dir = 'out' THEN ['destination', f.outport || '@' || coalesce(f.outport_chassis, 'unbound'), f.inport || '@' || coalesce(f.inport_chassis, 'unbound'), 'source']
            ELSE ['destination', f.inport || '@' || coalesce(f.inport_chassis, 'unbound'), f.outport || '@' || coalesce(f.outport_chassis, 'unbound'), 'source'] END AS reply_path,
       a.inport, a.outport, a.name AS acl_name, a.match, a.nb_hint, a.uuid AS acl_uuid
FROM ovn_views.acls a JOIN ovn_views.sfc_groups g ON g.sfc_group = a.sfc_group LEFT JOIN ovn_views.sfc_functions f ON f.network_function = g.active_function""")

view("drift", """
SELECT 'warning' AS level, 'unbound port' AS problem, port AS object, 'switch ' || switch || ': no chassis has claimed it' AS detail FROM ovn_views.port_meta WHERE type = 'vm' AND enabled AND seen_in <> 'sb-only' AND NOT coalesce(up, false)
UNION ALL SELECT 'error', 'port missing in SB', port, 'in NB on switch ' || coalesce(switch, '?') || ' but has no Port_Binding' FROM ovn_views.port_meta WHERE seen_in = 'nb-only' AND EXISTS (SELECT 1 FROM ovn_sb.SB_Global)
UNION ALL SELECT 'error', 'port missing in NB', port, 'stale SB Port_Binding' FROM ovn_views.port_meta WHERE seen_in = 'sb-only' AND NOT (type = 'chassisredirect' AND (EXISTS (SELECT 1 FROM ovn_nb.Logical_Switch_Port lsp WHERE 'cr-' || lsp.name = port) OR EXISTS (SELECT 1 FROM ovn_nb.Logical_Router_Port lrp WHERE 'cr-' || lrp.name = port))) AND EXISTS (SELECT 1 FROM ovn_nb.NB_Global)
UNION ALL SELECT DISTINCT 'error', 'dangling reference in ACL', scope || ' ' || entity, array_to_string(missing_refs, ', ') || ' does not exist (ACL ' || nb_hint || ')' FROM ovn_views.acls WHERE len(missing_refs) > 0
UNION ALL SELECT DISTINCT 'error', 'dangling reference in PBR', 'router ' || router, array_to_string(missing_refs, ', ') || ' does not exist (policy ' || nb_hint || ')' FROM ovn_views.router_pbr WHERE len(missing_refs) > 0
UNION ALL SELECT 'error', 'address set differs NB/SB', address_set, 'northd has not synced it' FROM ovn_views.address_sets WHERE nb_sb_match = false
UNION ALL SELECT 'error', 'port group differs NB/SB', port_group, 'northd has not synced it' FROM ovn_views.port_groups WHERE nb_sb_match = false
UNION ALL SELECT DISTINCT 'info', 'label on a blocking rule', v.scope || ' ' || v.entity, 'label ' || v.label || ' on a ' || v.action || ' ACL (priority ' || v.priority || '): upstream OVN records labels in conntrack only for allowed connections; a vendor build may differ' FROM ovn_views.acls v JOIN ovn_nb.ACL n ON n._uuid = v.uuid WHERE v.label IS NOT NULL AND v.action IN ('drop', 'reject') AND n.sample_new IS NULL AND n.sample_est IS NULL
UNION ALL SELECT 'warning', 'DNS name has capital letters', name, 'OVN looks names up in lower case, so it never answers this one; store it as ' || lower(name) FROM ovn_views.dns_records d WHERE name <> lower(name) AND EXISTS (SELECT 1 FROM ovn_x.dns_sb s WHERE s.name = d.name)
UNION ALL SELECT 'error', 'DNS record differs NB/SB', name, sb_state FROM ovn_views.dns_records WHERE sb_state IN ('MISSING in SB', 'MISSING in NB', 'DIFFERENT')
UNION ALL SELECT 'error', 'SFC group has no active function', sfc_group, state || ', used by ' || acl_count || ' ACLs' FROM ovn_views.sfc_groups WHERE active_function IS NULL AND EXISTS (SELECT 1 FROM ovn_sb.SB_Global)
UNION ALL SELECT 'warning', 'network function offline', network_function, 'health check reports ' || health FROM ovn_views.sfc_functions WHERE health NOT IN ('online', 'no check', 'unknown')
UNION ALL SELECT 'warning', 'network function ports not linked', network_function, 'set is-nf/network-function and nf-linked-port/network-function-linked-port on both ports' FROM ovn_views.sfc_functions WHERE NOT coalesce(ports_configured, false)
UNION ALL SELECT 'warning', 'NF port FDB learning enabled', network_function, 'set lsp_learn_fdb=false on NF ports to prevent MAC flapping/blackholing' FROM ovn_views.sfc_functions WHERE NOT coalesce(fdb_disabled, false)
UNION ALL SELECT 'warning', 'NF port multicast flood enabled', network_function, 'set receive_multicast=false on NF ports to prevent broadcast/multicast loops' FROM ovn_views.sfc_functions WHERE NOT coalesce(mcast_disabled, false)
UNION ALL SELECT 'warning', 'BFD session down', dst_ip, 'on ' || logical_port FROM ovn_views.bfd_sessions WHERE coalesce(sb_status, nb_status) NOT IN ('up', 'admin_down')
UNION ALL SELECT 'warning', 'chassis behind', chassis, config_lag || ' config generations behind' FROM ovn_views.chassis WHERE config_lag > 0""")

VIEWS = V
