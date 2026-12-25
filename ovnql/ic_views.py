"""Operational views for OVN-IC (OVN_IC_Northbound and OVN_IC_Southbound)."""
from __future__ import annotations

import re

from . import ranges

V, DERIVED_NEEDS = {}, {}

IPISH = re.compile(r"^[0-9A-Fa-f:.]+(/\d+)?$")
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")


def seen(nb, sb):
    return (
        f"CASE WHEN {nb} IS NOT NULL AND {sb} IS NOT NULL THEN 'nb+sb' "
        f"WHEN {nb} IS NULL THEN CASE WHEN EXISTS (SELECT 1 FROM ovn_nb.IC_NB_Global) THEN 'sb-only' ELSE 'sb (nb not read)' END "
        f"ELSE CASE WHEN EXISTS (SELECT 1 FROM ovn_sb.IC_SB_Global) THEN 'nb-only' ELSE 'nb (sb not read)' END END"
    )


def split_ic_address(entry):
    """'MAC ip/cidr ...' -> (mac, [plain_ip], [cidr])."""
    mac, ips, cidrs = None, [], []
    for w in (entry or "").split():
        if MAC_RE.fullmatch(w):
            mac = w
        elif IPISH.match(w) and ("." in w or ":" in w):
            cidrs.append(w)
            ips.append(ranges.ip_norm(w.split("/")[0]))
    return mac, ips, cidrs


def _ic_port_addrs(data, _names):
    cols = {"port_uuid": "VARCHAR", "logical_port": "VARCHAR", "mac": "VARCHAR", "ips": "VARCHAR[]", "cidrs": "VARCHAR[]"}
    rows = []
    for r in data.get(("ovn_sb", "Port_Binding"), []):
        mac, ips, cidrs = split_ic_address(r.get("address") or "")
        rows.append({"port_uuid": r["_uuid"], "logical_port": r["logical_port"], "mac": mac, "ips": ips, "cidrs": cidrs})
    return cols, rows


V["ovn_x", "ic_port_addrs"] = _ic_port_addrs
DERIVED_NEEDS["ovn_x", "ic_port_addrs"] = [("ovn_sb", "Port_Binding")]


def x(name, sql):
    V["ovn_x", name] = sql


def view(name, sql):
    V["ovn_views", name] = sql


# ------------------------------------------------------------ building blocks
x("az", """
SELECT _uuid AS az_uuid, name AS availability_zone, nb_ic_cfg
FROM ovn_sb.Availability_Zone""")

x("gw_ip", """
SELECT g._uuid AS gateway_uuid, g.name AS gateway, g.hostname, a.availability_zone, g.availability_zone AS az_uuid,
       list(DISTINCT e.ip ORDER BY e.ip) FILTER (e.ip IS NOT NULL) AS tunnel_ip,
       list(DISTINCT e.type ORDER BY e.type) FILTER (e.type IS NOT NULL) AS encap_type,
       list(e.options) FILTER (e.options IS NOT NULL AND len(map_keys(e.options)) > 0) AS encap_options,
       g.external_ids
FROM ovn_sb.Gateway g
LEFT JOIN ovn_x.az a ON a.az_uuid = g.availability_zone
LEFT JOIN (SELECT _uuid, unnest(encaps) AS encap FROM ovn_sb.Gateway) l ON l._uuid = g._uuid
LEFT JOIN ovn_sb.Encap e ON e._uuid = l.encap
GROUP BY g._uuid, g.name, g.hostname, a.availability_zone, g.availability_zone, g.external_ids""")

x("dp", """
SELECT _uuid AS sb_datapath_uuid, transit_switch, coalesce(type, 'transit-switch') AS kind,
       nb_ic_uuid, tunnel_key, external_ids
FROM ovn_sb.Datapath_Binding""")

x("pb", """
SELECT p._uuid, p.logical_port, p.transit_switch, p.type, p.tunnel_key, p.address,
       pa.mac, pa.ips, pa.cidrs,
       a.availability_zone, p.availability_zone AS az_uuid,
       p.gateway, g.hostname AS gateway_hostname, g.tunnel_ip, g.encap_type,
       d.sb_datapath_uuid, d.tunnel_key AS dp_tunnel_key,
       p.nb_ic_uuid, p.external_ids
FROM ovn_sb.Port_Binding p
LEFT JOIN ovn_x.ic_port_addrs pa ON pa.port_uuid = p._uuid
LEFT JOIN ovn_x.az a ON a.az_uuid = p.availability_zone
LEFT JOIN ovn_x.gw_ip g ON g.gateway = p.gateway
LEFT JOIN ovn_x.dp d ON d.transit_switch = p.transit_switch""")

# ------------------------------------------------------------ public IC views
view("availability_zones", """
WITH gws AS (
  SELECT az_uuid, count(*) AS gateways_count, list(hostname ORDER BY hostname) AS gateways
  FROM ovn_x.gw_ip GROUP BY 1),
ports AS (
  SELECT az_uuid, count(*) AS ports_count, list(DISTINCT transit_switch ORDER BY transit_switch) AS port_ts
  FROM ovn_x.pb GROUP BY 1),
rts AS (
  SELECT availability_zone AS az_uuid, count(*) AS routes_count, list(DISTINCT transit_switch ORDER BY transit_switch) AS route_ts
  FROM ovn_sb.Route GROUP BY 1),
aset AS (
  SELECT availability_zone AS az_uuid, count(*) AS address_sets_count
  FROM ovn_sb.Address_Set GROUP BY 1)
SELECT a.availability_zone, a.az_uuid AS uuid, a.nb_ic_cfg,
       coalesce(g.gateways_count, 0) AS gateways_count, coalesce(g.gateways, []) AS gateways,
       coalesce(p.ports_count, 0) AS ports_count, coalesce(r.routes_count, 0) AS routes_count,
       coalesce(s.address_sets_count, 0) AS address_sets_count,
       list_sort(list_distinct(list_concat(coalesce(p.port_ts, []), coalesce(r.route_ts, [])))) AS transit_switches
FROM ovn_x.az a
LEFT JOIN gws g ON g.az_uuid = a.az_uuid
LEFT JOIN ports p ON p.az_uuid = a.az_uuid
LEFT JOIN rts r ON r.az_uuid = a.az_uuid
LEFT JOIN aset s ON s.az_uuid = a.az_uuid""")

view("transit_switches", """
WITH ports AS (
  SELECT transit_switch, count(*) AS ports_count,
         list(DISTINCT availability_zone ORDER BY availability_zone) FILTER (availability_zone IS NOT NULL) AS azs
  FROM ovn_x.pb GROUP BY 1),
rts AS (
  SELECT r.transit_switch, count(*) AS routes_count,
         list(DISTINCT a.availability_zone ORDER BY a.availability_zone) FILTER (a.availability_zone IS NOT NULL) AS azs
  FROM ovn_sb.Route r LEFT JOIN ovn_x.az a ON a.az_uuid = r.availability_zone GROUP BY 1)
SELECT coalesce(s.name, d.transit_switch) AS transit_switch,
       coalesce(s._uuid, d.nb_ic_uuid) AS uuid,
       d.sb_datapath_uuid, d.tunnel_key,
       CASE WHEN d.tunnel_key IS NOT NULL THEN '0x' || lower(to_hex(d.tunnel_key)) END AS ovs_metadata,
       coalesce(s.other_config['requested-tnl-key'], d.external_ids['requested-tnl-key']) AS requested_tunnel_key,
       s.external_ids['federation-name'] AS federation_name,
       coalesce(p.ports_count, 0) AS ports_count,
       coalesce(r.routes_count, 0) AS routes_count,
       list_sort(list_distinct(list_concat(coalesce(p.azs, []), coalesce(r.azs, [])))) AS availability_zones,
       s.other_config, coalesce(s.external_ids, d.external_ids) AS external_ids,
       """ + seen("s._uuid", "d.sb_datapath_uuid") + """ AS seen_in
FROM ovn_nb.Transit_Switch s
FULL JOIN (SELECT * FROM ovn_x.dp WHERE kind = 'transit-switch') d
  ON d.nb_ic_uuid = s._uuid OR (d.nb_ic_uuid IS NULL AND d.transit_switch = s.name)
LEFT JOIN ports p ON p.transit_switch = coalesce(s.name, d.transit_switch)
LEFT JOIN rts r ON r.transit_switch = coalesce(s.name, d.transit_switch)""")

view("transit_routers", """
WITH ps AS (
  SELECT r._uuid AS router_uuid, count(p._uuid) AS ports_count,
         list({'name': p.name, 'mac': p.mac, 'networks': p.networks, 'chassis': p.chassis} ORDER BY p.name) FILTER (p._uuid IS NOT NULL) AS ports
  FROM ovn_nb.Transit_Router r
  LEFT JOIN ovn_nb.Transit_Router_Port p ON list_contains(r.ports, p._uuid) OR p.tr_uuid = r._uuid
  GROUP BY 1)
SELECT coalesce(r.name, d.transit_switch) AS transit_router,
       coalesce(r._uuid, d.nb_ic_uuid) AS uuid,
       d.sb_datapath_uuid, d.tunnel_key,
       CASE WHEN d.tunnel_key IS NOT NULL THEN '0x' || lower(to_hex(d.tunnel_key)) END AS ovs_metadata,
       coalesce(ps.ports_count, 0) AS ports_count, ps.ports,
       r.other_config, coalesce(r.external_ids, d.external_ids) AS external_ids,
       """ + seen("r._uuid", "d.sb_datapath_uuid") + """ AS seen_in
FROM ovn_nb.Transit_Router r
FULL JOIN (SELECT * FROM ovn_x.dp WHERE kind = 'transit-router') d
  ON d.nb_ic_uuid = r._uuid OR (d.nb_ic_uuid IS NULL AND d.transit_switch = r.name)
LEFT JOIN ps ON ps.router_uuid = r._uuid""")

view("gateways", """
WITH bp AS (
  SELECT gateway, count(*) AS bound_ports,
         list(DISTINCT transit_switch ORDER BY transit_switch) AS transit_switches
  FROM ovn_sb.Port_Binding WHERE gateway IS NOT NULL AND gateway <> '' GROUP BY 1)
SELECT g.gateway, g.hostname, g.availability_zone, g.tunnel_ip, g.encap_type, g.encap_options,
       coalesce(bp.bound_ports, 0) AS bound_ports, coalesce(bp.transit_switches, []) AS transit_switches,
       g.external_ids, g.gateway_uuid AS uuid
FROM ovn_x.gw_ip g
LEFT JOIN bp ON bp.gateway = g.gateway""")

view("ic_ports", """
SELECT p.logical_port AS port, p.transit_switch, p.availability_zone, p.type,
       p.ips AS plain_ips, p.cidrs, p.mac, p.address,
       p.gateway_hostname, p.gateway, p.tunnel_ip, p.encap_type,
       p.tunnel_key,
       CASE WHEN p.tunnel_key IS NOT NULL THEN '0x' || lower(to_hex(p.tunnel_key)) END AS ovs_port_key,
       p.dp_tunnel_key,
       CASE WHEN p.dp_tunnel_key IS NOT NULL THEN '0x' || lower(to_hex(p.dp_tunnel_key)) END AS ovs_metadata,
       p.external_ids['router-id'] AS router_id,
       p.nb_ic_uuid, p.external_ids, p._uuid AS uuid
FROM ovn_x.pb p""")

view("ic_routes", """
SELECT r.transit_switch, a.availability_zone,
       coalesce(nullif(r.route_table, ''), 'main') AS route_table,
       r.origin, r.ip_prefix AS prefix, r.nexthop AS next_hop_ip,
       p.logical_port AS next_hop_port, p.gateway_hostname AS next_hop_gateway,
       p.tunnel_ip AS next_hop_tunnel_ip,
       r.external_ids['lr-id'] AS lr_id,
       r.external_ids['owner'] AS owner,
       d.tunnel_key AS dp_tunnel_key,
       r.external_ids, r._uuid AS uuid
FROM ovn_sb.Route r
LEFT JOIN ovn_x.az a ON a.az_uuid = r.availability_zone
LEFT JOIN ovn_x.dp d ON d.transit_switch = r.transit_switch
LEFT JOIN ovn_x.pb p ON p.transit_switch = r.transit_switch AND list_contains(p.ips, ip_norm(r.nexthop))""")

view("address_sets", """
SELECT s.name AS address_set, a.availability_zone, len(s.addresses) AS size,
       s.addresses, s.external_ids, s._uuid AS uuid
FROM ovn_sb.Address_Set s
LEFT JOIN ovn_x.az a ON a.az_uuid = s.availability_zone""")

view("service_monitors", """
SELECT m.logical_port, m.type, m.protocol, m.ip, m.port, m.status,
       sa.availability_zone AS source_availability_zone,
       ta.availability_zone AS target_availability_zone,
       m.src_ip, m.src_mac, m.options, m.external_ids, m._uuid AS uuid
FROM ovn_sb.Service_Monitor m
LEFT JOIN ovn_x.az sa ON sa.az_uuid = m.source_availability_zone
LEFT JOIN ovn_x.az ta ON ta.az_uuid = m.target_availability_zone""")

view("tunnel_map", """
SELECT d.tunnel_key AS vni, '0x' || lower(to_hex(d.tunnel_key)) AS vni_hex,
       d.transit_switch AS datapath, d.kind,
       count(p._uuid) AS bound_ports,
       count(DISTINCT p.availability_zone) > 1 AS crosses_az,
       list(DISTINCT p.availability_zone ORDER BY p.availability_zone) FILTER (p.availability_zone IS NOT NULL) AS availability_zones,
       flatten(list(DISTINCT p.encap_type) FILTER (p.encap_type IS NOT NULL)) AS encap_type,
       list(DISTINCT coalesce(p.gateway_hostname, p.gateway) || '=' || array_to_string(p.tunnel_ip, '/')
            ORDER BY coalesce(p.gateway_hostname, p.gateway) || '=' || array_to_string(p.tunnel_ip, '/'))
         FILTER (p.gateway IS NOT NULL AND p.gateway <> '') AS tunnel_endpoints
FROM ovn_x.dp d
LEFT JOIN ovn_x.pb p ON p.transit_switch = d.transit_switch
GROUP BY d.tunnel_key, d.transit_switch, d.kind""")

view("global_config", """
WITH kv AS (
  SELECT 'ic_nb' AS db, unnest(map_entries(options)) AS e, 'options' AS col FROM ovn_nb.IC_NB_Global
  UNION ALL SELECT 'ic_nb', unnest(map_entries(external_ids)), 'external_ids' FROM ovn_nb.IC_NB_Global
  UNION ALL SELECT 'ic_sb', unnest(map_entries(options)), 'options' FROM ovn_sb.IC_SB_Global
  UNION ALL SELECT 'ic_sb', unnest(map_entries(external_ids)), 'external_ids' FROM ovn_sb.IC_SB_Global)
SELECT db, col AS section, e.key AS key, e.value AS value FROM kv
UNION ALL SELECT 'ic_nb', 'column', unnest(['nb_ic_cfg', 'sb_ic_cfg']), unnest([nb_ic_cfg::VARCHAR, sb_ic_cfg::VARCHAR]) FROM ovn_nb.IC_NB_Global
UNION ALL SELECT 'ic_sb', 'column', 'nb_ic_cfg', nb_ic_cfg::VARCHAR FROM ovn_sb.IC_SB_Global
UNION ALL SELECT 'ic_nb', 'connection', target, CASE WHEN is_connected THEN 'connected' ELSE 'disconnected' END || coalesce(' (' || status['n_connections'] || ' clients)', '') FROM ovn_nb.Connection
UNION ALL SELECT 'ic_sb', 'connection', target, CASE WHEN is_connected THEN 'connected' ELSE 'disconnected' END || coalesce(' (' || status['n_connections'] || ' clients)', '') FROM ovn_sb.Connection""")

view("sync_status", """
WITH want AS (
  SELECT coalesce((SELECT max(nb_ic_cfg) FROM ovn_nb.IC_NB_Global), (SELECT max(nb_ic_cfg) FROM ovn_sb.IC_SB_Global)) AS nb_ic_cfg)
SELECT 'ic-nb -> ic-sb' AS component, n.nb_ic_cfg AS wanted, n.sb_ic_cfg AS applied, n.nb_ic_cfg - n.sb_ic_cfg AS lag
FROM ovn_nb.IC_NB_Global n
UNION ALL SELECT 'ic-sb', w.nb_ic_cfg, s.nb_ic_cfg, w.nb_ic_cfg - s.nb_ic_cfg
FROM ovn_sb.IC_SB_Global s CROSS JOIN want w
UNION ALL SELECT 'az ' || a.availability_zone, w.nb_ic_cfg, a.nb_ic_cfg, w.nb_ic_cfg - a.nb_ic_cfg
FROM ovn_x.az a CROSS JOIN want w""")

view("drift", """
SELECT 'error' AS level, 'transit switch missing in SB' AS problem, transit_switch AS object,
       'in IC-NB but has no Datapath_Binding in IC-SB' AS detail
FROM ovn_views.transit_switches WHERE seen_in = 'nb-only' AND EXISTS (SELECT 1 FROM ovn_sb.IC_SB_Global)
UNION ALL
SELECT 'error', 'datapath missing in NB', transit_switch,
       'stale IC-SB Datapath_Binding (tunnel_key ' || coalesce(tunnel_key::VARCHAR, '?') || ')'
FROM ovn_views.transit_switches WHERE seen_in = 'sb-only' AND EXISTS (SELECT 1 FROM ovn_nb.IC_NB_Global)
UNION ALL
SELECT 'warning', 'tunnel key differs from requested', transit_switch,
       'requested ' || requested_tunnel_key || ', allocated ' || tunnel_key::VARCHAR
FROM ovn_views.transit_switches
WHERE requested_tunnel_key IS NOT NULL AND tunnel_key IS NOT NULL AND requested_tunnel_key <> tunnel_key::VARCHAR
UNION ALL
SELECT 'error', 'port references unknown transit switch', port,
       'transit_switch ' || transit_switch || ' not in IC-NB'
FROM ovn_views.ic_ports
WHERE EXISTS (SELECT 1 FROM ovn_nb.IC_NB_Global) AND transit_switch NOT IN (SELECT name FROM ovn_nb.Transit_Switch)
UNION ALL
SELECT 'error', 'port references unknown gateway', port,
       'gateway ' || gateway || ' not found in IC-SB Gateway table'
FROM ovn_views.ic_ports
WHERE gateway IS NOT NULL AND gateway <> '' AND gateway_hostname IS NULL
UNION ALL
SELECT 'error', 'route references unknown transit switch', prefix,
       'transit_switch ' || transit_switch || ' not in IC-NB (AZ ' || coalesce(availability_zone, '?') || ')'
FROM ovn_views.ic_routes
WHERE EXISTS (SELECT 1 FROM ovn_nb.IC_NB_Global) AND transit_switch NOT IN (SELECT name FROM ovn_nb.Transit_Switch)
UNION ALL
SELECT 'warning', 'route next hop has no port binding', transit_switch || ' ' || prefix,
       'nexthop ' || next_hop_ip || ' (AZ ' || coalesce(availability_zone, '?') || ') matches no Port_Binding on this transit switch'
FROM ovn_views.ic_routes WHERE next_hop_port IS NULL
UNION ALL
SELECT 'warning', 'duplicate route prefix across AZs', transit_switch || ' ' || prefix,
       'advertised by ' || count(DISTINCT availability_zone)::VARCHAR || ' AZs: ' || string_agg(DISTINCT coalesce(availability_zone, '?'), ', ' ORDER BY coalesce(availability_zone, '?'))
FROM ovn_views.ic_routes GROUP BY transit_switch, route_table, prefix HAVING count(DISTINCT availability_zone) > 1
UNION ALL
SELECT 'warning', 'gateway has no encap', coalesce(hostname, gateway),
       'AZ ' || coalesce(availability_zone, '?') || ': no Encap entries'
FROM ovn_views.gateways WHERE tunnel_ip IS NULL OR len(tunnel_ip) = 0
UNION ALL
SELECT 'warning', 'availability zone behind', component, lag::VARCHAR || ' config generations behind'
FROM ovn_views.sync_status WHERE lag > 0
UNION ALL
SELECT 'info', 'unused transit switch', transit_switch,
       'tunnel_key ' || coalesce(tunnel_key::VARCHAR, '-') || ', 0 bound ports, 0 routes'
FROM ovn_views.transit_switches
WHERE ports_count = 0 AND routes_count = 0 AND EXISTS (SELECT 1 FROM ovn_sb.IC_SB_Global)""")

VIEWS = V

VIEW_DESCRIPTIONS = {
    "availability_zones": "OVN-IC availability zones with gateway, port, route and address set counts.",
    "transit_switches": "OVN-IC transit switches with VNI (tunnel_key), federation-name, ports, routes, AZs and NB/SB sync state.",
    "transit_routers": "OVN-IC transit routers with ports and tunnel keys.",
    "gateways": "OVN-IC gateways per availability zone with hostname, underlay tunnel IP, encap type and bound ports.",
    "ic_ports": "OVN-IC port bindings connecting AZ routers to transit switches, with MAC, IP, gateway and tunnel key.",
    "ic_routes": "OVN-IC routes exchanged across availability zones, resolved to next-hop port, gateway and tunnel IP.",
    "address_sets": "OVN-IC address sets synced per availability zone.",
    "service_monitors": "OVN-IC cross-AZ service monitors and health status.",
    "tunnel_map": "Transit switch VNI to gateway tunnel endpoints across availability zones.",
    "global_config": "IC_NB_Global, IC_SB_Global and OVSDB Connection settings.",
    "sync_status": "Configuration generation sync across IC-NB, IC-SB and each availability zone.",
    "drift": "Detected OVN-IC issues: NB/SB mismatches, tunnel key mismatches, missing gateways/nexthops, duplicate routes, unused transit switches.",
}

TABLE_DESCRIPTIONS = {
    "ovn_nb.IC_NB_Global": "Global OVN-IC Northbound configuration and config generation counters.",
    "ovn_nb.Transit_Switch": "Logical transit switches interconnecting routers across availability zones.",
    "ovn_nb.Transit_Router": "Logical transit routers spanning multiple availability zones.",
    "ovn_nb.Transit_Router_Port": "Ports attached to a Transit_Router.",
    "ovn_nb.Connection": "OVSDB client/server connection endpoints for IC-NB.",
    "ovn_nb.SSL": "TLS/SSL settings for IC-NB.",
    "ovn_sb.IC_SB_Global": "Global OVN-IC Southbound configuration and config generation counter.",
    "ovn_sb.Availability_Zone": "Registered OVN availability zones participating in interconnection.",
    "ovn_sb.Gateway": "Gateway chassis advertised by each availability zone.",
    "ovn_sb.Encap": "Tunnel encapsulation endpoints (IP, type, options) for IC gateways.",
    "ovn_sb.Datapath_Binding": "Allocated tunnel keys (VNIs) for transit switches and transit routers.",
    "ovn_sb.Port_Binding": "Transit switch/router port bindings advertised by each availability zone.",
    "ovn_sb.Route": "Routes advertised across availability zones via transit switches.",
    "ovn_sb.Address_Set": "Address sets synchronized across availability zones.",
    "ovn_sb.Service_Monitor": "Cross-AZ service health monitors.",
    "ovn_sb.Connection": "OVSDB client/server connection endpoints for IC-SB.",
    "ovn_sb.SSL": "TLS/SSL settings for IC-SB.",
}

COLUMN_DESCRIPTIONS = {
    "availability_zone": "OVN availability zone name",
    "availability_zones": "Availability zones connected to this transit switch",
    "transit_switch": "OVN-IC transit switch name",
    "transit_switches": "Transit switches associated with this object",
    "transit_router": "OVN-IC transit router name",
    "federation_name": "Federation identifier from external_ids['federation-name']",
    "requested_tunnel_key": "Requested tunnel key (VNI) from other_config['requested-tnl-key']",
    "gateway": "Gateway chassis UUID/name in IC-SB",
    "gateway_hostname": "Hostname of the gateway chassis",
    "gateways": "Hostnames of gateways in this availability zone",
    "bound_ports": "Number of IC port bindings hosted on this gateway or datapath",
    "ports_count": "Number of IC port bindings",
    "routes_count": "Number of IC routes",
    "next_hop_port": "IC Port_Binding whose IP matches the route nexthop",
    "next_hop_gateway": "Gateway hostname hosting the next-hop port",
    "next_hop_tunnel_ip": "Underlay tunnel IP of the next-hop gateway",
    "lr_id": "Logical router ID from route external_ids['lr-id']",
    "router_id": "Logical router ID from port external_ids['router-id']",
    "crosses_az": "true when ports span more than one availability zone",
}
