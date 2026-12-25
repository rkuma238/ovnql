"""One object, everything connected to it. Each report is a single SQL query that
returns one row whose columns are lists of related rows, so JSON nests naturally."""
from .. import find as search
from .. import labels
from .. import report
from ..engine import Flows, OvnqlError
from .security import STAGES as ACL_STAGES
from . import IPS, Query, Where, arg, handler, rows_query

HAS_SB = "EXISTS (SELECT 1 FROM ovn_sb.SB_Global)"
ACL_COLS = "dir, tier, priority, action, src_ip, dst_ip, proto, src_port, port, other, resolution, scope, entity, name, label, ct_label, external_ids, sfc_group, uses, missing_refs, nb_hint, uuid, match, term"


def nested(name, select, order):
    return f"(SELECT list(t ORDER BY {order}) FROM ({select}) t) AS {name}"



def acl_section(source, where, datapath="a.switch", extra=""):
    inner = f"SELECT a.*, h.sb_flows, h.cookies FROM {source} a LEFT JOIN ovn_x.hint_flows h ON h.nb_hint = a.nb_hint AND h.datapath = {datapath} WHERE {where}"
    return (f"SELECT {extra}{ACL_COLS}, CASE WHEN NOT {HAS_SB} THEN NULL WHEN sb_flows > 0 THEN 'compiled' ELSE 'NOT COMPILED' END AS sb_state, sb_flows, cookies FROM ({inner})")


PORT_COLS = "port, hostname, type, plain_ips, mac, up, enabled, chassis, tunnel_ip, tunnel_key, ovs_port_key, ovs_metadata, port_groups, nat_floating_ip, accepts_unknown, seen_in"


def _match_obj(col, name, prefixes=()):
    parts = [f"{col} = ?", "uuid = ?", "sb_datapath_uuid = ?"]
    params = [name, name, name]
    for p in prefixes:
        parts.append(f"{col} = ?")
        params.append(p + name)
    if len(name) >= 8:
        parts += ["starts_with(uuid, ?)", "starts_with(sb_datapath_uuid, ?)", f"contains({col}, ?)"]
        params += [name, name, name]
    return " OR ".join(parts), params


@handler(arg("name", nargs="?", help="VPC (logical router) name, UUID or short prefix"), arg("--active", action="store_true", help="only VPCs with attached subnets, ports or routes"))
def vpc(ctx, a):
    if a.name:
        return routers(ctx, a)
    w = Where().add(a.active, "ports_total > 0 OR len(subnets) > 0 OR static_routes_count > 0")
    sql = f"""WITH ifs AS (
  SELECT i.router, i.peer_switch,
         coalesce(s.subnet, (SELECT min(ip_norm(n)) FROM (SELECT unnest(i.networks) AS n) WHERE NOT contains(n, ':'))) AS cidr,
         s.ports_up, s.ports_total
  FROM ovn_views.router_interfaces i
  LEFT JOIN ovn_views.switch_meta s ON s.switch = i.peer_switch
  WHERE i.peer_switch IS NOT NULL),
sw AS (
  SELECT router,
         list(DISTINCT peer_switch || coalesce(' (' || cidr || ')', '') ORDER BY peer_switch || coalesce(' (' || cidr || ')', '')) AS subnets,
         coalesce(sum(ports_up), 0)::BIGINT AS ports_up,
         coalesce(sum(ports_total), 0)::BIGINT AS ports_total
  FROM (SELECT DISTINCT router, peer_switch, cidr, ports_up, ports_total FROM ifs)
  GROUP BY 1),
base AS (
  SELECT r.router AS vpc, r.tunnel_key, r.ovs_metadata, r.enabled,
         coalesce(sw.subnets, []) AS subnets,
         coalesce(sw.ports_up, 0) AS ports_up, coalesce(sw.ports_total, 0) AS ports_total,
         r.gateway_chassis, r.static_routes_count, r.nat_summary, r.load_balancers, r.seen_in, r.external_ids, r.uuid
  FROM ovn_views.router_meta r LEFT JOIN sw ON sw.router = r.router)
SELECT * FROM base{w} ORDER BY ports_total DESC, static_routes_count DESC, vpc"""
    return Query(sql, w.params, "vpc subnets ports_up ports_total gateway_chassis static_routes_count nat_summary load_balancers seen_in", text=report.vpcs)


@handler(arg("name", nargs="?", help="switch name, UUID or subnet CIDR"), arg("--vpc", metavar="ROUTER", help="filter by VPC (router)"), arg("--ip", type=IPS, metavar="IP|CIDR|A-B", help="subnets matching or containing this IP"))
def subnet(ctx, a):
    w = Where().add(a.ip, "ip_match(cidrs, ?)")
    if a.vpc:
        w.add(a.vpc, "list_contains(vpcs, ?) OR list_contains(vpcs, 'router_' || ?) OR (len(?) >= 8 AND len(list_filter(vpcs, lambda v: contains(v, ?))) > 0)")
    if a.name:
        w.add(a.name, "switch = ? OR switch = 'network_' || ? OR uuid = ? OR subnet = ? OR ip_match(cidrs, ?) OR (len(?) >= 8 AND (starts_with(uuid, ?) OR contains(switch, ?)))")
    sql = f"""WITH rtrs AS (
  SELECT peer_switch AS switch,
         list(DISTINCT router ORDER BY router) AS vpcs,
         list(DISTINCT split_part(n, '/', 1) ORDER BY split_part(n, '/', 1)) AS gateways,
         min(ip_norm(n)) FILTER (NOT contains(n, ':')) AS if_v4_cidr,
         min(ip_norm(n)) FILTER (contains(n, ':')) AS if_v6_cidr
  FROM (SELECT router, peer_switch, unnest(networks) AS n FROM ovn_views.router_interfaces WHERE peer_switch IS NOT NULL)
  GROUP BY 1),
base AS (
  SELECT s.switch, coalesce(s.subnet, r.if_v4_cidr) AS subnet, coalesce(s.ipv6_prefix, r.if_v6_cidr) AS ipv6_prefix,
         list_filter([coalesce(s.subnet, r.if_v4_cidr), coalesce(s.ipv6_prefix, r.if_v6_cidr)], lambda x: x IS NOT NULL AND x <> '') AS cidrs,
         coalesce(r.vpcs, []) AS vpcs, coalesce(r.gateways, []) AS gateway,
         s.ports_up, s.ports_total, s.tunnel_key, s.ovs_metadata, s.seen_in, s.external_ids, s.uuid
  FROM ovn_views.switch_meta s LEFT JOIN rtrs r ON r.switch = s.switch)
SELECT * EXCLUDE (cidrs) FROM base{w} ORDER BY switch"""
    return Query(sql, w.params, "switch subnet ipv6_prefix vpcs gateway ports_up ports_total tunnel_key ovs_metadata seen_in")


@handler(arg("name", nargs="?"))
def sw(ctx, a):
    if not a.name:
        return Query("SELECT * FROM ovn_views.switch_meta ORDER BY switch", (),
                     "switch tunnel_key ovs_metadata subnet ports_total ports_up ports_unbound acl_count_in acl_count_out router_ports load_balancers seen_in")
    cond, params = _match_obj("switch", a.name, ("network_", "transit-switch."))
    me = "(SELECT switch FROM me)"
    if ctx.engine.mode == "sb":  # what SB alone knows: bindings, compiled ACLs, learned MACs
        hit = ctx.engine.query(f"SELECT switch FROM ovn_views.switch_meta WHERE {cond}", params)[1]
        if not hit:
            raise OvnqlError(f"no switch named {a.name!r} in SB")
        name = hit[0]["switch"]
        return Query(f"""WITH me AS (SELECT * FROM ovn_views.switch_meta WHERE switch = ?)
SELECT me.*, {nested('ports', f"SELECT {PORT_COLS} FROM ovn_views.port_meta WHERE switch IN {me}", "t.type = 'patch', t.type, t.port")},
{nested('compiled_acls', f"SELECT dir, priority, verdict, src_ip, dst_ip, proto, src_port, port, other, cookie, nb_hint, reg_match, reg_set, reg_meaning FROM ovn_views.compiled_acls WHERE switch IN {me}", 't.dir, t.priority DESC, t.cookie')},
{nested('port_groups', f"SELECT port_group, ports, plain_ips, acl_count, nb_sb_match FROM ovn_views.port_groups WHERE list_has_any(ports, (SELECT list(port) FROM ovn_views.port_meta WHERE switch IN {me}))", 't.port_group')},
{nested('learned_macs', f"SELECT mac, port, learned_on_chassis FROM ovn_views.learned_macs WHERE switch IN {me}", 't.mac')} FROM me""", [name], record=True,
                     flows=Flows(datapaths=ctx.engine.datapath_uuids([name]), stages=ACL_STAGES), text=report.switch)
    sql = f"""WITH me AS (SELECT * FROM ovn_views.switch_meta WHERE {cond}),
rules AS ({acl_section('ovn_views.switch_acls', f'a.switch IN {me}', extra='applies_to, ')})
SELECT me.*,
{nested('ports', f"SELECT {PORT_COLS} FROM ovn_views.port_meta WHERE switch IN {me}", "t.type = 'router', t.type, t.port")},
{nested('routers', f"SELECT router, port AS interface, networks, mac, peer AS switch_port, (SELECT '0x' || lower(to_hex(tunnel_key)) FROM ovn_x.dp d WHERE d.name = router AND d.kind = 'logical-router') AS ovs_metadata FROM ovn_views.router_interfaces WHERE peer_switch IN {me}", 't.router, t.interface')},
{nested('next_switches', f"SELECT DISTINCT i.router, i.peer_switch AS switch, i.networks FROM ovn_views.router_interfaces i WHERE i.router IN (SELECT router FROM ovn_views.router_interfaces WHERE peer_switch IN {me}) AND i.peer_switch IS NOT NULL AND i.peer_switch NOT IN {me}", 't.router, t.switch')},
{nested('acls', 'SELECT * FROM rules', 't.dir, t.tier, t.priority DESC, t.nb_hint, t.term')},
{nested('port_groups', f"SELECT port_group, ports, plain_ips, acl_count, nb_sb_match FROM ovn_views.port_groups WHERE list_contains(switches, {me})", 't.port_group')},
{nested('address_sets', "SELECT address_set, addresses, size, source, nb_sb_match FROM ovn_views.address_sets WHERE '$' || address_set IN (SELECT unnest(uses) FROM rules)", 't.address_set')},
{nested('load_balancer_vips', f"SELECT lb, proto, vip, backends FROM ovn_views.load_balancers WHERE list_contains(switches, {me})", 't.lb, t.vip')},
{nested('dns', f"SELECT name, answer, sb_state FROM ovn_views.dns_records WHERE list_contains(switches, {me})", 't.name')},
{nested('pbr', f"SELECT router, priority, action, src_ip, dst_ip, proto, src_port, port, next_hop_ip FROM ovn_views.router_pbr WHERE router IN (SELECT router FROM ovn_views.router_interfaces WHERE peer_switch IN {me})", 't.router, t.priority DESC, t.src_ip')},
{nested('dhcp', f"SELECT subnet, gateway, dns, mtu, ports FROM ovn_views.dhcp WHERE list_contains(switches, {me})", 't.subnet')},
{nested('qos', f"SELECT dir, priority, src_ip, dst_ip, proto, port, bandwidth FROM ovn_views.qos_rules WHERE switch IN {me}", 't.dir, t.priority DESC')},
{nested('network_functions', f"SELECT network_function, inport, inport_key, outport, outport_key, inport_chassis, health, groups, active_in FROM ovn_views.sfc_functions WHERE switch IN {me}", 't.network_function')},
{nested('learned_macs', f"SELECT mac, port, learned_on_chassis FROM ovn_views.learned_macs WHERE switch IN {me}", 't.mac')}
FROM me"""
    return Query(sql, params, record=True, text=report.switch)


@handler(arg("name", nargs="?"))
def routers(ctx, a):
    if not a.name:
        return Query("SELECT * FROM ovn_views.router_meta ORDER BY router", (),
                     "router tunnel_key ovs_metadata enabled interface_count gateway_chassis static_routes_count pbr_count nat_summary load_balancers seen_in")
    cond, params = _match_obj("router", a.name, ("router_",))
    if ctx.engine.mode == "sb":
        return Query(f"SELECT * FROM ovn_views.router_meta WHERE {cond}", params, record=True)
    mine = "router IN (SELECT router FROM me)"

    def rules(view, table="hint_flows", hint="v.nb_hint", more=""):
        return (f"SELECT v.*, CASE WHEN NOT {HAS_SB} THEN NULL WHEN h.sb_flows > 0 THEN 'compiled' ELSE 'NOT COMPILED' END AS sb_state, h.sb_flows, h.cookies FROM ovn_views.{view} v "
                f"LEFT JOIN ovn_x.{table} h ON h.datapath = v.router AND h.nb_hint = {hint}{more} WHERE v.{mine}")
    sql = f"""WITH me AS (SELECT * FROM ovn_views.router_meta WHERE {cond})
SELECT me.*,
{nested('neighbors', f"SELECT * EXCLUDE (router) FROM ovn_views.router_neighbors WHERE {mine}", 't.interface, t.neighbor_type DESC, t.neighbor, t.neighbor_ip')},
{nested('routes', "SELECT * REPLACE (CASE WHEN origin = 'learned' THEN 'from SB' ELSE sb_state END AS sb_state) FROM (" + rules('route_table', 'route_flows', 'left(v.uuid, 8)', " AND h.prefix IN (v.prefix, '')") + ")", "t.route_table <> 'main', t.route_table, t.policy, contains(t.prefix, ':'), split_part(t.prefix, '/', 2)::INT DESC, t.prefix, t.rank DESC, t.next_hop_ip")},
{nested('pbr', rules('router_pbr'), 't.priority DESC, t.nb_hint')},
{nested('nat', rules('nat_rules'), 't.type, t.external_ip')},
{nested('load_balancer_vips', "SELECT lb, proto, vip, backends, via_group FROM ovn_views.load_balancers WHERE list_contains(routers, (SELECT router FROM me))", 't.lb, t.vip')}
FROM me"""
    return Query(sql, params, record=True, text=report.router)


@handler(arg("name"))
def port(ctx, a):
    pfx = " OR hostname = ? OR port = 'port_' || ? OR (len(?) >= 8 AND (starts_with(uuid, ?) OR starts_with(sb_port_uuid, ?) OR contains(port, ?)))"
    w = ctx.engine.query(f"SELECT port, switch FROM ovn_views.port_meta WHERE port = ? OR uuid = ? OR sb_port_uuid = ?{pfx}", [a.name] * 9)[1]
    if not w:
        raise OvnqlError(f"no port named {a.name!r}. Try: show find {a.name}")
    name = w[0]["port"]
    sql = f"""WITH me AS (SELECT * FROM ovn_views.port_meta WHERE port = ?),
rules AS ({acl_section('ovn_views.effective_acls', 'a.lport IN (SELECT port FROM me)')}),
aset_refs AS (SELECT DISTINCT '$' || name AS ref FROM ovn_views.ip_links WHERE port IN (SELECT port FROM me) AND kind = 'address set'),
aset_acls_raw AS (
  SELECT a.*, h.sb_flows, h.cookies
  FROM ovn_views.acls a
  LEFT JOIN (SELECT nb_hint, sum(sb_flows)::BIGINT AS sb_flows, list_sort(list_distinct(flatten(list(cookies)))) AS cookies FROM ovn_x.hint_flows GROUP BY 1) h ON h.nb_hint = a.nb_hint
  WHERE list_has_any(a.uses, (SELECT list(ref) FROM aset_refs))
    AND a.uuid NOT IN (SELECT uuid FROM rules)),
aset_acls AS (
  SELECT {ACL_COLS}, CASE WHEN NOT {HAS_SB} THEN NULL WHEN sb_flows > 0 THEN 'compiled' ELSE 'NOT COMPILED' END AS sb_state, sb_flows, cookies
  FROM aset_acls_raw)
SELECT me.*,
{nested('gateways', "SELECT router, port AS interface, networks, mac FROM ovn_views.router_interfaces WHERE peer_switch IN (SELECT switch FROM me)", 't.router, t.interface')},
{nested('groups', "SELECT port_group, ports, acl_count, nb_sb_match FROM ovn_views.port_groups WHERE list_contains(ports, (SELECT port FROM me))", 't.port_group')},
{nested('acls', 'SELECT * FROM rules', 't.dir, t.tier, t.priority DESC, t.nb_hint, t.term')},
{nested('address_set_acls', 'SELECT * FROM aset_acls', 't.dir, t.tier, t.priority DESC, t.nb_hint, t.term')},
{nested('address_set_policies', "SELECT used_by, owner, rule, name AS address_set, uuid FROM ovn_views.name_usage WHERE kind = 'address set' AND used_by <> 'ACL' AND '$' || name IN (SELECT ref FROM aset_refs)", 't.used_by, t.owner, t.rule')},
{nested('ip_links', "SELECT kind, name, entry, ip, detail FROM ovn_views.ip_links WHERE port IN (SELECT port FROM me)", 't.kind, t.name, t.entry')}
FROM me"""
    return Query(sql, [name], record=True, text=report.port)


@handler(arg("name", nargs="?"))
def port_groups(ctx, a):
    if not a.name:
        return Query("SELECT * FROM ovn_views.port_groups ORDER BY 1", (), "port_group ports plain_ips switches acl_count nb_sb_match")
    sql = f"""WITH me AS (SELECT * FROM ovn_views.port_groups WHERE port_group = ? OR uuid = ?),
rules AS ({acl_section('ovn_views.switch_acls', "a.scope = 'group' AND a.entity IN (SELECT port_group FROM me)", extra='switch, applies_to, ')})
SELECT me.*,
{nested('members', f"SELECT switch, {PORT_COLS} FROM ovn_views.port_meta WHERE list_contains((SELECT ports FROM me), port)", 't.switch, t.port')},
{nested('acls', 'SELECT * FROM rules', 't.switch, t.dir, t.tier, t.priority DESC, t.nb_hint, t.term')},
{nested('used_by', "SELECT kind, name, used_by, owner, rule, uuid FROM ovn_views.name_usage WHERE port_group IN (SELECT port_group FROM me)", 't.used_by, t.owner, t.rule, t.name')}
FROM me"""
    return Query(sql, [a.name, a.name], record=True, text=report.port_group)


@handler(arg("name", nargs="?"))
def address_sets(ctx, a):
    if not a.name:
        return Query("SELECT * FROM ovn_views.address_sets ORDER BY source, 1", (), "address_set source size addresses nb_sb_match")
    name = a.name.lstrip("$")
    sql = f"""WITH me AS (SELECT * FROM ovn_views.address_sets WHERE address_set = ? OR uuid = ?)
SELECT me.*,
{nested('matching_ports', "SELECT l.entry, l.port, l.ip, p.switch, p.up, p.chassis FROM ovn_views.ip_links l JOIN ovn_views.port_meta p ON p.port = l.port WHERE l.kind = 'address set' AND l.name IN (SELECT address_set FROM me) AND p.type <> 'router'", 't.switch, t.port, t.ip')},
{nested('used_by', "SELECT used_by, owner, rule, uuid FROM ovn_views.name_usage WHERE kind = 'address set' AND name IN (SELECT address_set FROM me)", 't.used_by, t.owner, t.rule')}
FROM me"""
    return Query(sql, [name, name], record=True, text=report.address_set)


@handler(arg("value", nargs="?", help="ACL label (1234), conntrack label (0x4d2...) or tag (owner=dba); nothing lists them all"))
def label(ctx, a):
    rows = labels.find(ctx.engine, a.value)
    if a.value and not rows:
        raise OvnqlError(f"nothing carries the label {a.value!r}")
    return rows_query(labels.COLS, rows, columns="found_in kind value object name detail ct_label next_command", empty="no labels or tags are set")


@handler(arg("value", help="IP, subnet, IP range (a-b), MAC, name or UUID (first 8 characters are enough)"))
def find(ctx, a):
    rows = search.find(ctx.engine, a.value)
    if not rows:
        raise OvnqlError(f"nothing in {'NB or SB' if ctx.engine.mode == 'both' else ctx.engine.mode.upper()} matches {a.value!r}")
    return rows_query(search.COLS, rows, columns="found_in kind name relation detail next_command")


ALL = [  # section, columns, query
    ("switches", "switch tunnel_key ovs_metadata subnet ports_total ports_up acl_count_in acl_count_out seen_in", "ovn_views.switch_meta ORDER BY switch"),
    ("routers", "router tunnel_key interface_count gateway_chassis static_routes_count pbr_count seen_in", "ovn_views.router_meta ORDER BY router"),
    ("ports", "port switch type plain_ips up chassis port_groups seen_in", "ovn_views.port_meta WHERE type NOT IN ('router', 'patch') ORDER BY switch, port"),
    ("load balancers", "lb proto vip backends switches routers", "ovn_views.load_balancers ORDER BY lb, vip"),
    ("pbr", "router priority action src_ip dst_ip proto src_port port next_hop_ip", "ovn_views.router_pbr ORDER BY router, priority DESC"),
    ("nat", "router type external_ip logical_ip port stateless", "ovn_views.nat_rules ORDER BY router, type, external_ip"),
    ("routes", "router origin prefix next_hop_ip interface next_hop_device state", "ovn_views.route_table WHERE origin <> 'connected' ORDER BY router, prefix, next_hop_ip"),
    ("dns", "name answer switches sb_state", "ovn_views.dns_records ORDER BY name"),
    ("dhcp", "subnet gateway dns mtu lease_time switches ports", "ovn_views.dhcp ORDER BY subnet"),
    ("acls", "scope entity dir priority action src_ip dst_ip proto src_port port sfc_group", "ovn_views.acls ORDER BY scope, entity, dir, priority DESC, nb_hint, term"),
    ("port groups", "port_group ports acl_count nb_sb_match", "ovn_views.port_groups ORDER BY port_group"),
    ("address sets", "address_set size addresses source nb_sb_match", "ovn_views.address_sets ORDER BY address_set"),
    ("qos", "switch dir priority src_ip dst_ip bandwidth", "ovn_views.qos_rules ORDER BY switch, priority DESC"),
    ("sfc", "sfc_group mode active_function state acl_count", "ovn_views.sfc_groups ORDER BY sfc_group"),
    ("bfd", "logical_port dst_ip nb_status sb_status", "ovn_views.bfd_sessions ORDER BY 1, 2"),
    ("chassis", "chassis tunnel_ip bound_ports is_active_gw config_lag", "ovn_views.chassis ORDER BY chassis"),
]


@handler()
def everything(ctx, a):
    parts = [f"(SELECT list(t) FROM (SELECT {cols.replace(' ', ', ')} FROM {src}) t) AS \"{name.replace(' ', '_')}\"" for name, cols, src in ALL]
    return Query("SELECT " + ",\n".join(parts), text=report.everything(ALL))
