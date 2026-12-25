from ..engine import Flows, OvnqlError
from . import TRAFFIC, Query, Where, add_traffic, arg, handler

COLS = "cookie datapath ovs_metadata pipeline table_id stage_name priority src_ip dst_ip proto port applies_to result other actions reg_match reg_set nb_hint"
ORDER = " ORDER BY datapath, pipeline DESC, table_id, priority DESC, sb_flow_uuid, term"


@handler(arg("--datapath", metavar="SW|RTR"), arg("--stage", help="for example ls_in_acl_eval"), arg("--cookie", metavar="0xHEX"),
         arg("--all", action="store_true", help="no row limit"), *TRAFFIC)
def flows(ctx, a):
    w = Where().add(a.datapath, "datapath = ? OR datapath_kind || ':' || datapath = ?").add(a.stage, "stage_name = ?")
    cookie = prefix(a.cookie) if a.cookie else None
    w.add(cookie, "starts_with(sb_flow_uuid, ?)")
    before = len(w.parts)
    add_traffic(w, a)
    if len(w.parts) > before and not (a.datapath or a.stage or a.cookie or a.all):
        raise OvnqlError("searching flows by traffic needs --datapath or --stage (or --all to read every flow)")
    limit = None if a.all or len(w.parts) > before else (ctx.limit or 100)
    dps = ctx.engine.datapath_uuids([a.datapath]) if a.datapath else None
    src, cols = "ovn_views.flows_with_cookie", COLS
    if ctx.engine.mode == "both":  # name the NB rule each flow came from
        src = ("(SELECT f.*, o.rule AS nb_rule FROM ovn_views.flows_with_cookie f LEFT JOIN "
               "(SELECT nb_hint, string_agg(DISTINCT rule, '; ' ORDER BY rule) AS rule FROM ovn_views.nb_objects GROUP BY 1) o ON o.nb_hint = f.nb_hint)")
        cols += " nb_rule"
    return Query(f"SELECT * FROM {src}{w}{ORDER}", w.params, cols,
                 flows=Flows(datapaths=dps, stage=a.stage, cookie=cookie, limit=limit, unlimited=a.all or len(w.parts) > before))


def prefix(text):
    """OVS prints cookies without leading zeros: 0x7e27c26 is UUID 07e27c26-..."""
    t = text.lower().removeprefix("0x")
    if "-" not in t:
        t = t.zfill(8)
    try:
        int(t.replace("-", ""), 16)
    except ValueError:
        raise OvnqlError(f"{text!r} is not a cookie (hex) or UUID prefix") from None
    if int(t.replace("-", ""), 16) == 0:
        raise OvnqlError("cookie 0x0 is not tied to an SB row: ovn-controller uses it for its own housekeeping flows")
    return t


# Every SB table whose UUID ovn-controller stamps on OpenFlow rules.
SOURCES = ["Logical_Flow", "Port_Binding", "Chassis", "Multicast_Group", "FDB", "MAC_Binding", "Static_MAC_Binding", "Load_Balancer",
           "Datapath_Binding", "DNS", "IGMP_Group"]


@handler(arg("cookie", metavar="0xHEX"))
def cookie(ctx, a):
    p = prefix(a.cookie)
    hits = ctx.engine.uuid_prefix("ovn_sb", SOURCES, p)
    if not hits:
        raise OvnqlError(f"no SB row matches cookie {a.cookie}. The flow may have been recompiled since you copied it")
    parts, params = [], []
    lf = [u for t, u in hits if t == "Logical_Flow"]
    if lf:
        origin = ("LEFT JOIN (SELECT nb_hint, min(nb_table) AS nb_table, string_agg(DISTINCT rule, '; ' ORDER BY rule) AS rule, min(uuid) AS nb_uuid FROM ovn_views.nb_objects GROUP BY 1) o ON o.nb_hint = f.nb_hint"
                  if ctx.engine.mode == "both" else "LEFT JOIN (SELECT NULL AS nb_hint, NULL AS nb_table, NULL AS rule, NULL AS nb_uuid) o ON false")
        parts.append(f"""SELECT f.cookie, 'ovs-ofctl dump-flows br-int cookie=' || f.cookie || '/-1' AS ovs_command, 'Logical_Flow' AS sb_table, f.sb_flow_uuid AS sb_uuid, list(DISTINCT f.datapath ORDER BY f.datapath) AS datapath, list(DISTINCT f.ovs_metadata ORDER BY f.ovs_metadata) AS ovs_metadata, f.pipeline, f.table_id, f.stage_name, f.priority,
  f.src_ip, f.dst_ip, f.proto, f.port, f.other, f.applies_to, f.result, f.actions, f.reg_match, f.reg_set, f.reg_meaning, f.nb_hint, any_value(o.nb_table) AS nb_table, any_value(o.rule) AS nb_origin, any_value(o.nb_uuid) AS nb_uuid, f.northd_source, f.raw_match
FROM ovn_views.flows_with_cookie f {origin} GROUP BY ALL""")
    for t in dict.fromkeys(t for t, _ in hits if t != "Logical_Flow"):
        us = [u for x, u in hits if x == t]
        detail = {"Port_Binding": "'port ' || logical_port", "Chassis": "'chassis ' || name", "Multicast_Group": "'multicast group ' || name", "FDB": "'learned MAC ' || mac",
                  "MAC_Binding": "'neighbor ' || ip || ' ' || mac", "Static_MAC_Binding": "'neighbor ' || ip || ' ' || mac", "Load_Balancer": "'load balancer ' || name",
                  "Datapath_Binding": "'datapath ' || external_ids['name']", "IGMP_Group": "'IGMP ' || address"}.get(t, f"'{t} row'")
        parts.append(f"SELECT '0x' || ltrim(left(_uuid, 8), '0') AS cookie, 'ovs-ofctl dump-flows br-int cookie=0x' || ltrim(left(_uuid, 8), '0') || '/-1' AS ovs_command, '{t}' AS sb_table, _uuid AS sb_uuid, {detail} AS nb_origin FROM ovn_sb.\"{t}\" WHERE _uuid IN ({', '.join('?' * len(us))})")
        params += us
    return Query(" UNION ALL BY NAME ".join(f"({p_})" for p_ in parts), params, record=len(hits) == 1, flows=Flows(uuids=lf),
                 columns=None if len(hits) == 1 else "cookie sb_table datapath stage_name priority src_ip dst_ip proto port nb_table nb_origin")


@handler(arg("--port", required=True), arg("--stage", choices=["acl", "pbr", "all"], default="all"))
def trace(ctx, a):
    rows = ctx.engine.query("SELECT switch FROM ovn_views.port_meta WHERE port = ?", [a.port])[1]
    if not rows:
        raise OvnqlError(f"no port named {a.port!r}")
    sw = rows[0]["switch"]
    rtrs = [r["router"] for r in ctx.engine.query("SELECT DISTINCT router FROM ovn_views.router_interfaces WHERE peer_switch = ? ORDER BY 1", [sw])[1]]
    want = ([sw] if a.stage != "pbr" else []) + (rtrs if a.stage != "acl" else [])
    if not want:
        raise OvnqlError(f"switch {sw!r} has no router, so there is no PBR to trace")
    rules, params = [], []
    if a.stage != "pbr":
        rules.append("SELECT 'acl' AS kind, switch AS datapath, dir, priority, action, src_ip, dst_ip, proto, port, other, sfc_group, nb_hint, term FROM ovn_views.effective_acls WHERE lport = ?")
        params.append(a.port)
    if a.stage != "acl" and rtrs:
        rules.append(f"SELECT 'pbr' AS kind, router AS datapath, 'out' AS dir, priority, action, src_ip, dst_ip, proto, port, other, NULL AS sfc_group, nb_hint, 1 AS term FROM ovn_views.router_pbr WHERE router IN ({', '.join('?' * len(rtrs))})")
        params += rtrs
    sql = f"""WITH rules AS ({' UNION ALL '.join(rules)}),
fl AS (SELECT DISTINCT d.name AS datapath, '0x' || lower(to_hex(d.tunnel_key)) AS ovs_metadata, f.external_ids['stage-hint'] AS nb_hint, '0x' || ltrim(left(f._uuid, 8), '0') AS cookie, f.external_ids['stage-name'] AS stage_name, f.table_id, f.priority AS flow_priority, f.actions
       FROM ovn_sb.Logical_Flow f JOIN ovn_x.flow_dp x ON x.flow_uuid = f._uuid JOIN ovn_x.dp d ON d.sb_datapath_uuid = x.dp_uuid),
me AS (SELECT p.chassis, c.config_lag FROM ovn_views.port_meta p LEFT JOIN ovn_views.chassis c ON c.chassis = p.chassis WHERE p.port = ?)
SELECT r.kind, r.datapath, r.dir, r.priority, r.action, r.src_ip, r.dst_ip, r.proto, r.port, r.other, r.sfc_group, r.nb_hint, CASE WHEN count(f.cookie) > 0 THEN 'compiled' ELSE 'NOT COMPILED' END AS sb_state,
       list(DISTINCT f.cookie ORDER BY f.cookie) FILTER (f.cookie IS NOT NULL) AS cookies, min(f.ovs_metadata) AS ovs_metadata, min(f.stage_name) AS stage_name, min(f.table_id) AS table_id, min(f.flow_priority) AS flow_priority,
       list(DISTINCT f.actions ORDER BY f.actions) FILTER (f.actions IS NOT NULL) AS actions,
       me.chassis, me.config_lag = 0 AS chassis_sync_ok
FROM rules r CROSS JOIN me LEFT JOIN fl f ON f.nb_hint = r.nb_hint AND f.datapath = r.datapath
GROUP BY r.kind, r.datapath, r.dir, r.priority, r.action, r.src_ip, r.dst_ip, r.proto, r.port, r.other, r.sfc_group, r.nb_hint, r.term, me.chassis, me.config_lag
ORDER BY r.kind, r.dir, r.priority DESC, r.term"""
    return Query(sql, [*params, a.port], "kind datapath dir priority action src_ip dst_ip proto port sfc_group sb_state cookies ovs_metadata stage_name chassis chassis_sync_ok",
                 flows=Flows(datapaths=ctx.engine.datapath_uuids(want), unlimited=True), empty=f"no ACL or PBR rules apply to {a.port}")
