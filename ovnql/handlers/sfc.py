"""Service function chaining: Network_Function_Group -> Network_Function -> ports."""
from ..engine import Flows
from . import DIR, SW, TRAFFIC, Query, Where, add_traffic, arg, handler, with_sb

STAGES = ["ls_in_pre_network_function", "ls_in_network_function", "ls_out_pre_network_function", "ls_out_network_function"]
NONE = "no network function groups configured (needs OVN 25.09+)"


@handler(arg("name", nargs="?"))
def groups(ctx, a):
    w = Where().add(a.name, "sfc_group = ?")
    return Query(f"SELECT * FROM ovn_views.sfc_groups{w} ORDER BY sfc_group", w.params,
                 "sfc_group id mode network_functions active_function active_chassis active_health fallback state acl_count", empty=NONE)


@handler(arg("--group", metavar="NFG"))
def functions(ctx, a):
    w = Where().add(a.group, "list_contains(groups, ?)")
    return Query(f"SELECT * FROM ovn_views.sfc_functions{w} ORDER BY id", w.params,
                 "network_function id switch ovs_metadata inport inport_key outport outport_key inport_chassis inport_up outport_up health groups active_in ports_configured", empty=NONE)


@handler(arg("--group", metavar="NFG"), arg("--port", help="only rules that apply to this port"), DIR, *TRAFFIC)
def path(ctx, a):
    w = Where().add(a.group, "sfc_group = ?").add(a.dir, "dir = ?")
    w.add(a.port, "acl_uuid IN (SELECT uuid FROM ovn_views.effective_acls WHERE lport = ?)")
    add_traffic(w, a)
    q = Query(f"SELECT * FROM ovn_views.sfc_paths{w} ORDER BY sfc_group, dir, priority DESC", w.params,
                 "sfc_group mode dir priority src_ip dst_ip proto port state request_path reply_path other", empty="no ACL sends traffic to a network function group")
    return with_sb(q) if ctx.engine.mode == "both" else q


@handler(SW)
def flows(ctx, a):
    w = Where().add(a.sw, "datapath = ?")
    dps = ctx.engine.datapath_uuids([a.sw]) if a.sw else None
    w.parts.append("stage_name IN (" + ", ".join(f"'{s}'" for s in STAGES) + ")")
    return Query(f"SELECT * FROM ovn_views.flows_with_cookie{w} ORDER BY datapath, pipeline DESC, table_id, priority DESC", w.params,
                 "cookie datapath stage_name table_id priority other actions", flows=Flows(datapaths=dps, stages=STAGES, unlimited=True), empty="no SFC flows")
