"""Auto Ontology connector for live OVN, backed by ovnql.

Connection string:
    ovsdb://?nb=tcp:10.0.0.5:6641&sb=tcp:10.0.0.5:6642[&mode=both|nb|sb]
Optional: private_key, certificate, ca_cert (paths, for ssl: remotes), timeout,
max_flows (default 20000: larger Logical_Flow reads are refused).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from urllib.parse import parse_qs, urlparse

import pandas as pd

from auto_ontology.connectors.base import SQLDatabase

try:  # the copy that install.py places next to this file
    from auto_ontology.connectors._ovnql import describe, views
    from auto_ontology.connectors._ovnql.engine import SIDES, Engine
    from auto_ontology.connectors._ovnql.ovsdb import Remote
except ImportError:
    from ovnql import describe, views
    from ovnql.engine import SIDES, Engine
    from ovnql.ovsdb import Remote

# Worked examples for the semantic compiler: cookies, plain-IP ACLs, SFC, routing.
EXAMPLES = [
    "SELECT entity, dir, priority, action, label, ct_label FROM ovn_views.acls WHERE label IS NOT NULL",
    "SELECT entity, priority, action, src_ip, port FROM ovn_views.switch_acls WHERE switch = 'web' AND dir = 'in' AND port_match(port, '8005') AND ip_match(src_ip, '10.0.77.7') ORDER BY tier, priority DESC",
    "SELECT entity, dir, priority, action, src_ip, dst_ip, proto, port FROM ovn_views.acls WHERE scope = 'switch' ORDER BY priority DESC",
    "SELECT dir, priority, action, src_ip, dst_ip, port FROM ovn_views.effective_acls WHERE lport = 'web1'",
    "SELECT router, priority, action, src_ip, dst_ip, next_hop_ip FROM ovn_views.router_pbr ORDER BY router, priority DESC",
    "SELECT switch, subnet, tunnel_key, ports_up, ports_total FROM ovn_views.switch_meta",
    "SELECT router, gateway_chassis, static_routes_count, pbr_count FROM ovn_views.router_meta",
    "SELECT router, prefix, origin, next_hop_ip, interface, next_hop_device FROM ovn_views.route_table WHERE state = 'active'",
    "SELECT router, interface, neighbor_type, neighbor, neighbor_ip FROM ovn_views.router_neighbors",
    "SELECT sfc_group, mode, active_function, state FROM ovn_views.sfc_groups",
    "SELECT src_ip, dst_ip, request_path, reply_path FROM ovn_views.sfc_paths",
    "SELECT datapath, stage_name, priority, actions, nb_hint FROM ovn_views.flows_with_cookie WHERE cookie = '0x7e27c26'",
    "SELECT plain_ip, port_name, switch, chassis, tunnel_ip FROM ovn_views.port_lineage WHERE port_group_name = 'pg_web'",
]


class OVNDatabase(SQLDatabase):
    def __init__(self, connection_string: str) -> None:
        q = {k: v[-1] for k, v in parse_qs(urlparse(connection_string).query).items()}
        tls = {k: q.get(k) for k in ("private_key", "certificate", "ca_cert")}
        timeout = float(q.get("timeout", 30))
        mode = q.get("mode", "both")
        for side in ("nb", "sb"):
            if mode in ("both", side) and not q.get(side):
                raise ValueError(f"ovsdb:// connection string needs {side}=REMOTE")
        self.engine = Engine(Remote(q.get("nb", ""), "OVN_Northbound", timeout, tls), Remote(q.get("sb", ""), "OVN_Southbound", timeout, tls), mode)
        self.engine.max_flows = int(q.get("max_flows", self.engine.max_flows))

    @property
    def dialect(self) -> str:
        return "duckdb"

    @property
    def database_name(self) -> str:
        return "ovn"

    def execute(self, sql: str, parameters: Optional[list] = None) -> pd.DataFrame:
        return self.engine.query_df(sql.strip().rstrip(";"), parameters)

    def _sides(self):
        return [s for s in SIDES if self.engine.active(s)]

    def _links(self):
        return [x for x in self.engine.links() if self.engine.active(x[1])]

    def get_tables(self) -> pd.DataFrame:
        rows = [(s, t, "base table") for s in self._sides() for t in self.engine.tables(s)]
        rows += [("ovn_links", n, "base table") for n, *_ in self._links()]
        rows += [(s, n, "view") for s, n in views.VIEWS if s == "ovn_views"]
        return pd.DataFrame([(*r, describe.table(r[0], r[1])) for r in rows], columns=["table_schema", "table_name", "table_type", "description"])

    def get_columns(self) -> pd.DataFrame:
        rows = []
        for s in self._sides():
            for t in self.engine.tables(s):
                rows += [(s, t, c, k.sql, bool(k.optional and k.kind == "scalar")) for c, k in self.engine.columns(s, t).items()]
        for n, *_ in self._links():
            rows += [("ovn_links", n, c, "VARCHAR", False) for c in ("parent_uuid", "child_uuid")]
        for s, n in views.VIEWS:
            if s == "ovn_views":
                d = self.engine.describe(f"SELECT * FROM {s}.{n}")
                rows += [(s, n, c, t, True) for c, t in d]
        order: dict = {}
        out = []
        for s, t, c, kind, null in rows:
            order[s, t] = order.get((s, t), 0) + 1
            out.append((s, t, c, order[s, t], kind, null, describe.column(s, t, c)))
        return pd.DataFrame(out, columns=["table_schema", "table_name", "column_name", "ordinal_position", "data_type", "is_nullable", "description"])

    def get_views(self) -> pd.DataFrame:
        rows = [(s, n, "-- computed by ovnql" if callable(b) else b.strip()) for (s, n), b in views.VIEWS.items() if s == "ovn_views"]
        return pd.DataFrame(rows, columns=["table_schema", "table_name", "view_definition"])

    def get_pks(self) -> pd.DataFrame:
        rows = [(s, t, "_uuid", 1) for s in self._sides() for t in self.engine.tables(s)]
        return pd.DataFrame(rows, columns=["table_schema", "table_name", "column_name", "ordinal_position"])

    def get_fks(self) -> pd.DataFrame:
        rows = []
        for s in self._sides():
            for t in self.engine.tables(s):
                rows += [(s, t, c, s, k.ref, "_uuid") for c, k in self.engine.columns(s, t).items() if k.ref and k.kind == "scalar"]
        for name, side, table, _, ref in self._links():
            rows += [("ovn_links", name, "parent_uuid", side, table, "_uuid"), ("ovn_links", name, "child_uuid", side, ref, "_uuid")]
        return pd.DataFrame(rows, columns=["table_schema", "table_name", "column_name", "referenced_schema", "referenced_table", "referenced_column"])

    def get_queries(self, hours: int = 24) -> pd.DataFrame:
        now = datetime.now(timezone.utc)
        return pd.DataFrame([(now, q) for q in EXAMPLES], columns=["end_time", "query_text"])

    def close(self) -> None:
        for db in self.engine.db.values():
            db.close()
