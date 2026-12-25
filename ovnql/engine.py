"""Fetch only the tables a query needs, load them into DuckDB, run the SQL."""
from __future__ import annotations

import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

try:
    import duckdb as _duckdb
except ImportError:
    _duckdb = None

duckdb = None if os.environ.get("OVNQL_NO_DUCKDB") == "1" else _duckdb

from . import dump, ic_views, ranges, views
from .match import Names, resolve
from .ovsdb import OvsdbError, Snapshot, parse_schema

MODES = ("both", "nb", "sb")
SIDES = ("ovn_nb", "ovn_sb")
REF = re.compile(r'"?\b(ovn_nb|ovn_sb|ovn_views|ovn_x|ovn_links)\b"?\s*\.\s*"?(\w+)"?', re.I)
STRINGS = re.compile(r"'(?:[^']|'')*'|--[^\n]*|/\*.*?\*/", re.S)
MAX_FLOWS = 20000


class OvnqlError(Exception):
    pass


def ident(s):
    return '"' + s.replace('"', '""') + '"'


def refs(sql):
    return {(s.lower(), t) for s, t in REF.findall(STRINGS.sub(" ", sql))}


class Flows:
    """Server-side and two-phase narrowing for Logical_Flow, the one huge table.

    OVSDB `select` has no LIMIT, so a light scan of a few columns picks the
    rows and only those rows are then fetched in full, by UUID.
    """

    def __init__(self, datapaths=None, stage=None, cookie=None, uuids=None, limit=None, stages=None, unlimited=False, hints=False):
        self.hints = hints  # only what links a flow to its NB rule: no match, no actions
        self.datapaths, self.stage, self.cookie = datapaths, stage, cookie
        self.uuids, self.limit, self.stages, self.unlimited = uuids, limit, stages, unlimited


class Engine:
    def __init__(self, nb=None, sb=None, mode="both"):
        if mode not in MODES:
            raise OvnqlError(f"unknown mode {mode!r}: use both, nb or sb")
        self.db = {"ovn_nb": nb, "ovn_sb": sb}
        self.mode = mode
        self.max_flows = MAX_FLOWS
        base = json.loads((Path(__file__).parent / "data/baseline_schema.json").read_text())
        self._std_baseline = {s: parse_schema(base[s]) for s in SIDES}
        self._ic_baseline = {s: parse_schema(dump.IC_BASELINE_SCHEMA[s]) for s in SIDES}
        self._is_ic = None
        self._live = {}
        self.stats = {}
        self.warnings = []

    @property
    def has_duckdb(self):
        return duckdb is not None and os.environ.get("OVNQL_NO_DUCKDB") != "1"

    @property
    def is_ic(self):
        if self._is_ic is None:
            checked = False
            for s in SIDES:
                if self.active(s) and self.db[s] is not None:
                    checked = True
                    if dump.is_ic_schema(self.db[s].schema()):
                        self._is_ic = True
                        return True
            if checked:
                self._is_ic = False
        return bool(self._is_ic)

    @property
    def baseline(self):
        return self._ic_baseline if self.is_ic else self._std_baseline

    @property
    def views_mod(self):
        return ic_views if self.is_ic else views

    # -- schema ------------------------------------------------------------
    def active(self, side):
        return self.mode == "both" or side == "ovn_" + self.mode

    def live_schema(self, side):
        raw = self.db[side].schema()
        if side not in self._live or self._live[side][0] is not raw:  # new after a reconnect
            self._live[side] = (raw, parse_schema(raw))
        return self._live[side][1]

    def columns(self, side, table):
        """Server columns plus any newer columns the views know about (as NULL)."""
        live = self.live_schema(side).get(table, {}) if self.active(side) else {}
        return {**self.baseline[side].get(table, {}), **live}

    def tables(self, side):
        live = self.live_schema(side) if self.active(side) else {}
        return sorted({*self.baseline[side], *live})

    def _canon(self, side, table):
        for t in self.tables(side):
            if t.lower() == table.lower():
                return t
        raise OvnqlError(f"no table {side}.{table}. Run `show tables` for the list.")

    # -- planning ----------------------------------------------------------
    def plan(self, sql):
        """Expand views; return (base tables, view names in creation order)."""
        base, order, seen = set(), [], set()

        def walk(text):
            for schema, name in sorted(refs(text)):
                if schema in SIDES:
                    base.add((schema, self._canon(schema, name)))
                    continue
                key = (schema, name.lower())
                if key in seen:
                    continue
                seen.add(key)
                if schema == "ovn_links":
                    side, table, col = self.link(name)
                    base.add((side, table))
                    order.append((schema, name, self.link_sql(side, table, col)))
                    continue
                vmod = self.views_mod
                body = vmod.VIEWS.get(key)
                if body is None:
                    known = ", ".join(sorted(n for s, n in vmod.VIEWS if s == "ovn_views"))
                    raise OvnqlError(f"no view {schema}.{name}. Views: {known}")
                if callable(body):  # computed in Python from other tables
                    for s, t in vmod.DERIVED_NEEDS[key]:
                        base.add((s, t))
                else:
                    walk(body)
                order.append((schema, name.lower(), body))

        walk(sql)
        return base, order

    def link(self, name):
        for side in SIDES:
            pre = side[4:] + "_"
            if name.lower().startswith(pre):
                for t in self.tables(side):
                    for c, col in self.columns(side, t).items():
                        if f"{pre}{t}_{c}".lower() == name.lower() and col.ref and col.kind == "set":
                            return side, t, c
        raise OvnqlError(f"no link table ovn_links.{name}")

    def links(self):
        """Link tables turn set-of-UUID columns into joinable (parent, child) rows."""
        for side in SIDES:
            for t in self.tables(side):
                for c, col in self.columns(side, t).items():
                    if col.ref and col.kind == "set":
                        yield f"{side[4:]}_{t}_{c}", side, t, c, col.ref

    @staticmethod
    def link_sql(side, t, c):
        return f"SELECT _uuid AS parent_uuid, unnest({ident(c)}) AS child_uuid FROM {side}.{ident(t)}"

    # -- fetch -------------------------------------------------------------
    def _fetch_side(self, side, tables, flows):
        if not self.active(side) or not tables:
            return {}
        db = self.db[side]
        if db is None:
            raise OvnqlError(f"no {side} remote configured")
        live = self.live_schema(side)
        reqs, out = [], {}
        for t in sorted(tables):
            if t in live and t != "Logical_Flow":
                reqs.append((t, [], list(live[t])))
        if reqs:
            out = dict(zip([r[0] for r in reqs], db.select(reqs)))
        if "Logical_Flow" in tables and "Logical_Flow" in live:
            out["Logical_Flow"] = self._fetch_flows(db, live["Logical_Flow"], flows or Flows())
        return out

    def _fetch_flows(self, db, cols, f):
        where = [["external_ids", "includes", ["map", [["stage-name", f.stage]]]]] if f.stage else []
        light = [c for c in ("_uuid", "logical_datapath", "logical_dp_group", "pipeline", "table_id", "priority") if c in cols]
        if f.hints:
            light = [c for c in ("_uuid", "logical_datapath", "logical_dp_group", "external_ids") if c in cols]
            stage = [["external_ids", "includes", ["map", [["stage-name", "lr_in_ip_routing"]]]]]
            rows, routing = db.select([("Logical_Flow", [], light), ("Logical_Flow", stage, ["_uuid", "match"])])
            match = {r["_uuid"][1]: r["match"] for r in routing}  # routes of one interface share a hint: tell them apart by prefix
            return [{**r, "match": match[r["_uuid"][1]]} if r["_uuid"][1] in match else r for r in rows]
        need_dp = f.datapaths is not None
        if f.uuids is None:
            if f.stages:
                scans = db.select([("Logical_Flow", [["external_ids", "includes", ["map", [["stage-name", s]]]]], light)
                                   for s in f.stages])
                rows = [r for s in scans for r in s]
            else:
                rows = db.select([("Logical_Flow", where, light if need_dp or f.limit else ["_uuid"])])[0]
            if f.cookie:
                rows = [r for r in rows if r["_uuid"][1].startswith(f.cookie)]
            if need_dp:
                want = set(f.datapaths)
                groups = set()
                if "logical_dp_group" in cols:
                    for g in db.select([("Logical_DP_Group", [], ["_uuid", "datapaths"])])[0]:
                        if want & set(self._uuids(g["datapaths"])):
                            groups.add(g["_uuid"][1])
                rows = [r for r in rows if want & set(self._uuids(r["logical_datapath"]))
                        or groups & set(self._uuids(r.get("logical_dp_group", ["set", []])))]
            total = len(rows)
            if f.limit and total > f.limit:
                rows.sort(key=lambda r: (r["pipeline"] == "egress", r["table_id"], -r["priority"], r["_uuid"][1]))
                rows = rows[:f.limit]
                self.warnings.append(f"{total} flows match; showing the first {f.limit}. Use --limit N or --all.")
            elif total > self.max_flows and not f.unlimited:
                raise OvnqlError(f"this would pull {total} logical flows. Narrow it with `show flows --datapath/--stage`, "
                                 "or pass --all to fetch them anyway.")
            uuids = [r["_uuid"][1] for r in rows]
        else:
            uuids = f.uuids
        out = []
        for i in range(0, len(uuids), 2000):
            chunk = [("Logical_Flow", [["_uuid", "==", ["uuid", u]]], list(cols)) for u in uuids[i:i + 2000]]
            out += [r for rs in db.select(chunk) for r in rs]
        return out

    @staticmethod
    def _uuids(v):
        return [v[1]] if v[0] == "uuid" else [x[1] for x in v[1]]

    def fetch(self, base, flows=None):
        todo = {s: {t for side, t in base if side == s} for s in SIDES}
        with ThreadPoolExecutor(2) as pool:  # NB and SB in parallel, each one snapshot
            jobs = {s: pool.submit(self._fetch_side, s, todo[s], flows) for s in SIDES}
            try:
                got = {s: j.result() for s, j in jobs.items()}
            except OvsdbError as e:
                raise OvnqlError(str(e)) from e
        data = {}
        for side in SIDES:
            for t in todo[side]:
                cols = self.columns(side, t)
                data[side, t] = [{c: col.load(r[c]) if c in r else col.load(["set", []]) for c, col in cols.items()}
                                 for r in got[side].get(t, [])]
        return data

    # -- run ---------------------------------------------------------------
    def _check(self, sql):
        """User SQL must be one SELECT and must respect the mode."""
        if not self.has_duckdb:
            raise OvnqlError("SQL queries require duckdb (`pip install duckdb`)")
        try:
            st = duckdb.extract_statements(sql)
        except duckdb.Error as e:
            raise OvnqlError(str(e)) from e
        if len(st) != 1 or st[0].type != duckdb.StatementType.SELECT:
            raise OvnqlError("only a single SELECT statement is allowed")
        for schema, _ in refs(sql):
            if schema in SIDES and not self.active(schema):
                raise OvnqlError(f"{schema}.* is not available in --mode {self.mode}")

    @staticmethod
    def _insert(con, target, cols, rows):
        spec = json.dumps([{c: _js(t) for c, t in cols.items()}])
        for i in range(0, len(rows), 5000):
            con.execute(f"INSERT INTO {target} SELECT unnest(from_json(?::JSON, ?), max_depth := 2)",
                        [json.dumps(rows[i:i + 5000]), spec])

    def connect(self, base, order, flows=None, empty=False):
        data = {k: [] for k in base} if empty else self.fetch(base, flows)
        self.stats = {f"{s}.{t}": len(r) for (s, t), r in data.items()}
        con = duckdb.connect(config={"enable_external_access": "false", "threads": "2"})
        con.execute("SET python_enable_replacements=false")
        ranges.register(con)
        # "10.0.0.1:80", "[fd00::1]:80" or a bare address -> host, port
        con.execute("CREATE MACRO lb_host(x) AS CASE WHEN x LIKE '[%' THEN regexp_extract(x, '^.(.*)\\]', 1) WHEN regexp_matches(x, '^[^:]*:[0-9]+$') THEN split_part(x, ':', 1) ELSE x END")
        con.execute("CREATE MACRO lb_port(x) AS CASE WHEN regexp_matches(x, '(^[^:]*|\\]):[0-9]+$') THEN regexp_extract(x, '([0-9]+)$', 1) ELSE 'any' END")
        for s in (*SIDES, "ovn_views", "ovn_x", "ovn_links"):
            con.execute(f"CREATE SCHEMA {s}")
        for (side, t), rows in data.items():
            cols = {c: col.sql for c, col in self.columns(side, t).items()}
            target = f"{side}.{ident(t)}"
            con.execute(f"CREATE TABLE {target} ({', '.join(f'{ident(c)} {k}' for c, k in cols.items())})")
            self._insert(con, target, cols, rows)
        names = None
        for schema, name, body in order:
            if callable(body):
                if not self.is_ic:
                    names = names or build_names(data)
                cols, rows = body(data, names)
                con.execute(f"CREATE TABLE {schema}.{ident(name)} ({', '.join(f'{ident(c)} {k}' for c, k in cols.items())})")
                self._insert(con, f"{schema}.{ident(name)}", cols, rows)
            else:
                con.execute(f"CREATE VIEW {schema}.{ident(name)} AS {body}")
        con.execute("SET lock_configuration=true")
        return con

    @staticmethod
    def _hints_suffice(sql, order):
        """NB/SB comparison needs no flow bodies, which makes it far cheaper."""
        linkers = {"hint_flows", "route_flows", "flow_dp"}
        names = {n for _, n, _ in order}
        texts = [sql] + [b for _, n, b in order if isinstance(b, str) and n not in linkers]
        direct = "flow_terms" in names or any(("ovn_sb", "logical_flow") in {(s, t.lower()) for s, t in refs(x)} for x in texts)
        return Flows(hints=True) if names & linkers and not direct else None

    def query(self, sql, params=None, flows=None, user=False):
        """Run one SELECT. Returns (column names, rows as dicts)."""
        self.warnings = []
        if user:
            self._check(sql)
        base, order = self.plan(sql)
        flows = None if self.is_ic else (self._hints_suffice(sql, order) or flows)
        con = self.connect(base, order, flows)
        try:
            cur = con.execute(sql, params or [])
            names = [d[0] for d in cur.description]
            return names, [dict(zip(names, r)) for r in cur.fetchall()]
        except duckdb.Error as e:
            raise OvnqlError(str(e)) from e
        finally:
            con.close()

    def describe(self, sql):
        """[(column, type)] without fetching rows."""
        base, order = self.plan(sql)
        con = self.connect(base, order, empty=True)
        try:
            return [r[:2] for r in con.execute(f"DESCRIBE {sql}").fetchall()]
        finally:
            con.close()

    def query_df(self, sql, params=None, flows=None):
        self._check(sql)
        base, order = self.plan(sql)
        con = self.connect(base, order, None if self.is_ic else (self._hints_suffice(sql, order) or flows))
        try:
            return con.execute(sql, params or []).df()
        except duckdb.Error as e:
            raise OvnqlError(str(e)) from e
        finally:
            con.close()

    # -- helpers for handlers ---------------------------------------------
    def datapath_uuids(self, names):
        """SB datapath UUIDs for switch/router names (or NB/SB UUIDs)."""
        rows = self.query("SELECT _uuid, external_ids FROM ovn_sb.Datapath_Binding")[1]
        hit = {}
        for r in rows:
            ids = r["external_ids"] or {}
            keys = {r["_uuid"], ids.get("name"), ids.get("name2"), ids.get("logical-switch"), ids.get("logical-router")}
            for n in names:
                if n in keys:
                    hit.setdefault(n, []).append(r["_uuid"])
        for n in names:
            if n not in hit:
                have = ", ".join(sorted((r["external_ids"] or {}).get("name", "?") for r in rows)[:20])
                raise OvnqlError(f"no datapath named {n!r}. Known: {have}")
        return [u for us in hit.values() for u in us]

    def flow_bodies(self, prefixes):
        """(uuid, stage, table, match, actions) for flows whose UUID starts with one of the 8-digit prefixes."""
        db = self.db["ovn_sb"]
        hit = [r["_uuid"][1] for r in db.select([("Logical_Flow", [], ["_uuid"])])[0] if r["_uuid"][1][:8] in prefixes]
        cols = ["_uuid", "table_id", "match", "actions", "external_ids"]
        rows = [r for rs in (db.select([("Logical_Flow", [["_uuid", "==", ["uuid", u]]], cols) for u in hit]) if hit else []) for r in rs]
        return [(r["_uuid"][1], dict(r["external_ids"][1]).get("stage-name"), r["table_id"], r["match"], r["actions"]) for r in rows]

    def uuid_prefix(self, side, tables, prefix):
        live = self.live_schema(side)
        tables = [t for t in tables if t in live]
        found = self.db[side].select([(t, [], ["_uuid"]) for t in tables])
        return [(t, r["_uuid"][1]) for t, rows in zip(tables, found) for r in rows if r["_uuid"][1].startswith(prefix)]


def _js(t):
    if t.startswith("STRUCT("):
        return dict(f.split(" ", 1) for f in t[7:-1].split(", "))
    return [t[:-2]] if t.endswith("[]") else t


IPISH = re.compile(r"^[0-9A-Fa-f:.]+(/\d+)?$")


def split_address(entry):
    """'MAC ip ip' / 'unknown' / 'dynamic' -> (mac, ips)."""
    mac, ips = None, []
    for w in entry.split():
        if re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", w):
            mac = w
        elif IPISH.match(w) and ("." in w or ":" in w):
            ips.append(ranges.ip_norm(w.split("/")[0]))
    return mac, ips


def port_addresses(data):
    """Port name -> (macs, ips, unknown?) from NB, else SB."""
    out = {}
    lrp = {r["name"]: r for r in data.get(("ovn_nb", "Logical_Router_Port"), [])}
    for r in data.get(("ovn_nb", "Logical_Switch_Port"), []):
        entries = list(r["addresses"]) + ([r["dynamic_addresses"]] if r["dynamic_addresses"] else [])
        macs, ips, unknown = [], [], False
        for e in entries:
            unknown |= e.strip() == "unknown"
            if e.strip() == "router":
                peer = lrp.get(r["options"].get("router-port"))
                if peer:
                    macs.append(peer["mac"])
                    ips += [ranges.ip_norm(n.split("/")[0]) for n in peer["networks"]]
                continue
            m, i = split_address(e)
            macs += [m] if m else []
            ips += i
        out[r["name"]] = (list(dict.fromkeys(macs)), list(dict.fromkeys(ips)), unknown)
    for r in data.get(("ovn_sb", "Port_Binding"), []):
        if r["logical_port"] in out:
            continue
        macs, ips, unknown = [], [], False
        for e in r.get("mac") or []:
            unknown |= e.strip() == "unknown"
            m, i = split_address(e)
            macs += [m] if m else []
            ips += i
        out[r["logical_port"]] = (macs, ips, unknown)
    return out


def build_names(data):
    ports = port_addresses(data)
    ips = {p: v[1] for p, v in ports.items()}
    by_uuid = {r["_uuid"]: r["name"] for r in data.get(("ovn_nb", "Logical_Switch_Port"), [])}
    groups, sets = {}, {}
    # SB first (it also holds sets northd generates); NB intent then wins.
    for r in data.get(("ovn_sb", "Address_Set"), []):
        sets[r["name"]] = list(r["addresses"])
    for r in data.get(("ovn_sb", "Port_Group"), []):
        groups[r["name"]] = list(r["ports"])
        # SB names are "<datapath key>_<group>"; flows use the plain name.
        plain = re.sub(r"^\d+_", "", r["name"])
        groups[plain] = list(dict.fromkeys(groups.get(plain, []) + list(r["ports"])))
    for r in data.get(("ovn_nb", "Address_Set"), []):
        sets[r["name"]] = list(r["addresses"])
    for r in data.get(("ovn_nb", "Port_Group"), []):
        members = [by_uuid[u] for u in r["ports"] if u in by_uuid]
        groups[r["name"]] = members
        every = [i for m in members for i in ips.get(m, [])]
        sets.setdefault(r["name"] + "_ip4", [i for i in every if ":" not in i])
        sets.setdefault(r["name"] + "_ip6", [i for i in every if ":" in i])
    names = Names(sets, groups, ips)
    names.ports = ports
    return names


def match_terms(texts, names):
    rows = []
    for text in texts:
        for n, t in enumerate(resolve(text, names)):
            rows.append({"match": text, "term": n + 1, **t})
    return rows
