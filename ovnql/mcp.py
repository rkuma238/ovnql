"""MCP server on stdio (JSON-RPC 2.0, one message per line), standard library only.

Three read-only tools reach everything the CLI can. Connection flags are fixed
when the server starts, so a client cannot redirect it to another database.
"""
from __future__ import annotations

import json
import sys

from . import __version__, forest
from .cli import leaf_parser, run, shared, split
from .engine import OvnqlError
from .ovsdb import OvsdbError
from .render import to_json

VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
LIMIT = 200
MODE = {"type": "string", "enum": ["both", "nb", "sb"], "description": "Which databases to use. Default both."}
ROWS = {"type": "integer", "minimum": 1, "description": f"Maximum rows returned. Default {LIMIT}."}


def commands():
    out = []
    for path, leaf in forest.leaves():
        if path != ("sql",):
            use = " ".join(leaf_parser(path, leaf, leaf.load()).format_usage().split()).removeprefix("usage: ovnql ")
            out.append(f"{use} : {leaf.help}")
    return "\n".join(out)


def tools():
    ro = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
    return [
        {"name": "ovn_show", "annotations": ro, "description": "Run one read-only ovnql command against live OVN and get JSON rows. IP lists use '!' for "
         "exclusions, 'any' and 'none'. Rules carry cookies and registers (add --no-regs for shorter output). `show label` decodes conntrack labels. To find rules for some traffic use --from-ip, --to-ip, --port-number, --from-port, --proto; IPs may be subnets or a-b ranges, ports may be ranges. resolution=partial means `other` holds further conditions. dir in = to the port, out = from the port. "
         "Extra flags on any command: --match \"SQL condition\", --sort COL[:desc], --fields a,b.\nCommands:\n" + commands(),
         "inputSchema": {"type": "object", "required": ["command"], "properties": {
             "command": {"type": "string", "description": "For example: show acl --port web1 --dir in"}, "mode": MODE, "limit": ROWS}}},
        {"name": "ovn_sql", "annotations": ro, "description": "Run one DuckDB SELECT over live OVN: ovn_nb.<Table>, ovn_sb.<Table> (OVSDB names), ovn_views.<view> "
         "and ovn_links.<nb|sb>_<Table>_<column> (parent_uuid, child_uuid). Maps: external_ids['key']. Rules use lists with ranges, so test them with ip_match(src_ip, '10.0.0.5'), ip_match(dst_ip, '10.0.0.0/24'), port_match(port, '8005' or '8000-8100'), proto_match(proto, 'tcp'); NULL means undecidable. Prefer ovn_views.",
         "inputSchema": {"type": "object", "required": ["query"], "properties": {"query": {"type": "string"}, "mode": MODE, "limit": ROWS}}},
        {"name": "ovn_schema", "annotations": ro, "description": "Without arguments, list every table and view. With a table name, list its columns.",
         "inputSchema": {"type": "object", "properties": {"table": {"type": "string", "description": "For example ovn_views.acls"}}}},
    ]


def call(engine, name, a):
    if name == "ovn_show":
        words = split(a["command"])
        if words[:1] == ["ovnql"]:
            words = words[1:]
        if words and words[0] not in ("show", "sh", "verify", "check", "test", "trace"):
            raise OvnqlError("ovn_show only runs `show ...`, `verify ...` or `trace ...` commands; use ovn_sql for SQL")
    elif name == "ovn_sql":
        words = ["sql", "--", a["query"]]
    elif name == "ovn_schema":
        words = ["show", "schema", a["table"]] if a.get("table") else ["show", "tables"]
    else:
        raise KeyError(name)
    if name == "ovn_sql":
        opts, rest = shared().parse_args([]), words
    else:
        opts, rest = shared().parse_known_args(words)
    if any((opts.nb, opts.sb, opts.nb_dump, opts.sb_dump, opts.ic, opts.demo, opts.snapshot, opts.private_key, opts.certificate, opts.ca_cert)):
        raise OvnqlError("connection flags are fixed by the server")
    opts.format = "json"
    was, engine.mode = engine.mode, a.get("mode") or opts.mode or engine.mode
    try:
        r = run(rest, opts, engine)
    finally:
        engine.mode = was
    if "sql_only" in r:
        return {"sql": r["sql_only"]}
    cap = a.get("limit") or opts.limit or (LIMIT if name != "ovn_schema" else 1000)
    rows = [{n: x[n] for n in r["names"]} for x in r["rows"][:cap]]
    out = {"mode": r["mode"], "row_count": len(r["rows"]), "rows": rows}
    notes = list(r["warnings"]) + ([f"showing {cap} of {len(r['rows'])} rows; raise limit or narrow the query"] if len(r["rows"]) > cap else [])
    if not r["rows"] and r["empty"]:
        notes.append(r["empty"])
    if notes:
        out["notes"] = notes
    return out


def handle(engine, m):
    method, p = m.get("method"), m.get("params") or {}
    if method == "initialize":
        v = p.get("protocolVersion")
        return {"protocolVersion": v if v in VERSIONS else VERSIONS[0], "capabilities": {"tools": {}}, "serverInfo": {"name": "ovnql", "version": __version__},
                "instructions": "Read-only view of a live OVN network. Start with `show drift` for problems, `show port NAME` for one port, `show trace --port NAME` for rule-to-flow checks."}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": tools()}
    if method == "tools/call":
        try:
            text = to_json(call(engine, p["name"], p.get("arguments") or {}), None)
            return {"content": [{"type": "text", "text": text}], "structuredContent": json.loads(text), "isError": False}
        except (OvnqlError, OvsdbError) as e:
            return {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}
    raise LookupError(method)


def serve(engine, inp=None, out=None):
    inp, out = inp or sys.stdin, out or sys.stdout
    for line in inp:
        if not line.strip():
            continue
        mid = None
        try:
            m = json.loads(line)
            mid = m.get("id")
            if mid is None:
                continue  # notification
            reply = {"result": handle(engine, m)}
        except json.JSONDecodeError as e:
            reply = {"error": {"code": -32700, "message": str(e)}}
        except LookupError as e:
            known = isinstance(e, KeyError)
            reply = {"error": {"code": -32602 if known else -32601, "message": f"{'unknown tool or missing argument' if known else 'unknown method'}: {e}"}}
        except Exception as e:  # keep serving
            reply = {"error": {"code": -32603, "message": f"{type(e).__name__}: {e}"}}
        out.write(json.dumps({"jsonrpc": "2.0", "id": mid, **reply}) + "\n")
        out.flush()
    return 0
