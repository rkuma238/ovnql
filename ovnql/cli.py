"""Command line: parse shared flags, walk the forest, run one handler."""
from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shlex
import sys
from pathlib import Path

from . import __version__, dump, forest, regs
from .engine import MODES, Engine, OvnqlError, ident
from .ovsdb import OvsdbError, Remote, Snapshot, load_snapshot, take_snapshot
from .render import register_notes, render, to_json

FORMATS = ("table", "json", "ndjson", "csv")
DEMO = Path(__file__).parent / "data/demo.json.gz"


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise OvnqlError(f"{message}\n{self.format_usage().strip()}")


def shared():
    p = Parser(prog="ovnql", add_help=False, allow_abbrev=False)
    c = p.add_argument_group("connection")
    c.add_argument("--nb", metavar="REMOTE|FILE", help="NB remote (unix:/tcp:/ssl:) or ovsdb-client dump file; default $OVN_NB_DB")
    c.add_argument("--sb", metavar="REMOTE|FILE", help="SB remote or ovsdb-client dump file; default $OVN_SB_DB")
    c.add_argument("--nb-dump", metavar="FILE", help="NB `ovsdb-client dump` text file (standard OVN or OVN-IC)")
    c.add_argument("--sb-dump", metavar="FILE", help="SB `ovsdb-client dump` text file (standard OVN or OVN-IC)")
    c.add_argument("--ic", action="store_true", help="prefer OVN-IC databases ($OVN_IC_NB_DB / $OVN_IC_SB_DB, default unix sockets)")
    c.add_argument("--demo", action="store_true", help="use the bundled snapshot instead of a live OVN")
    c.add_argument("--snapshot", metavar="FILE", help="use a file written by `ovnql snapshot FILE`")
    c.add_argument("--timeout", type=float, metavar="SEC")
    c.add_argument("--private-key")
    c.add_argument("--certificate")
    c.add_argument("--ca-cert")
    o = p.add_argument_group("output (works with every command)")
    o.add_argument("--mode", choices=MODES, help="both (default), nb or sb; the other database is never contacted")
    o.add_argument("--format", choices=FORMATS)
    o.add_argument("--json", dest="format", action="store_const", const="json", help="same as --format json")
    o.add_argument("--fields", metavar="A,B", help="columns to show")
    o.add_argument("--match", metavar="EXPR", help="SQL condition on the output columns, e.g. \"priority > 500\"")
    o.add_argument("--sort", metavar="COL[:desc]")
    o.add_argument("--limit", type=int, metavar="N")
    o.add_argument("--raw", action="store_true", help="also show raw OVN match expressions")
    o.add_argument("--wide", action="store_true", help="all columns")
    o.add_argument("--full", action="store_true", help="do not shorten long cells")
    o.add_argument("--regs", action="store_true", help="show registers even for very long lists")
    o.add_argument("--no-regs", action="store_true", help="leave registers out (faster)")
    o.add_argument("--show-sql", action="store_true", help="print the SQL behind the command instead of running it")
    o.add_argument("-h", "--help", action="store_true")
    return p


class Context:
    def __init__(self, engine, opts):
        self.engine, self.opts, self.limit, self.user_sql = engine, opts, opts.limit, False


def literal(v):
    return str(v) if isinstance(v, (int, float)) else "'" + str(v).replace("'", "''") + "'"


def inline(sql, params):
    """SQL with its parameters written in, ready to paste into `ovnql sql`."""
    it = iter(params)
    return re.sub(r"'(?:[^']|'')*'|\?", lambda m: literal(next(it)) if m[0] == "?" else m[0], sql)


def make_engine(o):
    path = DEMO if o.demo else o.snapshot
    if path:
        try:
            snap = load_snapshot(path)
        except (OSError, ValueError) as e:
            raise OvnqlError(f"cannot read snapshot: {e}") from e
        e = Engine(Snapshot(snap["nb"]), Snapshot(snap["sb"]), o.mode or "both")
        e.endpoints = {"NB": "demo snapshot" if o.demo else str(path), "SB": "demo snapshot" if o.demo else str(path)}
        return e
    tls = {"private_key": o.private_key, "certificate": o.certificate, "ca_cert": o.ca_cert}
    ic_flag = bool(getattr(o, "ic", False))
    nb_env = os.environ.get("OVN_IC_NB_DB") if ic_flag else os.environ.get("OVN_NB_DB")
    sb_env = os.environ.get("OVN_IC_SB_DB") if ic_flag else os.environ.get("OVN_SB_DB")
    nb_spec = getattr(o, "nb_dump", None) or o.nb or nb_env
    sb_spec = getattr(o, "sb_dump", None) or o.sb or sb_env
    nb_is_dump = bool(getattr(o, "nb_dump", None)) or dump.is_dump_path(nb_spec)
    sb_is_dump = bool(getattr(o, "sb_dump", None)) or dump.is_dump_path(sb_spec)
    mode = o.mode
    if not mode:
        if nb_is_dump and not sb_spec:
            mode = "nb"
        elif sb_is_dump and not nb_spec:
            mode = "sb"
        else:
            mode = "both"
    t = o.timeout or 30
    nb = nb_spec or ("unix:/var/run/ovn/ovn_ic_nb_db.sock" if ic_flag else "unix:/var/run/ovn/ovnnb_db.sock")
    sb = sb_spec or ("unix:/var/run/ovn/ovn_ic_sb_db.sock" if ic_flag else "unix:/var/run/ovn/ovnsb_db.sock")
    nb_primary, nb_fallback = ("OVN_IC_Northbound", ("OVN_Northbound",)) if ic_flag else ("OVN_Northbound", ("OVN_IC_Northbound",))
    sb_primary, sb_fallback = ("OVN_IC_Southbound", ("OVN_Southbound",)) if ic_flag else ("OVN_Southbound", ("OVN_IC_Southbound",))
    nb_db = dump.load_dump(nb, "ovn_nb") if (nb_is_dump and mode in ("both", "nb")) else (None if nb_is_dump else Remote(nb, nb_primary, t, tls, fallbacks=nb_fallback))
    sb_db = dump.load_dump(sb, "ovn_sb") if (sb_is_dump and mode in ("both", "sb")) else (None if sb_is_dump else Remote(sb, sb_primary, t, tls, fallbacks=sb_fallback))
    e = Engine(nb_db, sb_db, mode)
    e.endpoints = {"NB": nb if mode in ("both", "nb") else "(not read)", "SB": sb if mode in ("both", "sb") else "(not read)"}
    return e


def leaf_parser(path, leaf, fn):
    p = Parser(prog="ovnql " + " ".join(path), description=leaf.help, add_help=False, allow_abbrev=False)
    for names, kw in fn.args:
        p.add_argument(*names, **kw)
    return p


def run(words, opts, engine):
    """Run one command. Returns a dict with names, rows, sql, warnings, record, empty."""
    path, leaf, rest = forest.resolve(words)
    if engine.is_ic:
        if not leaf.ic:
            raise OvnqlError(
                f"`{' '.join(path)}` is for standard OVN NB/SB, not OVN-IC databases. "
                "Try: show sw, show az, show gateways, show ports, show port, show routes, show tunnels, show address-sets, show config, show sync, show drift, show find, show label, show all, show tables, show schema, or sql."
            )
        fn = leaf.load() if leaf.ic == "same" else leaf.load(leaf.ic)
    else:
        fn = leaf.load()
    args = leaf_parser(path, leaf, fn).parse_args(rest)
    missing = [s for s in leaf.needs if not engine.active("ovn_" + s)]
    if missing and not engine.is_ic and leaf.sb and engine.mode == "sb":
        fn = leaf.load(leaf.sb)
    elif missing:
        raise OvnqlError(f"`{' '.join(path)}` needs the {missing[0].upper()} database, which --mode {engine.mode} does not read. Use --mode both" + ("" if len(leaf.needs) > 1 else f" or {missing[0]}"))
    ctx = Context(engine, opts)
    if not engine.has_duckdb:
        from . import pyengine
        return pyengine.run_pure(path, args, opts, engine)
    q = fn(ctx, args)
    sql, params = q.sql, q.params
    if opts.match or opts.sort or (opts.limit is not None):
        sql = f"SELECT * FROM ({sql})"
        if opts.match:
            sql += f" WHERE ({opts.match})"
        if opts.sort:
            col, _, way = opts.sort.partition(":")
            sql += f" ORDER BY {ident(col)}" + (" DESC" if way == "desc" else "")
        if opts.limit is not None:
            sql += f" LIMIT {opts.limit}"
        if opts.match:  # user text: hold it to the same rules as `sql`
            engine._check(inline(sql, params) if params else sql)
    if opts.show_sql:
        return {"sql_only": inline(sql, params)}
    names, rows = engine.query(sql, params, q.flows, user=ctx.user_sql)
    if engine.mode == "both" and not engine.is_ic and not ctx.user_sql and not opts.no_regs and regs.attach(engine, rows, opts.regs) and any("registers" in r for r in rows):
        names = [*names, "registers"]
        for r in rows:
            r.setdefault("registers", [])
    if q.record and not rows:
        raise OvnqlError(f"nothing found for {' '.join(rest)!r}")
    if opts.fields:
        want = [f.strip() for f in opts.fields.split(",")]
        bad = [f for f in want if f not in names]
        if bad:
            raise OvnqlError(f"no column {', '.join(bad)}. Columns: {', '.join(names)}")
        shown = want
    elif (opts.format or "table") == "table" and q.columns and not q.record and not opts.wide:
        shown = [c for c in q.columns if c in names]
        if "port" in shown and "hostname" in names and "hostname" not in shown and any(r["hostname"] for r in rows):
            shown.insert(shown.index("port") + 1, "hostname")
        if "port" in shown and "src_port" in names and any(r["src_port"] not in (None, [], ["any"]) for r in rows):
            shown.insert(shown.index("port"), "src_port")  # never hide a source-port condition
        if "external_ids" in names and "external_ids" not in shown and any(r["external_ids"] for r in rows):
            shown.append("external_ids")  # the tags people put on objects
        if opts.raw:
            shown += [c for c in ("match", "raw_match") if c in names]
    else:
        shown = [n for n in names if not (n == "registers" and (opts.format or "table") == "table")]
    return {"names": shown, "rows": rows, "sql": inline(sql, params), "warnings": engine.warnings, "mode": engine.mode, "inline_regs": q.inline_regs, "record": q.record and not opts.fields, "empty": q.empty,
            "text": q.text if not (opts.fields or opts.wide or opts.raw) else None}


def usage(words=(), ic=False):
    if words:
        path, leaf, _ = forest.resolve([w for w in words if not w.startswith("-")])
        fn = leaf.load(leaf.ic) if ic and leaf.ic and leaf.ic != "same" else leaf.load()
        return leaf_parser(path, leaf, fn).format_help() + "\nShared flags: run `ovnql --help`."
    out = [f"ovnql {__version__}: read-only SQL and show commands over live OVN or dump files", "",
           "usage: ovnql [flags]                 interactive shell", "       ovnql show <noun> [flags]", "       ovnql verify <from> <to> [flags]", "       ovnql trace <from> <to> [flags]", "       ovnql sql \"SELECT ...\" [flags]",
           "       ovnql mcp                     MCP server on stdio", "       ovnql snapshot FILE           save NB+SB for offline use", "       ovnql handlers                print the handler forest", ""]
    items = [(p, l) for p, l in forest.leaves() if (l.ic if ic else p not in (("show", "az"), ("show", "gateways")))]
    out += [f"  {' '.join(p):24} {l.help}" for p, l in items]
    return "\n".join(out) + "\n\n" + shared().format_help().split("\n\n", 1)[1]


def execute(words, opts, engine, out=print):
    r = run(words, opts, engine)
    if "sql_only" in r:
        out(r["sql_only"])
        return
    fmt = opts.format or "table"
    if fmt == "table" and r["rows"] and r["text"]:
        text = r["text"](r["rows"], opts.full)
    else:
        text = r["empty"] if fmt == "table" and not r["rows"] and r["empty"] else render(fmt, r["names"], r["rows"], r["record"], opts.full)
    if fmt == "table" and r["rows"] and not opts.fields and not r["inline_regs"]:
        text += register_notes(r["rows"], opts.full)
    if text:
        out(text)
    for w in r["warnings"]:
        print("note: " + w, file=sys.stderr)


def fail(e, fmt):
    print(to_json({"error": str(e)}, None) if fmt in ("json", "ndjson") else f"error: {e}", file=sys.stderr)
    return 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    opts = argparse.Namespace(format="json" if "--json" in argv else None)
    try:
        opts, words = shared().parse_known_args(argv)
        if words[:1] == ["--version"]:
            print(__version__)
            return 0
        if words[:1] == ["help"]:
            opts.help, words = True, words[1:]
        if opts.help:
            print(usage(words))
            return 0
        if words[:1] == ["handlers"]:
            print("\n".join(forest.tree()))
            return 0
        if words and words[0] not in ("snapshot", "mcp"):
            forest.resolve(words)  # reject typos before connecting
        engine = make_engine(opts)
        try:
            if not words:
                from .shell import Shell
                return Shell(engine, opts).loop()
            if words[0] == "mcp":
                from .mcp import serve
                return serve(engine)
            if words[0] == "snapshot":
                if len(words) != 2:
                    raise OvnqlError("usage: ovnql snapshot FILE.json.gz")
                data = {k: take_snapshot(engine.db["ovn_" + k]) for k in ("nb", "sb")}
                with gzip.open(words[1], "wt") as f:
                    json.dump(data, f, separators=(",", ":"))
                print(f"saved {sum(len(r) for d in data.values() for r in d['rows'].values())} rows to {words[1]}")
                return 0
            execute(words, opts, engine)
            return 0
        finally:
            for db in engine.db.values():
                if db is not None:
                    db.close()
    except (OvnqlError, OvsdbError) as e:
        return fail(e, opts.format)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        return 0
    except KeyboardInterrupt:
        return 130


def split(line):
    try:
        return shlex.split(line)
    except ValueError as e:
        raise OvnqlError(str(e)) from e
