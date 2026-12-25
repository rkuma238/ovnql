from .. import describe, views
from ..engine import SIDES, OvnqlError
from . import Query, arg, handler


@handler()
def config(ctx, a):
    return Query("SELECT * FROM ovn_views.global_config ORDER BY db, section, key")


@handler()
def sync(ctx, a):
    return Query("SELECT * FROM ovn_views.sync_status")


@handler()
def drift(ctx, a):
    return Query("SELECT * FROM ovn_views.drift ORDER BY level, problem, object", empty="no problems found")


def _rows(cols, rows):
    vals = ", ".join("(" + ", ".join("NULL" if v is None else "'" + str(v).replace("'", "''") + "'" for v in r) + ")" for r in rows)
    return Query(f"SELECT * FROM (VALUES {vals}) t({', '.join(cols)})")


@handler()
def tables(ctx, a):
    e = ctx.engine
    rows = [("view", f"{s}.{n}") for s, n in e.views_mod.VIEWS if s == "ovn_views"]
    rows += [("table", f"{s}.{t}") for s in SIDES if e.active(s) for t in e.tables(s)]
    rows += [("link", f"ovn_links.{n}") for n, side, *_ in e.links() if e.active(side)]
    return _rows(["kind", "name", "description"], [(k, n, describe.table(*n.split(".", 1), ic=e.is_ic)) for k, n in rows])


@handler(arg("table", help="ovn_nb.ACL, ovn_views.acls, ..."))
def schema(ctx, a):
    side, _, t = a.table.partition(".")
    ic = ctx.engine.is_ic
    if side in SIDES:
        canon = ctx.engine._canon(side, t)
        cols = ctx.engine.columns(side, canon)
        live = ctx.engine.live_schema(side).get(canon, {}) if ctx.engine.active(side) else {}
        return _rows(["column_name", "data_type", "references_table", "on_server", "description"], [(c, k.sql, k.ref and f"{side}.{k.ref}", "yes" if c in live else "no (always NULL)", describe.column(side, canon, c, ic=ic)) for c, k in cols.items()])
    if not t:
        raise OvnqlError("name a table with its schema, for example ovn_nb.ACL")
    ctx.engine._check(f"SELECT * FROM {a.table}")
    return _rows(["column_name", "data_type", "description"], [(c, k, describe.column(side.lower(), t.lower(), c, ic=ic)) for c, k in ctx.engine.describe(f"SELECT * FROM {a.table}")])
