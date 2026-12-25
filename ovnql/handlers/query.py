from ..engine import Flows
from . import Query, arg, handler


@handler(arg("query"), arg("--all", action="store_true", help="allow pulling a very large Logical_Flow table"))
def sql(ctx, a):
    ctx.user_sql = True
    return Query(a.query.strip().rstrip(";"), flows=Flows(unlimited=a.all))
