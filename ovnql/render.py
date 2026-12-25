from __future__ import annotations

import csv
import datetime
import io
import json


def _default(v):
    return v.isoformat(sep=" ") if isinstance(v, datetime.datetime) else str(v)


def to_json(value, indent=2):
    return json.dumps(value, indent=indent, default=_default)


def cell(v, full=False):
    if v is None or v == "":
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, datetime.datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(v, list):
        if not v:
            return "-"
        shown = [cell(i, full) for i in (v if full else v[:4])]
        return ", ".join(shown) + (f" (+{len(v) - 4} more)" if len(v) > len(shown) else "")
    if isinstance(v, dict):
        return " ".join(f"{k}={cell(x, full)}" for k, x in v.items()) or "-"
    s = str(v).replace("\n", " ")
    return s if full or len(s) <= 70 else s[:69] + "…"


def table(names, rows, full=False):
    grid = [[cell(r[n], full) for n in names] for r in rows]
    width = [max(len(n), *(len(g[i]) for g in grid)) for i, n in enumerate(names)]
    lines = ["  ".join(n.upper().ljust(w) for n, w in zip(names, width)).rstrip()]
    return "\n".join(lines + ["  ".join(c.ljust(w) for c, w in zip(g, width)).rstrip() for g in grid])


def record(names, rows):
    w = max(map(len, names))
    out = []
    for r in rows:
        lines = []
        for n in names:
            v = r[n]
            if isinstance(v, (list, dict)) and len(v) > 1 and (isinstance(v, dict) or isinstance(v[0], dict)):
                items = [f"{k} = {cell(x, True)}" for k, x in v.items()] if isinstance(v, dict) else [cell(x, True) for x in v]
                lines += [f"{n.ljust(w)}  {items[0]}"] + [" " * (w + 2) + i for i in items[1:]]
            else:
                lines.append(f"{n.ljust(w)}  {cell(v, True)}")
        out.append("\n".join(lines))
    return "\n\n".join(out)


def render(fmt, names, rows, rec=False, full=False):
    if fmt == "json":
        return to_json([{n: r[n] for n in names} for r in rows])
    if fmt == "ndjson":
        return "\n".join(to_json({n: r[n] for n in names}, None) for r in rows)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(names)
        w.writerows([to_json(r[n], None) if isinstance(r[n], (list, dict)) else r[n] for n in names] for r in rows)
        return buf.getvalue().rstrip("\n")
    if not rows:
        return "(no rows)"
    return record(names, rows) if rec else table(names, rows, full)


LEGEND = {
    "ALLOW": "let through",
    "DROP": "thrown away silently, the sender sees a timeout",
    "REJECT": "thrown away, and the sender is told (TCP reset or ICMP error)",
    "REROUTE": "sent to the policy's next hop instead of the routing table's",
    "SNAT": "source address is changed",
    "DNAT": "destination address is changed",
}


def register_notes(rows, full=False):
    """Register conditions and assignments behind the rows, then what each one means."""
    flows, notes = {}, {}

    def walk(v):
        if isinstance(v, dict):
            for f in v.get("registers") or []:
                flows[f["cookie"], f["stage"]] = f if (f["cookie"], f["stage"]) not in flows else flows[f["cookie"], f["stage"]]
                notes.update(dict.fromkeys(f["meaning"]))
            notes.update(dict.fromkeys(v.get("reg_meaning") or []))
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    walk(rows)
    out = []
    shown = list(flows.values())
    if shown:
        out += ["", "", f"What each cookie does ({len(shown)} flows)"]
        out += ["  " + x for x in table(["cookie", "result", "applies to", "rule", "stage", "if", "set"], [{**f, "applies to": f["applies_to"], "stage": f"{f['stage']} (logical table {f['table_id']})"} for f in shown], True).split("\n")]
    results = {f["result"] for f in shown}
    legend = [f"  {k.ljust(8)} {v}" for k, v in LEGEND.items() if k in results]
    if legend:
        out += ["", "Results", *legend]
    if notes:
        out += ["", *([] if shown else [""]), "Register meanings"] + ["  " + n for n in sorted(notes)]
    return "\n".join(out)
