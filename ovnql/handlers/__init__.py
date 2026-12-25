"""Handler building blocks. A handler turns parsed arguments into one Query."""
from __future__ import annotations

import argparse

from .. import ranges


class Query:
    def __init__(self, sql, params=(), columns=None, flows=None, record=False, limit=None, empty=None, text=None, inline_regs=False):
        self.sql, self.params = sql, list(params)
        self.inline_regs = inline_regs  # the text layout prints registers itself
        self.columns = columns.split() if isinstance(columns, str) else columns
        self.flows, self.record, self.limit, self.empty, self.text = flows, record, limit, empty, text


def arg(*names, **kw):
    return names, kw


def _checked(parse):
    def check(text):
        try:
            parse(text)
        except ValueError as e:
            raise argparse.ArgumentTypeError(str(e)) from None
        return text
    return check


IPS, PORTS = _checked(ranges.ip_spans), _checked(ranges.port_spans)
FROM_IP = arg("--from-ip", type=IPS, metavar="IP|CIDR|A-B", help="rules that cover this source: an IP, subnet or range")
TO_IP = arg("--to-ip", type=IPS, metavar="IP|CIDR|A-B", help="rules that cover this destination")
PORTNO = arg("--port-number", "--dport", dest="port_number", type=PORTS, metavar="N|A-B", help="rules that cover this destination TCP/UDP port or range")
SPORT = arg("--from-port", "--sport", dest="from_port", type=PORTS, metavar="N|A-B", help="rules that cover this source TCP/UDP port or range")
PROTO = arg("--proto", choices=["tcp", "udp", "sctp", "icmp", "icmp4", "icmp6"])
TRAFFIC = (FROM_IP, TO_IP, PORTNO, SPORT, PROTO)


def add_traffic(w, a):
    """Keep rules this traffic can hit. Rules that cannot be decided stay in."""
    w.add(a.from_ip, "ip_match(src_ip, ?) IS NOT FALSE").add(a.to_ip, "ip_match(dst_ip, ?) IS NOT FALSE")
    w.add(a.port_number, "port_match(port, ?) IS NOT FALSE").add(a.from_port, "port_match(src_port, ?) IS NOT FALSE").add(a.proto, "proto_match(proto, ?) IS NOT FALSE")
    for ip, other in ((a.from_ip, "dst_ip"), (a.to_ip, "src_ip")):
        if ip:  # an IPv4 packet never meets a rule for IPv6 addresses, and the other way round
            families = {"0.0.0.0/0" if v == 4 else "::/0" for v, _, _ in ranges.ip_spans(ip)}
            w.add(",".join(sorted(families)), f"ip_match({other}, ?) IS NOT FALSE")
    if a.port_number or a.from_port:
        w.parts.append("proto IS NULL OR proto IN ('tcp', 'udp', 'sctp', 'ip', 'any')")
    return w


def with_sb(q, datapath=None, hint="nb_hint", flows="hint_flows", also="", on_also=""):
    """Add what SB made of each NB rule: compiled or not, how many flows, which cookies.

    datapath: column holding the switch/router name; None = anywhere.
    """
    src = f"ovn_x.{flows}" if datapath else (f"(SELECT nb_hint, sum(sb_flows)::BIGINT AS sb_flows, list_sort(list_distinct(flatten(list(cookies)))) AS cookies FROM ovn_x.{flows} GROUP BY 1)")
    on = f"_h.nb_hint = _q.{hint}" if hint == "nb_hint" else f"_h.nb_hint = left(_q.{hint}, 8)"
    on += f" AND _h.datapath = _q.{datapath}" if datapath else ""
    on += on_also
    q.sql = (f"SELECT _q.* EXCLUDE (_n), CASE {also} WHEN _h.sb_flows > 0 THEN 'compiled' ELSE 'NOT COMPILED' END AS sb_state, _h.sb_flows, _h.cookies "
             f"FROM (SELECT row_number() OVER () AS _n, * FROM ({q.sql})) _q LEFT JOIN {src} _h ON {on} ORDER BY _n")
    q.columns = q.columns and [*q.columns, "sb_state", "cookies"]
    return q


def rows_query(cols, rows, **kw):
    """Rows computed in Python, as a Query, so --match, --sort and JSON still work."""
    import json
    from ..engine import _js
    spec = json.dumps([{c: _js(t) for c, t in cols.items()}])
    return Query("SELECT unnest(from_json(?::JSON, ?), max_depth := 2)", [json.dumps(rows), spec], **kw)


def handler(*args):
    def wrap(fn):
        fn.args = args
        return fn
    return wrap


class Where:
    """Collects parameterised conditions."""

    def __init__(self):
        self.parts, self.params = [], []

    def add(self, value, cond):
        if value not in (None, False):
            self.parts.append(cond)
            self.params += [value] * cond.count("?")
        return self

    def __str__(self):
        return " WHERE " + " AND ".join(f"({p})" for p in self.parts) if self.parts else ""


SW, RTR = arg("--sw", metavar="SWITCH"), arg("--rtr", metavar="ROUTER")
WORDS = {"incoming": "in", "outgoing": "out", "ingress": "in", "egress": "out"}  # as a person means them: relative to the port
DIR = arg("--dir", type=lambda v: WORDS.get(v, v), choices=["in", "out"], metavar="in|out", help="in/incoming = to the port (to-lport), out/outgoing = from the port (from-lport)")
