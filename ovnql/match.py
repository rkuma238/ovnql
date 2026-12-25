"""OVN match expressions -> plain IPs and ports.

A match is parsed, negations are pushed down, and the result is expanded into
OR-terms. Each term is one row. Nothing is dropped silently: a condition that
does not fit an IP/port column is kept as text in `other`, and `resolution` says
whether the row is the whole story:

  exact     the columns fully describe the match
  partial   `other` holds conditions that also apply
  unparsed  read the raw match
"""
from __future__ import annotations

import ipaddress
import re
from collections import namedtuple

from .ranges import mask_prefix, masked_port

MAX_TERMS = 64
Cmp = namedtuple("Cmp", "field op values")
Sym = namedtuple("Sym", "name neg")
NEG = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
FLIP = {"==": "==", "!=": "!=", "<": ">", ">": "<", "<=": ">=", ">=": "<="}
TOKEN = re.compile(r"""\s*(?:
    (?P<str>"(?:[^"\\]|\\.)*") | (?P<macro>[$@&][A-Za-z_.][\w.\-]*) |
    (?P<op>&&|\|\||==|!=|<=|>=|[()<>!{},]) |
    (?P<word>[A-Za-z_][\w.]*(?:\[[^\]]*\])? (?![\w:]) | [0-9A-Fa-fx:.]+(?:/[0-9A-Fa-fx:.]+)?)
)""", re.X)
PROTO_NUM = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 58: "icmp6", 132: "sctp"}
PROTOS = {"tcp", "udp", "sctp", "icmp", "icmp4", "icmp6", "igmp", "arp", "nd", "nd_ns", "nd_na", "nd_rs", "nd_ra", "rarp"}
SYMBOLS = PROTOS | {"ip", "ip4", "ip6"}


class Unparsed(Exception):
    pass


def tokenize(text):
    pos, out = 0, []
    text = text.rstrip()
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise Unparsed(f"at {pos}")
        out.append((m.lastgroup, m.group(m.lastgroup)))
        pos = m.end()
    return out


class Parser:
    def __init__(self, text):
        self.t, self.i = tokenize(text), 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self, want=None):
        tok = self.peek()
        if tok[0] is None or (want and tok[1] != want):
            raise Unparsed(f"expected {want}")
        self.i += 1
        return tok

    def parse(self):
        e = self.expr()
        if self.i != len(self.t):
            raise Unparsed("trailing text")
        return e

    def expr(self):  # OVN requires parentheses to mix && and ||; accept both levels
        parts = [self.conj()]
        while self.peek()[1] == "||":
            self.take()
            parts.append(self.conj())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def conj(self):
        parts = [self.unary()]
        while self.peek()[1] == "&&":
            self.take()
            parts.append(self.unary())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def unary(self):
        kind, v = self.peek()
        if kind == "word" and self.i + 1 < len(self.t) and self.t[self.i + 1][1] == "(":
            self.i += 2  # predicate such as is_chassis_resident("port")
            args = []
            while self.peek()[1] != ")":
                args.append(self.take()[1])
            self.take(")")
            return Sym(f"{v}({''.join(args)})", False)
        if v == "!":
            self.take()
            return ("not", self.unary())
        if v == "(":
            self.take()
            e = self.expr()
            self.take(")")
            return e
        return self.comparison()

    def operand(self):
        kind, v = self.take()
        if v == "{":
            vals = []
            while self.peek()[1] != "}":
                k, x = self.take()
                if x == ",":
                    continue
                if k == "op":
                    raise Unparsed("bad set")
                vals.append((k, x))
            self.take("}")
            return "const", vals
        if kind in ("str", "macro"):
            return "const", [(kind, v)]
        if kind != "word":
            raise Unparsed(f"unexpected {v}")
        # A bare word is a field unless it reads as a number or an address.
        if re.match(r"^(\d|[0-9A-Fa-f]*:)", v):
            return "const", [(kind, v)]
        return "field", v

    def comparison(self):
        k1, a = self.operand()
        op = self.peek()[1]
        if op not in NEG:
            if k1 == "field":
                return Sym(a, False)
            if a in ([("word", "1")], [("word", "0")]):
                return ("true",) if a[0][1] == "1" else ("false",)
            raise Unparsed("constant without comparison")
        self.take()
        k2, b = self.operand()
        if k1 == "field" and k2 == "const":
            return Cmp(a, op, b)
        if k1 == "const" and k2 == "field":
            first = Cmp(b, FLIP[op], a)
            if self.peek()[1] in NEG:  # 8000 <= tcp.dst <= 8010
                op2 = self.take()[1]
                k3, c = self.operand()
                if k3 != "const":
                    raise Unparsed("bad range")
                return ("and", [first, Cmp(b, op2, c)])
            return first
        raise Unparsed("field-to-field comparison")


def dnf(e, neg=False):
    """Expression -> list of terms (each a list of Cmp/Sym)."""
    if isinstance(e, Cmp):
        return [[Cmp(e.field, NEG[e.op] if neg else e.op, e.values)]]
    if isinstance(e, Sym):
        return [[Sym(e.name, neg)]]
    kind = e[0]
    if kind in ("true", "false"):
        return [[]] if (kind == "true") != neg else []
    if kind == "not":
        return dnf(e[1], not neg)
    if (kind == "or") != neg:
        out = [t for p in e[1] for t in dnf(p, neg)]
    else:
        out = [[]]
        for p in e[1]:
            sub = dnf(p, neg)
            if len(out) * len(sub) > MAX_TERMS:
                raise Unparsed("too many alternatives")
            out = [a + b for a in out for b in sub]
    if len(out) > MAX_TERMS:
        raise Unparsed("too many alternatives")
    return out


def show(a):
    if isinstance(a, Sym):
        return ("!" if a.neg else "") + a.name
    vals = [v for _, v in a.values]
    return f"{a.field} {a.op} " + (vals[0] if len(vals) == 1 else "{" + ", ".join(vals) + "}")


ADDR = {"ip4.src": ("src", 4), "ip6.src": ("src", 6), "ip4.dst": ("dst", 4), "ip6.dst": ("dst", 6)}
PORT = re.compile(r"^(tcp|udp|sctp)\.(src|dst)$")


class Names:
    """Address sets and port groups, by name, already expanded."""

    def __init__(self, sets=None, groups=None, port_ips=None):
        self.sets, self.groups, self.port_ips = sets or {}, groups or {}, port_ips or {}


def _addresses(values, names, missing):
    out = []
    for kind, v in values:
        if kind == "macro" and v[0] == "$":
            got = names.sets.get(v[1:])
            if got is None:
                missing.append(v)
                out.append(v)
            else:
                out += got
        else:
            out.append(v)
    return list(dict.fromkeys(out))


def _ports(values, names, missing):
    out = []
    for kind, v in values:
        if kind == "macro" and v[0] == "@":
            got = names.groups.get(v[1:])
            if got is None:
                missing.append(v)
                out.append(v)
            else:
                out += got
        else:
            out.append(v.strip('"'))
    return list(dict.fromkeys(out))


def _port_range(cmps):
    """Combine comparisons on one L4 port field into display strings, or None."""
    keep, excl, lo, hi = None, [], 0, 65535
    ranged = False
    spans = []
    for c in cmps:
        try:
            if any("/" in v for _, v in c.values):  # value/mask, as OVS writes port ranges
                got = [masked_port(v) if "/" in v else (int(v, 0),) * 2 for _, v in c.values]
                if None in got or c.op not in ("==", "!=") or (c.op == "==" and (spans or keep is not None)):
                    return None
                text = [str(a) if a == b else f"{a}-{b}" for a, b in got]
                if c.op == "!=":
                    excl += text
                else:
                    spans = text
                continue
            nums = [int(v, 0) for _, v in c.values]
        except ValueError:
            return None
        if c.op == "==":
            keep = nums if keep is None else [n for n in keep if n in nums]
        elif c.op == "!=":
            excl += nums
        elif len(nums) != 1:
            return None
        else:
            ranged = True
            n = nums[0]
            if c.op in (">", ">="):
                lo = max(lo, n + (c.op == ">"))
            else:
                hi = min(hi, n - (c.op == "<"))
    if spans:
        return None if keep is not None or ranged else spans + [f"!{n}" for n in excl]
    if keep is not None:
        if any(isinstance(n, str) for n in excl):
            return None
        got = [n for n in keep if lo <= n <= hi and n not in excl]
        return [str(n) for n in got] or ["none"]
    out = []
    if ranged:
        out = ["none"] if lo > hi else [str(lo) if lo == hi else f"{lo}-{hi}"]
    return out + [f"!{n}" for n in excl]


def _ip_range(cmps, ver):
    """ip4.src >= a && ip4.src <= b -> 'a-b', or None."""
    cls = ipaddress.IPv4Address if ver == 4 else ipaddress.IPv6Address
    lo, hi = 0, 2 ** (32 if ver == 4 else 128) - 1
    try:
        for c in cmps:
            (_, v), = c.values
            n = int(cls(v))
            if c.op in (">", ">="):
                lo = max(lo, n + (c.op == ">"))
            else:
                hi = min(hi, n - (c.op == "<"))
    except ValueError:
        return None
    return "none" if lo > hi else str(cls(lo)) if lo == hi else f"{cls(lo)}-{cls(hi)}"


def _term(atoms, names):
    src = {"src": None, "dst": None}
    excl = {"src": [], "dst": []}
    ports = {"inport": None, "outport": None}
    l4, other, missing = {}, [], []
    protos, vers, bounds = set(), set(), {}
    for a in dict.fromkeys(_freeze(x) for x in atoms):
        if isinstance(a, Sym):
            if a.name in SYMBOLS and not a.neg:
                if a.name in ("ip4", "ip6"):
                    vers.add(int(a.name[2]))
                elif a.name != "ip":
                    protos.add(a.name)
                else:
                    vers.add(0)
            else:
                other.append(show(a))
            continue
        f, op = a.field, a.op
        if f in ADDR and op in ("==", "!="):
            side, ver = ADDR[f]
            vers.add(ver)
            if any(k == "word" and mask_prefix(v) is None for k, v in a.values):
                other.append(show(a))  # a mask with gaps is not a subnet
                continue
            got = [x if x[0] == "$" else mask_prefix(x) or x for x in _addresses(a.values, names, missing)]
            # A set may mix families; ip4.* can only ever match IPv4 members.
            got = [x for x in got if x[0] == "$" or (":" in x) == (ver == 6)]
            if op == "!=":
                excl[side] += got
            elif src[side] is None:
                src[side] = got
            else:
                other.append(show(a))
        elif f in ADDR and all(k == "word" for k, _ in a.values):
            vers.add(ADDR[f][1])
            bounds.setdefault(f, []).append(a)
        elif f in ports and op == "==":
            got = _ports(a.values, names, missing)
            if ports[f] is None:
                ports[f] = got
            else:
                other.append(show(a))
        elif PORT.match(f):
            protos.add(PORT.match(f)[1])
            l4.setdefault(f, []).append(a)
        elif f == "ip.proto" and op == "==" and len(a.values) == 1 and a.values[0][1].isdigit():
            n = int(a.values[0][1])
            protos.add(PROTO_NUM.get(n, str(n)))
        else:
            if f.split(".")[0] in ("icmp4", "icmp6"):
                protos.add(f.split(".")[0])
            other.append(show(a))
    for f, cmps in bounds.items():
        side, ver = ADDR[f]
        r = _ip_range(cmps, ver)
        if r is None or src[side] is not None:
            other += [show(c) for c in cmps]
        else:
            src[side] = [] if r == "none" else [r]
    if len(protos) > 1 and "icmp" in protos and protos <= {"icmp", "icmp4", "icmp6"}:
        protos.discard("icmp")
    if len(protos) > 1:
        other.append("protocols: " + "+".join(sorted(protos)))
    out = {"sport": None, "dport": None}
    for f, cmps in l4.items():
        r = _port_range(cmps)
        key = "sport" if f.endswith("src") else "dport"
        if r is None or out[key] is not None:
            other += [show(c) for c in cmps]
        else:
            out[key] = r

    def addr(side):
        inc = src[side]
        if inc is not None and not inc:
            return ["none"]  # an empty set matches nothing; it is not "any"
        return (inc or (["any"] if not excl[side] else [])) + ["!" + x for x in excl[side]]

    proto = sorted(protos)[0] if protos else ("ip" if vers else "any")
    if protos & {"icmp4"}:
        vers.add(4)
    if protos & {"icmp6"}:
        vers.add(6)
    vers.discard(0)
    dst, s = addr("dst"), addr("src")
    derived = ""
    # `outport == @pg` says who receives: fill in those ports' addresses.
    for side, port in (("src", "inport"), ("dst", "outport")):
        if src[side] is None and not excl[side] and ports[port] == []:
            derived += side  # empty port group: nobody matches
            if side == "src":
                s = ["none"]
            else:
                dst = ["none"]
        elif src[side] is None and not excl[side] and ports[port]:
            ips = [i for p in ports[port] for i in names.port_ips.get(p, [f"port:{p}"])
                   if i.startswith("port:") or not vers or (6 if ":" in i else 4) in vers]
            if ips and not any(p.startswith("@") for p in ports[port]):
                derived += side
                if side == "src":
                    s = ips
                else:
                    dst = ips
    return {
        "ip_version": next(iter(vers)) if len(vers) == 1 else None,
        "src_ip": s, "dst_ip": dst, "proto": proto,
        "src_port": out["sport"] or ["any"], "port": out["dport"] or ["any"],
        "inport": ports["inport"] or [], "outport": ports["outport"] or [],
        "inport_bound": ports["inport"] is not None, "outport_bound": ports["outport"] is not None,
        "ip_from_port": derived, "other": " && ".join(other), "missing_refs": missing,
        "resolution": "partial" if other or missing else "exact",
    }


def _freeze(a):
    return a if isinstance(a, Sym) else Cmp(a.field, a.op, tuple(a.values))


EMPTY = {"ip_version": None, "src_ip": [], "dst_ip": [], "proto": None, "src_port": [], "port": [],
         "inport": [], "outport": [], "inport_bound": False, "outport_bound": False,
         "ip_from_port": "", "other": "", "missing_refs": [], "resolution": "unparsed"}


def resolve(text, names):
    """Match text -> list of term dicts."""
    try:
        terms = dnf(Parser(text or "1").parse())
        if not terms:
            return [{**EMPTY, "src_ip": ["none"], "dst_ip": ["none"], "resolution": "exact"}]
        return [_term(t, names) for t in terms]
    except (Unparsed, RecursionError, ValueError):
        return [{**EMPTY, "missing_refs": [m for m in re.findall(r"[$@][A-Za-z_.][\w.]*", text)
                 if (m[1:] not in names.sets if m[0] == "$" else m[1:] not in names.groups)]}]
