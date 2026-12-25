"""One definition of "does this rule cover that IP or port", ranges included.

IPs:   10.0.0.1   10.0.0.0/24   10.0.0.5-10.0.0.9   10.0.0.5..10.0.0.9
Ports: 443   8000-8010   80,443,8000-8010
Rule lists may hold 'any', 'none' and '!x' exclusions. A searched range counts
as covered when at least part of it is.
"""
from __future__ import annotations

import ipaddress as ipa


def ip_span(text):
    """-> (version, low, high) or None."""
    text = str(text).strip()
    lo, sep, hi = text.partition("..") if ".." in text else text.partition("-")
    try:
        if sep:
            a, b = ipa.ip_address(lo.strip()), ipa.ip_address(hi.strip())
            return (a.version, int(a), int(b)) if a.version == b.version and a <= b else None
        n = ipa.ip_network(text, strict=False)
        return n.version, int(n.network_address), int(n.broadcast_address)
    except ValueError:
        return None


def port_span(text):
    lo, sep, hi = str(text).strip().partition("-")
    if not lo.isdigit() or (sep and not hi.isdigit()):
        return None
    a, b = int(lo), int(hi) if sep else int(lo)
    return (0, a, b) if a <= b <= 65535 else None


def _left(span, holes):
    """Parts of span not covered by holes."""
    parts = [span]
    for v, lo, hi in holes:
        parts = [p for (pv, a, b) in parts for p in ([(pv, a, b)] if pv != v or hi < a or lo > b else [(pv, a, lo - 1), (pv, hi + 1, b)]) if p[1] <= p[2]]
    return parts


def _match(items, want, parse):
    """True, False, or None when the rule cannot be resolved."""
    items = [i for i in items or () if i]
    if not items:
        return None
    holes = [s for i in items if i[0] == "!" and (s := parse(i[1:]))]
    keep = [i for i in items if i[0] != "!"]
    parts = [p for w in want for p in _left(w, holes)]
    if not parts:
        return False
    if not keep or "any" in keep:
        return True
    unknown = False
    for i in keep:
        if i == "none":
            continue
        s = parse(i)
        if s is None:
            unknown = True  # a missing $set, or a port without an address
        elif any(v == s[0] and a <= s[2] and s[1] <= b for v, a, b in parts):
            return True
    return None if unknown else False


def _wanted(text, parse, what):
    spans = [parse(x) for x in str(text).split(",") if x.strip()]
    if not spans or None in spans:
        raise ValueError(f"{text!r} is not {what}")
    return spans


def ip_spans(text):
    return _wanted(text, ip_span, "an IP, a subnet like 10.0.0.0/24 or a range like 10.0.0.5-10.0.0.9")


def port_spans(text):
    return _wanted(text, port_span, "a port number (0-65535) or a range like 8000-8010")


def ip_match(items, wanted):
    return _match(items, ip_spans(wanted), ip_span)


def port_match(items, wanted):
    return _match(items, port_spans(wanted), port_span)


FAMILY = {"icmp": ("icmp", "icmp4", "icmp6"), "icmp4": ("icmp", "icmp4"), "icmp6": ("icmp", "icmp6")}


def proto_match(rule, wanted):
    """Would a rule with this protocol see `wanted` traffic?"""
    if rule is None:
        return None
    return rule in ("any", "ip") or wanted in ("any", "ip") or rule in FAMILY.get(wanted, (wanted,))


def mask_prefix(text):
    """'10.0.0.0/255.255.0.0' -> '10.0.0.0/16'. None if the mask has gaps, which
    no subnet can express (and which Python would misread as a host mask)."""
    host, sep, mask = text.partition("/")
    if not sep or mask.isdigit():
        return text
    try:
        a, m = ipa.ip_address(host), ipa.ip_address(mask)
    except ValueError:
        return None
    bits = bin(int(m))[2:].zfill(a.max_prefixlen)
    if a.version != m.version or "01" in bits:
        return None
    return str(ipa.ip_network(f"{host}/{bits.count('1')}", strict=False))


def masked_port(text):
    """'0x1f40/0xfff8' -> (8000, 8007). None if the mask has gaps."""
    value, _, mask = text.partition("/")
    v, m = int(value, 0), int(mask, 0)
    low = ~m & 0xFFFF
    return (v & m, (v & m) | low) if low & (low + 1) == 0 else None


def ip_norm(text):
    """One spelling per address: FD00:2:0:0::22 -> fd00:2::22. Other text is returned as is."""
    try:
        return str(ipa.ip_network(text, strict=False) if "/" in text else ipa.ip_address(text))
    except (ValueError, TypeError):
        return text


def split_vip(text):
    """'10.0.0.1:80' / '[fd00::1]:80' / '10.0.0.1' -> (host, port or '')."""
    text = text.strip()
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        return host, rest.lstrip(":")
    if text.count(":") == 1:
        host, _, port = text.partition(":")
        return host, port
    return text, ""


def register(con):
    from .regs import applies_to, explain, result
    # ip_match(list, text), port_match(list, text), proto_match(rule, text), reg_explain(list, kind) in SQL.
    con.create_function("reg_explain", explain, ["VARCHAR[]", "VARCHAR"], "VARCHAR[]", null_handling="special")
    con.create_function("flow_result", result, ["VARCHAR", "VARCHAR"], "VARCHAR", null_handling="special")
    con.create_function("flow_applies_to", applies_to, ["VARCHAR", "VARCHAR"], "VARCHAR", null_handling="special")
    con.create_function("ip_norm", ip_norm, ["VARCHAR"], "VARCHAR", null_handling="special")
    for name, fn, types in (("ip_match", ip_match, ["VARCHAR[]", "VARCHAR"]), ("port_match", port_match, ["VARCHAR[]", "VARCHAR"]), ("proto_match", proto_match, ["VARCHAR", "VARCHAR"])):
        con.create_function(name, fn, types, "BOOLEAN", null_handling="special")
