import ipaddress
import random

import pytest
from ovnql.match import Names, resolve
from ovnql.ranges import ip_match, mask_prefix, port_match


def brute(items, lo, hi):
    def one(p):
        def inside(i):
            a, _, b = i.partition("-")
            return int(a) <= p <= int(b or a)
        pos = [i for i in items if i[0] != "!"]
        return not any(inside(i[1:]) for i in items if i[0] == "!") and (not pos or "any" in pos or any(inside(i) for i in pos))
    return any(one(p) for p in range(lo, hi + 1))


def test_port_ranges_against_brute_force():
    rnd = random.Random(3)
    def item():
        a = rnd.randint(0, 40)
        return rnd.choice([str(a), f"{a}-{a + rnd.randint(1, 9)}"])
    for _ in range(4000):
        items = [item() for _ in range(rnd.randint(0, 3))] + ["!" + item() for _ in range(rnd.randint(0, 3))] or ["any"]
        lo = rnd.randint(0, 45)
        hi = lo + rnd.randint(0, 9)
        assert port_match(items, f"{lo}-{hi}") == brute(items, lo, hi), (items, lo, hi)


@pytest.mark.parametrize("items,want,expect", [
    (["10.0.0.0/24"], "10.0.0.9", True), (["10.0.0.0/24"], "10.0.1.0/24", False), (["10.0.0.5-10.0.0.9"], "10.0.0.8/29", True), (["10.0.0.5-10.0.0.9"], "10.0.0.10..10.0.0.20", False),
    (["any"], "1.2.3.4", True), (["none"], "1.2.3.4", False), (["!10.0.0.0/8"], "10.1.0.0/16", False), (["!10.1.0.0/17"], "10.1.0.0/16", True), (["fd00::/64"], "fd00::5", True), (["fd00::/64"], "10.0.0.1", False),
    (["$gone"], "10.0.0.1", None), (["$gone", "10.0.0.1"], "10.0.0.1", True), ([], "10.0.0.1", None), ([None], "10.0.0.1", None)])
def test_ip_match(items, want, expect):
    assert ip_match(items, want) is expect


@pytest.mark.parametrize("bad", ["x", "10.0.0.9-10.0.0.1", "10.0.0.1-fd00::1", "10.0.0.0/40", ""])
def test_bad_ip_is_refused(bad):
    with pytest.raises(ValueError):
        ip_match(["any"], bad)


@pytest.mark.parametrize("bad", ["70000", "9-1", "http", "-5", ""])
def test_bad_port_is_refused(bad):
    with pytest.raises(ValueError):
        port_match(["any"], bad)


def test_masks():
    assert mask_prefix("10.0.0.0/255.255.0.0") == "10.0.0.0/16"
    assert mask_prefix("10.0.0.1/0.0.0.255") is None  # Python alone would read this as /24
    t = resolve("ip4.src == 10.0.0.1/0.0.0.255", Names())[0]
    assert t["src_ip"] == ["any"] and t["resolution"] == "partial"


@pytest.mark.parametrize("text,field,expect", [
    ("ip4.src >= 10.0.0.5 && ip4.src <= 10.0.0.9", "src_ip", ["10.0.0.5-10.0.0.9"]), ("10.0.0.5 <= ip4.dst < 10.0.0.9", "dst_ip", ["10.0.0.5-10.0.0.8"]), ("ip6.src > fd00::1", "src_ip", ["fd00::2-" + str(ipaddress.IPv6Address(2**128 - 1))]),
    ("tcp.dst == 0x1f40/0xfff8", "port", ["8000-8007"]), ("tcp.dst != 0x1f40/0xfff8", "port", ["!8000-8007"]), ("udp.src >= 1024", "src_port", ["1024-65535"]), ("!(tcp.dst >= 10)", "port", ["0-9"])])
def test_ranges_in_rules(text, field, expect):
    t = resolve(text, Names())[0]
    assert t[field] == expect and t["resolution"] == "exact"
