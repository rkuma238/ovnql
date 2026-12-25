import pytest
from ovnql.match import Names, resolve

N = Names({"a": ["1.1.1.1", "fd00::1"], "empty": []}, {"pg": ["p1", "p2"], "none": []}, {"p1": ["10.0.0.1"], "p2": []})


def one(text):
    rows = resolve(text, N)
    assert len(rows) == 1
    return rows[0]


def test_set_and_group_expand():
    t = one("outport == @pg && ip4.src == $a && tcp.dst == {80, 443}")
    assert (t["src_ip"], t["dst_ip"], t["proto"], t["port"], t["resolution"]) == (["1.1.1.1"], ["10.0.0.1"], "tcp", ["80", "443"], "exact")


def test_or_makes_rows_and_not_equal_is_kept():
    r = resolve("ip4.dst != 10.0.0.0/8 && (tcp.dst == 25 || udp.dst == 53)", N)
    assert [(t["dst_ip"], t["proto"], t["port"]) for t in r] == [(["!10.0.0.0/8"], "tcp", ["25"]), (["!10.0.0.0/8"], "udp", ["53"])]


@pytest.mark.parametrize("text", ["ip4.src == $empty", "inport == @none && ip4"])
def test_empty_set_matches_nothing_not_anything(text):
    assert one(text)["src_ip"] == ["none"]


@pytest.mark.parametrize("text", ["tcp.dst >= 8000 && tcp.dst <= 8010", "8000 <= tcp.dst <= 8010", "tcp.dst > 7999 && tcp.dst < 8011"])
def test_ranges(text):
    assert one(text)["port"] == ["8000-8010"]


def test_missing_reference_is_flagged():
    t = one("ip4.src == $gone")
    assert t["missing_refs"] == ["$gone"] and t["resolution"] == "partial"


@pytest.mark.parametrize("text,other", [("ip4 && ct.est && !ct.rel", "ct.est && !ct.rel"), ("ip4.src == 1.1.1.1 && ip4.src == 2.2.2.2", "ip4.src == 2.2.2.2"),
                                        ('is_chassis_resident("cr-x") && ip4', 'is_chassis_resident("cr-x")'), ("ip4 && !tcp", "!tcp")])
def test_leftovers_are_never_dropped(text, other):
    t = one(text)
    assert t["other"] == other and t["resolution"] == "partial"


def test_negated_group():
    assert [t["src_ip"] for t in resolve("!(ip4.src == {1.2.3.4, 5.6.7.8} && tcp.dst == 80)", N)] == [["!1.2.3.4", "!5.6.7.8"], ["any"]]


@pytest.mark.parametrize("text", ["ip4.src ==", "((ip4)", "a == b", " && ".join(f"(tcp.dst == {i} || udp.dst == {i})" for i in range(9))])
def test_unparsed_is_reported(text):
    assert one(text)["resolution"] == "unparsed"


def test_icmp_type_sets_the_protocol():
    t = one("ip6.dst == fd00::1 && icmp6.type == {128, 129}")
    assert t["proto"] == "icmp6" and t["other"] == "icmp6.type == {128, 129}"
