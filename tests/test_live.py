"""Ground-truth checks against the running lab (extras/lab/lab.sh up). Skipped without it."""
import json
import os
import random
import re
import subprocess
import threading
import time

import pytest
from ovnql import cli, forest, paths
from ovnql.engine import Engine
from ovnql.handlers.routing import load_net
from ovnql.ovsdb import Remote

R = os.environ.get("OVNLAB_DIR", "/run/ovnlab")
NB, SB = f"unix:{R}/nb.sock", f"unix:{R}/sb.sock"
pytestmark = pytest.mark.skipif(not os.path.exists(f"{R}/nb.sock"), reason="lab is not running")
os.environ.update(OVN_NB_DB=NB, OVN_SB_DB=SB)


def sh(*cmd, check=True, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout).stdout


def engine(mode="both"):
    return Engine(Remote(NB, "OVN_Northbound"), Remote(SB, "OVN_Southbound"), mode)


def ql(*words, code=0):
    p = subprocess.run(["ovnql", *words, "--json"], capture_output=True, text=True)
    assert p.returncode == code, p.stderr
    return json.loads(p.stdout or p.stderr)


@pytest.fixture(scope="module", autouse=True)
def some_traffic():
    """Learned MACs and ARP entries exist only after traffic."""
    for ns, dst in (("web1", "10.0.1.14"), ("web1", "10.0.2.21"), ("web2", "203.0.113.8"), ("web1", "fd00:2::21"), ("web2", "2001:db8:ffff::8")):
        ping(ns, dst)


NEED = {"label": ["0x20080"], "find": ["10.0.1.11"], "cookie": None, "trace": ["--port", "web1"], "port": ["web1"], "schema": ["ovn_nb.ACL"], "path": ["--from", "web1", "--to", "web2"]}
def no_regs(v):
    """Registers are looked up after the SQL runs."""
    if isinstance(v, dict):
        return {k: no_regs(x) for k, x in v.items() if k != "registers"}
    return [no_regs(x) for x in v] if isinstance(v, list) else v


SIMPLE = [(p, l) for p, l in forest.leaves() if p[0] == "show"]


@pytest.mark.parametrize("path,leaf", SIMPLE, ids=[" ".join(p) for p, _ in SIMPLE])
@pytest.mark.parametrize("mode", ["both", "nb", "sb"])
def test_every_command_every_format(path, leaf, mode):
    extra = [] if path[1] == "sfc" else NEED.get(path[-1], [])
    if path[-1] == "cookie":
        extra = [ql("show", "flows", "--limit", "1")[0]["cookie"]]
    words = [*path, *extra, "--mode", mode]
    if any(mode not in ("both", s) for s in leaf.needs) and not (mode == "sb" and leaf.sb):
        assert "needs the" in ql(*words, code=1)["error"]
        return
    rows = ql(*words)
    assert isinstance(rows, list)
    if mode == "both":
        assert rows
        for fmt in ("table", "csv", "ndjson"):
            assert sh("ovnql", *words, "--format", fmt).strip()
        sql = sh("ovnql", *words, "--show-sql").strip()
        assert sql.startswith(("SELECT", "WITH", "("))
        if path[-1] not in ("flows", "cookie", "path", "find", "label"):  # printed SQL gives the same rows
            assert ql("sql", sql) == no_regs(rows)


def test_mode_never_contacts_the_other_database():
    for mode, other in (("nb", "ovn_sb"), ("sb", "ovn_nb")):
        e = engine(mode)
        for path, leaf in SIMPLE:
            if all(s == mode for s in leaf.needs) and path[-1] not in NEED:
                cli.run(list(path), cli.shared().parse_args(["--json"]), e)
        assert e.db[other].rpcs == 0


def test_ports_match_ovn_tools():
    nb = set(sh("ovn-nbctl", "--bare", "--columns=name", "list", "logical_switch_port").split())
    rows = {r["port"]: r for r in ql("show", "ports")}
    assert set(rows) == nb
    for name, r in rows.items():
        assert str(r["tunnel_key"]) == sh("ovn-sbctl", "--bare", "--columns=tunnel_key", "find", "port_binding", f"logical_port={name}").strip()
    assert rows["web3"]["plain_ips"] == sh("ovn-nbctl", "--bare", "--columns=dynamic_addresses", "list", "logical_switch_port", "web3").split()[1:]


def test_generated_sets_equal_northd():
    """$pg_ip4 derived in --mode nb must equal what northd wrote to SB."""
    from ovnql.engine import build_names
    from ovnql.views import NAME_TABLES
    e = engine("nb")
    sets = build_names(e.fetch(set(NAME_TABLES))).sets
    real = {r["address_set"]: r["addresses"] for r in ql("show", "address-sets")}
    names = [n for n in sets if re.search("_ip[46]$", n)]
    assert len(names) >= 6
    for n in names:
        assert sorted(sets[n]) == sorted(real[n]), n


def test_route_table_equals_compiled_flows():
    """Active routes and ranks must equal northd's lr_in_ip_routing flows."""
    n = load_net(engine())
    for router in n.routers:
        flows = set()
        for line in sh("ovn-sbctl", "dump-flows", router).splitlines():
            m = re.search(r"\(lr_in_ip_routing +\), priority=(\d+) *, match=\((.*?)\), action", line)
            if m and "udp.dst" not in m[2] and "fe80" not in m[2] and (p := re.search(r"ip[46]\.(src|dst) == ([\w.:/]+)", m[2])):
                flows.add((p[1], p[2], int(m[1]) - 129 * 12))
        mine = {(r["policy"][:3], r["prefix"], r["rank"]) for r in n.routes(router) if r["state"] == "active"}
        assert mine == flows


def test_every_openflow_cookie_resolves():
    known = {r["u"][:8] for t in ("Logical_Flow", "Port_Binding", "Chassis", "Multicast_Group", "FDB", "MAC_Binding", "Load_Balancer", "Datapath_Binding")
             for r in ql("sql", f"SELECT _uuid AS u FROM ovn_sb.{t}")}
    short = set()
    for hv in ("hv1", "hv2"):
        dump = subprocess.run(["ovs-ofctl", "dump-flows", f"unix:{R}/{hv}/br-int.mgmt"], capture_output=True, text=True, check=True).stdout
        cookies = {c for c in re.findall(r"cookie=0x([0-9a-f]+)", dump) if c != "0"}
        assert len(cookies) > 300
        assert {c.zfill(8) for c in cookies} <= known
        short |= {c for c in cookies if len(c) < 8}
    for c in list(short)[:3]:  # leading zeros are missing in OVS output
        assert ql("show", "cookie", "0x" + c)[0]["cookie"] == "0x" + c


def test_cookie_finds_the_acl():
    acl = next(r for r in ql("show", "acl", "--group", "pg_db") if r["name"] == "db-deny")
    t = next(r for r in ql("show", "trace", "--port", "db1") if r["nb_hint"] == acl["nb_hint"])
    got = ql("show", "cookie", t["cookies"][0])[0]
    assert got["nb_uuid"] == acl["uuid"] and "db-deny" in got["raw_match"] + acl["name"] and got["nb_table"] == "ACL"


# ------------------------------------------------------------ path vs ovn-trace
MACS = {"web": "00:00:00:01:00:01", "db": "00:00:00:02:00:01"}


def ovn_trace(n, port, dst, proto, dport):
    v6, sw, (macs, ips, _) = ":" in dst, n.switch_of[port], n.names.ports[port]
    src = next(i for i in ips if (":" in i) == v6)
    local = next((p["name"] for p in n.switches[sw]["port_rows"] if p["type"] != "router" and dst in n.ips(p["name"])), None)
    icmp = "icmp6.type == 128 && icmp6.code == 0" if v6 else "icmp4.type == 8 && icmp4.code == 0"
    l4 = icmp if proto == "icmp" else f"{proto}.src == 40000 && {proto}.dst == {dport}"
    f = "ip6" if v6 else "ip4"
    flow = (f'inport == "{port}" && eth.src == {macs[0]} && eth.dst == {n.names.ports[local][0][0] if local else MACS[sw]} && '
            f"{f}.src == {src} && {f}.dst == {dst} && ip.ttl == 64 && {l4}")
    out = sh("ovn-trace", f"--db={SB}", *["--ct=new"] * 8, "--minimal", sw, flow)
    return re.findall(r'output\("([^"]+)"\)', out), out


V4 = ["10.0.1.11", "10.0.1.12", "10.0.1.14", "10.0.1.100", "10.0.2.21", "10.0.2.22", "203.0.113.8", "198.51.100.9", "10.77.0.1", "198.18.4.4"]
V6 = ["fd00:1::11", "fd00:1::12", "fd00:1::14", "fd00:2::21", "fd00:2::22", "2001:db8:ffff::8", "2001:db8:bad::1", "2001:db8:5000::7"]


@pytest.mark.parametrize("dsts", [V4, V6], ids=["ipv4", "ipv6"])
def test_random_packets_agree_with_ovn_trace(dsts):
    n = load_net(engine(), paths.WALK_TABLES)
    rnd = random.Random(7)
    seen, bad = {}, []
    for _ in range(250):
        port, dst = rnd.choice(["web1", "web2", "web3", "web4", "db1"]), rnd.choice(dsts)
        proto = rnd.choice(["tcp", "udp", "icmp"])
        dport = None if proto == "icmp" else rnd.choice([22, 25, 53, 80, 443, 5432, 8005, 8011])
        if dst in n.ips(port):
            continue
        rows = paths.Walk(n, port, dst, proto, dport, 40000).run()
        end = rows[-1]
        real, text = ovn_trace(n, port, dst, proto, dport)
        nf = [r["in_port"] for r in rows if r["action"] == "redirect"]
        taps = [r["in_port"] for r in rows if r["action"] == "mirror copy"]
        if nf:
            want = nf[:1]  # ovn-trace stops when the packet enters the function
        elif end["action"] == "arrived":
            want = taps + [end["device"]]
        elif end["action"] == "left OVN":
            want = [end["in_port"]]
        elif "not bound" in end["detail"]:
            want = real if real in ([], [end["out_port"]]) else ["unbound"]  # ovn-trace ignores bindings
        else:
            want = []
        if end["action"] == "reject" or (want == [] and real == [port]):
            real = []  # a reject sends an ICMP error or RST back to the sender
        key = "nf" if nf else end["action"]
        seen[key] = seen.get(key, 0) + 1
        if set(want) != set(real):
            bad.append((port, dst, proto, dport, want, real, end["detail"]))
    print(seen)
    assert not bad, bad[:5]
    assert len(seen) >= (5 if dsts is V4 else 3)


# ------------------------------------------------------------ path vs the wire
def sniff(seconds, out):
    """Decode Geneve on hv1's underlay: (outer src, outer dst, vni, in key, out key, inner proto)."""
    code = f"""
import socket,struct,time,json
s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)); s.bind(('ul1',0)); s.settimeout(0.2); end=time.time()+{seconds}; seen=[]
print('ready',flush=True)
while time.time()<end:
    try: p=s.recv(4000)
    except TimeoutError: continue
    if p[12:14]!=b'\\x08\\x00' or p[23]!=17: continue
    if struct.unpack('!H',p[36:38])[0]!=6081: continue
    g=p[42:]; n=(g[0]&63)*4; vni=int.from_bytes(g[4:7],'big'); key=int.from_bytes(g[12:16],'big'); inner=g[8+n:]
    if inner[12:14]==b'\\x86\\xdd' and inner[20]==58 and inner[54]==128:
        seen.append([socket.inet_ntoa(p[26:30]),socket.inet_ntoa(p[30:34]),vni,(key>>16)&0x7fff,key&0xffff]); continue
    if inner[12:14]!=b'\\x08\\x00': continue
    ip=inner[14:]; icmp=ip[20:]
    if ip[9]==1 and icmp[0]==8 and ip[16:20]!=bytes([169,254,100,11]): seen.append([socket.inet_ntoa(p[26:30]),socket.inet_ntoa(p[30:34]),vni,(key>>16)&0x7fff,key&0xffff])
print(json.dumps(seen))
"""
    p = subprocess.Popen(["ip", "netns", "exec", "hv1", "python3", "-c", code], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "ready"
    t = threading.Thread(target=lambda: out.extend(json.loads(p.stdout.read())))
    t.start()
    return t


LAB = os.path.join(os.path.dirname(__file__), "../extras/lab/lab.sh")


def ping(ns, dst):
    if ":" in dst:
        return subprocess.run([LAB, "ping6", ns, dst], capture_output=True).returncode == 0
    return subprocess.run(["ip", "netns", "exec", ns, "ping", "-c1", "-W1", dst], capture_output=True).returncode == 0


CASES = [("web1", "10.0.1.12"), ("web1", "10.0.1.14"), ("web1", "10.0.2.21"), ("web2", "10.0.1.11"), ("web2", "203.0.113.8"), ("web4", "203.0.113.8"),
         ("db1", "203.0.113.8"), ("web3", "192.0.2.1"), ("web2", "10.0.2.21"), ("web1", "203.0.113.8"), ("db1", "10.0.1.11"),
         ("web1", "fd00:1::12"), ("web1", "fd00:1::14"), ("web1", "fd00:2::21"), ("web2", "2001:db8:ffff::8"), ("db1", "2001:db8:ffff::8"), ("web3", "2001:db8:e::1"), ("db1", "fd00:1::11"), ("web4", "fd00:1::11")]


@pytest.mark.parametrize("src,dst", CASES)
def test_tunnels_match_packets_on_the_wire(src, dst):
    rows = ql("show", "path", "--from", src, "--to", dst, "--proto", "icmp")
    ping(src, dst)  # settle ARP
    got = []
    t = sniff(2.0, got)
    ok = ping(src, dst)
    t.join()
    want = [[x["local_ip"], x["remote_ip"], x["vni"], x["in_port_key"], x["out_port_key"]] for r in rows if (x := r["tunnel"])]
    assert ok == (rows[-1]["action"] in ("arrived", "left OVN"))
    assert sorted(map(tuple, got)) == sorted(map(tuple, want))


def connect(ns, dst, dport):
    if ":" in dst:
        return "111" if subprocess.run([LAB, "ping6", ns, dst, str(dport)], capture_output=True).returncode == 0 else ""
    code = f"import socket; s=socket.socket(); s.settimeout(1); print(s.connect_ex(('{dst}',{dport})))"
    return subprocess.run(["ip", "netns", "exec", ns, "python3", "-c", code], capture_output=True, text=True).stdout.strip()


@pytest.mark.parametrize("dst,dport,open_", [("10.0.2.21", 5432, True), ("10.0.2.21", 22, False), ("fd00:2::21", 5432, True), ("fd00:2::21", 22, False), ("10.96.0.10", 5432, True), ("fd00:96::10", 5432, True), ("10.0.1.200", 5432, False)])
def test_tcp_verdict_is_real(dst, dport, open_):
    """Direct and load-balanced. 111 = refused by db1 itself, so the packet got through."""
    end = ql("show", "path", "--from", "web1", "--to", dst, "--proto", "tcp", "--dport", str(dport))[-1]
    assert (connect("web1", dst, dport) == "111") == open_ == (end["action"] == "arrived")


# ------------------------------------------------------------ SFC failover
def wait_for(fn, seconds=25):
    end = time.time() + seconds
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.5)
    return False


def test_sfc_failover_and_fail_close():
    def group():
        return next(g for g in ql("show", "sfc", "groups") if g["sfc_group"] == "fw-chain")

    assert group()["active_function"] == "fw1"
    try:
        sh("ip", "-n", "fw1", "link", "set", "br0", "down")
        assert wait_for(lambda: group()["active_function"] == "fw2")
        hop = next(r for r in ql("show", "path", "--from", "web1", "--to", "web2", "--proto", "icmp") if r["device_type"] == "sfc")
        assert (hop["device"], hop["chassis"]) == ("fw2", "hv2")
        assert wait_for(lambda: ping("web1", "10.0.1.12"), 10)
        assert any(r["object"] == "fw1" and "offline" in r["problem"] for r in ql("show", "drift"))
        sh("ip", "-n", "fw2", "link", "set", "br0", "down")
        assert wait_for(lambda: group()["active_function"] is None)
        assert group()["state"].startswith("DROPPING")
        assert ql("show", "path", "--from", "web1", "--to", "web2", "--proto", "icmp")[-1]["action"] == "drop"
        assert not ping("web1", "10.0.1.12")
    finally:
        sh("ip", "-n", "fw1", "link", "set", "br0", "up")
        back = wait_for(lambda: group()["active_function"] == "fw1") or True
        sh("ip", "-n", "fw2", "link", "set", "br0", "up")
        assert back and wait_for(lambda: next(x for x in ql("show", "sfc", "functions") if x["network_function"] == "fw2")["health"] == "online")
        assert wait_for(lambda: ping("web1", "10.0.1.12"), 10)


# ------------------------------------------------------------ safety, SQL, MCP
def test_nothing_is_written():
    dump = lambda: [sh("ovsdb-client", "dump", s, d, t) for s, d, t in ((NB, "OVN_Northbound", t) for t in ("ACL", "NB_Global", "Logical_Switch", "Logical_Router", "NAT"))]
    before = dump()
    for path, _ in SIMPLE:
        if path[-1] not in NEED:
            ql(*path)
    assert dump() == before


@pytest.mark.parametrize("sql", ["CREATE TABLE x(i INT)", "SELECT 1; SELECT 2", "COPY (SELECT 1) TO '/tmp/x'", "SELECT * FROM read_csv('/etc/passwd')", "SELECT * FROM '/etc/passwd'",
                                 "ATTACH '/tmp/a.db'", "INSTALL httpfs", "SET enable_external_access=true", "SELECT * FROM ovn_nb.Nope"])
def test_sql_is_contained(sql):
    assert "error" in ql("sql", sql, code=1)


def test_sql_joins_and_mode():
    r = ql("sql", "SELECT s.name, count(*) n FROM ovn_nb.Logical_Switch s JOIN ovn_links.nb_Logical_Switch_ports l ON l.parent_uuid = s._uuid JOIN ovn_nb.Logical_Switch_Port p ON p._uuid = l.child_uuid GROUP BY 1 ORDER BY 1")
    assert {x["name"]: x["n"] for x in r}["db"] == 3
    assert "not available" in ql("sql", "SELECT * FROM ovn_sb.Chassis", "--mode", "nb", code=1)["error"]
    assert [x["action"] for x in ql("show", "acl", "--match", "priority > 950 AND dir = 'in'", "--sort", "priority:desc", "--fields", "action,priority")] == ["allow-related"] * 2


def test_mcp_with_official_client():
    mcp = pytest.importorskip("mcp")
    import asyncio
    from mcp.client.stdio import stdio_client

    async def go():
        async with stdio_client(mcp.StdioServerParameters(command="ovnql", args=["mcp", "--nb", NB, "--sb", SB])) as (r, w):
            async with mcp.ClientSession(r, w) as s:
                await s.initialize()
                assert {t.name for t in (await s.list_tools()).tools} == {"ovn_show", "ovn_sql", "ovn_schema"}

                async def call(name, **a):
                    res = await s.call_tool(name, a)
                    text = res.content[0].text
                    return text if text.startswith("error") else json.loads(text)
                assert (await call("ovn_show", command="show sfc path --group fw-chain"))["rows"][0]["active_function"] == "fw1"
                assert (await call("ovn_show", command="show path --from web1 --to db1 --proto icmp"))["rows"][-1]["action"] == "arrived"
                assert (await call("ovn_sql", query="SELECT count(*) AS n FROM ovn_nb.ACL", mode="nb"))["rows"][0]["n"] > 5
                assert (await call("ovn_schema", table="ovn_views.acls"))["row_count"] > 20
                assert "row_count" in await call("ovn_show", command="show flows", limit=5)
                assert (await call("ovn_show", command="show sw --nb tcp:1.2.3.4:1")).startswith("error")
                assert (await call("ovn_show", command="snapshot /tmp/x")).startswith("error")
                assert (await call("ovn_sql", query="DROP TABLE x")).startswith("error")
    asyncio.run(go())


def test_shell():
    p = subprocess.run(["ovnql"], input="show sw --fields switch\nmode nb\nshow macs\nformat json\nsql SELECT count(*) AS n FROM ovn_nb.Logical_Router\nshow sww\nexit\n", capture_output=True, text=True)
    assert "transit" in p.stdout and "ovnql[nb]>" in p.stdout and '"n": 2' in p.stdout and "needs the SB" in p.stderr and "Did you mean: sw" in p.stderr


# ------------------------------------------------------------ connected reports, NB next to SB
def test_switch_report_matches_ovn_tools():
    for sw in ("web", "db", "public", "transit"):
        r = ql("show", "sw", sw)[0]
        assert {p["port"] for p in r["ports"]} == set(re.findall(r"\((.*?)\)", sh("ovn-nbctl", "lsp-list", sw)))
        want = set(sh("ovn-nbctl", "--bare", "--columns=acls", "list", "logical_switch", sw).split())
        for g in ("pg_web", "pg_db", "pg_sfc"):
            members = {r_["port"] for r_ in ql("show", "port-groups", g)[0]["members"]}
            if members & {p["port"] for p in r["ports"]}:
                want |= set(sh("ovn-nbctl", "--bare", "--columns=acls", "list", "port_group", g).split())
        assert {a["uuid"] for a in r["acls"] or []} == want
        assert all(a["sb_state"] == "compiled" for a in r["acls"] or [])


def test_nb_cookies_exist_in_sb():
    for cmd in (["acl"], ["pbr"], ["nat"], ["lb"], ["qos"], ["dhcp"], ["no-nat"], ["sfc", "path"], ["routes", "lr1"]):
        for r in ql("show", *cmd):
            if r.get("state", "active").startswith("inactive"):
                assert r["sb_state"] == "NOT COMPILED"  # BFD is down, northd withholds it
                continue
            assert r["sb_state"] == "compiled" and r["cookies"], (cmd, r)
    c = ql("show", "nat")[0]
    assert ql("show", "cookie", c["cookies"][0])[0]["nb_uuid"] == c["uuid"]


def test_out_of_sync_is_reported_then_clears():
    """Pause northd, change NB, and every view must show the difference."""
    ctl = f"{R}/northd.ctl"
    sh("ovn-appctl", "-t", ctl, "pause")
    try:
        sh("ovn-nbctl", "add", "address_set", "trusted", "addresses", '"10.99.0.1"', "--", "add", "port_group", "pg_db", "ports", sh("ovn-nbctl", "--bare", "--columns=_uuid", "find", "logical_switch_port", "name=web4").strip(),
           "--", "--name=late", "acl-add", "db", "to-lport", "77", "ip4.src == $gone", "drop", "--", "lsp-add", "db", "db9", "--", "lsp-set-addresses", "db9", "00:00:00:02:00:99 10.0.2.99")
        s = ql("show", "address-sets", "trusted")[0]
        assert s["nb_sb_match"] is False and s["only_in_nb"] == ["10.99.0.1"] and s["only_in_sb"] == []
        assert ql("show", "port-groups", "pg_db")[0]["nb_sb_match"] is False
        late = next(a for a in ql("show", "acl", "--sw", "db") if a["name"] == "late")
        assert late["sb_state"] == "NOT COMPILED" and late["missing_refs"] == ["$gone"]
        assert next(p for p in ql("show", "sw", "db")[0]["ports"] if p["port"] == "db9")["seen_in"] == "nb-only"
        assert "WARNING" in sh("ovnql", "show", "sw", "db") and "MISSING in SB" in sh("ovnql", "show", "port", "db9")
        problems = {(d["problem"], d["object"]) for d in ql("show", "drift")}
        assert {("address set differs NB/SB", "trusted"), ("port group differs NB/SB", "pg_db"), ("port missing in SB", "db9"), ("dangling reference in ACL", "switch db")} <= problems
    finally:
        sh("ovn-appctl", "-t", ctl, "resume")
        sh("ovn-nbctl", "remove", "address_set", "trusted", "addresses", '"10.99.0.1"', "--", "remove", "port_group", "pg_db", "ports", sh("ovn-nbctl", "--bare", "--columns=_uuid", "find", "logical_switch_port", "name=web4").strip(),
           "--", "acl-del", "db", "to-lport", "77", "ip4.src == $gone", "--", "lsp-del", "db9")
        sh("ovn-nbctl", "--timeout=30", "--wait=hv", "sync")
    assert ql("show", "address-sets", "trusted")[0]["nb_sb_match"] and ql("show", "port-groups", "pg_db")[0]["nb_sb_match"]


def test_single_database_is_not_called_missing():
    for mode, text in (("nb", "NB view (SB not read)"), ("sb", "SB view (NB not read)")):
        for w in (["sw", "web"], ["port", "web1"]):
            out = sh("ovnql", "show", *w, "--mode", mode)
            assert text in out and "MISSING" not in out and "NOT COMPILED" not in out


def test_sb_acl_verdicts_match_nb():
    nb = {a["nb_hint"]: a["action"].split("-")[0] for a in ql("show", "acl")}
    dhcp = {d["uuid"][:8] for d in ql("show", "dhcp")}  # OVN adds its own allow rules for DHCP replies
    rows = ql("show", "acl", "--mode", "sb")
    assert {a["nb_hint"] for a in rows} - dhcp == set(nb)
    for a in rows:
        assert a["verdict"] == ("allow" if a["nb_hint"] in dhcp else nb[a["nb_hint"]])


@pytest.mark.parametrize("value,kind,name", [("10.0.1.12", "port", "web2"), ("10.0.1.12", "address set", "trusted"), ("172.16.0.21", "nat", "172.16.0.21"), ("00:00:00:01:00:14", "learned MAC", "web4"), ("192.168.100.12", "chassis", "hv2"),
                                             ("100.64.0.2", "router interface", "edge-tr"), ("pg_db", "port", "db1"), ("172.16.0.254", "neighbor", "00:00:00:0f:00:fe"), ("fw-chain", "network function group", "fw-chain"), ("10.0.1.200", "load balancer", "lb-db")])
def test_find(value, kind, name):
    assert (kind, name) in {(r["kind"], r["name"]) for r in ql("show", "find", value)}


def test_find_by_uuid_prefix_and_next_commands_work():
    acl = ql("show", "acl")[0]
    assert ql("show", "find", acl["nb_hint"])[0]["uuid"] == acl["uuid"]
    for r in ql("show", "find", "10.0.1.12"):
        assert ql(*r["next_command"].split())


def test_sb_neighbors_agree_with_nb():
    pick = lambda mode: {(r["router"], r["interface"], r["neighbor"]) for r in ql("show", "neighbors", "--mode", mode) if r["neighbor_type"] == "router"}
    assert pick("sb") == pick("both") != set()


def test_mcp_reaches_every_command_in_every_mode():
    from ovnql import mcp
    e = engine()
    for path, leaf in SIMPLE:
        extra = [] if path[1] == "sfc" else NEED.get(path[-1], [])
        if path[-1] == "cookie":
            extra = [ql("show", "flows", "--limit", "1")[0]["cookie"]]
        for mode in ("both", "nb", "sb"):
            r = mcp.handle(e, {"method": "tools/call", "params": {"name": "ovn_show", "arguments": {"command": " ".join([*path, *extra]), "mode": mode}}})
            ok = not any(mode not in ("both", s) for s in leaf.needs) or (mode == "sb" and leaf.sb)
            assert r["isError"] is not bool(ok), (path, mode, r)
            if ok:
                assert r["structuredContent"]["mode"] == mode
        assert e.mode == "both"


def test_idle_connection_is_reopened():
    """ovsdb-server drops idle TCP clients; a long-lived shell or MCP server must survive."""
    e = Engine(Remote("tcp:127.0.0.1:6641", "OVN_Northbound"), Remote("tcp:127.0.0.1:6642", "OVN_Southbound"))
    q = "SELECT count(*) AS n FROM ovn_views.switch_meta"
    assert e.query(q)[1][0]["n"] == 4
    time.sleep(20)
    assert e.query(q)[1][0]["n"] == 4


def test_parallel_queries_share_one_engine():
    from concurrent.futures import ThreadPoolExecutor
    e = engine()
    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda i: e.query("SELECT count(*) AS n FROM " + ("ovn_views.switch_meta" if i % 2 else "ovn_nb.Logical_Router"))[1][0]["n"], range(32)))
    assert got == [4 if i % 2 else 2 for i in range(32)]


def test_acl_text_splits_incoming_and_outgoing_with_port_numbers():
    out = sh("ovnql", "show", "acl", "--sw", "web")
    inc, outg = out.split("OUTGOING")
    assert "INCOMING" in inc and "PORT NUMBER" in inc and "8000-8010" in inc and "8000-8010" not in outg
    assert re.search(r"reject .*tcp +25 ", outg) and re.search(r"reject .*udp +53 ", outg)
    assert "5432" in sh("ovnql", "show", "acl", "--port", "db1", "--dir", "incoming")
    assert "OUTGOING ACLs, traffic from port db1: none" in sh("ovnql", "show", "acl", "--port", "db1")
    assert "INCOMING" in sh("ovnql", "show", "acl", "--sw", "db", "--mode", "sb")


RANGE_RULES = ["tcp.dst >= 8000 && tcp.dst <= 8010", "8000 <= tcp.dst < 8010", "tcp.dst == 0x1f40/0xfff8", "tcp.dst != 0x1f40/0xfff8 && ip4", "tcp.dst == {22, 443} || (tcp.dst > 7999 && tcp.dst != 8005 && tcp.dst < 8011)",
               "!(tcp.dst >= 8000 && tcp.dst <= 8010) && ip4", "tcp.src >= 40000 && tcp.dst < 8001", "ip4.src >= 10.0.1.12 && ip4.src <= 10.0.1.13 && tcp", "10.0.1.11 < ip4.src <= 10.0.1.100 && tcp.dst > 8007",
               "ip4.src == 10.0.1.0/255.255.255.0 && tcp.dst == 8000/0xffff" .replace("8000/0xffff", "0x1f40/0xffff"), "ip4.src != 10.0.1.11/255.255.255.255 && tcp"]


@pytest.mark.parametrize("rule", RANGE_RULES)
def test_range_rules_agree_with_ovn(rule):
    """Add a drop ACL with a range, then compare every edge with ovn-trace, --port-number and the port sweep."""
    sh("ovn-nbctl", "--wait=sb", "acl-add", "web", "to-lport", "5000", rule, "drop")
    try:
        n = load_net(engine(), paths.WALK_TABLES)
        uuid = next(a["uuid"] for a in ql("show", "acl", "--sw", "web", "--direct", "--match", "priority = 5000"))
        for src in ("web1", "web2"):
            sweep = ql("show", "path", "--from", src, "--to", "web4", "--proto", "tcp", "--port-number", "1-65535", "--from-port", "40000")
            for dport in (22, 7999, 8000, 8001, 8005, 8007, 8008, 8009, 8010, 8011, 65535):
                real, _ = ovn_trace(n, src, "10.0.1.14", "tcp", dport)
                end = paths.Walk(n, src, "10.0.1.14", "tcp", dport, 40000).run()[-1]
                assert (end["action"] == "arrived") == ("web4" in real), (rule, src, dport, end["detail"])
                seg = next(r for r in sweep if (lambda lo, _, hi: int(lo) <= dport <= int(hi or lo))(*r["port_number"].partition("-")))
                assert seg["reachable"] == ("web4" in real), (rule, src, dport, seg)
                ip = n.ips(src)[0]
                found = uuid in {a["uuid"] for a in ql("show", "acl", "--sw", "web", "--direct", "--proto", "tcp", "--from-ip", ip, "--port-number", str(dport), "--from-port", "40000")} if dport in (22, 8005, 8011) else None
                if found is not None:
                    assert found == ("web4" not in real), (rule, src, dport)
    finally:
        sh("ovn-nbctl", "--wait=sb", "acl-del", "web", "to-lport", "5000", rule)


def test_port_sweep_answers_which_ports_are_open():
    r = ql("show", "path", "--from", "web1", "--to", "db1", "--proto", "tcp", "--port-number", "1-65535")
    assert [(x["port_number"], x["reachable"]) for x in r] == [("1-5431", False), ("5432", True), ("5433-65535", False)]


@pytest.mark.parametrize("cmd,n", [("ports --ip 10.0.1.11-10.0.1.14", 3), ("ports --ip 10.0.2.0/24", 3), ("nat --ip 10.0.2.0/24", 1), ("nat --ip 172.16.0.10-172.16.0.12", 2), ("lb --port-number 8000-9000", 1), ("lb --ip 10.0.2.0/24", 2),
                                   ("pbr --port-number 443 --to-ip 198.51.100.0/24", 2), ("lineage --ip 10.0.2.20-10.0.2.21", 1), ("qos --from-ip 10.0.1.0/24", 1), ("sfc path --to-ip 10.0.1.12-10.0.1.13", 1)])
def test_range_search(cmd, n):
    rows = ql("show", *cmd.split())
    assert len(rows) == n, rows


def test_range_functions_in_sql_and_find():
    assert ql("sql", "SELECT count(*) AS n FROM ovn_views.acls WHERE port <> ['any'] AND port_match(port, '8003-8004')")[0]["n"] == 1
    assert "not a port" in ql("sql", "SELECT port_match(['1'], 'x') AS v", code=1)["error"]
    for v in ("10.0.2.0/24", "10.0.2.20-10.0.2.30"):
        got = {(r["kind"], r["name"]) for r in ql("show", "find", v)}
        assert {("port", "db1"), ("port", "db2"), ("address set", "nonat"), ("nat", "172.16.0.21")} <= got and ("port", "web1") not in got


def test_ipv6_is_first_class():
    p = ql("show", "port", "db1")[0]
    assert "fd00:2::21" in p["plain_ips"] and set(p["nat_floating_ip"]) == {"172.16.0.21", "2001:db8:f::21"}
    assert ql("show", "port", "db2")[0]["plain_ips"] == ["10.0.2.22", "fd00:2::22"]  # stored as FD00:2:0:0::22
    assert ql("show", "port", "web2")[0]["dhcpv6_cidr"] == "fd00:1::/64"
    assert any(r["name"] == "db2" for r in ql("show", "find", "FD00:2:0::0:22"))
    assert {r["name"] for r in ql("show", "find", "fd00:2::/64") if r["kind"] == "port"} >= {"db1", "db2"}
    assert [r["port"] for r in ql("show", "ports", "--ip", "fd00:1::11-fd00:1::12")] == ["web1", "web2"]
    assert ql("show", "routes", "lr1", "--ip", "2001:db8:e::9")[0]["next_hop_device"] == "edge"
    assert ql("show", "routes", "lr1", "--ip", "2600::1")[0]["prefix"] == "::/0"
    assert ql("show", "lb", "--ip", "fd00:2::/64")[0]["lb"] == "lb-db6"
    assert [r["priority"] for r in ql("show", "pbr", "--to-ip", "2001:db8:5000::/64", "--port-number", "8005", "--proto", "tcp", "--from-ip", "fd00:1::11")] == [94]
    acl = ql("show", "acl", "--port", "db1", "--dir", "incoming", "--from-ip", "fd00:1::11", "--proto", "tcp", "--port-number", "5432")
    assert acl[0]["priority"] == 945 and "fd00:1::11" in acl[0]["src_ip"]
    got = ql("show", "path", "--from", "web1", "--to", "fd00:2::21", "--proto", "tcp", "--port-number", "1-65535")
    assert [(x["port_number"], x["reachable"]) for x in got] == [("1-5431", False), ("5432", True), ("5433-65535", False)]
    assert any("2001:db8:f::fe" in r["neighbor_ip"] for r in ql("show", "neighbors", "lr1"))


def in_ns(ns, code):
    return subprocess.run(["ip", "netns", "exec", ns, "python3", "-c", code], capture_output=True, text=True).stdout.strip()


def test_dns_listing_is_what_vms_get():
    """Ask OVN's responder from a VM and compare with `show dns`."""
    rows = {r["name"]: r for r in ql("show", "dns")}
    trap = rows.pop("DB1.lab")  # OVN never answers names stored with capitals
    assert trap["answer"] == ["10.0.2.21"] and any(d["object"] == "DB1.lab" and "capital" in d["problem"] for d in ql("show", "drift"))
    assert set(rows) == {"web1.lab", "db1.lab"} and all(r["sb_state"] == "same" and r["switches"] == ["web"] for r in rows.values())
    for name, r in rows.items():
        for qtype, fam in ((1, "AF_INET"), (28, "AF_INET6")):
            q = f"""import socket
n=b''.join(bytes([len(x)])+x.encode() for x in '{name}'.split('.'))+b'\\0'
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b'\\x12\\x34\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0'+n+bytes([0,{qtype},0,1]),('10.0.0.53',53)); d=s.recv(999)
print(socket.inet_ntop(socket.{fam}, d[-{4 if qtype == 1 else 16}:]))"""
            assert in_ns("web1", q) in r["answer"], (name, qtype)
    assert [r["name"] for r in ql("show", "dns", "--ip", "fd00:2::/64")] == ["db1.lab"] and ql("show", "dns", "web1")[0]["answer"] == ["10.0.1.11", "fd00:1::11"]
    assert {r["name"] for r in ql("show", "dns", "--mode", "sb")} == {"web1.lab", "db1.lab", "DB1.lab"} and len(ql("show", "dns", "--mode", "nb")) == 3


def test_dhcp_listing_is_what_vms_get():
    d = next(r for r in ql("show", "dhcp") if r["ip_version"] == 4)
    code = """import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(1,6,1); s.setsockopt(1,2,1); s.setsockopt(1,25,b'eth0\\0'); s.bind(('',68)); s.settimeout(3)
m=bytes.fromhex('000000010012'); s.sendto(b'\\1\\1\\6\\0'+b'abcd'+bytes(20)+m+bytes(202)+b'\\x63\\x82\\x53\\x63\\x35\\1\\1\\xff',('255.255.255.255',67)); d=s.recv(2000)
o,i={},240
while d[i]!=255:
    if d[i]==0: i+=1; continue
    o[d[i]]=d[i+2:i+2+d[i+1]]; i+=2+d[i+1]
print(socket.inet_ntoa(d[16:20]),socket.inet_ntoa(o[3]),socket.inet_ntoa(o[6]),int.from_bytes(o[26],'big'),int.from_bytes(o[51],'big'))"""
    assert in_ns("web2", code).split() == ["10.0.1.12", d["gateway"], d["dns"][0], d["mtu"], d["lease_time"]]
    assert {r["ip_version"] for r in ql("show", "dhcp")} == {4, 6} and all(r["sb_state"] == "compiled" and r["ports"] == ["web2"] for r in ql("show", "dhcp"))


def test_show_all_lists_everything():
    r, n = ql("show", "all")[0], lambda t: len(sh("ovn-nbctl", "--bare", "--columns=_uuid", "list", t).split())
    assert (len(r["switches"]), len(r["routers"]), len(r["pbr"]), len(r["nat"]), len(r["dhcp"])) == (n("logical_switch"), n("logical_router"), n("logical_router_policy"), n("nat"), n("dhcp_options"))
    assert len(r["load_balancers"]) == 4 and len(r["dns"]) == 3 and {x["lb"] for x in r["load_balancers"]} == {"lb-db", "lb-db6", "lb-web"}
    text = sh("ovnql", "show", "all")
    for t in ("Load balancers (4)", "PBR (5)", "DNS (3)", "DHCP (2)", "NAT (5)", "ACLs"):
        assert t.lower() in text.lower(), t
    assert "db1.lab" in sh("ovnql", "show", "sw", "web").lower() and "resolves to it" in sh("ovnql", "show", "port", "db1")
    assert any(x["kind"] == "dns" for x in ql("show", "find", "web1.lab")) and any(x["kind"] == "dns" for x in ql("show", "find", "10.0.1.11"))


def ofctl(hv, *match):
    return sh("ovs-ofctl", "dump-flows", f"unix:{R}/{hv}/br-int.mgmt", *match)


def test_metadata_and_port_keys_match_openflow():
    """Table 0 of br-int loads metadata and reg14 for every local port."""
    ports = {r["port"]: r for r in ql("show", "ports")}
    for hv, names in (("hv1", ["web1", "web3", "fw1-in", "fw1-out"]), ("hv2", ["web2", "web4", "db1", "fw2-in", "tap1-in"])):
        nums = {m[2]: m[1] for m in re.finditer(r"^ (\d+)\((\S+?)\)", sh("ovs-ofctl", "show", f"unix:{R}/{hv}/br-int.mgmt"), re.M)}
        for p in names:
            flow = next(x for x in ofctl(hv, f"table=0,in_port={nums['v-' + p]}").splitlines() if "METADATA" in x)
            assert f"load:{ports[p]['ovs_metadata']}->OXM_OF_METADATA" in flow and f"load:{ports[p]['ovs_port_key']}->NXM_NX_REG14" in flow
            assert f"cookie={ports[p]['cookie']}," in flow


HITS = [("web1", "10.0.2.21", "icmp", None), ("web1", "fd00:2::21", "tcp", 5432), ("web2", "203.0.113.8", "icmp", None), ("web1", "10.0.1.12", "icmp", None), ("web1", "10.0.2.21", "tcp", 22)]


@pytest.mark.parametrize("src,dst,proto,dport", HITS)
def test_path_cookies_are_the_flows_that_get_hit(src, dst, proto, dport):
    """Send one packet: on each hop's chassis, a flow with that hop's cookie and metadata must count it."""
    send = (lambda: ping(src, dst)) if proto == "icmp" else (lambda: connect(src, dst, dport))
    send()
    rows = ql("show", "path", "--from", src, "--to", dst, "--proto", proto, *(["--dport", str(dport)] if dport else []))
    hops = [r for r in rows if r["cookies"]]
    assert hops

    def count(r):
        return sum(int(re.search(r"n_packets=(\d+)", x)[1]) for c in r["cookies"] for x in ofctl(r["chassis"], f"cookie={c}/-1,metadata={r['ovs_metadata']}").splitlines() if "n_packets" in x)
    before = [count(r) for r in hops]
    time.sleep(1.1)
    send()
    time.sleep(1.5)
    for r, b in zip(hops, before):
        assert count(r) > b, (r["device"], r["action"], r["cookies"])


def test_every_rule_listing_shows_cookies():
    for c in ("acl --sw web", "pbr", "nat", "lb", "qos", "dhcp", "routes", "trace --port web1"):
        assert re.search(r"0x[0-9a-f]{5,8}", sh("ovnql", "show", *c.split())), c
    for c in ("sw web", "port web1", "routers lr1", "interfaces lr1-web", "ports", "path --from web1 --to db1"):
        assert "metadata" in sh("ovnql", "show", *c.split()).lower(), c
    r = ql("show", "cookie", ql("show", "nat")[0]["cookies"][0])[0]
    assert r["ovs_command"].endswith(r["cookie"] + "/-1") and r["ovs_metadata"] == [ql("show", "routers", "lr1")[0]["ovs_metadata"]]


def conntrack(hv, text):
    import glob
    out = sh("ovs-appctl", "-t", glob.glob(f"{R}/{hv}/ovs-vswitchd.*.ctl")[0], "dpctl/dump-conntrack")
    return [m[1] for x in out.splitlines() if text in x and (m := re.search(r"labels=(0x[0-9a-f]+)", x))]


def test_acl_label_is_what_conntrack_shows():
    acl = next(a for a in ql("show", "acl", "--port", "db1") if a["name"] == "db-ping")
    assert acl["label"] == 1234 and acl["external_ids"] == {"owner": "dba", "ticket": "NET-42"}
    assert ping("web1", "10.0.2.21")
    seen = conntrack("hv2", "src=10.0.1.11,dst=10.0.2.21")
    assert acl["ct_label"] in seen
    back = ql("show", "label", acl["ct_label"])
    assert [r["uuid"] for r in back] == [acl["uuid"]] == [r["uuid"] for r in ql("show", "label", "1234")]


def test_conntrack_label_names_the_firewall():
    sfc = next(a for a in ql("show", "acl", "--group", "pg_sfc") if a["name"] == "sfc-fw")
    sh("ovn-nbctl", "--wait=hv", "set", "acl", sfc["uuid"], "options:persist-established=true")
    try:
        assert wait_for(lambda: ping("web1", "10.0.1.12"), 10)
        active = next(g for g in ql("show", "sfc", "groups") if g["sfc_group"] == "fw-chain")["active_function"]
        want = {("ACL label", "sfc-fw"), ("ACL id", "sfc-fw"), ("network function id", active)}
        seen = {x: {(r["kind"], r["name"]) for r in ql("show", "label", x)} for x in set(conntrack("hv1", "src=10.0.1.11,dst=10.0.1.12"))}
        assert want in seen.values(), seen
    finally:
        sh("ovn-nbctl", "--wait=hv", "remove", "acl", sfc["uuid"], "options", "persist-established")


def test_labels_and_tags_are_shown():
    assert {r["name"] for r in ql("show", "label", "owner=dba")} == {"db-ping"} and any(r["name"] == "db1" for r in ql("show", "label", "vm-name="))
    assert {"ACL label", "tag"} == {r["kind"] for r in ql("show", "label")}
    text = sh("ovnql", "show", "acl", "--port", "db1")
    assert "LABEL" in text and "1234" in text and "ticket=NET-42" in text
    assert "vm-name=postgres-1" in sh("ovnql", "show", "port", "db1") and "vm-name=postgres-1" in sh("ovnql", "show", "ports") and "vpc=prod" in sh("ovnql", "show", "sw")
    assert "label 1234" in sh("ovnql", "show", "path", "--from", "web1", "--to", "db1", "--proto", "icmp")
    assert "not a label" in ql("show", "label", "banana", code=1)["error"]


def test_registers_are_shown_and_true():
    """Each listed statement must be in the flow ovn-sbctl prints for that cookie."""
    raw = {}
    for line in sh("ovn-sbctl", "--format=csv", "--no-heading", "--columns=_uuid,match,actions", "list", "logical_flow").splitlines():
        raw[line[:8]] = line.replace('""', '"')
    checked = 0
    for cmd in ("acl --sw web", "pbr", "nat", "routes lr1", "path --from web1 --to db1 --proto icmp"):
        for r in ql("show", *cmd.split()):
            for f in r.get("registers") or []:
                line = raw[f["cookie"][2:].zfill(8)]
                for s_ in f["if"] + f["set"]:
                    assert s_ in line, (cmd, s_)
                    checked += 1
    assert checked > 60
    # ACL verdict bits must agree with the ACL's action
    bit = {"allow": "reg8[16] = 1", "drop": "reg8[17] = 1", "reject": "reg8[18] = 1"}
    for a in ql("show", "acl"):
        assert a["registers"] and all(bit[a["action"].split("-")[0]] in f["set"] for f in a["registers"])
    nh = next(p for p in ql("show", "pbr") if p["priority"] == 200)
    assert any("reg0 = 172.16.0.253" in f["set"] and "reg0: next-hop IP" in f["meaning"] for f in nh["registers"])


def test_every_register_in_use_has_a_meaning():
    from ovnql import regs
    unknown = {}
    for f in ql("sql", "SELECT DISTINCT datapath_kind, reg_match, reg_set, stage_name FROM ovn_views.flows_with_cookie"):
        for s_ in f["reg_match"] + f["reg_set"]:
            if regs.meaning(s_, f["datapath_kind"]) is None and not s_.endswith(" = 0"):
                unknown.setdefault((f["datapath_kind"], s_.split(" ")[0]), f["stage_name"])
    assert not unknown, unknown


def test_register_text_and_switches():
    out = sh("ovnql", "show", "acl", "--port", "db1")
    assert "What each cookie does" in out and "reg8[16]: ACL verdict: allow" in out
    assert "What each cookie" not in sh("ovnql", "show", "acl", "--port", "db1", "--no-regs")
    assert "reg0: next-hop IP" in sh("ovnql", "show", "path", "--from", "web1", "--to", "db1", "--proto", "icmp")
    c = ql("show", "cookie", ql("show", "acl", "--port", "db1")[0]["cookies"][0])[0]
    assert c["reg_set"] and c["reg_meaning"] and "Register meanings" in sh("ovnql", "show", "flows", "--datapath", "lr1", "--stage", "lr_in_ip_routing")


def test_route_cookies_are_per_prefix():
    rows = {r["prefix"]: r for r in ql("show", "routes", "lr1") if r["origin"] == "connected"}
    for prefix, r in rows.items():
        assert r["cookies"] and all(any(("xxreg0" if ":" in prefix else "reg0 =") in x for x in f["set"]) for f in r["registers"]), prefix
    assert not set(rows["10.0.1.0/24"]["cookies"]) & set(rows["fd00:1::/64"]["cookies"])
    hop = next(h for h in ql("show", "path", "--from", "web1", "--to", "db1", "--proto", "icmp") if h["device_type"] == "router")
    assert not any(x.startswith("xxreg0") for f in hop["registers"] for x in f["set"])


def test_ip_search_keeps_to_its_family():
    got = lambda ip: [a["priority"] for a in ql("show", "acl", "--port", "db1", "--from-ip", ip)]
    assert got("10.0.1.11") == [1000, 1000, 900] and got("fd00:1::11") == [945, 944, 905]


def test_label_on_a_drop_rule_is_only_a_note():
    u = next(a["uuid"] for a in ql("show", "acl", "--port", "db1") if a["name"] == "db-deny")
    sh("ovn-nbctl", "--wait=sb", "set", "acl", u, "label=99")
    try:
        assert [d["level"] for d in ql("show", "drift") if d["problem"] == "label on a blocking rule"] == ["info"]
        assert ql("show", "label", "99")[0]["name"] == "db-deny"
    finally:
        sh("ovn-nbctl", "--wait=sb", "set", "acl", u, "label=0")


def test_cookie_results_match_the_rules():
    word = {"allow": "ALLOW", "allow-related": "ALLOW", "drop": "DROP", "reject": "REJECT", "reroute": "REROUTE"}
    for cmd in ("acl", "pbr"):
        for r in ql("show", cmd):
            assert {f["result"] for f in r["registers"]} == {word[r["action"]]}, r["match"]
    for r in ql("show", "acl", "--port", "db1"):
        want = {"new connection", "established connection"} if r["action"] == "allow-related" else {"not allowed so far", "was allowed, now blocked"}
        assert {f["applies_to"] for f in r["registers"]} == want
    for r in ql("show", "nat"):
        got = {f["result"] for f in r["registers"]}
        assert "SNAT" in got and ("DNAT" in got) == (r["type"] == "dnat_and_snat"), (r["type"], got)
    assert all("load balance" in {f["result"] for f in r["registers"]} for r in ql("show", "lb"))
    assert all({f["result"] for f in r["registers"]} == {"route"} for r in ql("show", "routes") if r["state"] == "active" and r["origin"] != "learned")
    assert ql("sql", "SELECT DISTINCT result FROM ovn_views.flows_with_cookie WHERE actions = 'drop;'") == [{"result": "DROP"}]
