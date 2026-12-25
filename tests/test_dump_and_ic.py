"""Tests for ovsdb-client dump loading, OVN-IC support, live TCP OVSDB, and interactive shell."""
from __future__ import annotations

import gzip
import io
import json
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ovnql import cli, dump, mcp
from ovnql.engine import OvnqlError
from ovnql.ovsdb import Snapshot, load_snapshot
from ovnql.shell import Shell

IC_NB_DUMP = """\
Connection table
_uuid                                external_ids inactivity_probe is_connected max_backoff other_config status                                                                                  target
------------------------------------ ------------ ---------------- ------------ ----------- ------------ --------------------------------------------------------------------------------------- ----------------
87aa0df5-f254-49ad-9ac8-18964e051b54 {}           180000           true         []          {}           {bound_port="6645", n_connections="3", sec_since_connect="0", sec_since_disconnect="0"} "ptcp:6645:[::]"

IC_NB_Global table
_uuid                                connections                            external_ids nb_ic_cfg options                      sb_ic_cfg ssl
------------------------------------ -------------------------------------- ------------ --------- ---------------------------- --------- ------------------------------------
f1be2daa-5621-43a9-ac98-e399c74f0152 [87aa0df5-f254-49ad-9ac8-18964e051b54] {}           2         {ic_probe_interval="180000"} 2         85aca5db-1866-4cdf-b2f3-c33536728da8

SSL table
_uuid                                bootstrap_ca_cert ca_cert               certificate     external_ids private_key    ssl_ciphers ssl_ciphersuites ssl_protocols
------------------------------------ ----------------- --------------------- --------------- ------------ -------------- ----------- ---------------- -------------
85aca5db-1866-4cdf-b2f3-c33536728da8 false             "/etc/ovn/ssl/ca.pem" "/etc/ssl/cert" {}           "/etc/ssl/key" ""          ""               ""

Transit_Router table
_uuid external_ids name other_config ports
----- ------------ ---- ------------ -----

Transit_Router_Port table
_uuid chassis mac name networks other_config tr_uuid
----- ------- --- ---- -------- ------------ -------

Transit_Switch table
_uuid                                external_ids                                             name                                                other_config
------------------------------------ -------------------------------------------------------- --------------------------------------------------- ------------------------------
405440e5-e7d6-4edc-8ad3-5590d55b6b07 {federation-name="c417feea-ea3d-488f-bce0-22aa8e401200"} transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173 {}
10eec064-b80c-428d-9425-1f64976a923e {federation-name="f2571bbe-5afb-4d0b-af35-0cedbeda4dfe"} transit-switch.2e888e23-4ccd-4432-8cba-d9a4155f166a {requested-tnl-key="16715782"}
a4be5b31-7a06-4a03-873a-3fbbf01b5cf2 {federation-name="060063a3-531c-4e5d-8c9d-35793ddfa2f7"} transit-switch.489b9261-bda1-467b-9092-2393b03a6d0c {requested-tnl-key="16715806"}
"""

IC_SB_DUMP = """\
Address_Set table
_uuid                                addresses                                      availability_zone                    external_ids name
------------------------------------ ---------------------------------------------- ------------------------------------ ------------ ------------------------------------------------
4e90bd51-f817-4785-9c1f-59fc4b4ce17d ["10.251.3.114", "10.251.6.92", "10.251.6.93"] cd661983-7a4e-49b2-8c1a-edc9d9a736e9 {}           address_set_3b7b8798_30d9_57fb_8fad_57fd13dc5e5d

Availability_Zone table
_uuid                                name                                   nb_ic_cfg
------------------------------------ -------------------------------------- ---------
cd661983-7a4e-49b2-8c1a-edc9d9a736e9 "5cceca2b-ef4f-4310-a8ca-99e43f8b9398" 2
22ef60cf-c6cd-4751-99ae-70bcff549748 "e4bf16d9-4f69-4b91-8b7f-a7e69fca4ca4" 2
d652e9b0-3290-43ab-b497-f6d44f946974 az-central                             1

Connection table
_uuid                                external_ids inactivity_probe is_connected max_backoff other_config status                                                                                  target
------------------------------------ ------------ ---------------- ------------ ----------- ------------ --------------------------------------------------------------------------------------- ----------------
8f8c81b3-5e3c-4421-8978-bef54dfdb6f3 {}           180000           true         []          {}           {bound_port="6646", n_connections="3", sec_since_connect="0", sec_since_disconnect="0"} "ptcp:6646:[::]"

Datapath_Binding table
_uuid                                external_ids                   nb_ic_uuid                           transit_switch                                      tunnel_key type
------------------------------------ ------------------------------ ------------------------------------ --------------------------------------------------- ---------- --------------
92c71080-15a8-4a24-b467-4e0d4f9e547a {}                             405440e5-e7d6-4edc-8ad3-5590d55b6b07 transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173 16715783   transit-switch
9a3b49b6-fd8a-40dc-9992-19cdc06c3f28 {requested-tnl-key="16715782"} 10eec064-b80c-428d-9425-1f64976a923e transit-switch.2e888e23-4ccd-4432-8cba-d9a4155f166a 16715782   transit-switch
8c37b1be-0891-4ae6-98aa-2e2c2401307c {}                             a4be5b31-7a06-4a03-873a-3fbbf01b5cf2 transit-switch.489b9261-bda1-467b-9092-2393b03a6d0c 16715806   transit-switch

Encap table
_uuid                                gateway_name                           ip          options       type
------------------------------------ -------------------------------------- ----------- ------------- ------
33b70e9d-adbe-43d3-9c7a-3a756847825a "49aa489b-279b-4f6d-9e2e-22c7a7353b7c" "10.0.30.3" {csum="true"} geneve
588747b3-29f0-4884-8387-f28f543c0bf8 "c145a493-e4da-4255-9fe9-b2bda22ec3c8" "10.0.20.1" {}            geneve
e2c63174-9250-4b1b-824e-36bb875762b5 "4dcd63d8-af51-4b13-99ca-a0599ca7eb11" "10.0.10.1" {}            geneve

Gateway table
_uuid                                availability_zone                    encaps                                 external_ids hostname name
------------------------------------ ------------------------------------ -------------------------------------- ------------ -------- --------------------------------------
8a13659d-9a39-4714-9263-546c37c74814 d652e9b0-3290-43ab-b497-f6d44f946974 [33b70e9d-adbe-43d3-9c7a-3a756847825a] {}           gw-az3-1 "49aa489b-279b-4f6d-9e2e-22c7a7353b7c"
c768aba0-9f9a-4202-9fd4-825cd78670a6 22ef60cf-c6cd-4751-99ae-70bcff549748 [588747b3-29f0-4884-8387-f28f543c0bf8] {}           gw-az2-1 "c145a493-e4da-4255-9fe9-b2bda22ec3c8"
903a2e47-e2d3-40c8-9105-7cc9cf99680f cd661983-7a4e-49b2-8c1a-edc9d9a736e9 [e2c63174-9250-4b1b-824e-36bb875762b5] {}           gw-az1-1 "4dcd63d8-af51-4b13-99ca-a0599ca7eb11"

IC_SB_Global table
_uuid                                connections                            external_ids nb_ic_cfg options ssl
------------------------------------ -------------------------------------- ------------ --------- ------- ------------------------------------
dc63589a-9f47-4e4c-8567-36a759385a4f [8f8c81b3-5e3c-4421-8978-bef54dfdb6f3] {}           2         {}      9f9784dd-c74b-421c-9138-cceacd227354

Port_Binding table
_uuid                                address                            availability_zone                    encap external_ids                                       gateway                                logical_port                                                                                                                                          nb_ic_uuid                           transit_switch                                      tunnel_key type
------------------------------------ ---------------------------------- ------------------------------------ ----- -------------------------------------------------- -------------------------------------- ----------------------------------------------------------------------------------------------------------------------------------------------------- ------------------------------------ --------------------------------------------------- ---------- -------------------
6cba8556-fcb7-48bc-8aaa-a7f9af472e32 "0e:6b:a9:fe:03:02 169.254.3.2/24" 22ef60cf-c6cd-4751-99ae-70bcff549748 []    {}                                                 "c145a493-e4da-4255-9fe9-b2bda22ec3c8" lsp-transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173-to-federationRouter.82fb62e8-9f76-4a22-8952-d6d8391b4173-e4bf16d9-4f69-4b91-8b7f-a7e69fca4ca4 []                                   transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173 5005       []
b8c2fc5d-6323-49ec-946f-892e0c3677c9 "0e:6b:a9:fe:03:04 169.254.3.4/24" cd661983-7a4e-49b2-8c1a-edc9d9a736e9 []    {}                                                 "4dcd63d8-af51-4b13-99ca-a0599ca7eb11" lsp-transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173-to-federationRouter.82fb62e8-9f76-4a22-8952-d6d8391b4173-5cceca2b-ef4f-4310-a8ca-99e43f8b9398 []                                   transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173 5007       []
e12c50e6-9ea8-42a8-b4b9-b94e45450fd0 "e0:19:95:fc:d2:5f 169.254.3.1/24" d652e9b0-3290-43ab-b497-f6d44f946974 []    {router-id="a9e71193-c078-4b51-ac74-6586a43b8bf8"} "49aa489b-279b-4f6d-9e2e-22c7a7353b7c" transit-switch_82fb62e8-9f76-4a22-8952-d6d8391b4173_router_c417feea-ea3d-488f-bce0-22aa8e401200                                                       405440e5-e7d6-4edc-8ad3-5590d55b6b07 transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173 113        transit-switch-port

Route table
_uuid                                availability_zone                    external_ids                                                                                                      ip_prefix         nexthop       origin       route_table transit_switch
------------------------------------ ------------------------------------ ----------------------------------------------------------------------------------------------------------------- ----------------- ------------- ------------ ----------- ---------------------------------------------------
4189bfee-4446-4760-bddd-d136f8eacba8 d652e9b0-3290-43ab-b497-f6d44f946974 {lr-id="a9e71193-c078-4b51-ac74-6586a43b8bf8", nb-id="02166849-aaa6-4e5d-b1f4-3a63020329ed"}                      "10.10.20.0/24"   "169.254.3.1" connected    ""          transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173
a653442c-6e61-4d0b-a223-004b213a40a2 22ef60cf-c6cd-4751-99ae-70bcff549748 {owner=service-route, lr-id="82fb62e8-9f76-4a22-8952-d6d8391b4173", nb-id="22ef60cf-c6cd-4751-99ae-70bcff549748"} "172.17.0.0/16"   "169.254.3.2" connected    ""          transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173
a1151dec-caea-4179-8ec8-7c54294f4fd9 22ef60cf-c6cd-4751-99ae-70bcff549748 {owner=service-route, lr-id="82fb62e8-9f76-4a22-8952-d6d8391b4173", nb-id="22ef60cf-c6cd-4751-99ae-70bcff549748"} "172.17.0.10/32"  "169.254.3.2" loadbalancer ""          transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173

SSL table
_uuid                                bootstrap_ca_cert ca_cert               certificate     external_ids private_key    ssl_ciphers ssl_ciphersuites ssl_protocols
------------------------------------ ----------------- --------------------- --------------- ------------ -------------- ----------- ---------------- -------------
9f9784dd-c74b-421c-9138-cceacd227354 false             "/etc/ovn/ssl/ca.pem" "/etc/ssl/cert" {}           "/etc/ssl/key" ""          ""               TLSV1.2

Service_Monitor table
_uuid external_ids ip logical_port options port protocol source_availability_zone src_ip src_mac status target_availability_zone type
----- ------------ -- ------------ ------- ---- -------- ------------------------ ------ ------- ------ ------------------------ ----
"""


class FakeOvsdbServer:
    """Minimal RFC 7047 JSON-RPC server backed by a Snapshot over OS socketpairs."""

    def __init__(self, snap: Snapshot):
        self.snap = snap
        self.db_name = snap.schema()["name"]
        self.stop_event = threading.Event()

    def connect_socket(self) -> socket.socket:
        client, server = socket.socketpair()
        threading.Thread(target=self._client, args=(server,), daemon=True).start()
        return client

    def _client(self, conn: socket.socket):
        buf = ""
        dec = json.JSONDecoder()
        with conn:
            conn.settimeout(2)
            while not self.stop_event.is_set():
                try:
                    chunk = conn.recv(65536)
                except (TimeoutError, OSError):
                    break
                if not chunk:
                    break
                buf += chunk.decode()
                while buf.lstrip():
                    buf = buf.lstrip()
                    try:
                        msg, end = dec.raw_decode(buf)
                    except ValueError:
                        break
                    buf = buf[end:]
                    reply = self._handle(msg)
                    conn.sendall(json.dumps(reply).encode())

    def _handle(self, msg):
        method, params, mid = msg["method"], msg["params"], msg["id"]
        if method == "list_dbs":
            return {"id": mid, "result": [self.db_name, "_Server"], "error": None}
        if method == "get_schema":
            if params[0] != self.db_name:
                return {"id": mid, "result": None, "error": f"unknown database {params[0]}"}
            return {"id": mid, "result": self.snap.schema(), "error": None}
        if method == "transact":
            db, ops = params[0], params[1:]
            if db == "_Server":
                return {"id": mid, "result": [{"rows": [{"connected": True}]}], "error": None}
            if db != self.db_name:
                return {"id": mid, "result": None, "error": f"unknown database {db}"}
            reqs = [(op["table"], op["where"], op["columns"]) for op in ops]
            results = [{"rows": rows} for rows in self.snap.select(reqs)]
            return {"id": mid, "result": results, "error": None}
        return {"id": mid, "result": None, "error": f"unknown method {method}"}

    def close(self):
        self.stop_event.set()


def _run_cli(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.main(list(argv))
    return rc, buf.getvalue()


def _snapshot_to_dump_text(snap_dict: dict) -> str:
    """Format a Snapshot dict in `ovsdb-client dump` tabular text format."""
    def fmt_atom(v):
        if isinstance(v, list) and len(v) == 2 and v[0] in ("uuid", "named-uuid"):
            return v[1]
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return str(v)
        return json.dumps(str(v))

    def fmt_val(v):
        if isinstance(v, list) and len(v) == 2 and isinstance(v[0], str):
            tag, body = v
            if tag in ("uuid", "named-uuid"):
                return body
            if tag == "set":
                return "[" + ", ".join(fmt_atom(x) for x in body) + "]"
            if tag == "map":
                return "{" + ", ".join(f"{fmt_atom(k)}={fmt_atom(val)}" for k, val in body) + "}"
        return fmt_atom(v)

    blocks = []
    for tname, tdef in sorted(snap_dict["schema"]["tables"].items()):
        cols = ["_uuid", *sorted(tdef["columns"])]
        rows = snap_dict["rows"].get(tname, [])
        grid = [[fmt_val(r.get(c, ["set", []])) for c in cols] for r in rows]
        widths = [max(len(c), *(len(g[i]) for g in grid)) if grid else len(c) for i, c in enumerate(cols)]
        lines = [
            f"{tname} table",
            " ".join(c.ljust(w) for c, w in zip(cols, widths)).rstrip(),
            " ".join("-" * w for w in widths),
        ]
        for g in grid:
            lines.append(" ".join(v.ljust(w) for v, w in zip(g, widths)).rstrip())
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + "\n"


class TestDumpAndIC(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.nb_file = self.dir / "ovn-ic-nb-full.dump"
        self.sb_file = self.dir / "ovn-ic-sb-full.dump"
        self.nb_file.write_text(IC_NB_DUMP)
        self.sb_file.write_text(IC_SB_DUMP)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ic_dump_commands(self):
        base = ["--nb", str(self.nb_file), "--sb", str(self.sb_file), "--json"]

        rc, out = _run_cli(*base, "show", "az")
        self.assertEqual(rc, 0)
        azs = json.loads(out)
        self.assertEqual(len(azs), 3)
        self.assertEqual({a["availability_zone"] for a in azs}, {
            "5cceca2b-ef4f-4310-a8ca-99e43f8b9398",
            "e4bf16d9-4f69-4b91-8b7f-a7e69fca4ca4",
            "az-central",
        })

        rc, out = _run_cli(*base, "show", "sw", "--active")
        self.assertEqual(rc, 0)
        sws = json.loads(out)
        self.assertEqual(len(sws), 1)
        self.assertEqual(sws[0]["tunnel_key"], 16715783)
        self.assertEqual(sws[0]["ports_count"], 3)
        self.assertEqual(sws[0]["routes_count"], 3)
        self.assertEqual(sws[0]["seen_in"], "nb+sb")

        # Named transit switch by federation-name
        rc, out = _run_cli(*base, "show", "sw", "c417feea-ea3d-488f-bce0-22aa8e401200")
        self.assertEqual(rc, 0)
        ts = json.loads(out)[0]
        self.assertEqual(len(ts["ports"]), 3)
        self.assertEqual(len(ts["routes"]), 3)

        # Longest-prefix route lookup: 172.17.0.10 should hit /32 loadbalancer, not /16 connected
        rc, out = _run_cli(*base, "show", "routes", "--ip", "172.17.0.10")
        self.assertEqual(rc, 0)
        rts = json.loads(out)
        self.assertEqual(len(rts), 1)
        self.assertEqual(rts[0]["prefix"], "172.17.0.10/32")
        self.assertEqual(rts[0]["origin"], "loadbalancer")
        self.assertEqual(rts[0]["next_hop_gateway"], "gw-az2-1")
        self.assertEqual(rts[0]["next_hop_tunnel_ip"], ["10.0.20.1"])

        # 172.17.5.5 should hit /16 connected
        rc, out = _run_cli(*base, "show", "routes", "--ip", "172.17.5.5")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)[0]["prefix"], "172.17.0.0/16")

        # Gateways & chassis alias
        rc, out = _run_cli(*base, "show", "chassis")
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)), 3)

        # Ports, tunnels, address-sets, config, sync, drift, all, label, tables, schema
        for cmd in (
            ["show", "ports"],
            ["show", "ports", "--ip", "169.254.3.1"],
            ["show", "port", "e12c50e6"],
            ["show", "routers"],
            ["show", "tunnels"],
            ["show", "address-sets"],
            ["show", "config"],
            ["show", "sync"],
            ["show", "drift"],
            ["show", "all"],
            ["show", "label"],
            ["show", "tables"],
            ["show", "schema", "ovn_sb.Route"],
            ["show", "schema", "ovn_views.ic_routes"],
        ):
            rc, out = _run_cli(*base, *cmd)
            self.assertEqual(rc, 0, f"failed on {cmd}: {out}")

        # Drift detects lagging AZ and unused transit switches
        rc, out = _run_cli(*base, "show", "drift")
        problems = {r["problem"] for r in json.loads(out)}
        self.assertIn("availability zone behind", problems)
        self.assertIn("unused transit switch", problems)

        # Find by IP, CIDR, MAC, hostname, UUID prefix
        for needle in ("172.17.0.10", "10.0.30.3", "172.17.0.0/16", "0e:6b:a9:fe:03:02", "gw-az3-1", "405440e5"):
            rc, out = _run_cli(*base, "show", "find", needle)
            self.assertEqual(rc, 0, f"find failed for {needle}")
            self.assertGreater(len(json.loads(out)), 0)

        # SQL with ip_match
        rc, out = _run_cli(*base, "sql", "SELECT count(*) AS n FROM ovn_views.ic_routes WHERE ip_match([prefix], '172.17.0.10')")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)[0]["n"], 2)

        # Standard-OVN-only command returns clean error
        rc, _ = _run_cli(*base, "show", "acl")
        self.assertEqual(rc, 1)

    def test_table_layout_shows_nb_and_sb_separately(self):
        base = ["--nb", str(self.nb_file), "--sb", str(self.sb_file)]
        rc, out = _run_cli(*base, "show", "az")
        self.assertEqual(rc, 0)
        self.assertIn("NB (IC northbound)", out)
        self.assertIn("SB (IC southbound)", out)
        self.assertIn("not a VPC", out)
        self.assertNotIn("transit-switch.82fb62e8-9f76", out)  # UUIDs shortened by default
        self.assertIn("transit-switch.82fb62e8", out)

        rc, out = _run_cli(*base, "--full", "show", "az")
        self.assertIn("transit-switch.82fb62e8-9f76-4a22-8952-d6d8391b4173", out)

        rc, out = _run_cli(*base, "show", "sw")
        self.assertEqual(rc, 0)
        nb_part, sb_part = out.split("SB (IC southbound)")
        self.assertIn("REQUESTED VNI", nb_part)
        self.assertNotIn("VNI", nb_part.replace("REQUESTED VNI", ""))  # allocated VNI is SB data
        self.assertIn("OVS METADATA", sb_part)
        self.assertIn("16715783", sb_part)

        rc, out = _run_cli(*base, "show", "sw", "c417feea-ea3d-488f-bce0-22aa8e401200", "--full")
        self.assertEqual(rc, 0)
        self.assertLess(out.index("NB (IC northbound)"), out.index("SB (IC southbound)"))

        # mode nb / sb read one side only and say so
        rc, out = _run_cli(*base, "--mode", "sb", "show", "az")
        self.assertIn("not read (--mode sb)", out)
        rc, out = _run_cli(*base, "--mode", "nb", "show", "sw")
        self.assertIn("none (SB not read)", out)

    def test_vpc_subnet_ports_ic_and_standard(self):
        base = ["--nb", str(self.nb_file), "--sb", str(self.sb_file)]
        # OVN-IC show vpc (NB/SB separated)
        rc, out = _run_cli(*base, "show", "vpc", "--active")
        self.assertEqual(rc, 0)
        self.assertIn("NB (IC northbound)", out)
        self.assertIn("SB (IC southbound)", out)
        self.assertIn("172.17.0.0/16", out)

        rc, out = _run_cli(*base, "--json", "show", "vpc", "--active")
        self.assertEqual(rc, 0)
        vpcs = json.loads(out)
        self.assertEqual(len(vpcs), 1)
        self.assertEqual(vpcs[0]["subnets_count"], 2)
        self.assertEqual(vpcs[0]["lb_vips_count"], 1)

        # OVN-IC show subnet (connected by default, --all includes loadbalancer, --ip lookup works)
        rc, out = _run_cli(*base, "--json", "show", "subnet")
        self.assertEqual(rc, 0)
        subs = json.loads(out)
        self.assertEqual({s["subnet"] for s in subs}, {"10.10.20.0/24", "172.17.0.0/16"})

        rc, out = _run_cli(*base, "--json", "show", "subnet", "--all")
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)), 3)

        rc, out = _run_cli(*base, "--json", "show", "subnet", "--ip", "10.10.20.5")
        self.assertEqual(rc, 0)
        self.assertEqual([s["subnet"] for s in json.loads(out)], ["10.10.20.0/24"])

        # OVN-IC show ports (table shortens UUIDs, labels SB)
        rc, out = _run_cli(*base, "show", "ports")
        self.assertEqual(rc, 0)
        self.assertIn("SB (IC southbound)", out)
        self.assertIn("transit-switch.82fb62e8", out)

        # Standard OVN (--demo): show vpc, show subnet, show ports
        rc, out = _run_cli("--demo", "--json", "show", "vpc")
        self.assertEqual(rc, 0)
        self.assertGreaterEqual(len(json.loads(out)), 2)

        rc, out = _run_cli("--demo", "--json", "show", "subnet")
        self.assertEqual(rc, 0)
        self.assertIn("10.0.1.0/24", {r["subnet"] for r in json.loads(out)})

        rc, out = _run_cli("--demo", "--json", "show", "subnet", "--ip", "10.0.1.11")
        self.assertEqual(rc, 0)
        self.assertEqual([r["switch"] for r in json.loads(out)], ["web"])

        # ACL verification between 2 ports (summary + specific proto/port)
        rc, out = _run_cli("--demo", "--json", "verify", "web1", "db1")
        self.assertEqual(rc, 0)
        rows = json.loads(out)
        self.assertTrue(any(r["proto"] == "tcp" and r["port_number"] == "5432" and r["allowed"] for r in rows))
        self.assertTrue(any(r["proto"] == "tcp" and not r["allowed"] for r in rows))

        rc, out = _run_cli("--demo", "verify", "--from", "web1", "--to", "db1", "--proto", "tcp", "--dport", "5432")
        self.assertEqual(rc, 0)
        self.assertIn("VERDICT [IPv4]: ALLOWED", out)
        self.assertIn("VERDICT [IPv6]: ALLOWED", out)
        self.assertIn("Source Outbound (from-lport)", out)
        self.assertIn("Destination Inbound (to-lport)", out)
        self.assertIn("host:         hv1", out)
        self.assertIn("host:         hv2", out)
        self.assertIn("metadata=0x1", out)
        self.assertIn("metadata=0x2", out)
        self.assertIn("ovs-ofctl dump-flows br-int cookie=", out)

        rc, out = _run_cli("--demo", "check", "web1", "db1", "--proto", "tcp", "--dport", "22")
        self.assertEqual(rc, 0)
        self.assertIn("VERDICT [IPv4]: DENIED", out)
        self.assertIn("VERDICT [IPv6]: DENIED", out)
        self.assertIn("Source Outbound (from-lport)", out)
        self.assertIn("Destination Inbound (to-lport)", out)
        self.assertIn("cookies:", out)

        # Full end-to-end trace (switches, routers, hosts, tunnels, route selection, PBR, NAT, RC HA, tcpdump)
        rc, out = _run_cli("--demo", "--no-regs", "trace", "web1", "db1", "--proto", "tcp", "--dport", "5432")
        self.assertEqual(rc, 0)
        self.assertIn("TRACE [IPv4] (outgoing)", out)
        self.assertIn("TRACE [IPv4] (incoming)", out)
        self.assertIn("TRACE [IPv6] (outgoing)", out)
        self.assertIn("TRACE [IPv6] (incoming)", out)
        self.assertIn("GENEVE TUNNEL", out)
        self.assertIn("route selection:", out)
        self.assertIn("PBR matched:", out)
        self.assertIn("in  if: lr1-web", out)
        self.assertIn("out if: lr1-db", out)
        self.assertIn("tcpdump capture plan", out)
        self.assertIn("```mermaid", out)
        self.assertIn("VNI 4 / metadata=0x4", out)
        self.assertIn("Mental-model prompt", out)

        # Out-to-in trace & verify (external IP -> OVN port, both directions + all RC paths by default)
        rc, out = _run_cli("--demo", "--no-regs", "trace", "8.8.8.8", "db1", "--proto", "tcp", "--dport", "5432")
        self.assertEqual(rc, 0)
        self.assertIn("TRACE [IPv4] (incoming): 8.8.8.8 (8.8.8.8) -> db1 (10.0.2.21)", out)
        self.assertIn("RC path via hv2 [STANDBY, priority 10]", out)
        self.assertIn("TRACE [IPv4] (outgoing): db1 (10.0.2.21) -> 8.8.8.8 (8.8.8.8)", out)
        self.assertIn("EXTERNAL physnet1", out)
        self.assertIn("GENEVE TUNNEL", out)
        self.assertIn("udp[12:4] & 0xffffff00", out)
        self.assertIn("L2 mangle:", out)
        self.assertIn("ARP/ND:", out)
        self.assertIn("External / physical network ingress", out)

        rc, out = _run_cli("--demo", "verify", "8.8.8.8", "db1", "--proto", "tcp", "--dport", "5432")
        self.assertEqual(rc, 0)
        self.assertIn("[incoming: 8.8.8.8 (8.8.8.8) -> db1 (10.0.2.21), tcp/5432]", out)
        self.assertIn("[outgoing: db1 (10.0.2.21) -> 8.8.8.8 (8.8.8.8), tcp/5432]", out)
        self.assertIn("Source Outbound (from-lport): EXTERNAL", out)
        self.assertIn("Destination Inbound (to-lport): EXTERNAL", out)

        rc, out = _run_cli("--demo", "--no-regs", "trace", "web1", "10.8.1.1", "--proto", "tcp", "--dport", "443")
        self.assertEqual(rc, 0)
        self.assertIn("ECMP across 2 equal-cost active paths", out)
        self.assertIn("ECMP path 2/2", out)
        self.assertIn("arp and host 172.16.0.253", out)
        self.assertIn("Route-Chassis / Gateway HA", out)

        rc, out = _run_cli("--demo", "--no-regs", "trace", "web1", "8.8.8.8", "--proto", "tcp", "--dport", "443")
        self.assertEqual(rc, 0)
        self.assertIn("Route-Chassis / Gateway HA (2 endpoints)", out)
        self.assertIn("SNAT", out.upper())
        self.assertIn("tcpdump -i", out)

        # Load Balancer VIP trace (VIP -> backend translation + post-LB tcpdump)
        rc, out = _run_cli("--demo", "--no-regs", "trace", "web1", "10.96.0.10", "--proto", "tcp", "--dport", "5432", "--one-way")
        self.assertEqual(rc, 0)
        self.assertIn("LOAD-BALANCER lb-db", out)
        self.assertIn("LB VIP:    10.96.0.10:5432 (tcp) on switch web -> selected 10.0.2.21:5432", out)
        self.assertIn("host 10.0.1.11 and host 10.96.0.10", out)
        self.assertIn("host 10.0.1.11 and host 10.0.2.21", out)

        # SFC / Network Function traversal in trace (inline redirect, in/out ifaces, tcpdump, Mermaid)
        rc, out = _run_cli("--demo", "--no-regs", "trace", "web1", "web2", "--proto", "icmp", "--one-way")
        self.assertEqual(rc, 0)
        self.assertIn("SFC fw1", out)
        self.assertIn("in  if: fw1-in", out)
        self.assertIn("out if: fw1-out", out)
        self.assertIn("Network Function (redirect): fw1", out)
        self.assertIn("3. SFC: fw1", out)

    def test_pure_python_mode_without_duckdb(self):
        import os
        old = os.environ.get("OVNQL_NO_DUCKDB")
        os.environ["OVNQL_NO_DUCKDB"] = "1"
        try:
            rc, out = _run_cli("--demo", "trace", "web1", "db1", "--proto", "tcp", "--dport", "5432", "--one-way")
            self.assertEqual(rc, 0)
            self.assertIn("TRACE [IPv4] (outgoing)", out)
            self.assertIn("GENEVE TUNNEL", out)
            self.assertIn("0x7f97312f", out)
            self.assertIn("```mermaid", out)

            rc, out = _run_cli("--demo", "verify", "web1", "db1", "--proto", "tcp", "--dport", "5432", "--one-way")
            self.assertEqual(rc, 0)
            self.assertIn("VERDICT [IPv4]: ALLOWED", out)
            self.assertIn("0x7f97312f", out)

            for cmd in (["show", "vpc"], ["show", "subnet"], ["show", "rc"], ["show", "ports"], ["show", "port", "web1"], ["show", "routes"]):
                rc, out = _run_cli("--demo", *cmd)
                self.assertEqual(rc, 0, f"pure-python failed on {cmd}: {out}")

            # OVN-IC pure-Python mode
            base = ["--nb", str(self.nb_file), "--sb", str(self.sb_file)]
            for cmd in (["show", "az"], ["show", "sw"], ["show", "subnet"], ["show", "gateways"], ["show", "ports"]):
                rc, out = _run_cli(*base, *cmd)
                self.assertEqual(rc, 0, f"pure-python IC failed on {cmd}: {out}")
        finally:
            if old is None:
                os.environ.pop("OVNQL_NO_DUCKDB", None)
            else:
                os.environ["OVNQL_NO_DUCKDB"] = old

    def test_single_dump_auto_mode_and_gz_and_snapshot_roundtrip(self):
        # Single --sb-dump auto-selects mode=sb
        rc, out = _run_cli("--sb-dump", str(self.sb_file), "--json", "show", "az")
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)), 3)

        # Single --nb-dump auto-selects mode=nb
        rc, out = _run_cli("--nb-dump", str(self.nb_file), "--json", "show", "sw")
        self.assertEqual(rc, 0)
        rows = json.loads(out)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["seen_in"], "nb (sb not read)")

        # Gzipped dump works
        gz_sb = self.dir / "sb.dump.gz"
        gz_sb.write_bytes(gzip.compress(IC_SB_DUMP.encode()))
        rc, out = _run_cli("--sb", str(gz_sb), "--json", "show", "gateways")
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)), 3)

        # Snapshot round-trip
        snap_path = self.dir / "ic.json.gz"
        rc, _ = _run_cli("--nb", str(self.nb_file), "--sb", str(self.sb_file), "snapshot", str(snap_path))
        self.assertEqual(rc, 0)
        rc, out = _run_cli("--snapshot", str(snap_path), "--json", "show", "az")
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)), 3)

    def test_standard_ovn_dump_roundtrip_matches_demo(self):
        demo = load_snapshot(cli.DEMO)
        std_nb = self.dir / "std-nb.dump"
        std_sb = self.dir / "std-sb.dump"
        std_nb.write_text(_snapshot_to_dump_text(demo["nb"]))
        std_sb.write_text(_snapshot_to_dump_text(demo["sb"]))

        rc1, out1 = _run_cli("--demo", "--json", "show", "path", "--from", "web1", "--to", "db1", "--proto", "tcp", "--dport", "5432")
        rc2, out2 = _run_cli("--nb-dump", str(std_nb), "--sb-dump", str(std_sb), "--json", "show", "path", "--from", "web1", "--to", "db1", "--proto", "tcp", "--dport", "5432")
        self.assertEqual(rc1, 0)
        self.assertEqual(rc2, 0)
        self.assertEqual(json.loads(out1), json.loads(out2))

    def test_live_remote_ovn_ic_and_standard_ovn(self):
        from unittest.mock import patch
        from ovnql.ovsdb import Remote

        # Verify remote vs dump path classification for tcp:/ssl:/unix: vs file paths
        self.assertFalse(dump.is_dump_path("tcp:10.0.0.5:6645"))
        self.assertFalse(dump.is_dump_path("ssl:10.0.0.5:6655"))
        self.assertFalse(dump.is_dump_path("unix:/var/run/ovn/ovn_ic_nb_db.sock"))
        self.assertFalse(dump.is_dump_path("tcp:10.0.0.1:6641,tcp:10.0.0.2:6641"))
        self.assertTrue(dump.is_dump_path("/data/ovn-ic-nb-full.dump"))
        self.assertTrue(dump.is_dump_path("file:/tmp/nb.dump"))

        ic_nb_srv = FakeOvsdbServer(dump.load_dump(str(self.nb_file), "ovn_nb"))
        ic_sb_srv = FakeOvsdbServer(dump.load_dump(str(self.sb_file), "ovn_sb"))
        demo = load_snapshot(cli.DEMO)
        std_nb_srv = FakeOvsdbServer(Snapshot(demo["nb"]))
        std_sb_srv = FakeOvsdbServer(Snapshot(demo["sb"]))
        routes = {
            "tcp:127.0.0.1:6645": ic_nb_srv,
            "tcp:127.0.0.1:6646": ic_sb_srv,
            "tcp:127.0.0.1:6641": std_nb_srv,
            "tcp:127.0.0.1:6642": std_sb_srv,
        }

        def fake_dial(self_remote, remote):
            return routes[remote].connect_socket()

        try:
            with patch.object(Remote, "_dial", fake_dial):
                # 1. Live OVN-IC over TCP ports (without --ic flag: auto-discovered via list_dbs!)
                rc, out = _run_cli("--nb", "tcp:127.0.0.1:6645", "--sb", "tcp:127.0.0.1:6646", "--json", "show", "az")
                self.assertEqual(rc, 0)
                self.assertEqual(len(json.loads(out)), 3)

                rc, out = _run_cli("--ic", "--nb", "tcp:127.0.0.1:6645", "--sb", "tcp:127.0.0.1:6646", "--json", "show", "routes", "--ip", "172.17.0.10")
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out)[0]["prefix"], "172.17.0.10/32")

                # Interactive shell connected to live OVN-IC TCP remotes
                opts, _ = cli.shared().parse_known_args(["--nb", "tcp:127.0.0.1:6645", "--sb", "tcp:127.0.0.1:6646"])
                engine = cli.make_engine(opts)
                sh = Shell(engine, opts)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertTrue(sh.line("show sw --active"))
                    self.assertTrue(sh.line("sql SELECT count(*) AS n FROM ovn_sb.Gateway"))
                self.assertIn("transit-switch.82fb62e8", buf.getvalue())
                for db in engine.db.values():
                    db.close()

                # 2. Live standard OVN over TCP ports
                rc, out = _run_cli("--nb", "tcp:127.0.0.1:6641", "--sb", "tcp:127.0.0.1:6642", "--json", "show", "sw")
                self.assertEqual(rc, 0)
                self.assertEqual({r["switch"] for r in json.loads(out)}, {"db", "public", "transit", "web"})
        finally:
            for srv in (ic_nb_srv, ic_sb_srv, std_nb_srv, std_sb_srv):
                srv.close()

    def test_interactive_shell_and_mcp(self):
        opts, _ = cli.shared().parse_known_args(["--nb", str(self.nb_file), "--sb", str(self.sb_file)])
        engine = cli.make_engine(opts)
        sh = Shell(engine, opts)

        # Tab completion in IC mode includes az/gateways and excludes standard-only acl
        show_opts = sh.options(["show"], "")
        self.assertIn("az ", show_opts)
        self.assertIn("gateways ", show_opts)
        self.assertNotIn("acl ", show_opts)

        # Interactive commands work including unquoted SQL, mode switch, help, exit
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertTrue(sh.line("show az"))
            self.assertTrue(sh.line("show sw --active"))
            self.assertTrue(sh.line("show vpc | grep 82fb62e8"))
            self.assertTrue(sh.line("show vpc | grep -i 82fb62e8 | wc -l"))
            self.assertTrue(sh.line("sql SELECT 'a' || 'b' AS ab"))
            self.assertTrue(sh.line("sql SELECT count(*) AS n FROM ovn_sb.Route"))
            self.assertTrue(sh.line("mode sb"))
            self.assertTrue(sh.line("show gateways"))
            self.assertTrue(sh.line("mode both"))
            self.assertTrue(sh.line("help"))
            self.assertFalse(sh.line("exit"))
        text = buf.getvalue()
        self.assertIn("gw-az3-1", text)
        self.assertIn("transit-switch.82fb62e8", text)

        # Connection flags rejected inside shell
        with self.assertRaises(OvnqlError):
            sh.line("show az --nb-dump foo")

        # MCP works on IC dump engine
        res = mcp.handle(engine, {"method": "tools/call", "params": {"name": "ovn_show", "arguments": {"command": "show az"}}})
        self.assertFalse(res["isError"])
        self.assertEqual(res["structuredContent"]["row_count"], 3)


if __name__ == "__main__":
    unittest.main()
