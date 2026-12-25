# ovnql

Read-only SQL, `show` commands and an MCP server over OVN Northbound and Southbound databases. It works against:

- **live OVN** (`tcp:`, `ssl:` or `unix:` OVSDB remotes),
- **live OVN-IC** (interconnect) databases, and
- **offline `ovsdb-client dump` text files**, for standard OVN and for OVN-IC.

Everything resolves to plain IPs and ports. Requires Python 3.10+ only — **works with zero third-party packages** (`python3 -m ovnql` in pure-Python mode for `trace`, `verify`, `show vpc/subnet/sw/routers/ports/port/rc/routes/chassis/tunnels/az/gateways`, interactive shell + pipes, live OVSDB & dumps); install optional `duckdb` for arbitrary `sql` and all 40+ views. No OVS/OVN packages are needed where it runs.

## Installation

### Zero-dependency pure-Python mode (no `pip`, no `duckdb`)

Copy or clone the repo onto any Linux/macOS host or OVN node with Python 3.10+ and run directly:

```bash
git clone https://github.com/rkuma238/ovnql.git
cd ovnql
python3 -m ovnql --demo trace web1 db1 --proto tcp --dport 5432
python3 -m ovnql --nb nb.dump --sb sb.dump
```

Or export **only the bare `ovnql/` package** (no `.git`, `tests/`, or `extras/`) to copy onto an air-gapped PC/node:

```bash
git archive --format=tar.gz -o ovnql-pc.tar.gz HEAD ovnql
# On the target PC:
tar xzf ovnql-pc.tar.gz
python3 -m ovnql --nb tcp:<HOST>:6641 --sb tcp:<HOST>:6642
```

*(Set `OVNQL_NO_DUCKDB=1` to force pure-Python mode even when `duckdb` is installed.)*

### With the installer script

```bash
git clone https://github.com/rkuma238/ovnql.git
cd ovnql
./install.sh                # pure-Python install (zero external deps, works offline)
# or: ./install.sh --sql    # also install duckdb + numpy for `sql` and all 40+ views
source .venv/bin/activate
ovnql --demo show sw        # sanity check, needs no OVN
```

`install.sh` finds Python 3.10+, creates `.venv`, installs `ovnql`, and checks that `ovnql --demo` runs.

| Option | Effect |
|---|---|
| *(default)* | pure-Python install (zero external dependencies) |
| `--sql` | also install `duckdb` and `numpy` for `sql` and all 40+ views |
| `--venv DIR` | use another virtual environment directory |
| `--no-venv` | install into the current Python environment |
| `--editable`, `-e` | editable install, for development |
| `--dev` | also install `duckdb`, `numpy`, `pytest`, `pandas` and `mcp` |
| `--auto-ontology` | also install `duckdb` and `pandas` for the NVIDIA Auto Ontology connector |
| `--uninstall` | remove ovnql from the chosen environment |
| `--dry-run` | print what would run, change nothing |

Set `PYTHON=/path/to/python3.12` to choose the interpreter.

### Manually

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install .               # pure-Python (zero external deps)
# or with full SQL + 40+ views:
pip install ".[sql]"        # installs duckdb & numpy
# or for development:
pip install -e ".[dev]"
```

## Connecting

| Source | Command |
|---|---|
| Bundled demo | `ovnql --demo show path --from web1 --to web2 --proto icmp` |
| Live OVN | `ovnql --nb tcp:10.0.0.5:6641 --sb tcp:10.0.0.5:6642` |
| Live OVN, from the environment | `export OVN_NB_DB=tcp:10.0.0.5:6641 OVN_SB_DB=tcp:10.0.0.5:6642`, then `ovnql` |
| Live OVN with TLS | `ovnql --nb ssl:10.0.0.5:6641 --sb ssl:10.0.0.5:6642 --ca-cert ca.pem --certificate cert.pem --private-key key.pem` |
| Local sockets (default) | `ovnql` on an OVN node uses `unix:/var/run/ovn/ovnnb_db.sock` and `ovnsb_db.sock` |
| Live OVN-IC | `ovnql --nb tcp:10.0.0.5:6645 --sb tcp:10.0.0.5:6646` (auto-detected), or add `--ic` |
| Dump files | `ovnql --nb nb.dump --sb sb.dump` (same as `--nb-dump` / `--sb-dump`) |
| One side only | `ovnql --sb-dump sb.dump` reads just SB (mode is chosen for you) |
| Saved snapshot | `ovnql snapshot file.json.gz`, then `ovnql --snapshot file.json.gz` |

Notes:

- Comma-separate cluster members: `--nb tcp:10.0.0.1:6641,tcp:10.0.0.2:6641`.
- An `--nb`/`--sb` value that is not `unix:`, `tcp:` or `ssl:` is treated as a file path (`.gz` is read too).
- `$OVN_IC_NB_DB` and `$OVN_IC_SB_DB` are used with `--ic`; the default sockets are `/var/run/ovn/ovn_ic_nb_db.sock` and `ovn_ic_sb_db.sock`.
- Run `ovnql` with no command for the interactive shell (history, tab completion, `mode nb|sb|both`, `format json`, `help`).

### Interactive shell & built-in pipes

Inside the interactive shell (`ovnql[both]>`), you can pipe any command through built-in Unix-style filters (`grep` with `-i/-v/-E/-F/-w/-c/-n/-A/-B/-C/-e`, `include`, `exclude`, `head`, `tail`, `wc`, `count`, `sort`):

```bash
ovnql --demo
ovnql[both]> show vpc
ovnql[both]> show ports | grep -i hv1
ovnql[both]> show ports | grep -C 3 10.0.2.21
ovnql[both]> show acl --sw db | grep -i drop | head 10
ovnql[both]> show routes lr1 | wc
ovnql[both]> mode sb            # switch to SB-only
ovnql[both]> format json        # switch output to JSON
```

### Making a dump file

Run this where the databases are reachable, and keep the output private. Dumps contain addresses, hostnames and certificate paths.

```
ovsdb-client dump tcp:10.0.0.5:6641 OVN_Northbound    > nb.dump
ovsdb-client dump tcp:10.0.0.5:6642 OVN_Southbound    > sb.dump
ovsdb-client dump tcp:10.0.0.5:6645 OVN_IC_Northbound > ic-nb.dump
ovsdb-client dump tcp:10.0.0.5:6646 OVN_IC_Southbound > ic-sb.dump
```

The table layout is taken from the dump itself, so dumps from different OVN versions load. Unknown columns are typed from their values.

## One object, everything connected to it

| Start from | Command | Shows |
|---|---|---|
| Anything (IP, MAC, name, UUID) | `show find 10.0.1.12` | what it is, what refers to it, which command to run next |
| VPC (router + subnets) | `show vpc`, `show vpc lr1` | logical routers with attached subnets, port counts, gateway, NAT, LB |
| Subnet (switch + CIDR) | `show subnet`, `show subnet --ip 10.0.1.11` | logical switches with CIDR, IPv6 prefix, VPC/router, gateway, ports |
| Switch | `show sw web` | ports, routers, next switches, ACLs, port groups, address sets, SFC, LB, DHCP, QoS, MACs |
| Port | `show port web1` | switch, chassis, gateway, groups, ACLs, address sets, NAT, LB |
| Port group | `show port-groups pg_db` | members, ACLs, rules that use it, SB copies |
| Address set (address group) | `show address-sets trusted` | ports it covers, rules that use it, NB/SB difference |
| Router | `show routers lr1` | neighbours, routing table, PBR, NAT, LB |
| ACLs on a switch, port or group | `show acl --sw web`, `--port db1`, `--group pg_db` | incoming and outgoing tables with port numbers (`--dir incoming` for one); for a switch, its own ACLs and those from port groups; `--direct` for its own only, `--compiled` for the SB version |
| Label or tag | `show label 1234`, `show label owner=dba` | ACLs with that label, or objects with that `external_ids` tag; `show label` alone lists them all |
| Everything on one page | `show all` | switches, routers, ports, LB, PBR, NAT, routes, DNS, DHCP, ACLs, groups, QoS, SFC, BFD, chassis |
| One kind of thing | `show lb`, `pbr`, `nat`, `dns`, `dhcp`, `qos`, `routes`, `bfd` | the full list, with its state in SB |

## Search by IP, port, subnet or range

IPs can be an address, a subnet or a range (`10.0.1.10-10.0.1.20`), in IPv4 or IPv6. Ports can be a number or a range (`8000-8010`).

| Question | Command |
|---|---|
| Which ACLs cover this traffic? | `show acl --sw web --from-ip 10.0.77.0/24 --port-number 8005 --proto tcp` |
| What is allowed / denied between two endpoints? | `verify web1 db1` (IPv4 & IPv6, both outgoing & incoming by default; `--one-way` for single direction) |
| Is a specific protocol/port allowed? | `verify web1 db1 --proto tcp --dport 5432` (host, VNI/metadata, reg14/reg15, labels, cookies, `ovs-ofctl`, Mermaid) |
| External IP ↔ VM ACL check | `verify 8.8.8.8 db1 --proto tcp --dport 5432` (checks both `out -> in` and `in -> out`) |
| Which ports get through? | `show path --from web1 --to db1 --proto tcp --port-number 1-65535` |
| What is in this subnet or range? | `show find fd00:2::/64` |
| Same filters elsewhere | `show pbr`, `qos`, `flows`, `sfc path`; `--ip` on `ports`, `lineage`, `nat`, `lb`, `dns` |

Results include every rule that covers any part of the range, including rules for `any`. In SQL, use `ip_match(src_ip, '10.0.0.5')`, `port_match(port, '8000-8010')` and `proto_match(proto, 'tcp')`.

## ACL verification (`verify` / `check` / `test`) examples

`verify` always evaluates **both IPv4 and IPv6** and **both outgoing and incoming directions** by default (pass `--one-way` for a single direction). Endpoints can be port names, VM hostnames, bare UUIDs/prefixes, internal VM IPs, or external IPs.

### 1. Check what is allowed and denied across all protocols/ports (ICMP, TCP/UDP 1–65535)

```bash
ovnql --demo verify web1 db1
```

### 2. Check a specific protocol and port (with host, VNI/metadata, labels, cookies, `ovs-ofctl` & Mermaid)

```bash
ovnql --demo verify web1 db1 --proto tcp --dport 5432 --one-way
```

Example output:

```text
VERDICT [IPv4]: ALLOWED   [outgoing: web1 (10.0.1.11) -> db1 (10.0.2.21), tcp/5432]

Source Outbound (from-lport): ALLOW
  host:         hv1
  switch:       web (metadata=0x1, reg14=0x1)
  rule:         no out ACL matched, default allow

Destination Inbound (to-lport): ALLOW-RELATED
  host:         hv2
  switch:       db (metadata=0x2, reg15=0x1)
  cookies:      0x7f97312f, 0xdea4988a
  check in OVS: ovs-ofctl dump-flows br-int cookie=0x7f97312f/-1 metadata=0x2
  check in OVS: ovs-ofctl dump-flows br-int cookie=0xdea4988a/-1 metadata=0x2
  rule:         ACL in priority 1000 allow-related [4f6bdb53]
```

*(Followed by IPv6 verdict, a ready-to-render Mermaid diagram with hosts + `VNI / metadata` + ACL rules/cookies, and cookie register explanations.)*

### 3. Check external IP ↔ VM port (both `out → in` and `in → out`)

```bash
ovnql --demo verify 8.8.8.8 db1 --proto tcp --dport 5432
ovnql --demo verify 10.0.1.11 10.0.2.21 --proto tcp --dport 22   # internal VM IPs auto-resolve to ports
```

## Track traffic & end-to-end `trace` examples

| Question | Command |
|---|---|
| Routing table with the device behind each next hop | `show routes lr1` |
| Which route wins? | `show routes lr1 --ip 10.8.1.1` |
| Which router is behind this interface? | `show neighbors lr1 --interface lr1-tr` |
| Full path: ACL, SFC, routing, PBR, NAT, tunnels | `show path --from web1 --to db1 --proto tcp --dport 5432` |
| End-to-end forensic trace (bidirectional IPv4 & IPv6) | `trace web1 db1 --proto tcp --dport 5432` |
| External IP → VM (`out → in` via all RC/gateway nodes) | `trace 8.8.8.8 db1 --proto tcp --dport 5432` |
| ECMP multi-path trace | `trace web1 10.8.1.1 --proto tcp --dport 443` |
| Load Balancer VIP trace (all healthy backends) | `trace web1 10.96.0.10 --proto tcp --dport 5432` |
| Route-Chassis / Gateway HA table | `show rc` |
| Which VNI is which switch? | `show tunnels` |
| Service chains | `show sfc groups`, `functions`, `path`, `flows` |
| br-int cookie to the NB rule that caused it | `show cookie 0x7e27c26` |
| What is broken? | `show drift` |

### 1. Cross-host VM ↔ VM trace (interfaces, route selection, PBR, L2 mangle/ARP, Geneve tunnel, `tcpdump` & Mermaid)

```bash
ovnql --demo --no-regs trace web1 db1 --proto tcp --dport 5432 --one-way
```

Example output:

```text
TRACE [IPv4] (outgoing): web1 (10.0.1.11) -> db1 (10.0.2.21)  [tcp/5432]  =>  ARRIVED
  hosts: hv1 (192.168.100.11) -> hv2 (192.168.100.12)
  tunnels: 1 (GENEVE hv1->hv2 VNI 2)

  1  ENDPOINT web1 [hv1]  [send]
        detail: switch web
        iface:  web1  type=vm  ip=10.0.1.11,fd00:1::11  mac=00:00:00:01:00:11  key=0x1  chassis=hv1(192.168.100.11)
  2  SWITCH web (10.0.1.0/24) [hv1]  web1 -> web-lr1  [forward]
        detail: no out ACL matched, default allow
        in  if: web1  type=vm  ip=10.0.1.11,fd00:1::11  mac=00:00:00:01:00:11  key=0x1  chassis=hv1(192.168.100.11)
        out if: web-lr1  type=router  ip=10.0.1.1,fd00:1::1  mac=00:00:00:01:00:01  key=0x5  peer=lr1-web  peer_mac=00:00:00:01:00:01
        ovs:    metadata=0x1  reg14=0x1  reg15=0x5
  3  ROUTER lr1 [hv1]  lr1-web -> lr1-db  [route]
        detail: connected 10.0.2.0/24 directly connected; PBR priority 100 allow [c26e2ca0]
        in  if: lr1-web  ip=10.0.1.1/24, fd00:1::1/64  mac=00:00:00:01:00:01  key=0x2  switch=web
        out if: lr1-db  ip=10.0.2.1/24, fd00:2::1/64  mac=00:00:00:02:00:01  key=0x3  switch=db
        ovs:    metadata=0x4  reg14=0x2  reg15=0x3  cookies=0x1569f400, 0x2e08719b
        ofctl:  ovs-ofctl dump-flows br-int cookie=0x1569f400/-1 metadata=0x4
        ofctl:  ovs-ofctl dump-flows br-int cookie=0x2e08719b/-1 metadata=0x4
        route selection: longest-prefix /24 connected route (dst-ip, rank 294, table main); beat 1 other matching route(s)
          * WINNER: 10.0.2.0/24 (connected, dst-ip, rank 294) directly connected on lr1-db
          - not chosen: 0.0.0.0/0 (static, rank 4) via 172.16.0.254 — shorter prefix (/0 < /24)
        PBR matched: priority 100 allow [c26e2ca0]  match: ip4.src == 10.0.1.0/24 && ip4.dst == 10.0.0.0/8
        L2 mangle: eth.src -> 00:00:00:02:00:01, eth.dst -> 00:00:00:02:00:21, ip4.ttl - 1
        ARP/ND:    static OVN port MAC (00:00:00:02:00:21) — resolved by lr_in_arp_resolve, no wire ARP
  4  ==== GENEVE TUNNEL  hv1 (192.168.100.11) ==> hv2 (192.168.100.12)  VNI 2 (0x2), out_key=1, in_key=3, geneve_opt=0x00030001
            db1 lives on hv2
  5  SWITCH db (10.0.2.0/24) [hv2]  db-lr1 -> db1  [deliver]
        detail: ACL in priority 1000 allow-related [4f6bdb53]
        in  if: db-lr1  type=router  ip=10.0.2.1,fd00:2::1  mac=00:00:00:02:00:01  key=0x3  peer=lr1-db  peer_mac=00:00:00:02:00:01
        out if: db1  type=vm  ip=10.0.2.21,fd00:2::21  mac=00:00:00:02:00:21  key=0x1  chassis=hv2(192.168.100.12)
        ovs:    metadata=0x2  reg14=0x3  reg15=0x1  cookies=0x7f97312f, 0xdea4988a
        ofctl:  ovs-ofctl dump-flows br-int cookie=0x7f97312f/-1 metadata=0x2
        ofctl:  ovs-ofctl dump-flows br-int cookie=0xdea4988a/-1 metadata=0x2
  6  ENDPOINT db1 [hv2]  [arrived]
        detail: 10.0.2.21
        iface:  db1  type=vm  ip=10.0.2.21,fd00:2::21  mac=00:00:00:02:00:21  key=0x1  chassis=hv2(192.168.100.12)

  tcpdump capture plan [IPv4] (outgoing):
    1. Source host (VM ingress to br-int)  [host: hv1]
      $ ovs-vsctl --columns=name,ofport find Interface external_ids:iface-id="web1"
      $ tcpdump -i <vm-iface> -nn -vv "host 10.0.1.11 and host 10.0.2.21 and tcp and port 5432"
    2. Tunnel (GENEVE VNI 2 / 0x2): hv1 -> hv2  [host: hv1 (tx) & hv2 (rx)]
      $ tcpdump -i any -nn -vv -e "udp port 6081 and host 192.168.100.11 and host 192.168.100.12"   # GENEVE outer + inner headers
      $ tcpdump -i any -nn -vv -e "udp port 6081 and host 192.168.100.11 and host 192.168.100.12 and (udp[12:4] & 0xffffff00 == 0x200)"   # filter VNI 2 (0x2) only
      $ ovs-dpctl dump-flows | grep "tun_id=0x2"   # kernel tunnel flow (src=192.168.100.11, dst=192.168.100.12, geneve_opt=0x00030001)
    3. Destination host (VM egress from br-int)  [host: hv2]
      $ ovs-vsctl --columns=name,ofport find Interface external_ids:iface-id="db1"
      $ tcpdump -i <dst-iface> -nn -vv "host 10.0.1.11 and host 10.0.2.21 and tcp and port 5432"
```

At the bottom of every `trace` and `verify`, ovnql also prints a **Mermaid flowchart** (grouped by host with `VNI / metadata`, interfaces, routes, tunnels, and ACL verdicts) plus a copy-paste mental-model prompt.

### 2. External IP → VM (`out → in`) with Multiple Route-Chassis / Gateway HA paths

```bash
ovnql --demo --no-regs trace 8.8.8.8 db1 --proto tcp --dport 5432
```

Traces:
- **Incoming (`8.8.8.8 -> db1`) via ACTIVE RC `hv1`**: `physnet1 [hv1]` → `switch public` → `router lr1` → `GENEVE TUNNEL hv1 ==> hv2 (VNI 2)` → `switch db [hv2]` → `DROP (db-deny)`
- **Incoming (`8.8.8.8 -> db1`) via STANDBY RC `hv2`**: `physnet1 [hv2]` → `switch public` → `router lr1` → local `br-int` → `switch db [hv2]`
- **Outgoing (`db1 -> 8.8.8.8`)**: `db1 [hv2]` → `router lr1` → `SNAT (10.0.2.21 -> 172.16.0.21)` → `switch public` → `physnet1 [left OVN]`

### 3. ECMP multi-path trace & Load Balancer VIP trace

```bash
# Traces all equal-cost active paths (ECMP path 1/2 and 2/2) + ARP/ND MAC_Binding checks
ovnql --demo --no-regs trace web1 10.8.1.1 --proto tcp --dport 443

# Traces Load Balancer VIP -> all healthy backends, Service_Monitor health, hairpin, and pre/post-LB tcpdump
ovnql --demo --no-regs trace web1 10.96.0.10 --proto tcp --dport 5432
```

### 4. Cloud-style & OVS forensic lookup examples

```bash
# VPCs with stacked subnets, active port counts, gateway chassis, NAT & LB summary
ovnql --demo show vpc
ovnql --demo show vpc lr1

# Subnets with CIDR, IPv6 prefix, VPC/router, and IP membership lookup
ovnql --demo show subnet
ovnql --demo show subnet --ip 10.0.1.11

# Port details (including address-group/address-set policies and OVS keys)
ovnql --demo show port web1

# Map a br-int OpenFlow cookie back to the exact NB ACL/route/NAT/LB rule
ovnql --demo show cookie 0x7f97312f

# Audit NB/SB drift, unbound ports, uncompiled rules, and broken gateways
ovnql --demo show drift

# Query any table or view with SQL (or export any command as JSON/CSV)
ovnql --demo --json show ports
ovnql --demo sql "SELECT switch, count(*) AS ports FROM ovn_views.ports GROUP BY 1 ORDER BY 2 DESC"
```

`ovnql handlers` prints the full command tree.

## Matching what you see in OVS

| In `ovs-ofctl` on br-int | In ovnql |
|---|---|
| `metadata=0x1` | `ovs_metadata`: the switch or router (its tunnel key, also the VNI) |
| `reg14`, `reg15` | `ovs_port_key`: input and output port |
| which cookie allows, drops, rejects | `result` and `applies_to` on every cookie: `ALLOW` for a new or an established connection, `DROP`, `REJECT`, `SNAT`, `route`, ... |
| `cookie=0x7e27c26` | `cookie` or `cookies`, printed the same way; `show cookie` goes back to the NB rule and prints the `ovs-ofctl` command |
| `labels=0x4d2...` in `dpctl/dump-conntrack` | `show label 0x4d2...` names the ACL, and the SFC function the connection went through; ACL lists show `label` and `ct_label` |
| `reg0`-`reg9` | `registers` on every rule and path hop: conditions, assignments and meanings; `reg_match`, `reg_set` and `reg_meaning` on flows. `--no-regs` hides them |
| `reg10`, `reg11`-`reg13` | flags and conntrack zones; ovn-controller picks these, they are not in NB or SB |
| Geneve VNI and option | `show path`: tunnel hops list the VNI, port keys and option value |

Ports, switches, routers, interfaces, rules, routes and every hop of `show path` carry these.

## NB and SB together, or one at a time

- Default is both. NB rules show `sb_state` (`compiled` or `NOT COMPILED`), `sb_flows` and `cookies`; objects show `seen_in` (`nb+sb`, `nb-only`, `sb-only`).
- `--mode nb` or `--mode sb` on any command, `mode nb` in the shell, `"mode": "nb"` in MCP. The other database is never contacted.
- With `--mode sb`, commands for NB rules (ACL, PBR, NAT, LB, QoS, DHCP, SFC) show the compiled SB version.
- Some data exists on one side only. In `--mode nb`: no flows, cookies, learned MACs, chassis, tunnels, VPN or BGP. In `--mode sb`: no `show path`. `show trace` compares the two, so it needs both.

## OVN-IC (interconnect)

When the databases are `OVN_IC_Northbound` / `OVN_IC_Southbound` (live or from dumps), ovnql detects this and switches to the interconnect command set. Commands that only make sense for a regular NB/SB (ACLs, NAT, PBR, flows, ...) say so instead of returning empty results. The interactive shell's tab completion and `help` follow the detected kind.

An **availability zone (AZ)** is one whole OVN deployment (one NB/SB pair, for example one cluster) that takes part in the interconnect. It is not a VPC. A **transit switch** is the shared link between the routers of different AZs.

The two databases hold different things, so `show az` and `show sw` print them separately:

- **NB (IC northbound)** holds what is configured: transit switches and routers. It has no availability zones.
- **SB (IC southbound)** holds what is allocated and advertised: AZs, gateways, tunnel keys (VNIs), ports and routes.

In table output, UUIDs inside names are cut to 8 characters; add `--full` for the whole value. JSON, CSV and SQL always return full values.

| Question | Command |
|---|---|
| Which availability zones take part? | `show az`, `show az <name>` |
| Interconnected VPCs (transit switches + subnets) | `show vpc`, `show vpc --active`, `show vpc <name\|federation\|uuid>` |
| Subnets advertised across AZs | `show subnet`, `show subnet --az <name>`, `show subnet --ip 10.10.20.5`, `--all` |
| Which gateways, with their tunnel IPs? | `show gateways`, `show gateways --az <name>` (`show chassis` is the same) |
| Which transit switches, VNIs and AZs? | `show sw`, `show sw --active`, `show sw <name\|federation-name\|uuid>` |
| Transit routers | `show routers` |
| Ports on transit switches | `show ports`, `show ports --az <name> --ip 169.254.3.0/24`, `show port <name\|uuid-prefix>` |
| Routes exchanged between AZs | `show routes`, `show routes <transit-switch> --az <name> --source loadbalancer` |
| Which route wins for an address? | `show routes --ip 172.17.0.10` (longest prefix) |
| VNI to gateway tunnel endpoints | `show tunnels` |
| Anything by IP, subnet, range, MAC, hostname, tag or UUID | `show find <value>` |
| Tags (`external_ids`) | `show label`, `show label key=value` |
| Config, sync state, problems | `show config`, `show sync`, `show drift` |
| Everything on one page | `show all` |

`show drift` reports transit switches present on one side only, tunnel keys that differ from the requested one, ports and routes that name an unknown transit switch or gateway, next hops without a port, the same prefix advertised by several AZs, gateways without an encap, AZs behind in `nb_ic_cfg`, and unused transit switches.

SQL works as everywhere else. The ready-made views are `ovn_views.availability_zones`, `transit_switches`, `transit_routers`, `gateways`, `ic_ports`, `ic_routes`, `address_sets`, `service_monitors`, `tunnel_map`, `global_config`, `sync_status` and `drift`; run `show tables` to list them with the raw `ovn_nb.*` / `ovn_sb.*` tables.

```
ovnql --nb ic-nb.dump --sb ic-sb.dump sql "SELECT availability_zone, origin, count(*) AS routes FROM ovn_views.ic_routes GROUP BY 1, 2"
```

## SQL and JSON on everything

- `--json` (or `--format json|ndjson|csv|table`) works on every command. Errors are JSON too, with exit code 1.
- `--show-sql` prints the SQL behind a command. Paste it into `ovnql sql "..."`. For `path`, the hops are computed in Python and printed as data. For `flows`, narrowing happens before the SQL runs, so the SQL alone may need `--all`.
- `--match "priority > 500"`, `--sort col:desc`, `--fields a,b`, `--limit N`, `--raw`, `--wide`, `--full` work everywhere.
- `show tables` and `show schema ovn_views.acls` list what you can query, with descriptions.
- Tables: `ovn_nb.*`, `ovn_sb.*` (OVSDB names), `ovn_views.*` (ready-made), `ovn_links.*` (joins for set-of-UUID columns).

## MCP

```json
{"mcpServers": {"ovn": {"command": "ovnql", "args": ["mcp", "--nb", "tcp:10.0.0.5:6641", "--sb", "tcp:10.0.0.5:6642"]}}}
```

Tools: `ovn_show` (any show command), `ovn_sql`, `ovn_schema`. All read-only. Clients cannot change the connection.

## Reading the output

- `dir in` is traffic to the port (`to-lport`); `out` is from the port. OVN compiles `in` ACLs into its *egress* pipeline.
- IP lists: `any`, `none` (an empty set, so nothing matches), `!x` (everything except x).
- `resolution`: `exact` means the columns are the whole match; `partial` means `other` also applies; `unparsed` means read the raw match.
- `show path` predicts the first packet of a new connection from configuration. It does not read conntrack. If the result depends on something you did not specify, it says "may instead hit".

## Handler forest

One leaf in `ovnql/forest.py` plus one `@handler` function in `ovnql/handlers/`. Only the invoked handler's module is imported.

## How it stays safe

- The OVSDB client can only build `select` operations. (OVSDB reads are `transact` RPCs, so blocking `transact` itself is not possible.)
- User SQL must be a single SELECT in an in-memory DuckDB with file and network access disabled.
- `Logical_Flow` is scanned light first, then only matching rows are fetched. Pulling more than 20,000 needs `--all`.
- Each database is read in one transaction, so its tables are consistent with each other. NB and SB are read in parallel and can differ by a moment.

## Tests

```
./install.sh --dev
source .venv/bin/activate
python -m unittest discover -s tests -p "test_dump_and_ic.py"   # dumps, OVN-IC, live OVSDB protocol, shell, MCP; needs no OVN
pytest tests/test_demo.py tests/test_match.py tests/test_ranges.py
```

`tests/test_dump_and_ic.py` uses synthetic data only. `tests/test_live.py` needs the lab below.

## Real OVN lab

`extras/lab/lab.sh up` (root, OVN 26.03+) starts NB, SB, northd and two hypervisors in network namespaces with SFC, NAT, PBR, a second router and an upstream router, in IPv4 and IPv6. IPv6 hosts are small raw-socket programs (`extras/lab/v6host.py`), so it works on kernels without IPv6. `extras/lab/lab.sh traffic` pings through them. `pytest tests` then compares ovnql with `ovn-trace`, Geneve headers on the wire and OpenFlow dumps.

## NVIDIA Auto Ontology

```
python extras/integrations/auto_ontology/install.py /path/to/auto-ontology
```

Then in Auto Ontology's `.env`, and restart it (`docker compose up -d --build`):

```
CONNECTION_STRINGS=ovsdb://?nb=tcp:OVN_IP:6641&sb=tcp:OVN_IP:6642
```

- Ingestion loads every NB and SB table, the ready-made views, keys, joins, descriptions (OVN's own docs) and 12 example queries under the database name `ovn`. OVN rows stay in OVN; questions run as live, read-only SQL.
- Use a comma or a new line between this and any other connection strings.
- The machine or container running Auto Ontology must reach the OVN ports. `localhost` inside a container is the container itself.
- Options: `&mode=nb`, `&timeout=60`, `&max_flows=50000`, and for `ssl:` remotes `&private_key=...&certificate=...&ca_cert=...` (paths inside the container).
- Connections set this way do not appear in the UI's add-connection form, the same as DuckDB and SQLite.

## Not exercised against real traffic

IPsec-enabled tunnels, `vtep`/`remote`/`external` ports, clustered (Raft) databases beyond trying the next address, and routes learned from a real BGP daemon (the lab inserts one learned row by hand). Register meanings follow current OVN and can differ in older releases. In Auto Ontology, the steps that need a model API key (embeddings, semantic compilation, chat) were not run.

OVN-IC support was built and checked against `ovsdb-client dump` output and against a mock OVSDB server that speaks the same protocol. It has not been run against a live OVN-IC deployment. The built-in OVN-IC table layout is a baseline for typing columns; the columns actually used come from the live server's schema or from the dump header, so differences between releases are picked up. The Auto Ontology connector reads standard OVN only.
