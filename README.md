# ovnql

Read-only SQL, `show` commands and an MCP server over OVN Northbound and Southbound databases. It works against:

- **live OVN** (`tcp:`, `ssl:` or `unix:` OVSDB remotes),
- **live OVN-IC** (interconnect) databases, and
- **offline `ovsdb-client dump` text files**, for standard OVN and for OVN-IC.

Everything resolves to plain IPs and ports. Requires Python 3.10+ and DuckDB; no OVS/OVN packages are needed where it runs.

## Installation

Requirements: Python 3.10 or newer, and `pip` access to a package index (for `duckdb` and `numpy`).

### With the installer script

```
git clone <repository-url> ovnql
cd ovnql
./install.sh
source .venv/bin/activate
ovnql --demo show sw        # sanity check, needs no OVN
```

`install.sh` finds a suitable Python, creates a virtual environment in `.venv`, installs ovnql, and checks that `ovnql --demo` runs.

| Option | Effect |
|---|---|
| `--venv DIR` | use another virtual environment directory |
| `--no-venv` | install into the current Python environment |
| `--editable`, `-e` | editable install, for development |
| `--dev` | also install `pytest`, `pandas` and `mcp` |
| `--auto-ontology` | also install `pandas` for the NVIDIA Auto Ontology connector |
| `--uninstall` | remove ovnql from the chosen environment |
| `--dry-run` | print what would run, change nothing |

Set `PYTHON=/path/to/python3.12` to choose the interpreter.

### Manually

```
python3 -m venv .venv && source .venv/bin/activate
pip install .            # or: pip install -e ".[dev]"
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
| What is allowed / denied between two ports? | `verify web1 db1` (IPv4 & IPv6, src outbound + dst inbound; add `--both` for reverse) |
| Is a specific protocol/port allowed between two ports? | `verify web1 db1 --proto tcp --dport 5432` (prints host, metadata, cookies & `ovs-ofctl`) |
| Which ports get through? | `show path --from web1 --to db1 --proto tcp --port-number 1-65535` |
| What is in this subnet or range? | `show find fd00:2::/64` |
| Same filters elsewhere | `show pbr`, `qos`, `flows`, `sfc path`; `--ip` on `ports`, `lineage`, `nat`, `lb`, `dns` |

Results include every rule that covers any part of the range, including rules for `any`. In SQL, use `ip_match(src_ip, '10.0.0.5')`, `port_match(port, '8000-8010')` and `proto_match(proto, 'tcp')`.

## Track traffic

| Question | Command |
|---|---|
| Routing table with the device behind each next hop | `show routes lr1` |
| Which route wins? | `show routes lr1 --ip 10.8.1.1` |
| Which router is behind this interface? | `show neighbors lr1 --interface lr1-tr` |
| Full path: ACL, SFC, routing, PBR, NAT, tunnels | `show path --from web1 --to db1 --proto tcp --dport 5432` |
| Full forensic trace: switches, routers, hosts, tunnels, ECMP, RC HA, PBR, NAT, route reasoning & `tcpdump` | `trace web1 db1 --proto tcp --dport 5432` (IPv4 & IPv6; add `--both` for reverse) |
| Which VNI is which switch? | `show tunnels` |
| Service chains | `show sfc groups`, `functions`, `path`, `flows` |
| br-int cookie to the NB rule that caused it | `show cookie 0x7e27c26` |
| What is broken? | `show drift` |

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

`lab/lab.sh up` (root, OVN 26.03+) starts NB, SB, northd and two hypervisors in network namespaces with SFC, NAT, PBR, a second router and an upstream router, in IPv4 and IPv6. IPv6 hosts are small raw-socket programs (`lab/v6host.py`), so it works on kernels without IPv6. `lab/lab.sh traffic` pings through them. `pytest tests` then compares ovnql with `ovn-trace`, Geneve headers on the wire and OpenFlow dumps.

## NVIDIA Auto Ontology

```
python integrations/auto_ontology/install.py /path/to/auto-ontology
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
