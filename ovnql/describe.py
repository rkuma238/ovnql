"""Plain-language descriptions of every table, view and column."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from . import ic_views

VIEWS = {
    "switch_meta": "One row per logical switch: subnet, VNI (tunnel_key), port health, ACL counts. Start here for questions about a switch or subnet.",
    "port_meta": "One row per switch port (VM or container NIC): plain IPs, MAC, up/down, hosting chassis (hypervisor), port groups, floating IP.",
    "port_lineage": "Port group -> port -> IP -> switch -> chassis, one row per IP. Use it to go from an IP to a VM or from a group to its IPs.",
    "port_groups": "Port groups (security groups) with members and their IPs, and whether NB and SB agree.",
    "address_sets": "Address sets (address groups): named lists of IPs and CIDRs used in ACL and PBR rules, with NB/SB differences.",
    "ip_links": "For every port IP, the address sets, NAT rules and load balancers that cover it.",
    "name_usage": "Which ACL, PBR, QoS and NAT rules refer to each address set or port group.",
    "dns_records": "DNS names that OVN answers on each switch, with the addresses returned and whether NB and SB agree.",
    "dhcp": "DHCP subnets with gateway, DNS, MTU and the ports that use them.",
    "load_balancers": "One row per load balancer VIP with its backends and the switches and routers it is attached to.",
    "router_meta": "One row per logical router: interfaces, gateway chassis, and counts of routes, PBR and NAT rules.",
    "router_interfaces": "Router interfaces with addresses, MAC and the switch they connect to.",
    "router_neighbors": "What sits behind each router interface: another router, an external router or a physical network, with the tunnel VNI.",
    "route_chassis": "Which chassis hosts each gateway router or gateway port, with priority and active/standby state.",
    "route_table": "The effective routing table (connected, static and learned) in longest-prefix order with the next-hop device. state = 'active' means in use.",
    "all_routes": "Raw static, learned and advertised routes as stored in NB and SB. Prefer route_table for what is in use.",
    "router_pbr": "Policy-based routing rules per router with plain source and destination IPs and next hops.",
    "nat_rules": "NAT rules: snat, dnat and dnat_and_snat (floating IPs), with the port that owns the inside address.",
    "no_nat_rules": "Traffic that skips NAT: exempted destinations, restricted NAT and stateless rules.",
    "bfd_sessions": "BFD sessions with NB and SB status.",
    "acls": "Firewall rules (ACLs) as configured, one row per alternative, with IPs and ports expanded. scope says whether a switch or a port group owns the rule.",
    "effective_acls": "ACLs that apply to each port (lport), from its switch and from port groups.",
    "switch_acls": "All ACLs enforced on a switch, its own and those from port groups, with the ports each one applies to.",
    "compiled_acls": "ACLs as compiled into southbound logical flows, with the OpenFlow cookie.",
    "qos_rules": "QoS rate limits and markings per switch.",
    "flows_with_cookie": "Southbound logical flows with the OpenFlow cookie seen in br-int, stage, plain IPs and the NB rule hint. Large: always filter by datapath, stage_name or cookie.",
    "nb_objects": "Every NB rule or object with its 8-character hint, to translate nb_hint into a readable rule.",
    "rule_sync": "NB rule hint to compiled flows: how many southbound flows and which cookies each rule has on each datapath.",
    "learned_macs": "MAC addresses learned on ports (FDB) and the chassis behind them.",
    "neighbors": "ARP/ND entries known to routers: IP to MAC.",
    "stretched_ports": "Ports that extend a switch outside OVN: localnet, VTEP, remote and external, with VLAN and physical network.",
    "physical_switches": "Physical networks and VTEP switches with bridge mappings, chassis and VLANs.",
    "vpn_tunnels": "Tunnels between chassis pairs with encapsulation, IPsec state and the networks on each side.",
    "tunnel_map": "VNI to logical switch or router, with the tunnel endpoints that carry it.",
    "chassis": "Hypervisors and gateways: tunnel IP, bound ports, gateway role and config lag.",
    "global_config": "Global NB and SB settings as key and value.",
    "sync_status": "How far northd and each chassis have caught up with the configuration.",
    "sfc_groups": "Service function chaining groups: mode, active function, fallback and whether traffic is redirected, bypassed or dropped.",
    "sfc_functions": "Network functions (firewalls, taps) with their ports, chassis and health.",
    "sfc_paths": "Which traffic is sent through which network function, with the request and reply path hop by hop.",
    "drift": "Detected problems: unbound ports, missing references, NB/SB differences, dead SFC groups, BFD down, lagging chassis.",
}
COLUMNS = {
    "switch": "Logical switch name", "router": "Logical router name", "port": "Port name; in ACL, PBR, QoS and flow views, destination TCP/UDP port numbers and ranges like 8000-8010; test with port_match(port, '8005')", "lport": "Switch port the rule applies to",
    "plain_ips": "IP addresses of the port", "chassis": "Hypervisor or gateway node", "tunnel_ip": "Underlay IP used for overlay tunnels", "tunnel_key": "OVN tunnel key; for a switch or router this is the VNI",
    "dp_tunnel_key": "VNI of the switch or router", "vni": "VNI carried in the tunnel header", "src_ip": "Source addresses: IPs, subnets or a-b ranges; test with ip_match(src_ip, '10.0.0.5'). 'any', 'none' (empty set) or '!x' (all except x)", "dst_ip": "Destination addresses: IPs, subnets or a-b ranges; test with ip_match(dst_ip, '10.0.0.5'). 'any', 'none' (empty set) or '!x' (all except x)",
    "proto": "Protocol: tcp, udp, icmp4, ip or any", "src_port": "Source TCP/UDP port numbers and ranges; test with port_match(src_port, '8005')", "dir": "in = incoming (traffic to the port), out = outgoing (traffic from the port)", "priority": "Higher number is evaluated first", "tier": "Lower tier is evaluated first",
    "action": "What the rule does with matching traffic", "resolution": "exact = columns are the whole match, partial = `other` also applies, unparsed = read `match`", "other": "Extra match conditions that do not fit the IP and port columns",
    "uses": "Address sets ($name) and port groups (@name) the rule refers to", "nb_hint": "First 8 characters of the NB rule UUID; joins rules to flows", "result": "What a packet hitting this flow gets: ALLOW, DROP, REJECT, route, SNAT, DNAT, ...", "reg_match": "Logical register conditions in the flow", "reg_set": "Logical registers the flow sets", "reg_meaning": "What those registers mean", "label": "ACL label, copied into the conntrack entry of connections it allows", "ct_label": "The label as conntrack prints it (labels=0x...)", "external_ids": "Free-form tags on the object", "cookie": "OpenFlow cookie exactly as ovs-ofctl prints it on br-int", "cookies": "OpenFlow cookies of the flows compiled from this rule", "ovs_metadata": "Value of the OVS metadata field while a packet is in this switch or router", "ovs_port_key": "Port key in OVS: reg14 for the input port, reg15 for the output port",
    "seen_in": "nb+sb, or nb-only / sb-only when one database lacks it", "nb_sb_match": "true when NB and SB hold the same members", "scope": "switch or group: who owns the ACL", "entity": "Name of the owning switch or port group",
    "prefix": "Destination network", "origin": "connected, static, learned or advertised", "next_hop_ip": "Next-hop address", "interface": "Router interface", "next_hop_device": "Router, switch or physical network behind the next hop",
    "external_ip": "Outside (translated) address", "logical_ip": "Inside address or subnet", "sfc_group": "Network function group the traffic is sent to", "state": "Whether the entry is in use", "datapath": "Logical switch or router name",
    "up": "true when a chassis has the port running", "port_groups": "Port groups the port belongs to", "nat_floating_ip": "Floating IPs mapped to the port", "applies_to": "Ports on this switch that the rule applies to",
    "stage_name": "Logical pipeline stage", "actions": "Compiled OVN actions", "match": "Raw OVN match expression", "raw_match": "Raw OVN match expression", "sb_flows": "Number of southbound flows compiled from the rule", "uuid": "UUID of the NB row",
}


@lru_cache(1)
def _ovn():
    return json.loads((Path(__file__).parent / "data/descriptions.json").read_text())


def table(schema, name, ic=False):
    if schema == "ovn_views":
        return ic_views.VIEW_DESCRIPTIONS.get(name) if ic else VIEWS.get(name)
    if schema == "ovn_links":
        side, _, rest = name.partition("_")
        return f"Link table for the set-valued column {rest} in ovn_{side}: parent_uuid is the row that holds the set, child_uuid is each referenced row."
    if ic and f"{schema}.{name}" in ic_views.TABLE_DESCRIPTIONS:
        return ic_views.TABLE_DESCRIPTIONS[f"{schema}.{name}"]
    return (_ovn().get(f"{schema}.{name}") or {}).get("text") or None


def column(schema, name, col, ic=False):
    if schema == "ovn_views":
        return (ic_views.COLUMN_DESCRIPTIONS.get(col) or COLUMNS.get(col)) if ic else COLUMNS.get(col)
    if col == "_uuid":
        return "Primary key"
    if ic and col in ic_views.COLUMN_DESCRIPTIONS:
        return ic_views.COLUMN_DESCRIPTIONS[col]
    return (_ovn().get(f"{schema}.{name}") or {}).get("columns", {}).get(col)
