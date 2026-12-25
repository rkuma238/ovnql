#!/usr/bin/env bash
# Real OVN lab on one Linux host: NB+SB ovsdb-server, ovn-northd, and two
# hypervisors (hv1, hv2), each a network namespace running ovs-vswitchd
# (userspace datapath) and ovn-controller, joined by a Geneve underlay.
# Usage: lab.sh up | down | traffic | status      (needs root, OVN >= 26.03)
set -euo pipefail
R=${OVNLAB_DIR:-/run/ovnlab}
SHARE=${OVN_SHARE:-/usr/share/ovn}; OVSSHARE=${OVS_SHARE:-/usr/share/openvswitch}
export OVN_NB_DB=unix:$R/nb.sock OVN_SB_DB=unix:$R/sb.sock
nb() { ovn-nbctl "$@"; }
inhv() { local h=$1; shift; ip netns exec "$h" env OVS_RUNDIR=$R/$h OVN_RUNDIR=$R/$h OVS_DBDIR=$R/$h "$@"; }

down() {
  for p in "$R"/*.pid "$R"/*/*.pid; do
    # after a reboot a PID may belong to something else: only stop OVS/OVN daemons
    [ -f "$p" ] && grep -q '^ov' "/proc/$(cat "$p")/comm" 2>/dev/null && kill "$(cat "$p")" || true
  done
  sleep 1
  for n in hv1 hv2 web1 web2 web3 web4 db1 fw1 fw2 tap1 isp; do { ip netns pids $n 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del $n 2>/dev/null; } || true; done
  rm -rf "$R"
}

start_hv() { # name index
  local h=$1 i=$2; mkdir -p $R/$h; ip netns add $h; ip -n $h link set lo up
  ip link set ul$i netns $h; ip -n $h link set ul$i up
  ip netns exec $h ethtool -K ul$i tx off >/dev/null 2>&1 || true
  ovsdb-tool create $R/$h/conf.db $OVSSHARE/vswitch.ovsschema
  inhv $h ovsdb-server $R/$h/conf.db --remote=punix:$R/$h/db.sock --pidfile=$R/$h/ovsdb.pid --log-file=$R/$h/ovsdb.log --detach --no-chdir -vconsole:off
  inhv $h ovs-vsctl --no-wait init
  inhv $h ovs-vswitchd unix:$R/$h/db.sock --pidfile=$R/$h/vswitchd.pid --log-file=$R/$h/vswitchd.log --detach --no-chdir -vconsole:off
  inhv $h ovs-vsctl add-br br-phys -- set bridge br-phys datapath_type=netdev -- add-port br-phys ul$i
  ip -n $h addr add 192.168.100.1$i/24 dev br-phys; ip -n $h link set br-phys up
  inhv $h ovs-vsctl add-br br-ex -- set bridge br-ex datapath_type=netdev
  inhv $h ovs-vsctl set open . external_ids:system-id=$h external_ids:hostname=$h.lab \
    external_ids:ovn-remote=unix:$R/sb.sock external_ids:ovn-encap-type=geneve \
    external_ids:ovn-encap-ip=192.168.100.1$i external_ids:ovn-bridge-datapath-type=netdev \
    external_ids:ovn-bridge-mappings=physnet1:br-ex
  inhv $h ovn-controller unix:$R/$h/db.sock --pidfile=$R/$h/controller.pid --log-file=$R/$h/controller.log --detach --no-chdir -vconsole:off
}

HERE=$(cd "$(dirname "$0")" && pwd)
host6() { # netns ifname mac ip6 gw6: IPv6 endpoint that does not need IPv6 in the kernel
  mkdir -p $R/v6; echo "$2 $3 ${4%/*} $5" > $R/v6/$1
  setsid ip netns exec $1 python3 $HERE/v6host.py serve $2 $3 "${4%/*}${6:+,$6}" </dev/null >/dev/null 2>&1 &
}
ping6() { # netns dst [tcp port]
  local d m s g; read -r d m s g < $R/v6/$1
  ip netns exec $1 python3 $HERE/v6host.py ping $d $m $s $2 $g ${3:-}
}

vif() { # hv netns lport ifname [mac cidr gw cidr6 gw6]
  local h=$1 n=$2 l=$3 d=$4; ip netns add $n 2>/dev/null || true; ip -n $n link set lo up
  ip link add v-$l netns $h type veth peer name $d netns $n
  ip netns exec $n ethtool -K $d tx off >/dev/null 2>&1 || true
  [ -n "${5:-}" ] && ip -n $n link set $d address $5
  ip -n $h link set v-$l up; ip -n $n link set $d up
  [ -n "${6:-}" ] && ip -n $n addr add $6 dev $d
  [ -n "${7:-}" ] && ip -n $n route add default via $7
  [ -n "${8:-}" ] && host6 $n $d $5 $8 $9
  inhv $h ovs-vsctl add-port br-int v-$l -- set interface v-$l external_ids:iface-id=$l
}

nobrnf() { ip netns exec $1 sh -c "echo 0 > /proc/sys/net/bridge/bridge-nf-call-ip6tables" 2>/dev/null || true; } # else bridges drop IPv6 on kernels without it
wire() { # netns: transparent bump-in-the-wire between in0 and out0
  nobrnf $1
  ip -n $1 link add br0 type bridge; ip -n $1 link set in0 master br0; ip -n $1 link set out0 master br0; ip -n $1 link set br0 up
}

topology() {
  # --- switches and VIF ports
  nb ls-add web -- set logical_switch web other_config:subnet=10.0.1.0/24 other_config:exclude_ips=10.0.1.1..10.0.1.99 other_config:ipv6_prefix=fd00:1:: external_ids:vpc=prod
  nb ls-add db -- set logical_switch db other_config:subnet=10.0.2.0/24
  nb ls-add public
  nb lsp-add web web1 -- lsp-set-addresses web1 "00:00:00:01:00:11 10.0.1.11 fd00:1::11" -- lsp-set-port-security web1 "00:00:00:01:00:11 10.0.1.11 fd00:1::11"
  nb lsp-add web web2 -- lsp-set-addresses web2 "00:00:00:01:00:12 10.0.1.12 fd00:1::12"
  nb lsp-add web web3 -- lsp-set-addresses web3 "00:00:00:01:00:13 dynamic"
  nb lsp-add web web4 -- lsp-set-addresses web4 "00:00:00:01:00:14 10.0.1.14 fd00:1::14" -- lsp-set-addresses web4 unknown "00:00:00:01:00:14 10.0.1.14 fd00:1::14"
  nb lsp-add db db1 -- lsp-set-addresses db1 "00:00:00:02:00:21 10.0.2.21 fd00:2::21"
  nb lsp-add db db2 -- lsp-set-addresses db2 "00:00:00:02:00:22 10.0.2.22 FD00:2:0:0::22"      # never bound
  # --- router, distributed gateway port on hv1 (backup hv2)
  nb lr-add lr1 -- lrp-add lr1 lr1-web 00:00:00:01:00:01 10.0.1.1/24 fd00:1::1/64 -- lrp-add lr1 lr1-db 00:00:00:02:00:01 10.0.2.1/24 fd00:2::1/64 -- lrp-add lr1 lr1-pub 00:00:00:0f:00:01 172.16.0.1/24 2001:db8:f::1/64
  for s in web db; do nb lsp-add $s $s-lr1 -- lsp-set-type $s-lr1 router -- lsp-set-addresses $s-lr1 router -- lsp-set-options $s-lr1 router-port=lr1-$s; done
  nb lsp-add public pub-lr1 -- lsp-set-type pub-lr1 router -- lsp-set-addresses pub-lr1 router -- lsp-set-options pub-lr1 router-port=lr1-pub nat-addresses=router
  nb lsp-add public ln-pub "" 100 -- lsp-set-type ln-pub localnet -- lsp-set-addresses ln-pub unknown -- lsp-set-options ln-pub network_name=physnet1
  nb lrp-set-gateway-chassis lr1-pub hv1 20 -- lrp-set-gateway-chassis lr1-pub hv2 10
  # --- second router: gateway router with dynamic routing, for Advertised_Route
  nb lr-add edge -- set logical_router edge options:chassis=hv2 options:dynamic-routing=true
  nb ls-add transit -- lrp-add lr1 lr1-tr 00:00:00:0a:00:01 100.64.0.1/24 fd00:64::1/64 -- lrp-add edge edge-tr 00:00:00:0a:00:02 100.64.0.2/24 fd00:64::2/64 -- lrp-add edge edge-up 00:00:00:0a:00:03 192.0.2.1/30 2001:db8:e::1/64
  nb set logical_router_port edge-up options:dynamic-routing-redistribute="connected,static"
  nb lsp-add transit tr-lr1 -- lsp-set-type tr-lr1 router -- lsp-set-addresses tr-lr1 router -- lsp-set-options tr-lr1 router-port=lr1-tr
  nb lsp-add transit tr-edge -- lsp-set-type tr-edge router -- lsp-set-addresses tr-edge router -- lsp-set-options tr-edge router-port=edge-tr
  nb lr-route-add edge 10.0.0.0/16 100.64.0.1
  # --- routes, PBR, NAT
  nb lr-route-add lr1 0.0.0.0/0 172.16.0.254 lr1-pub
  nb --policy=src-ip lr-route-add lr1 10.0.2.22/32 100.64.0.2   # only db2 leaves via edge
  nb --route-table=blue lr-route-add lr1 10.9.0.0/16 100.64.0.2
  nb --ecmp lr-route-add lr1 10.8.0.0/16 100.64.0.2 -- --ecmp lr-route-add lr1 10.8.0.0/16 172.16.0.253
  nb create address_set name=trusted addresses='"10.0.1.0/24" "192.168.50.7"' >/dev/null
  nb create address_set name=nonat addresses='"10.0.0.0/8" "192.168.0.0/16"' >/dev/null
  nb lr-policy-add lr1 200 'ip4.src == $trusted && ip4.dst == 198.51.100.0/24 && tcp.dst == {80, 443}' reroute 172.16.0.253
  nb lr-policy-add lr1 150 'ip4.src == 10.0.2.0/24 && ip4.dst != 10.0.0.0/8 && udp' drop
  nb lr-policy-add lr1 100 'ip4.src == 10.0.1.0/24 && ip4.dst == 10.0.0.0/8' allow
  nb lr-nat-add lr1 snat 172.16.0.10 10.0.1.0/24
  nb set nat "$(nb --bare --columns=_uuid find nat type=snat)" exempted_ext_ips="$(nb --bare --columns=_uuid find address_set name=nonat)"
  nb lr-nat-add lr1 dnat_and_snat 172.16.0.21 10.0.2.21 db1 00:00:00:0f:00:21
  nb --stateless lr-nat-add lr1 dnat_and_snat 172.16.0.12 10.0.1.12
  # --- port groups and ACLs with hard matches
  nb pg-add pg_web web1 web2 web3 -- pg-add pg_db db1 db2
  nb acl-add pg_db to-lport 1000 'outport == @pg_db && ip4.src == $pg_web_ip4 && tcp.dst == 5432' allow-related
  nb --name=db-ping acl-add pg_db to-lport 1000 'outport == @pg_db && ip4.src == $trusted && icmp4' allow-related
  nb --name=db-deny --log --severity=info acl-add pg_db to-lport 900 'outport == @pg_db && ip4' drop
  nb acl-add web from-lport 500 'ip4.dst != 10.0.0.0/8 && (tcp.dst == 25 || udp.dst == 53)' reject
  nb acl-add web to-lport 400 'ip4.src == 10.0.66.0/24 || (ip4.src == 10.0.77.7 && tcp.dst >= 8000 && tcp.dst <= 8010)' drop
  nb --tier=1 acl-add web to-lport 50 'ip6.src == fd00:dead::/32' drop
  # --- load balancers: attached directly and through a group
  # 10.0.1.200 sits in the VMs own subnet, where nobody answers ARP for it: unreachable on purpose
  nb lb-add lb-db 10.0.1.200:5432 10.0.2.21:5432 tcp -- lb-add lb-db 10.96.0.10:5432 10.0.2.21:5432 tcp -- ls-lb-add web lb-db
  nb lb-add lb-web 172.16.0.100:80 "10.0.1.11:8080,10.0.1.12:8080" tcp
  G=$(nb create load_balancer_group name=cluster-lbs); nb add load_balancer_group $G load_balancer $(nb --bare --columns=_uuid find load_balancer name=lb-web)
  nb add logical_router lr1 load_balancer_group $G
  # --- the same again in IPv6
  nb lr-route-add lr1 ::/0 2001:db8:f::fe lr1-pub -- lr-route-add lr1 2001:db8:e::/64 fd00:64::2 -- lr-route-add edge fd00::/16 fd00:64::1
  nb lr-policy-add lr1 95 'ip6.src == fd00:2::/64 && ip6.dst == 2001:db8:bad::/48' drop
  nb lr-policy-add lr1 94 'ip6.src == fd00:1::/64 && ip6.dst == 2001:db8:5000::/48 && tcp.dst >= 8000 && tcp.dst <= 8010' reroute 2001:db8:f::fd
  nb lr-nat-add lr1 snat 2001:db8:f::10 fd00:1::/64
  nb lr-nat-add lr1 dnat_and_snat 2001:db8:f::21 fd00:2::21 db1 00:00:00:0f:00:21
  nb create address_set name=trusted6 addresses='"fd00:1::/64"' >/dev/null
  nb acl-add pg_db to-lport 945 'outport == @pg_db && ip6.src == $pg_web_ip6 && tcp.dst == 5432' allow-related
  nb acl-add pg_db to-lport 944 'outport == @pg_db && ip6.src == $trusted6 && icmp6' allow-related
  nb acl-add pg_db to-lport 905 'outport == @pg_db && ip6' drop
  nb lb-add lb-db6 "[fd00:96::10]:5432" "[fd00:2::21]:5432" tcp -- ls-lb-add web lb-db6
  # --- DHCP, DNS, QoS, BFD
  D=$(nb create dhcp_options cidr=10.0.1.0/24 options='"server_id"="10.0.1.1" "server_mac"="00:00:00:01:00:01" "lease_time"="3600" "router"="10.0.1.1" "mtu"="1400" "dns_server"="{8.8.8.8}"')
  nb lsp-set-dhcpv4-options web2 $D
  D=$(nb create dhcp_options cidr="fd00\:1\:\:/64" options='"server_id"="00:00:00:01:00:01" "dns_server"="{fd00:1::53}"'); nb lsp-set-dhcpv6-options web2 $D
  N=$(nb create dns records='{"web1.lab"="10.0.1.11 fd00:1::11","DB1.lab"="10.0.2.21","db1.lab"="10.0.2.21 fd00:2::21"}'); nb add logical_switch web dns_records $N
  nb qos-add web from-lport 100 'ip4.src == 10.0.1.12' rate=10000 burst=1000
  nb lr-route-add lr1 192.0.2.0/30 100.64.0.2      # reach the uplink of router edge
  nb --bfd lr-route-add lr1 10.7.0.0/16 172.16.0.252 lr1-pub
  # --- SFC: inline firewall group (fw1 active, fw2 standby by health check) + vtap tap1
  local i
  for i in 1 2; do
    nb lsp-add web fw$i-in -- lsp-set-addresses fw$i-in "00:00:00:0b:0$i:01" -- lsp-add web fw$i-out -- lsp-set-addresses fw$i-out "00:00:00:0b:0$i:02"
    nb set logical_switch_port fw$i-in  options:receive_multicast=false options:lsp_learn_fdb=false options:is-nf=true options:nf-linked-port=fw$i-out
    nb set logical_switch_port fw$i-out options:receive_multicast=false options:lsp_learn_fdb=false options:is-nf=true options:nf-linked-port=fw$i-in
  done
  nb set nb_global . options:svc_monitor_ip=169.254.100.10 options:svc_monitor_ip_dst=169.254.100.11
  # NF rows are garbage-collected unless a group references them: one transaction.
  nb nf-add fw1 1 fw1-in fw1-out -- nf-add fw2 2 fw2-in fw2-out -- nfg-add fw-chain 10 inline fw1 fw2
  nb set network_function_group $(nb --bare --columns=_uuid find network_function_group name=fw-chain) fallback=fail-close
  nb --id=@hc create network_function_health_check name=fw-hc options='"interval"="1" "timeout"="1" "success_count"="1" "failure_count"="2"' $(for u in $(nb --bare --columns=_uuid find network_function); do echo -- set network_function $u health_check=@hc; done) >/dev/null
  nb lsp-add web tap1-in -- lsp-set-addresses tap1-in "00:00:00:0b:03:01" -- set logical_switch_port tap1-in options:receive_multicast=false options:lsp_learn_fdb=false options:is-nf=true
  nb nf-add tap1 3 tap1-in -- nfg-add ids-tap 11 vtap tap1
  nb pg-add pg_sfc web1
  nb --name=sfc-fw6 acl-add pg_sfc from-lport 1080 'inport == @pg_sfc && ip6.dst == fd00:1::12 && icmp6.type == {128, 129}' allow-related fw-chain
  nb --name=sfc-fw acl-add pg_sfc from-lport 1100 'inport == @pg_sfc && ip4.dst == 10.0.1.12 && icmp4' allow-related fw-chain
  nb --name=sfc-tap acl-add pg_sfc from-lport 1090 'inport == @pg_sfc && ip4.dst == 10.0.1.14 && icmp4' allow-related ids-tap
  # labels end up in conntrack; external_ids are free-form tags
  nb set acl $(nb --bare --columns=_uuid find acl name=db-ping) label=1234 external_ids:owner=dba external_ids:ticket=NET-42 -- set acl $(nb --bare --columns=_uuid find acl name=sfc-fw) label=77
  nb set logical_switch_port db1 external_ids:vm-name=postgres-1
}

up() {
  [ -d "$R" ] && down; mkdir -p "$R"
  ovsdb-tool create $R/nb.db $SHARE/ovn-nb.ovsschema; ovsdb-tool create $R/sb.db $SHARE/ovn-sb.ovsschema
  ovsdb-server $R/nb.db --remote=punix:$R/nb.sock --remote=ptcp:6641:127.0.0.1 --unixctl=$R/nb.ctl --pidfile=$R/nb.pid --log-file=$R/nb.log --detach --no-chdir -vconsole:off
  ovsdb-server $R/sb.db --remote=punix:$R/sb.sock --remote=ptcp:6642:127.0.0.1 --unixctl=$R/sb.ctl --pidfile=$R/sb.pid --log-file=$R/sb.log --detach --no-chdir -vconsole:off
  nb init; ovn-sbctl init
  OVN_RUNDIR=$R ovn-northd --ovnnb-db=$OVN_NB_DB --ovnsb-db=$OVN_SB_DB --unixctl=$R/northd.ctl --pidfile=$R/northd.pid --log-file=$R/northd.log --detach --no-chdir -vconsole:off
  ip link add ul1 type veth peer name ul2
  start_hv hv1 1; start_hv hv2 2
  topology
  vif hv1 web1 web1 eth0 00:00:00:01:00:11 10.0.1.11/24 10.0.1.1 fd00:1::11/64 fd00:1::1
  vif hv2 web2 web2 eth0 00:00:00:01:00:12 10.0.1.12/24 10.0.1.1 fd00:1::12/64 fd00:1::1
  nb --wait=sb sync; read -r _ W3 W36 <<<"$(nb --bare --columns=dynamic_addresses list logical_switch_port web3)"
  vif hv1 web3 web3 eth0 00:00:00:01:00:13 $W3/24 10.0.1.1 $W36/64 fd00:1::1
  vif hv2 web4 web4 eth0 00:00:00:01:00:14 10.0.1.14/24 10.0.1.1 fd00:1::14/64 fd00:1::1
  vif hv2 db1 db1 eth0 00:00:00:02:00:21 10.0.2.21/24 10.0.2.1 fd00:2::21/64 fd00:2::1
  vif hv1 fw1 fw1-in in0; vif hv1 fw1 fw1-out out0; wire fw1
  # let fw1 become the active function before fw2 exists, so runs are repeatable
  local want; want=$(nb --bare --columns=_uuid find network_function name=fw1)
  for _ in $(seq 40); do [ "$(nb --bare --columns=network_function_active find network_function_group name=fw-chain)" = "$want" ] && break; sleep 0.5; done
  vif hv2 fw2 fw2-in in0; vif hv2 fw2 fw2-out out0; wire fw2
  vif hv2 tap1 tap1-in in0
  # upstream router on VLAN 100 of physnet1, wired to br-ex on both hypervisors
  ip netns add isp; ip -n isp link set lo up; ip -n isp link add br0 type bridge; nobrnf isp
  for i in 1 2; do
    ip link add v-isp netns hv$i type veth peer name p$i netns isp
    ip -n hv$i link set v-isp up; ip -n isp link set p$i master br0; ip -n isp link set p$i up
    inhv hv$i ovs-vsctl add-port br-ex v-isp tag=100
  done
  ip netns exec isp ethtool -K br0 tx off >/dev/null 2>&1 || true
  ip -n isp link set br0 address 00:00:00:0f:00:fe; ip -n isp link set br0 up
  ip -n isp addr add 172.16.0.254/24 dev br0; ip -n isp addr add 203.0.113.8/32 dev lo
  host6 isp br0 00:00:00:0f:00:fe 2001:db8:f::fe 2001:db8:f::1 2001:db8:ffff::8
  nb --timeout=60 --wait=hv sync
  # A learned route normally comes from the kernel VRF via ovn-controller. This lab
  # has no routing daemon, so one row is added by hand to exercise the column paths.
  local dp lp
  dp=$(ovn-sbctl --bare --columns=datapath find port_binding logical_port=edge-up)
  lp=$(ovn-sbctl --bare --columns=_uuid find port_binding logical_port=edge-up)
  ovn-sbctl create learned_route datapath=$dp logical_port=$lp ip_prefix=198.18.0.0/15 nexthop=192.0.2.2 >/dev/null
  nb --timeout=60 --wait=hv sync
}

traffic() {
  ip netns exec web1 ping -c3 -i0.3 -W2 10.0.1.12 | tail -2   # through fw-chain
  ip netns exec web1 ping -c3 -i0.3 -W2 10.0.1.14 | tail -2   # mirrored to tap1
  ip netns exec web1 ping -c3 -i0.3 -W2 10.0.2.21 | tail -2   # routed, ACL allowed
  ip netns exec web2 ping -c3 -i0.3 -W2 203.0.113.8 | tail -2 # SNAT through the gateway chassis
  ip netns exec db1 ping -c3 -i0.3 -W2 203.0.113.8 | tail -2  # floating IP (distributed)
  ip netns exec web3 ping -c3 -i0.3 -W2 192.0.2.1 | tail -2   # through a second router
  local x; for x in "web1 fd00:1::12" "web1 fd00:2::21" "web2 2001:db8:ffff::8" "db1 2001:db8:ffff::8" "web3 2001:db8:e::1"; do
    echo "$x: $(ping6 $x)"
  done
}
status() { nb show; ovn-sbctl show; }
"${1:?up|down|traffic|status|ping6 NETNS DST [PORT]}" "${@:2}"
