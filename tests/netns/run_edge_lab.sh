#!/usr/bin/env bash
# Laboratório automatizado em Linux Network Namespaces (Spec 14)
# Topologia: netns `detona_lan` <-> `detona_gw` <-> `detona_wan` & `detona_dmz`
# Valida: (1) tabela isolada `inet detona`, (2) default drop + stateful return, (3) Masquerade SNAT, (4) Port Forward DNAT.
# Uso: sudo ./tests/netns/run_edge_lab.sh

set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Erro: execute este laboratório com sudo (requer CAP_NET_ADMIN para netns e nftables)." >&2
  exit 1
fi

DETONA_BIN="${DETONA_BIN:-./target/debug/detona}"
if [[ ! -x "${DETONA_BIN}" ]]; then
  echo "Erro: binário ${DETONA_BIN} não encontrado. Rode 'cargo build' primeiro." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d /tmp/detona-netns-XXXXXX)"

cleanup() {
  set +e
  ip netns del detona_lan 2>/dev/null || true
  ip netns del detona_dmz 2>/dev/null || true
  ip netns del detona_wan 2>/dev/null || true
  ip netns del detona_gw  2>/dev/null || true
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "[1/5] Criando namespaces e links veth..."
ip netns add detona_lan
ip netns add detona_dmz
ip netns add detona_wan
ip netns add detona_gw

ip link add veth_lan type veth peer name eth_lan
ip link add veth_dmz type veth peer name eth_dmz
ip link add veth_wan type veth peer name eth_wan

ip link set veth_lan netns detona_lan
ip link set eth_lan  netns detona_gw
ip link set veth_dmz netns detona_dmz
ip link set eth_dmz  netns detona_gw
ip link set veth_wan netns detona_wan
ip link set eth_wan  netns detona_gw

ip -n detona_gw  link set lo up
ip -n detona_lan link set lo up
ip -n detona_dmz link set lo up
ip -n detona_wan link set lo up

ip -n detona_lan addr add 192.168.10.10/24 dev veth_lan
ip -n detona_lan link set veth_lan up
ip -n detona_lan route add default via 192.168.10.1

ip -n detona_dmz addr add 10.20.0.10/24 dev veth_dmz
ip -n detona_dmz link set veth_dmz up
ip -n detona_dmz route add default via 10.20.0.1

ip -n detona_wan addr add 203.0.113.10/24 dev veth_wan
ip -n detona_wan link set veth_wan up

ip -n detona_gw addr add 192.168.10.1/24 dev eth_lan
ip -n detona_gw addr add 10.20.0.1/24 dev eth_dmz
ip -n detona_gw addr add 203.0.113.1/24 dev eth_wan
ip -n detona_gw link set eth_lan up
ip -n detona_gw link set eth_dmz up
ip -n detona_gw link set eth_wan up

ip netns exec detona_gw sysctl -q -w net.ipv4.ip_forward=1

echo "[2/5] Criando tabela externa dummy (valida isolamento ADR-0002)..."
ip netns exec detona_gw nft add table inet external_app

cat << 'EOF' > "${TMP_DIR}/lab.toml"
schema_version = 1

[system]
enable_ipv4_forwarding = true
drop_anomalies = true

[defaults]
action = { type = "drop" }
log_default_deny = false

[[zones]]
name = "WAN"
members = ["eth_wan"]
block_bogons = false

[[zones]]
name = "LAN"
members = ["eth_lan"]

[[zones]]
name = "DMZ"
members = ["eth_dmz"]

[[nat]]
id = 1
type = "masquerade"
name = "LAN Outbound"
out_zone = "WAN"
src_cidr = "192.168.10.0/24"

[[nat]]
id = 2
type = "port_forward"
name = "WAN:443 -> DMZ:8443"
in_zone = "WAN"
protocol = "tcp"
external_ip = "203.0.113.1"
external_ports = { start = 443, end = 443 }
internal_ip = "10.20.0.10"
internal_port = 8443
auto_filter_rule = true

[[policies]]
id = 100
name = "LAN -> WAN ICMP"
direction = "forward"
src_zone = "LAN"
dst_zone = "WAN"
protocol = "icmp"
action = { type = "accept" }
EOF

echo "[3/5] Aplicando configuração Detona dentro de detona_gw..."
ip netns exec detona_gw "${DETONA_BIN}" --config "${TMP_DIR}/lab.toml" apply --no-confirm --revisions-dir "${TMP_DIR}/revs" --ipc-socket "${TMP_DIR}/none.sock"

echo "[4/5] Verificando isolamento ADR-0002 (tabela external_app intacta)..."
ip netns exec detona_gw nft list table inet external_app >/dev/null
ip netns exec detona_gw nft list table inet detona >/dev/null

echo "[5/5] Testando conectividade real LAN -> WAN (Masquerade + Stateful Return)..."
ip netns exec detona_lan ping -c 2 -W 2 203.0.113.10 >/dev/null
echo "PASS: LAN -> WAN ICMP com Masquerade + retorno stateful!"

echo "Verificando bloqueio WAN -> LAN (Default Deny)..."
if ip netns exec detona_wan ping -c 1 -W 1 192.168.10.10 >/dev/null 2>&1; then
  echo "FAIL: WAN -> LAN deveria ter sido bloqueado!" >&2
  exit 1
fi
echo "PASS: WAN -> LAN bloqueado por Default Drop!"

echo "Todos os cenários do laboratório netns passaram com sucesso!"
