#!/usr/bin/env bash
# Laboratório IPsec Site-to-Site com strongSwan real (Spec 15 e Spec 18, §5.6).
#
# Dois gateways Detona fecham um túnel com a saída de `detona vpn ipsec-render`, com o filtro ativo.
# Roda em namespaces descartáveis, sem sudo. Se o strongSwan não estiver instalado, extraia o pacote
# em uma pasta e informe-a em STRONGSWAN_ROOT.
#
#   lana (10.1.0.2) -- gwa ==(192.0.2.0/24)== gwb -- lanb (10.2.0.2)

set -euo pipefail

DETONA_BIN="$(realpath "${DETONA_BIN:-./target/debug/detona}")"
if [[ -z "${DETONA_LAB_INSIDE:-}" ]]; then
  DETONA_LAB_INSIDE=1 DETONA_BIN="${DETONA_BIN}" exec unshare -Urnm --mount-proc -pf bash "$0"
fi
if [[ -n "${STRONGSWAN_ROOT:-}" ]]; then
  mount -t overlay overlay -o "lowerdir=${STRONGSWAN_ROOT}/usr:/usr" /usr
  mount -t overlay overlay -o "lowerdir=${STRONGSWAN_ROOT}/etc:/etc" /etc
fi
CHARON=""
for bin in /usr/libexec/strongswan/charon /usr/lib/ipsec/charon; do
  if [[ -x "${bin}" ]]; then CHARON="${bin}"; fi
done
[[ -n "${CHARON}" ]] && command -v swanctl >/dev/null || { echo "strongSwan não encontrado" >&2; exit 1; }

T="$(mktemp -d /tmp/detona-ipsec-lab-XXXXXX)"
cleanup() {
  jobs -p | xargs -r kill 2>/dev/null || true
  rm -rf "${T}"
}
trap cleanup EXIT
pass() { echo "PASS: $*"; }
fail() {
  echo "FAIL: $*" >&2
  exit 1
}

mount -t tmpfs tmpfs /run
for n in gwa gwb lana lanb; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add wan0 netns gwa type veth peer name wan0 netns gwb
i=1
for s in a b; do
  ip link add lan0 netns "gw$s" type veth peer name eth0 netns "lan$s"
  ip -n "gw$s" addr add "192.0.2.$i/24" dev wan0
  ip -n "gw$s" addr add "10.$i.0.1/24" dev lan0
  ip -n "gw$s" link set wan0 up
  ip -n "gw$s" link set lan0 up
  ip -n "lan$s" addr add "10.$i.0.2/24" dev eth0
  ip -n "lan$s" link set eth0 up
  ip -n "lan$s" route add default via "10.$i.0.1"
  ip netns exec "gw$s" sysctl -qw net.ipv4.ip_forward=0
  i=$((i + 1))
done

# config <lado> <nº local> <nº remoto> <lado remoto> <modo>
config() {
  local mode='{ kind = "policy_based" }'
  [[ "$5" == vti ]] && mode="{ kind = \"route_based_vti\", xfrm_iface = \"xfrm0\", if_id = 100, tunnel_address = \"169.254.100.$2/30\" }"
  local auth="{ type = \"psk\", psk_path = \"${T}/gw$1.psk\" }"
  [[ -z "${CERT:-}" ]] || auth="{ type = \"certificate\", local_cert_path = \"${T}/gw$1.crt\", local_key_path = \"${T}/gw$1.key\", ca_cert_path = \"${T}/empresa.crt\" }"
  cat > "${T}/gw$1.toml" <<TOML
schema_version = 1
[system]
enable_ipv4_forwarding = true
[defaults]
action = { type = "drop" }
log_default_deny = false
[[zones]]
name = "WAN"
members = ["wan0"]
block_bogons = false
[[zones]]
name = "LAN"
members = ["lan0"]
[[zones]]
name = "S2S"
members = ["xfrm0"]
[[nat]]
id = 1
type = "masquerade"
name = "saida"
out_zone = "WAN"
src_cidr = "10.$2.0.0/24"
[[policies]]
id = 1
name = "matriz e filial"
direction = "forward"
src_addr = { items = ["10.0.0.0/8"] }
dst_addr = { items = ["10.0.0.0/8"] }
action = { type = "accept" }
[[vpn.ipsec]]
name = "lab"
zone = "S2S"
local_wan_iface = "wan0"
local_id = "gw$1.lab"
remote_gateway = "192.0.2.$3"
remote_id = "gw$4.lab"
local_subnets = ["10.$2.0.0/24"]
remote_subnets = ["10.$3.0.0/24"]
mode = ${mode}
auth = ${auth}
TOML
}

start() {
  ip netns exec "gw$1" bash -c "mkdir -p /run/strongswan && mount -t tmpfs tmpfs /run/strongswan && exec ${CHARON} --use-syslog no" \
    > "${T}/gw$1.log" 2>&1 &
  eval "PID_$1=$!"
}
ctl() { local pid="PID_$1"; nsenter -m -n -t "${!pid}" swanctl "${@:2}"; }

# Aplica o filtro, prepara as interfaces e sobe o IKE nos dois lados.
bring_up() {
  config a 1 2 b "$1"; config b 2 1 a "$1"
  for s in a b; do
    # O swanctl procura as chaves privadas em private/, ao lado do arquivo carregado.
    mkdir -p "${T}/gw$s.d/private"
    if [[ -f "${T}/gw$s.key" ]]; then cp "${T}/gw$s.key" "${T}/gw$s.d/private/"; fi
    ip netns exec "gw$s" "${DETONA_BIN}" --config "${T}/gw$s.toml" apply --no-confirm \
      --revisions-dir "${T}/rev$s" --ipc-socket "${T}/none.sock" > "${T}/apply.log" 2>&1 \
      || { cat "${T}/apply.log" >&2; fail "apply em gw$s"; }
    "${DETONA_BIN}" --config "${T}/gw$s.toml" vpn ipsec-render --output "${T}/gw$s.d/swanctl.conf" \
      2>/dev/null | grep '^ip ' > "${T}/gw$s.cmds" || true
    ip netns exec "gw$s" bash -e "${T}/gw$s.cmds" || fail "comandos XFRM em gw$s"
    start "$s"
  done
  for s in a b; do
    for _ in $(seq 50); do ctl "$s" --stats >/dev/null 2>&1 && break; sleep 0.1; done
    ctl "$s" --load-all --file "${T}/gw$s.d/swanctl.conf" > "${T}/load.log" 2>&1 || { cat "${T}/load.log" >&2; fail "swanctl recusou gw$s"; }
  done
}
tear_down() {
  kill "${PID_a}" "${PID_b}"; wait "${PID_a}" "${PID_b}" 2>/dev/null || true
  for s in a b; do ip -n "gw$s" link del xfrm0 2>/dev/null || true; done
}
established() {
  for _ in $(seq "$1"); do
    ctl a --list-sas 2>/dev/null | grep -q INSTALLED && return 0
    sleep 0.5
  done
  return 1
}
# Nos dois sentidos, e comprovando que o tráfego passou cifrado.
carries_traffic() {
  ip netns exec lana ping -c3 -i0.2 -W2 10.2.0.2 >/dev/null || fail "$1: LAN A não alcança LAN B"
  ip netns exec lanb ping -c3 -i0.2 -W2 10.1.0.2 >/dev/null || fail "$1: LAN B não alcança LAN A"
  ctl a --list-sas | grep -Eq 'in .* [1-9][0-9]* packets' || fail "$1: nenhum pacote cifrado: $(ctl a --list-sas)"
}

KEY="$("${DETONA_BIN}" vpn psk | grep -Eo '[A-Za-z0-9+/]{43}=')"
umask 077

for mode in vti policy; do
  echo "${KEY}" > "${T}/gwa.psk"; echo "${KEY}" > "${T}/gwb.psk"
  bring_up "${mode}"
  established 20 || fail "${mode}: o túnel não fechou"
  carries_traffic "${mode}"
  pass "${mode}: túnel fechado e tráfego cifrado nos dois sentidos"
  tear_down
done

# Inicia a negociação em gwb e exige uma recusa de autenticação, não outra falha qualquer.
refused() {
  ctl b --initiate --child lab_sa --timeout 5 > "${T}/init.log" 2>&1 || true
  if established 2; then fail "$1: o túnel fechou"; fi
  grep -Eqi "AUTH_FAILED|authentication of .* failed|no trusted|MAC mismatched" "${T}/init.log" \
    || { cat "${T}/init.log" >&2; fail "$1: a recusa não foi por autenticação"; }
  pass "$1"
}

echo "chave errada" > "${T}/gwb.psk"
bring_up vti
refused "chave diferente é recusada"
# O defeito original: a chave efetiva era o texto do caminho, que é previsível.
sed -i "s|secret = .*|secret = \"@file:${T}/gwa.psk\"|" "${T}/gwb.d/swanctl.conf"
ctl b --load-all --clear --file "${T}/gwb.d/swanctl.conf" >/dev/null 2>&1 || fail "recarga"
refused "o caminho do arquivo não serve como chave"
tear_down

ca() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 2 -subj "/CN=$1" -keyout "${T}/$1.cakey" -out "${T}/$1.crt" 2>/dev/null; }
issue() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj "/CN=gw$1.lab" -keyout "${T}/gw$1.key" -out "${T}/gw$1.csr" 2>/dev/null
  openssl x509 -req -in "${T}/gw$1.csr" -CA "${T}/$2.crt" -CAkey "${T}/$2.cakey" -days 2 \
    -extfile <(echo "subjectAltName=DNS:gw$1.lab") -out "${T}/gw$1.crt" 2>/dev/null
}
ca empresa; ca estranha
issue a empresa; issue b empresa
CERT=1
bring_up vti
established 20 || fail "certificado: o túnel não fechou"
carries_traffic certificado
pass "certificados da mesma CA fecham o túnel"
tear_down
issue b estranha
bring_up vti
refused "certificado de outra CA é recusado"
tear_down

echo "Todos os cenários do laboratório IPsec passaram."
