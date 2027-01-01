#!/usr/bin/env bash
# Laboratório do gateway com o daemon real: Multi-WAN, QoS, DoS e OpenVPN (Specs 09, 11, 12, 15).
#
# Roda inteiro em namespaces descartáveis, sem sudo e sem tocar na rede do host.
# Fica de fora a remarcação DSCP: o kernel só aceita regras que alteram cabeçalhos com root real.
# Uso: ./tests/netns/run_gateway_lab.sh
#
#   lan (10.0.0.2) -- firewall -- isp1 (10.1.0.2) e isp2 (10.2.0.2)
#   Os dois provedores publicam o mesmo servidor 198.18.0.1, que responde o nome do provedor.

set -euo pipefail

DETONA_BIN="$(realpath "${DETONA_BIN:-./target/debug/detona}")"
if [[ -z "${DETONA_LAB_INSIDE:-}" ]]; then
  DETONA_LAB_INSIDE=1 DETONA_BIN="${DETONA_BIN}" exec unshare -Urnm --mount-proc -pf bash "$0"
fi

T="$(mktemp -d /tmp/detona-gateway-lab-XXXXXX)"
cleanup() {
  jobs -p | xargs -r kill 2>/dev/null || true
  rm -rf "${T}"
}
trap cleanup EXIT

pass() { echo "PASS: $*"; }
fail() {
  echo "FAIL: $*" >&2
  { cat "${T}/daemon.log"; nft list chain inet detona wan_steer; ip rule; } >&2 || true
  exit 1
}
# Repete um teste até passar ou até o prazo em segundos.
until_ok() {
  local deadline=$((SECONDS + $1)); shift
  until "$@"; do
    ((SECONDS < deadline)) || return 1
    sleep 0.3
  done
}

mount -t tmpfs tmpfs /run
ip link set lo up
for n in lan isp1 isp2; do ip netns add "$n"; ip -n "$n" link set lo up; done
i=0
for n in lan isp1 isp2; do
  ip link add "w$i" type veth peer name eth0 netns "$n"
  ip addr add "10.$i.0.1/24" dev "w$i"
  ip addr add "fd00:$i::1/64" dev "w$i" nodad
  ip link set "w$i" up
  ip -n "$n" addr add "10.$i.0.2/24" dev eth0
  ip -n "$n" addr add "fd00:$i::2/64" dev eth0 nodad
  ip -n "$n" link set eth0 up
  ip -n "$n" route add default via "10.$i.0.1"
  i=$((i + 1))
done
for n in isp1 isp2; do
  ip -n "$n" addr add 198.18.0.1/32 dev lo
  ip -n "$n" addr add 198.18.0.9/32 dev lo
done
ip -n isp2 addr add fd00:2::9/64 dev eth0 nodad
ip -n isp2 addr add 10.2.0.7/24 dev eth0
ip route add default via 10.1.0.2
# O pior ponto de partida: o Detona precisa ligar o encaminhamento e afrouxar o filtro na WAN.
sysctl -qw net.ipv4.ip_forward=0 net.ipv4.conf.all.rp_filter=1

cat > "${T}/server.py" <<'P'
import selectors, socket, sys
name, sel = sys.argv[1].encode(), selectors.DefaultSelector()
for port in (8080, 5060):
    tcp = socket.socket(); tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("0.0.0.0", port)); tcp.listen(64)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("198.18.0.1" if name != b"lan" else "0.0.0.0", port))
    sel.register(tcp, 1); sel.register(udp, 1)
while True:
    for key, _ in sel.select():
        s = key.fileobj
        if s.type == socket.SOCK_STREAM:
            c, _ = s.accept(); c.sendall(name); c.close()
        else:
            _, peer = s.recvfrom(100); s.sendto(name, peer)
P
cat > "${T}/get.py" <<'P'
import socket, sys
try:
    src = (sys.argv[3], 0) if len(sys.argv) > 3 else None
    s = socket.create_connection((sys.argv[1], int(sys.argv[2])), 1.5, src); print(s.recv(9).decode())
except OSError as e:
    print("erro")
P
# Um único fluxo UDP, com a mesma porta de origem do começo ao fim.
cat > "${T}/udp.py" <<'P'
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("198.18.0.1", 8080)); s.settimeout(0.3)
while True:
    try: s.send(b"x"); print(s.recv(9).decode(), flush=True)
    except OSError: pass
    time.sleep(0.1)
P
# Abre conexões para N portas distintas.
cat > "${T}/scan.py" <<'P'
import socket, sys
src, dst, first, n = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
for port in range(first, first + n):
    s = socket.socket(fam); s.setblocking(False); s.bind((src, 0)); s.connect_ex((dst, port)); s.close()
P
# Abre N conexões de uma vez, sem fechá-las, e conta quantas o servidor atendeu.
cat > "${T}/burst.py" <<'P'
import select, socket, sys, time
conns = []
for _ in range(int(sys.argv[4])):
    s = socket.socket(); s.setblocking(False); s.bind((sys.argv[1], 0))
    s.connect_ex((sys.argv[2], int(sys.argv[3]))); conns.append(s)
time.sleep(0.7)
print(len(select.select([], conns, [], 0)[1]))
P
cat > "${T}/flood.py" <<'P'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 0))
for _ in range(int(sys.argv[4])): s.sendto(b"x", (sys.argv[2], int(sys.argv[3])))
P
for n in lan isp1 isp2; do ip netns exec "$n" python3 -I "${T}/server.py" "$n" & done

get() { ip netns exec "$1" python3 -I "${T}/get.py" "${@:2}"; }
scan() { ip netns exec "$1" python3 -I "${T}/scan.py" "${@:2}"; }

cat > "${T}/base.toml" <<EOF
schema_version = 1
[system]
enable_ipv4_forwarding = true
enable_ipv6_forwarding = false
[defaults]
action = { type = "drop" }
log_default_deny = true
[[zones]]
name = "LAN"
members = ["w0"]
[[zones]]
name = "WAN"
members = ["w1", "w2"]
rpf_mode = "loose"
block_bogons = false
[[zones]]
name = "VPN"
members = ["tun-lab"]
[[nat]]
id = 1
type = "masquerade"
name = "saida"
out_zone = "WAN"
src_cidr = "10.0.0.0/24"
[[nat]]
id = 2
type = "port_forward"
name = "publicado"
in_zone = "WAN"
protocol = "tcp"
external_ports = { start = 8443, end = 8443 }
internal_ip = "10.0.0.2"
internal_port = 8080
auto_filter_rule = true
[[policies]]
id = 1
name = "LAN para WAN"
direction = "forward"
src_zone = "LAN"
dst_zone = "WAN"
action = { type = "accept" }
[[policies]]
id = 2
name = "VPN para o firewall"
direction = "input"
src_zone = "VPN"
action = { type = "accept" }
[[policies]]
id = 3
name = "Descoberta de vizinhos IPv6"
direction = "input"
src_zone = "WAN"
protocol = "icmpv6"
action = { type = "accept" }
[[vpn.openvpn]]
name = "lab"
iface = "tun-lab"
zone = "VPN"
listen_port = 1194
external_host = "10.0.0.1"
subnet = "10.251.0.0/24"
pki_dir = "${T}/pki"
EOF
cp "${T}/base.toml" "${T}/detona.toml"
cat >> "${T}/detona.toml" <<'EOF'
[routing]
enabled = true
[[routing.gateways]]
name = "isp1"
interface = "w1"
gateway_ip = "10.1.0.2"
tier = 1
weight = 1
fwmark = 1
table_id = 101
sla = { targets = ["198.18.0.1"], interval_secs = 1, timeout_ms = 500, down_threshold = 2, recovery_threshold = 2 }
[[routing.gateways]]
name = "isp2"
interface = "w2"
gateway_ip = "10.2.0.2"
tier = 2
weight = 1
fwmark = 2
table_id = 102
sla = { targets = ["198.18.0.1"], interval_secs = 1, timeout_ms = 500, down_threshold = 2, recovery_threshold = 2 }
[[routing.rules]]
name = "voip"
dst_port = 5060
strategy = "failover_by_tier"
candidate_gateways = ["isp2"]
[[dos]]
name = "borda"
zone = "WAN"
auto_ban_secs = 600
port_scan = { window_secs = 60, distinct_ports = 20, distinct_hosts = 50, action = "auto_ban" }
[qos]
enabled = true
[[qos.interfaces]]
interface = "w1"
bandwidth_kbps = 50000
[[qos.profiles]]
name = "web"
priority = 1
guaranteed_kbps = 10000
max_kbps = 50000
[[qos.rules]]
name = "http"
profile = "web"
protocol = "tcp"
dst_ports = [8080]
EOF

SOCK="${T}/d.sock"
"${DETONA_BIN}" --config "${T}/detona.toml" daemon --ipc-socket "${SOCK}" \
  --revisions-dir "${T}/revs" --event-log "${T}/events.jsonl" --feed-profile none > "${T}/daemon.log" 2>&1 &
DAEMON=$!

echo "== Multi-WAN"
via() { [[ "$(get lan 198.18.0.1 "$2")" == "$1" ]]; }
until_ok 10 via isp1 8080 || fail "tráfego comum deveria sair pelo isp1"
pass "tráfego comum sai pelo link principal"
until_ok 5 via isp2 5060 || fail "a regra SD-WAN deveria escolher o isp2"
pass "regra SD-WAN escolhe o segundo link"
[[ "$(get lan 10.2.0.2 8080)" == isp2 ]] || fail "rede conectada deveria continuar acessível"
pass "redes conectadas não são desviadas para a rota padrão"
[[ "$(get isp2 10.2.0.1 8443 198.18.0.9)" == lan ]] || fail "resposta deveria voltar pelo link de entrada"
pass "conexão que entra pelo segundo link é respondida por ele"

ip netns exec lan python3 -I "${T}/udp.py" > "${T}/udp.log" &
until_ok 5 grep -q isp1 "${T}/udp.log" || fail "fluxo UDP não começou"
ip netns exec isp1 nft 'add table inet cut; add chain inet cut i { type filter hook prerouting priority -300; policy drop; }'
cut_at=$SECONDS
until_ok 15 via isp2 8080 || fail "sem failover para o isp2"
pass "failover em $((SECONDS - cut_at)) s"
until_ok 5 grep -q isp2 "${T}/udp.log" || fail "fluxo UDP existente ficou preso ao link que caiu"
pass "fluxo UDP existente continua pelo outro link"
ip netns exec isp1 nft delete table inet cut
until_ok 15 via isp1 8080 || fail "sem retorno ao isp1"
pass "retorno ao link principal"
# Derrubar a interface apaga também a rota padrão da tabela principal.
ip link set w1 down
until_ok 15 via isp2 8080 || fail "sem failover quando a interface cai"
pass "failover quando a interface cai"
ip link set w1 up
until_ok 20 via isp1 8080 || fail "rota do isp1 não foi refeita depois da queda da interface"
pass "rota refeita depois da queda da interface"
grep -q '"to":"Down"' "${T}/events.jsonl" || fail "transição não registrada"

echo "== Logs por pacote"
events() { "${DETONA_BIN}" events --ipc-socket "${SOCK}" "$@"; }
logged() { events --limit 1000 | grep -qE -- "$1"; }
get isp2 10.2.0.1 9999 198.18.0.9 >/dev/null
until_ok 5 logged 'DROP +tcp 198.18.0.9:[0-9]+ -> 10.2.0.1:9999 w2 \[default_input\]' || fail "bloqueio sem evento: $(events)"
until_ok 5 grep -qs '"dst_port":9999,"action":"drop"' "${T}/traffic.jsonl" || fail "bloqueio fora do arquivo: $(tail -3 "${T}/traffic.jsonl")"
pass "pacote bloqueado vira evento com origem, destino, interface e motivo"
ip -n lan addr add 172.20.0.9/32 dev eth0
get lan 10.0.0.1 9998 172.20.0.9 >/dev/null
# A rota padrão aceita qualquer origem na WAN; na LAN, em modo strict, a origem falsa é recusada.
until_ok 5 logged 'DROP +tcp 172.20.0.9:[0-9]+ -> 10.0.0.1:9998 w0 \[rpf\]' || fail "origem falsa sem evento: $(events)"
pass "origem falsificada vira evento"
scan isp2 10.2.0.2 10.2.0.1 10000 3000
until_ok 5 logged 'more logged packets were not listed' || fail "varredura sem limite de eventos"
until_ok 5 grep -q traffic_suppressed "${T}/traffic.jsonl" || fail "resumo fora do arquivo"
! grep -q "cannot read packet logs" "${T}/daemon.log" || fail "a leitura dos logs foi interrompida"
[[ "$(grep -c '"dst_port":1[0-2][0-9][0-9][0-9]' "${T}/traffic.jsonl")" -le 1200 ]] || fail "varredura encheu o log"
grep -q '"to":"Down"' "${T}/events.jsonl" && ! grep -q '"type":"traffic' "${T}/events.jsonl" || fail "tráfego misturado à auditoria"
pass "varredura de 3000 portas é resumida e não ocupa o log de auditoria"

echo "== QoS"
get lan 198.18.0.1 8080 >/dev/null
sent() { tc -s class show dev w1 | grep -A1 "class htb de70:$1 " | awk '/Sent/ {print $2}'; }
[[ "$(sent 10)" -gt 0 ]] || fail "nenhum pacote na classe do perfil: $(tc -s class show dev w1)"
pass "tráfego classificado na fila do perfil ($(sent 10) bytes)"

echo "== DoS"
bans() { "${DETONA_BIN}" bans --ipc-socket "${SOCK}" "$@"; }
scan isp2 198.18.0.9 10.2.0.1 3000 15
[[ "$(bans)" == *"No address"* ]] || fail "bloqueio abaixo do limite: $(bans)"
scan isp2 10.2.0.2 10.2.0.1 3000 60
[[ "$(bans)" == *"No address"* ]] || fail "o gateway da WAN não pode ser bloqueado: $(bans)"
pass "abaixo do limite e gateway da WAN não são bloqueados"
scan isp2 198.18.0.9 10.2.0.1 4000 40
scan isp2 fd00:2::9 fd00:2::1 4000 40
bans | grep -qx 198.18.0.9 || fail "varredura IPv4 não bloqueada: $(bans)"
bans | grep -qx fd00:2::9 || fail "varredura IPv6 não bloqueada: $(bans)"
[[ "$(get isp2 10.2.0.1 8443 198.18.0.9)" == erro ]] || fail "origem bloqueada ainda conecta"
pass "varredura IPv4 e IPv6 bloqueia a origem"
bans --unban 198.18.0.9 >/dev/null
[[ "$(get isp2 10.2.0.1 8443 198.18.0.9)" == lan ]] || fail "desbloqueio não funcionou"
pass "desbloqueio manual"
until_ok 10 grep -q '"auto_banned":true' "${T}/events.jsonl" || fail "bloqueio não registrado"

echo "== OpenVPN"
if command -v openvpn >/dev/null && [[ -w /dev/net/tun ]]; then
  ovpn() { "${DETONA_BIN}" --config "${T}/detona.toml" vpn openvpn lab "$@"; }
  ovpn init >/dev/null
  ovpn add-client ana --output "${T}/ana.ovpn" >/dev/null
  ovpn add-client bia --output "${T}/bia.ovpn" >/dev/null
  ovpn server > "${T}/server.conf"
  (cd "${T}" && exec openvpn --config server.conf > server.log 2>&1) &
  # Conecta e devolve sucesso se o túnel responde.
  connects() {
    ip netns exec lan openvpn --config "${T}/$1.ovpn" --dev tun-cli --connect-retry-max 1 \
      --connect-timeout 6 --hand-window 6 > "${T}/$1.log" 2>&1 &
    local pid=$! ok=1
    until_ok 8 ip netns exec lan ping -c1 -W1 10.251.0.1 >/dev/null 2>&1 && ok=0
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    return $ok
  }
  connects ana || { cat "${T}/ana.log" "${T}/server.log" >&2; fail "cliente válido não conectou"; }
  pass "cliente com certificado válido conecta"
  ovpn revoke-client ana >/dev/null
  if connects ana; then fail "cliente revogado conectou"; fi
  grep -qi "revoked" "${T}/server.log" || { cat "${T}/server.log" >&2; fail "a recusa não foi por revogação"; }
  pass "cliente revogado é recusado"
  connects bia || { cat "${T}/bia.log" "${T}/server.log" >&2; fail "revogar um cliente derrubou outro"; }
  pass "os demais clientes continuam conectando"
else
  echo "PULADO: openvpn ou /dev/net/tun indisponível"
fi

apply() {
  "${DETONA_BIN}" --config "$1" apply --no-confirm --ipc-socket "${SOCK}" \
    --revisions-dir "${T}/revs" >/dev/null 2>"${T}/apply.log" || { cat "${T}/apply.log" >&2; fail "apply de $1"; }
}

echo "== Balanceamento por peso"
sed -e 's/^tier = 2/tier = 1/' -e '0,/^weight = 1/s//weight = 3/' -e '/^dst_port = 5060/d' \
  -e 's/^strategy = .*/strategy = "weighted_load_balance"/' \
  -e 's/^candidate_gateways = .*/candidate_gateways = ["isp1", "isp2"]/' "${T}/detona.toml" > "${T}/peso.toml"
apply "${T}/peso.toml"
sleep 3
for _ in $(seq 80); do get lan 198.18.0.1 8080; done | sort | uniq -c > "${T}/peso.log"
one=$(awk '$2 == "isp1" {print $1}' "${T}/peso.log"); two=$(awk '$2 == "isp2" {print $1}' "${T}/peso.log")
((${one:-0} + ${two:-0} == 80 && one > two && two >= 5)) || fail "divisão 3:1 inesperada: $(cat "${T}/peso.log")"
pass "pesos 3:1 dividiram 80 conexões em ${one} e ${two}"

echo "== Remoção"
apply "${T}/base.toml"
clean() { ! ip rule | grep -q "lookup 10[12]" && ! tc qdisc show | grep -q de70: ; }
until_ok 10 clean || fail "sobraram rotas ou filas: $(ip rule; tc qdisc show)"
pass "desligar as seções remove rotas e filas"
echo "== Limites de flood"
burst() { ip netns exec isp2 python3 -I "${T}/burst.py" "$1" 10.2.0.1 8443 40; }
flood() { ip netns exec isp2 python3 -I "${T}/flood.py" 10.2.0.2 10.2.0.1 9999 60; }
dos() {
  { cat "${T}/base.toml"; printf '[[dos]]\nname = "flood"\nzone = "WAN"\nallowlist = ["10.2.0.7/32"]\n%s\n' "$1"; } > "${T}/dos.toml"
  apply "${T}/dos.toml"
}
dos 'syn_flood = { packets_per_sec = 1, burst = 10, action = "drop_excess" }'
n=$(burst 10.2.0.2); ((n >= 8 && n <= 13)) || fail "limite de SYN deixou passar $n de 40"
m=$(burst 10.2.0.7); ((m == 40)) || fail "origem permitida foi limitada: $m de 40"
pass "SYN: $n de 40 com limite de 10, e $m de 40 na lista de permissão"
dos 'max_conns_per_ip = 5'
sleep 1
n=$(burst 10.2.0.2); ((n >= 1 && n <= 6)) || fail "limite de conexões deixou passar $n de 40"
pass "conexões simultâneas: $n de 40 com limite de 5"
dos 'udp_flood = { packets_per_sec = 5, burst = 20, action = "log_only" }'
flood; [[ "$(bans)" != *10.2.0.2* ]] || fail "log_only bloqueou"
dos 'udp_flood = { packets_per_sec = 5, burst = 20, action = "auto_ban" }'
flood; bans | grep -qx 10.2.0.2 || fail "auto_ban não bloqueou: $(bans)"
pass "UDP: log_only apenas registra, auto_ban bloqueia"

kill "${DAEMON}"; wait "${DAEMON}" || fail "daemon terminou com erro"

echo "Todos os cenários do laboratório do gateway passaram."
