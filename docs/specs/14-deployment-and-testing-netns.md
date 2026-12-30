# Spec 14 — Deployment, Linux Capabilities & Testes em Network Namespaces (`netns`)

- **Inspiração:** Hardening de Appliances Linux (FortiOS / Debian Router) + CI reproduzível sem VMs pesadas
- **Escopo:** Empacotamento `systemd`, segurança do processo e suíte de testes de integração (`tests/netns/`)
- **Fase:** Fase 2 (infraestrutura de testes `netns` + unit `systemd`)

---

## 1. Objetivo

Definir como o **Detona** é executado de forma segura em produção (princípio do menor privilégio com Linux Capabilities e hardening `systemd`) e como toda a pilha de firewall de borda (NAT, Conntrack, Multi-WAN, DoS, NFQUEUE/DPI, QoS) é validada automaticamente em **Linux Network Namespaces (`netns`)** isolados.

---

## 2. Privilégios Mínimos (Linux Capabilities & `systemd`)

O `detona-daemon` **não deve** depender de root irrestrito para tarefas auxiliares, utilizando capabilities específicas:

| Capability | Motivo |
| :--- | :--- |
| `CAP_NET_ADMIN` | Manipular `nftables` (`table inet detona`), `rtnetlink` (rotas/PBR/interfaces), `tc` (QoS), `nf_conntrack` e `NFQUEUE` |
| `CAP_NET_RAW` | Captura `AF_PACKET` (`observe`/Packet Capture) e envio de SLA probes ICMP/raw bound em interface |

### Unit `systemd` de Referência (`/etc/systemd/system/detona.service`)

```ini
[Unit]
Description=Detona Edge Firewall Daemon
After=network-pre.target
Before=network.target
Wants=network-pre.target

[Service]
Type=notify
User=detona
Group=detona
ExecStart=/usr/local/bin/detona daemon --config /etc/detona/detona.toml
ExecReload=/usr/local/bin/detona apply --no-confirm --config /etc/detona/detona.toml
Restart=on-failure
RestartSec=2s

# Privilégios mínimos
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
NoNewPrivileges=true

# Hardening de filesystem e kernel
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyPaths=/etc/detona
ReadWritePaths=/var/lib/detona /var/log/detona /run/detona
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
MemoryDenyWriteExecute=true

[Install]
WantedBy=multi-user.target
```

> **Invariante de Crash/Restart:** caso o `detona-daemon` reinicie, as regras já carregadas em `table inet detona` permanecem ativas no kernel e a flag `queue bypass` impede perda de conectividade nos fluxos `NFQUEUE` até os workers reconectarem.

---

## 3. Laboratório Automatizado em Linux Network Namespaces (`netns`)

Para validar o comportamento real de **firewall de borda** sem precisar de múltiplas máquinas físicas ou VMs, a suíte de integração cria uma topologia virtual completa usando `ip netns` e pares `veth`:

```text
  +----------------+           +--------------------+           +-----------------+
  | netns: lan     |   veth0   | netns: detona_gw   |   veth2   | netns: wan1     |
  | 192.168.10.10  +-----------+ eth_lan    eth_wan1+-----------+ 203.0.113.10    |
  +----------------+           | 192.168.10.1       |           +-----------------+
                               |                    |
  +----------------+   veth1   |                    |   veth3   +-----------------+
  | netns: dmz     +-----------+ eth_dmz    eth_wan2+-----------+ netns: wan2     |
  | 10.20.0.10     |           | 10.20.0.1          |           | 198.51.100.10   |
  +----------------+           +--------------------+           +-----------------+
```

### Cenários de Integração Obrigatórios

| # | Cenário | O que comprova |
| :-: | :--- | :--- |
| 1 | **Default Deny + Stateful Return** | `lan -> wan1:443` funciona (e resposta volta via `conntrack`); `wan1 -> lan:443` falha por `default drop`. |
| 2 | **Masquerade (SNAT)** | Servidor em `wan1` observa o IP de origem `eth_wan1` (e não `192.168.10.10`). |
| 3 | **Port Forward (DNAT/VIP) + Hairpin** | `wan1 -> eth_wan1:443` chega em `dmz (10.20.0.10:8443)` e `lan -> eth_wan1:443` funciona via Hairpin NAT. |
| 4 | **Isolamento de Tabela `nftables`** | Cria tabela dummy `inet external_app` antes do `detona apply` e verifica que ela permanece intacta após `apply` e `teardown`. |
| 5 | **Safe Apply Rollback** | Aplica config com `confirm-timeout 3`, não confirma e verifica restauração automática da revisão anterior. |
| 6 | **DPI TLS SNI via NFQUEUE** | `lan -> wan1:443` com SNI bloqueado sofre `NF_DROP`; SNI permitido passa e recebe `ct mark = 0x100`. |
| 7 | **DoS & Port Scan Auto-Ban** | Varredura de 25 portas a partir de `wan1` adiciona `203.0.113.10` em `@autobanned_v4` e bloqueia pacotes seguintes. |
| 8 | **Multi-WAN Failover** | Derruba `eth_wan1` (`ip link set down`) e valida que novo tráfego `lan -> internet` chaveia automaticamente para `eth_wan2`. |
| 9 | **Traffic Shaping (`tc`)** | Fluxo `iperf3` na classe `guest_wifi_limit` respeita teto configurado (±10%). |

---

## 4. Suíte Offline (Sem Root — CI Padrão)

Para desenvolvimento rápido e CI sem privilégios elevados (`cargo test`):
- **Unit tests:** `detona-core` (parser, CIDR/grupos, conntrack com `MockClock`, policy engine, `ArcSwap`), `detona-dpi` (parsers DNS/TLS/HTTP + fuzz corpus), `detona-intel` (CIDR aggregation + allowlist subtraction).
- **Snapshot tests:** compilação de `detona.toml` → JSON `nftables` (validando regressões estruturais de rulesets).
- **Replay `.pcap` tests:** pasta `tests/pcaps/` com capturas reais/sintéticas de handshake TCP, TLS SNI, DNS, VLAN 802.1Q, `XMAS`/`NULL` scan e SLL/SLL2.

---

## 5. Critérios de Aceite

1. `cargo test --workspace` passa 100% sem privilégios root em < 10s.
2. Script `tests/netns/run_all.sh` (executado com `sudo` ou container privilegiado em CI dedicado) sobe a topologia, executa os 9 cenários e limpa todos os namespaces mesmo em caso de falha (`trap cleanup EXIT`).
3. `systemd-analyze verify detona.service` retorna zero erros.
