# Detona — Linux Edge Firewall in Rust

![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange?logo=rust)
![Platform](https://img.shields.io/badge/Platform-Linux-blue?logo=linux)
![Status](https://img.shields.io/badge/Status-NGFW%20v0.6%20%E2%80%94%20HTMX%20%2B%203D%20VPN%20%2B%20Daemon-brightgreen)
![Architecture](https://img.shields.io/badge/Architecture-C4%20%2B%20ADRs-purple)

**Detona** é um **firewall de borda (gateway / perimeter firewall)** em **Rust** para Linux, inspirado em recursos de firewalls corporativos como **pfSense** e **FortiGate**.

A proposta do projeto é unir a velocidade e maturidade do **Data Plane nativo do kernel Linux** (`nftables`, `nf_conntrack`, `tc`, Policy-Based Routing) com um **Control Plane e motor L7 seguros em Rust** (`NFQUEUE`, `etherparse`, `ratatui`), sem abrir mão de observabilidade em tempo real, configuração declarativa e proteção contra lockout.

---

## Por que o Detona?

| Princípio | Como o Detona resolve |
| :--- | :--- |
| **Data Plane Híbrido (sem eBPF obrigatório na v1)** | Filtragem L3/L4 stateful, NAT, sets $O(1)$ e meters DoS rodam nativamente no kernel via `nftables`; apenas os primeiros pacotes de fluxos L7 vão ao userspace via `NFQUEUE` (`queue bypass`) com offload posterior via `ct mark` ([ADR-0001](./docs/v1/architecture/adr/ADR-0001-dataplane-hibrido-nftables-nfqueue-sem-ebpf-inicial.md), [ADR-0004](./docs/v1/architecture/adr/ADR-0004-inspecao-l7-sem-mitm-com-offload-ct-mark.md)). |
| **Convivência Segura no Host** | Opera isoladamente na tabela `table inet detona` com commits atômicos — nunca executa `flush ruleset` global para não quebrar Docker, libvirt ou serviços locais ([ADR-0002](./docs/v1/architecture/adr/ADR-0002-tabela-isolada-inet-detona-e-commits-atomicos.md)). |
| **Zero Trust Management (Web UI via VPN + MFA)** | A interface gráfica Web (`detona-web`) fica acessível **por padrão somente via túnel VPN WireGuard** (`wg-mgmt`), com login **Argon2id + MFA TOTP obrigatório** e setup inicial guiado pela **TUI** (`detona setup` com QR Codes de MFA e WireGuard). ([ADR-0007](./docs/v1/architecture/adr/ADR-0007-web-ui-acesso-padrao-via-wireguard-mfa-e-setup-tui.md)). |
| **Zero Lockout em Produção** | Regra Anti-Lockout nas zonas `MGMT`/`VPN_MGMT` + *dead-man's switch* (`detona apply --confirm-timeout 60`): se você bloquear o próprio acesso, o firewall reverte automaticamente para a última revisão boa ([ADR-0005](./docs/v1/architecture/adr/ADR-0005-safe-apply-com-dead-mans-switch-e-anti-lockout.md)). |
| **Testável sem Root** | Modo `dry-run` e replay determinístico de arquivos `.pcap` reais via `libpcap` + `etherparse`, além de testes contra o kernel real em Linux Network Namespaces (`netns`). |

---

## Arquitetura (C4 Model)

### Contexto na Borda da Rede (C4 Nível 1)
![Detona C4 Context](./docs/v1/architecture/images/c4-context.png)

### Containers & Planos (C4 Nível 2)
![Detona C4 Container](./docs/v1/architecture/images/c4-container.png)

> Veja todos os **16 diagramas C4/Dinâmicos** (componentes e sequências de bootstrap TUI/WireGuard/MFA, failover Multi-WAN, offload L7, auto-ban de port scan e safe-apply rollback) em [docs/v1/architecture/README.md](./docs/v1/architecture/README.md).

---

## Estado Atual (`v0.6`, em desenvolvimento)

### Funciona de ponta a ponta pelo binário `detona`
- **Filtro e NAT no kernel:** o compilador `nftables` e o motor em Rust seguem a mesma semântica, comparada por um teste contra o kernel real. Critério que não pode ser traduzido gera erro, nunca uma regra mais ampla.
- **Safe Apply em todos os caminhos** (CLI, Web UI e daemon): sem confirmação, volta a última revisão confirmada, mesmo após queda de SSH ou reinício.
- **Daemon `detonad`:** dono das regras, socket de controle, log de eventos JSONL, contadores reais e download de threat feeds de IP.
- **Multi-WAN:** sondas por link, failover, balanceamento por peso, menor latência e regras SD-WAN. Cada conexão permanece no seu link.
- **DoS e port scan (`[[dos]]`):** limites por origem no kernel, em IPv4 e IPv6, com bloqueio automático e `detona bans --unban`.
- **QoS (`[qos]`):** filas HTB + FQ_CoDel ou CAKE na saída de cada interface.
- **OpenVPN:** autoridade certificadora, perfis `.ovpn` e revogação. O processo `openvpn` é iniciado por você.
- **Web UI (HTMX + Three.js, offline):** HTTPS, Argon2id + TOTP, CSRF, RBAC, rascunho de políticas com diff e confirmação em 60 s. Valor sem fonte aparece como "—".
- **`detona setup`:** gera configuração, conta, MFA, certificado TLS e chaves WireGuard que o daemon aceita sem ajustes.
- **Ferramentas:** `validate`, `diff`, `revisions`, `rollback`, `observe`, `replay`, `dashboard`, `vpn` e `dpi test`.

### Ainda não funciona, ou depende de você
- **DPI inline (`NFQUEUE`)**, DNS Sinkhole e enforcement de feeds de domínio, Hosts e JA3 (hoje `detona-dpi` só roda em `detona dpi test`, e o daemon só aplica feeds `PlainIpCidr` com `action = drop`).
- **Objetos dinâmicos (`Fqdn`, `GeoCountry`, `InterfaceNet`) e GeoIP:** existem no schema, mas ainda não são resolvidos/atualizados pelo daemon em sets do kernel.
- **Logs por pacote (`NFLOG`) e TUI ao vivo:** o kernel marca `log group 10`, mas o daemon ainda não consome `NFLOG` e o `detona dashboard` ainda lê snapshot estático local (sem conectar ao `detonad.sock`).
- **Web UI além de Policies:** só Policies tem CRUD + Safe Apply na UI; NAT, Objects/Schedules, Zonas/Multi-WAN/QoS, Peers VPN, CRUD de contas RBAC (`detona user`) e Live Logs/Bans ainda são configurados via TOML/CLI. Além disso, `/metrics` não exige autenticação e o polling de 5 s renova a sessão enquanto a aba está visível.
- **Túneis:** o Detona gera chaves, PKI, CRL e configuração (IPsec validado com strongSwan 6.0.6; OpenVPN validado com `openvpn` real), mas não sobe `wg-*`/`xfrm*`, não chama `swanctl`/`openvpn` nem mede `UP/DOWN`/handshake real dos túneis. Use `wg-quick`, `swanctl` e `openvpn`.
- **Detalhes de kernel e Fase 4/5:** `synproxy`, teto individual de banda por IP no QoS, liberação automática de ICMPv6 NDP em `input` (quando `default = DROP`), eBPF/XDP (`aya`), HA (VRRP + Conntrack Sync) e serviços de appliance (VLAN/PPPoE, DHCP/DNS, BGP/OSPF). Veja a lista completa em [docs/roadmap.md](./docs/roadmap.md).

### Roadmap de Evolução (Firewall de Borda)

| Fase | Escopo Principal | Status |
| :--- | :--- | :---: |
| **Fase 0** | Cargo Workspace unificado, integração `detona` + `filters`, CLI (`clap`), config `detona.toml`, descoberta nativa Linux, separação de `log: bool` da `Action` | Concluída |
| **Fase 1** | Interfaces/VLANs, Security Zones (`WAN`/`LAN`/`DMZ`/`VPN_MGMT`), CIDRs/Ranges/Groups/Schedules, TCP flags/scrubbing, Conntrack stateful e `ArcSwap`. Falta resolução dinâmica de `Fqdn`/`GeoCountry`/`InterfaceNet` | Parcial |
| **Fase 2** | `NftablesBackend` atômico (`table inet detona`), NAT (Masquerade, SNAT, DNAT/VIP, 1:1, Hairpin), WireGuard `wg-mgmt`, `detona setup`, Safe Apply e `netns`. Falta NDP IPv6 automático em `input` | Parcial |
| **Fase 3** | Threat feeds de IP, DoS/port-scan no kernel, QoS `tc`, Multi-WAN/SD-WAN, Web UI, `/metrics` e TUI 6 abas prontos. Faltam DPI inline (`NFQUEUE`), feeds domínio/JA3/GeoIP, `NFLOG` live e TUI via IPC | Parcial |
| **Fase 4** | `detonad`, Web UI HTMX + Three.js 3D (Spec 17), OpenVPN PKI/CRL, IPsec (`swanctl`) e RBAC prontos. Faltam CRUDs restantes na UI, subida/telemetria viva de túneis VPN, eBPF/XDP (`aya`) e HA (VRRP) | Em andamento |
| **Fase 5** | Serviços opcionais de appliance de borda: provisionamento VLAN/PPPoE, DHCP/DNS local por zona e BGP/OSPF sobre VTI | Planejado |

---

## Como Rodar

### Pré-requisitos
- Linux com toolchain Rust (`edition = "2024"`)
- `libpcap-dev` (para `detona-capture`)
- Permissões de captura (`sudo` ou `CAP_NET_RAW` + `CAP_NET_ADMIN`) apenas para `observe` / `tui` ao vivo

### Comandos Principais
```bash
# Validar configuração de gateway multi-zona (exit code 3 em caso de erro)
cargo run -- validate configs/detona.edge.example.toml

# Inspecionar ruleset atômico `table inet detona` gerado (sem root!)
cargo run -- --config configs/detona.edge.example.toml apply --dry-run

# Executar o TUI Setup Wizard (porta UI, Admin Argon2id, MFA TOTP QR, WireGuard QR)
cargo run -- setup --output-dir ./detona-bootstrap

# Gerar par de chaves X25519 ou provisionar peer WireGuard com QR Code no terminal
cargo run -- vpn keygen
cargo run -- vpn peer-add admin-laptop --endpoint 203.0.113.10:51820

# Aplicar no kernel: pede confirmação e desfaz sozinho em 60 s se você perder o acesso
sudo detona --config /var/lib/detona/detona.toml apply
sudo detona confirm        # confirma de outra sessão, quando o daemon está rodando
sudo detona rollback       # volta à última revisão confirmada diferente da atual

# Rodar o laboratório automatizado em Network Namespaces
sudo ./tests/netns/run_edge_lab.sh

# Multi-WAN, QoS, DoS e OpenVPN com o daemon real, isolado e sem sudo
./tests/netns/run_gateway_lab.sh

# IPsec entre dois gateways com strongSwan real (ou STRONGSWAN_ROOT=<pacote extraído>)
./tests/netns/run_ipsec_lab.sh

# Ver e desfazer bloqueios automáticos
sudo detona bans
sudo detona bans --unban 198.51.100.7

# OpenVPN: criar a CA, imprimir a configuração do servidor, emitir e revogar clientes
sudo detona --config /var/lib/detona/detona.toml vpn openvpn acesso init
sudo detona --config /var/lib/detona/detona.toml vpn openvpn acesso server
sudo detona --config /var/lib/detona/detona.toml vpn openvpn acesso add-client ana --output ana.ovpn
sudo detona --config /var/lib/detona/detona.toml vpn openvpn acesso revoke-client ana

# Abrir o TUI Edge Dashboard em 6 abas (Overview, Traffic, Policies, Sessions, Security, Capture)
cargo run -- --config configs/detona.edge.example.toml dashboard

# Listar os 21 feeds gratuitos de Threat Intelligence (ou filtrar por perfil)
cargo run -- feeds list --profile security_core

# Testar o motor DPI / DomainSuffixTrie contra domínios e wildcards
cargo run -- dpi test --domain track.ads.example.com

# Ver a Web UI em simulação, só em loopback e com contas de demonstração
cargo run -- --config configs/detona.edge.example.toml web serve --allow-local-dev --port 8443

# Rodar o daemon em simulação: não toca no kernel, na configuração nem na rede
cargo run -- --config configs/detona.edge.example.toml daemon --allow-local-dev

# Listar interfaces Linux nativamente (suporta --json)
cargo run -- interfaces

# Abrir TUI de seleção de interface e iniciar observação dry-run
sudo cargo run -- --config configs/detona.example.toml tui

# Observar interface diretamente com filtro BPF
sudo cargo run -- --config configs/detona.example.toml observe eth0 --bpf "tcp port 443 or port 22"

# Avaliar arquivo .pcap offline (sem precisar de root) com resumo JSON
cargo run -- --config configs/detona.example.toml replay --pcap captura.pcap --json

# Rodar todos os testes e Clippy no workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Instalar como serviço
```bash
sudo install -m 0755 target/release/detona /usr/local/bin/detona
sudo install -D -m 0644 deploy/detona.sysusers.conf /usr/lib/sysusers.d/detona.conf && sudo systemd-sysusers
sudo install -D -m 0644 configs/feeds.presets.toml /etc/detona/feeds.presets.toml
sudo install -m 0644 deploy/detonad.service /etc/systemd/system/detonad.service
sudo detona setup --output-dir /var/lib/detona
sudo chown -R detona:detona /var/lib/detona
```
Suba a interface WireGuard `wg-mgmt` antes de iniciar o `detonad`: a Web UI escuta somente no endereço dela. Teste primeiro em uma máquina com acesso ao console.

---

## Documentação, Modelagem e Specs

Toda a engenharia de borda do projeto está documentada em `docs/`:

- [docs/README.md](./docs/README.md) — Índice geral da documentação
- [docs/architecture.md](./docs/architecture.md) — Diagnóstico do código, fluxo de pacotes (`prerouting -> forward/input -> postrouting -> tc`) e workspace alvo
- [docs/roadmap.md](./docs/roadmap.md) — Plano de melhorias detalhado por fase
- [docs/feature-matrix.md](./docs/feature-matrix.md) — Matriz comparativa **pfSense vs. FortiGate vs. Detona**
- [docs/v1/architecture/README.md](./docs/v1/architecture/README.md) — **Modelagem C4 (16 diagramas PlantUML + PNG)** e **7 ADRs**

### Especificações Técnicas (`docs/specs/`)

| # | Módulo | # | Módulo |
| :-: | :--- | :-: | :--- |
| 00 | [Config Schema, CLI & IPC](./docs/specs/00-config-schema-and-cli.md) | 09 | [DoS Protection & Rate Limiting](./docs/specs/09-dos-and-rate-limiting.md) |
| 01 | [Interfaces, VLANs & Security Zones](./docs/specs/01-interfaces-and-zones.md) | 10 | [DPI, App Control & DNS/SNI Filtering](./docs/specs/10-dpi-app-control-dns-sni.md) |
| 02 | [Objects, Aliases & Schedules](./docs/specs/02-objects-aliases-schedules.md) | 11 | [Traffic Shaping & QoS (`tc`)](./docs/specs/11-traffic-shaping-qos.md) |
| 03 | [Packet Dissector & Scrubbing](./docs/specs/03-packet-dissector.md) | 12 | [Edge Routing, Multi-WAN & SD-WAN](./docs/specs/12-routing-multiwan-sdwan.md) |
| 04 | [Stateful Connection Tracking](./docs/specs/04-conntrack-stateful.md) | 13 | [Observability, Config & TUI Dashboard](./docs/specs/13-observability-config-tui.md) |
| 05 | [Policy & Rule Engine](./docs/specs/05-policy-engine.md) | 14 | [Deployment, Capabilities & Testes `netns`](./docs/specs/14-deployment-and-testing-netns.md) |
| 06 | [Enforcement Backends](./docs/specs/06-enforcement-backends.md) | 15 | [VPN Gateway (WireGuard & OpenVPN)](./docs/specs/15-vpn-wireguard-and-remote-access.md) |
| 07 | [NAT & Port Forwarding](./docs/specs/07-nat-and-port-forwarding.md) | 16 | [Web UI, Auth/MFA & TUI Setup Wizard](./docs/specs/16-web-ui-auth-mfa-and-tui-wizard.md) |
| 08 | [Threat Feeds, Blocklists & GeoIP](./docs/specs/08-threat-feeds-geoip.md) | 17 | [UI/UX & Design System](./docs/specs/17-ui-ux-antislop-and-design-system.md) |
| 18 | [Hardening & Lacunas Funcionais](./docs/specs/18-hardening-and-functional-gaps.md) | | |

---

## Estrutura Atual do Repositório

```text
Detona/
├── Cargo.toml                   # Workspace unificado (11 crates, lints + workspace deps)
├── configs/
│   ├── detona.example.toml      # Configuração minimalista (schema v1)
│   ├── detona.edge.example.toml # Gateway de borda multi-zona (WAN/LAN/DMZ/VPN_MGMT)
│   └── feeds.presets.toml       # Catálogo com 21 feeds gratuitos (IP/CIDR, DNSBL, JA3, GeoIP)
├── crates/
│   ├── detona-core/             # Tipos validados, zones, objects, dissector L2-L4, conntrack e engine
│   ├── detona-net/              # Descoberta nativa Linux, QoS (`tc` HTB/FQ_CoDel/CAKE) e Multi-WAN/SD-WAN
│   ├── detona-capture/          # Captura live libpcap e replay offline .pcap
│   ├── detona-backend/          # `NftablesBackend` atômico isolado em `table inet detona` + NAT
│   ├── detona-vpn/              # WireGuard (X25519 + `.conf` + QR Code), `swanctl.conf` e OpenVPN (CA, perfis `.ovpn`, CRL)
│   ├── detona-intel/            # Threat Feeds (CIDR aggregation + anti-lockout)
│   ├── detona-dpi/              # DPI L7 zero-`unsafe` (DNS, TLS SNI/ALPN/JA3, HTTP, SSH, BitTorrent)
│   ├── detona-obs/              # EventPipeline, Syslog RFC 5424, JSONL rotativo, Prometheus `/metrics`, Safe Apply
│   ├── detona-web/              # Web UI Axum + HTMX embarcada, TLS, Argon2id + MFA TOTP
│   ├── detona-daemon/           # Supervisor `detonad`: socket de controle, eventos, feeds e sondas
│   └── detona-cli/              # Binário `detona` (CLI clap + TUI Setup Wizard + TUI Dashboard 6 abas)
├── tests/netns/                 # Laboratório de integração Linux Network Namespaces
└── docs/
    ├── architecture.md          # Visão geral e fluxo de pacotes de borda
    ├── roadmap.md               # Fases 0 a 4
    ├── feature-matrix.md        # Comparativo pfSense / FortiGate
    ├── specs/                   # 19 especificações técnicas (00..18)
    └── v1/architecture/         # Diagramas C4 (PlantUML + PNG) e 7 ADRs
```
