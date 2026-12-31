# Detona — Linux Edge Firewall in Rust

![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange?logo=rust)
![Platform](https://img.shields.io/badge/Platform-Linux-blue?logo=linux)
![Status](https://img.shields.io/badge/Status-NGFW%20v0.5%20%E2%80%94%20Fase%203-brightgreen)
![Architecture](https://img.shields.io/badge/Architecture-C4%20%2B%20ADRs-purple)

**Detona** é um **firewall de borda (gateway / perimeter firewall)** em **Rust** para Linux, inspirado em recursos de firewalls corporativos como **pfSense** e **FortiGate**.

A proposta do projeto é unir a velocidade e maturidade do **Data Plane nativo do kernel Linux** (`nftables`, `nf_conntrack`, `tc`, Policy-Based Routing) com um **Control Plane e motor L7 seguros em Rust** (`NFQUEUE`, `etherparse`, `ratatui`), sem abrir mão de observabilidade em tempo real, configuração declarativa e proteção contra lockout.

---

## Por que o Detona?

| Princípio | Como o Detona resolve |
| :--- | :--- |
| **Data Plane Híbrido (sem eBPF obrigatório na v1)** | Filtragem L3/L4 stateful, NAT, sets $O(1)$ e meters DoS rodam nativamente no kernel via `nftables`; apenas os primeiros pacotes de fluxos L7 vão ao userspace via `NFQUEUE` (`queue bypass`) com offload posterior via `ct mark` ([ADR-0001](./docs/v1/architecture/adr/ADR-0001-dataplane-hibrido-nftables-nfqueue-sem-ebpf-inicial.md), [ADR-0004](./docs/v1/architecture/adr/ADR-0004-inspecao-l7-sem-mitm-com-offload-ct-mark.md)). |
| **Convivência Segura no Host** | Opera isoladamente na tabela `table inet detona` com commits atômicos — nunca executa `flush ruleset` global para não quebrar Docker, libvirt ou serviços locais ([ADR-0002](./docs/v1/architecture/adr/ADR-0002-tabela-isolada-inet-detona-e-commits-atomicos.md)). |
| **Zero Trust Management (Web UI via VPN + MFA)** | A interface gráfica Web (`detona-web`) fica acessível **por padrão somente via túnel VPN WireGuard** (`wg-mgmt`), com login **Argon2id + MFA TOTP obrigatório** e setup inicial guiado pela **TUI** (`detona setup` com QR Codes de MFA e WireGuard). Abstração `VpnProvider` preparada para **OpenVPN** no futuro ([ADR-0007](./docs/v1/architecture/adr/ADR-0007-web-ui-acesso-padrao-via-wireguard-mfa-e-setup-tui.md)). |
| **Zero Lockout em Produção** | Regra Anti-Lockout nas zonas `MGMT`/`VPN_MGMT` + *dead-man's switch* (`detona apply --confirm-timeout 60`): se você bloquear o próprio acesso, o firewall reverte automaticamente para a última revisão boa ([ADR-0005](./docs/v1/architecture/adr/ADR-0005-safe-apply-com-dead-mans-switch-e-anti-lockout.md)). |
| **Testável sem Root** | Modo `dry-run` e replay determinístico de arquivos `.pcap` reais via `libpcap` + `etherparse`, além de suíte de integração planejada em Linux Network Namespaces (`netns`). |

---

## Arquitetura (C4 Model)

### Contexto na Borda da Rede (C4 Nível 1)
![Detona C4 Context](./docs/v1/architecture/images/c4-context.png)

### Containers & Planos (C4 Nível 2)
![Detona C4 Container](./docs/v1/architecture/images/c4-container.png)

> Veja todos os **16 diagramas C4/Dinâmicos** (componentes e sequências de bootstrap TUI/WireGuard/MFA, failover Multi-WAN, offload L7, auto-ban de port scan e safe-apply rollback) em [docs/v1/architecture/README.md](./docs/v1/architecture/README.md).

---

## Estado Atual (`v0.5` — Fase 3 Concluída) vs. Roadmap

### O que já funciona hoje
- **Cargo Workspace modular em 10 crates** (`detona-core`, `detona-net`, `detona-capture`, `detona-backend`, `detona-vpn`, `detona-intel`, `detona-dpi`, `detona-obs`, `detona-web`, `detona-cli`) com **67 testes unitários** passando (`0 warnings` no Clippy `-D warnings`).
- **Threat Intelligence & DoS / Port-Scan** ([detona-intel](./crates/detona-intel)): 21 feeds gratuitos pré-configurados em [configs/feeds.presets.toml](./configs/feeds.presets.toml), agregação de CIDRs, proteção anti-lockout (`always_exclude`), `nftables` meters/`synproxy` e detector de port scan com allowlist.
- **DPI L7, App Control & DNS/SNI Filtering** ([detona-dpi](./crates/detona-dpi)): zero `unsafe`; `DomainSuffixTrie` com wildcards, parsers DNS RFC 1035, TLS ClientHello (SNI/ALPN/JA3 MD5 com filtro GREASE), HTTP/1.x, SSH e BitTorrent + `DpiInspector` com hot-reload `ArcSwap` e `AllowAndOffload` (`ct mark`).
- **QoS (`tc`) & Multi-WAN / SD-WAN** ([detona-net](./crates/detona-net)): compilação `tc` HTB + FQ_CoDel / CAKE DiffServ4 + marcas `nftables`; rastreamento SLA com histerese anti-flapping e PBR (`ip route`/`ip rule fwmark` + stickiness `ct mark`).
- **Enforcement Real `nftables` + NAT** ([detona-backend](./crates/detona-backend)): compilação atômica isolada em `table inet detona` (**ADR-0002**), named sets por zona, bogons, scrubbing TCP, Masquerade, SNAT, PortForward/DNAT com `auto_filter_rule` + Hairpin NAT e 1:1 NAT, além de `detona apply --dry-run` (sem root) e laboratório em Linux `netns` ([tests/netns/run_edge_lab.sh](./tests/netns/run_edge_lab.sh)).
- **VPN WireGuard Nativa (`wg-mgmt`)** ([detona-vpn](./crates/detona-vpn)): `VpnProvider` extensível (pronto para OpenVPN), geração nativa X25519 (`x25519-dalek`), arquivos de chave `0600`, perfis split-tunnel `.conf` e **QR Code Unicode no terminal**.
- **Web UI SPA Embarcada + TUI Dashboard em 6 Abas + Observability** ([detona-web](./crates/detona-web), [detona-obs](./crates/detona-obs), [dashboard.rs](./crates/detona-cli/src/dashboard.rs)): SPA embarcada (`rust-embed`, `CSP: default-src 'self'`), Auth Argon2id + MFA TOTP, `EventPipeline` non-blocking, Syslog RFC 5424, JSONL rotativo, Prometheus `/metrics`, `detona setup` (5 etapas) e `detona dashboard` (6 abas).
- **Motor L2–L4 Stateful & Revisões/Safe Apply**: Conntrack `DashMap`, `ArcSwap` hot-reload, `RevisionManager` (`diff`, `revisions`, `rollback`) e `SafeApplyController` (*dead-man's switch*).

### Roadmap de Evolução (Firewall de Borda)

| Fase | Escopo Principal | Status |
| :--- | :--- | :---: |
| **Fase 0** | Cargo Workspace unificado, integração `detona` + `filters`, CLI (`clap`), config `detona.toml`, descoberta nativa Linux, separação de `log: bool` da `Action` | Concluída |
| **Fase 1** | Interfaces/VLANs, Security Zones (`WAN`/`LAN`/`DMZ`/`VPN_MGMT`), CIDRs/Aliases/Schedules, TCP flags/scrubbing, Conntrack stateful, contadores atômicos e `ArcSwap` hot-reload | Concluída |
| **Fase 2** | `NftablesBackend` atômico (`table inet detona`), NAT (Masquerade, SNAT, DNAT/VIP, 1:1, Hairpin), **VPN WireGuard `wg-mgmt`**, **TUI Setup Wizard (UI/Admin/MFA/WG)**, Safe Apply com rollback e testes em `netns` | Concluída |
| **Fase 3** | Threat Feeds/GeoIP ($O(1)$ sets), DoS/Port Scan auto-ban, DPI L7 inline (DNSBL, TLS SNI/JA3, HTTP Host), QoS (`tc`), Multi-WAN/SD-WAN, **Web UI SPA embarcada (`rust-embed`)**, Prometheus `/metrics`, Syslog RFC 5424 e TUI Dashboard em 6 abas | Concluída |
| **Fase 4** | Backend eBPF/XDP (`aya`) para mitigação line-rate, **OpenVPN** (`VpnProvider`), HA (VRRP + State Sync) e RBAC multi-usuário | Futuro |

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

# Aplicar no kernel Linux e rodar o laboratório automatizado em Network Namespaces
sudo ./tests/netns/run_edge_lab.sh

# Abrir o TUI Edge Dashboard em 6 abas (Overview, Traffic, Policies, Sessions, Security, Capture)
cargo run -- --config configs/detona.edge.example.toml dashboard

# Listar os 21 feeds gratuitos de Threat Intelligence (ou filtrar por perfil)
cargo run -- feeds list --profile security_core

# Testar o motor DPI / DomainSuffixTrie contra domínios e wildcards
cargo run -- dpi test --domain track.ads.example.com

# Subir a Web UI SPA embarcada + Prometheus /metrics (modo dev local 127.0.0.1)
cargo run -- --config configs/detona.edge.example.toml web serve --allow-local-dev --port 8443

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
| 06 | [Enforcement Backends](./docs/specs/06-enforcement-backends.md) | 15 | [VPN Gateway (WireGuard & Futuro OpenVPN)](./docs/specs/15-vpn-wireguard-and-remote-access.md) |
| 07 | [NAT & Port Forwarding](./docs/specs/07-nat-and-port-forwarding.md) | 16 | [Web UI, Auth/MFA & TUI Setup Wizard](./docs/specs/16-web-ui-auth-mfa-and-tui-wizard.md) |
| 08 | [Threat Feeds, Blocklists & GeoIP](./docs/specs/08-threat-feeds-geoip.md) | | |

---

## Estrutura Atual do Repositório

```text
Detona/
├── Cargo.toml                   # Workspace unificado (10 crates, lints + workspace deps)
├── configs/
│   ├── detona.example.toml      # Configuração minimalista (schema v1)
│   ├── detona.edge.example.toml # Gateway de borda multi-zona (WAN/LAN/DMZ/VPN_MGMT)
│   └── feeds.presets.toml       # Catálogo com 21 feeds gratuitos (IP/CIDR, DNSBL, JA3, GeoIP)
├── crates/
│   ├── detona-core/             # Tipos validados, zones, objects, dissector L2-L4, conntrack e engine
│   ├── detona-net/              # Descoberta nativa Linux, QoS (`tc` HTB/FQ_CoDel/CAKE) e Multi-WAN/SD-WAN
│   ├── detona-capture/          # Captura live libpcap e replay offline .pcap
│   ├── detona-backend/          # `NftablesBackend` atômico isolado em `table inet detona` + NAT
│   ├── detona-vpn/              # WireGuard nativo (X25519 + `.conf` + QR Code) via `VpnProvider`
│   ├── detona-intel/            # Threat Feeds (CIDR aggregation + anti-lockout) e DoS / Port Scan
│   ├── detona-dpi/              # DPI L7 zero-`unsafe` (DNS, TLS SNI/ALPN/JA3, HTTP, SSH, BitTorrent)
│   ├── detona-obs/              # EventPipeline, Syslog RFC 5424, JSONL rotativo, Prometheus `/metrics`, Safe Apply
│   ├── detona-web/              # Axum 0.8 + Web UI SPA embarcada (`rust-embed`) + Argon2id + MFA TOTP
│   └── detona-cli/              # Binário `detona` (CLI clap + TUI Setup Wizard + TUI Dashboard 6 abas)
├── tests/netns/                 # Laboratório de integração Linux Network Namespaces
└── docs/
    ├── architecture.md          # Visão geral e fluxo de pacotes de borda
    ├── roadmap.md               # Fases 0 a 4
    ├── feature-matrix.md        # Comparativo pfSense / FortiGate
    ├── specs/                   # 17 especificações técnicas (00..16)
    └── v1/architecture/         # Diagramas C4 (PlantUML + PNG) e 7 ADRs
```
