# Detona — Linux Edge Firewall in Rust

![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange?logo=rust)
![Platform](https://img.shields.io/badge/Platform-Linux-blue?logo=linux)
![Status](https://img.shields.io/badge/Status-Prototype%20%2F%20v0.1-yellow)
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

## Estado Atual (`v0.3` — Fase 1 Concluída) vs. Roadmap

### O que já funciona hoje
- **Cargo Workspace unificado** (`detona-core`, `detona-net`, `detona-capture`, `detona-cli`) com lints estritos no workspace e **34 testes unitários** passando (`0 warnings` no Clippy).
- **Segurança de Borda L2–L4 + Scrubbing** ([crates/detona-core/src/packet.rs](./crates/detona-core/src/packet.rs)): `PacketMeta<'a>` zero-copy com `TcpFlags`, VLAN 802.1Q, ICMPv4/v6 `(type, code)`, TTL, DSCP, MACs e detecção de `XMAS`/`NULL`/`SYN+FIN`/`SYN+RST`/`LAND`/`ZeroTtl`/`TinyFragment`.
- **Security Zones exclusivas & Descoberta Linux nativa** ([zones.rs](./crates/detona-core/src/zones.rs), [interfaces.rs](./crates/detona-net/src/interfaces.rs)): classificação `physical`/`vlan`/`bridge`/`wireguard`/`loopback`, leitura de `ip_forward` e `rp_filter` + alerta automático para uRPF `strict` em Multi-WAN.
- **Objects, Aliases & Schedules** ([objects.rs](./crates/detona-core/src/objects.rs)): CIDRs, ranges de IP, grupos aninhados com detecção de ciclos via DFS, serviços e janelas de horário recorrentes (inclusive cruzando meia-noite).
- **Stateful Conntrack (`DashMap`)** ([conntrack.rs](./crates/detona-core/src/conntrack.rs)): máquina de estados TCP/UDP/ICMP, `strict_tcp`, timeouts configuráveis com `Clock` injetável, sweeper e limites por IP de origem.
- **Policy Engine compilado com `ArcSwap`** ([engine.rs](./crates/detona-core/src/engine.rs)): políticas Zone-to-Zone, Floating Rules, Anti-Lockout, negação (`invert`), detecção de regras sombreadas, contadores `AtomicU64` e hot-reload lock-free.
- **CLI `clap` + TUI `ratatui`** ([crates/detona-cli/](./crates/detona-cli)) e exemplo completo de gateway em [configs/detona.edge.example.toml](./configs/detona.edge.example.toml).

### Roadmap de Evolução (Firewall de Borda)

| Fase | Escopo Principal | Status |
| :--- | :--- | :---: |
| **Fase 0** | Cargo Workspace unificado, integração `detona` + `filters`, CLI (`clap`), config `detona.toml`, descoberta nativa Linux, separação de `log: bool` da `Action` | Concluída |
| **Fase 1** | Interfaces/VLANs, Security Zones (`WAN`/`LAN`/`DMZ`/`VPN_MGMT`), CIDRs/Aliases/Schedules, TCP flags/scrubbing, Conntrack stateful, contadores atômicos e `ArcSwap` hot-reload | Concluída |
| **Fase 2** | `NftablesBackend` atômico (`table inet detona`), NAT (Masquerade, SNAT, DNAT/VIP, 1:1, Hairpin), **VPN WireGuard `wg-mgmt`**, **TUI Setup Wizard (UI/Admin/MFA/WG)**, Safe Apply com rollback e testes em `netns` | Especificado |
| **Fase 3** | Threat Feeds/GeoIP ($O(1)$ sets), DoS/Port Scan auto-ban, DPI L7 inline via `NFQUEUE` (DNSBL, TLS SNI/JA3, HTTP Host), QoS (`tc`), Multi-WAN/SD-WAN, **Web UI completa** e TUI Dashboard em 6 abas | Especificado |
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
├── Cargo.toml                   # Workspace unificado (lints + workspace deps)
├── configs/
│   └── detona.example.toml      # Configuração declarativa de exemplo (schema v1)
├── crates/
│   ├── detona-core/             # Tipos validados, dissector L2-L4, rules, engine e config TOML
│   ├── detona-net/              # Descoberta nativa Linux (/sys/class/net + getifaddrs)
│   ├── detona-capture/          # Captura live libpcap e replay offline .pcap
│   └── detona-cli/              # Binário `detona` (CLI clap + TUI ratatui)
└── docs/
    ├── architecture.md          # Visão geral e fluxo de pacotes de borda
    ├── roadmap.md               # Fases 0 a 4
    ├── feature-matrix.md        # Comparativo pfSense / FortiGate
    ├── specs/                   # 17 especificações técnicas (00..16)
    └── v1/architecture/         # Diagramas C4 (PlantUML + PNG) e 7 ADRs
```
