# Documentação — Detona Edge Firewall

O **Detona** é um **firewall de borda (gateway / perimeter firewall)** em Rust para Linux, projetado para operar entre múltiplas interfaces e zonas de rede (`WAN`, `LAN`, `DMZ`, `MGMT`), combinando enforcement nativo no kernel (`nftables` + `tc` + roteamento Linux) com inspeção profunda e observabilidade em userspace (`NFQUEUE`, `libpcap`, `ratatui`).

## Navegação

### Visão Geral, Modelagem C4 e Planejamento
- [Modelagem C4 & ADRs (v1)](./v1/architecture/README.md) — Diagramas PlantUML (Contexto, Container, Componentes por módulo e Fluxos Dinâmicos) + 7 Architecture Decision Records (`ADR-0001`..`ADR-0007`).
- [Arquitetura do Firewall de Borda](./architecture.md) — Diagnóstico do código atual, fluxo de pacotes no gateway (L2 → L7), planos de controle/dados e estrutura de Cargo Workspace.
- [Plano de Melhorias (Roadmap)](./roadmap.md) — Fases 0 a 4 para evoluir do sniffer/dry-run atual até um NGFW de borda completo.
- [Matriz de Features (pfSense vs. FortiGate vs. Detona)](./feature-matrix.md) — Mapeamento das capacidades de referência de mercado para os módulos do Detona.

### Especificações Técnicas por Módulo (`docs/specs/`)

| # | Módulo | Camada / Foco | Referência (pfSense / FortiGate) |
| :-: | :--- | :--- | :--- |
| 00 | [Config Schema, CLI & IPC Contract](./specs/00-config-schema-and-cli.md) | Management · `detona.toml`, `clap`, IPC | config.xml · FortiOS CLI / commit confirmed |
| 01 | [Interfaces, VLANs & Security Zones](./specs/01-interfaces-and-zones.md) | L2/L3 · Segmentação & uRPF | Interfaces/Groups · Security Zones |
| 02 | [Objects, Aliases & Schedules](./specs/02-objects-aliases-schedules.md) | Control Plane · Objetos reutilizáveis | Aliases & Schedules · Address/Service/Schedule Objects |
| 03 | [Packet Dissector & Scrubbing](./specs/03-packet-dissector.md) | L2–L4 · Parsing zero-copy | PF Scrubbing · Packet Normalization |
| 04 | [Stateful Connection Tracking](./specs/04-conntrack-stateful.md) | L3/L4 · Tabela de sessões | PF State Table · Session Table |
| 05 | [Policy & Rule Engine](./specs/05-policy-engine.md) | L3/L4 · Políticas Zone-to-Zone | Firewall Rules / Floating · Firewall Policies |
| 06 | [Enforcement Backends](./specs/06-enforcement-backends.md) | Data Plane · `nftables`, `NFQUEUE`, `pcap`, `XDP` | PF Engine · Kernel/NP Offload |
| 07 | [NAT & Port Forwarding](./specs/07-nat-and-port-forwarding.md) | Borda L3/L4 · SNAT, DNAT/VIP, 1:1, Hairpin | Outbound/Port Forward/1:1 · VIP & IP Pools |
| 08 | [Threat Feeds, Blocklists & GeoIP](./specs/08-threat-feeds-geoip.md) | Inteligência · Reputação IP/Domínio/País | pfBlockerNG · Threat Feeds & Geography |
| 09 | [DoS Protection & Rate Limiting](./specs/09-dos-and-rate-limiting.md) | Borda · Mitigação Flood & Port Scan | Max-Src-Conn / Synproxy · DoS Policy |
| 10 | [DPI, App Control & DNS/SNI Filtering](./specs/10-dpi-app-control-dns-sni.md) | L7 Inline · SNI, DNSBL, HTTP Host, JA3 | Suricata + DNSBL · App Control & Web/DNS Filter |
| 11 | [Traffic Shaping & QoS](./specs/11-traffic-shaping-qos.md) | Borda · Controle de banda (`tc` HTB/CAKE) | Traffic Shaper & Limiters · Traffic Shaping Profiles |
| 12 | [Edge Routing, Multi-WAN & SD-WAN](./specs/12-routing-multiwan-sdwan.md) | Borda L3 · Failover, PBR & SLA Probes | Gateways / Multi-WAN · SD-WAN |
| 13 | [Observability, Config & TUI Dashboard](./specs/13-observability-config-tui.md) | Operação · Logs, Métricas, Rollback & `ratatui` | Diagnostics & Config History · FortiView & Revisions |
| 14 | [Deployment, Capabilities & Testes `netns`](./specs/14-deployment-and-testing-netns.md) | Produção & QA · `systemd`, Capabilities, `netns` | Appliance Hardening · Automated Edge Lab |
| 15 | [VPN Gateway (WireGuard Padrão & OpenVPN)](./specs/15-vpn-wireguard-and-remote-access.md) | Borda · Túnel `wg-mgmt`, Peers/QR, `VpnProvider` | WireGuard/OpenVPN · SSL/IPsec VPN |
| 16 | [Web UI, Autenticação/MFA & TUI Bootstrap Wizard](./specs/16-web-ui-auth-mfa-and-tui-wizard.md) | Management · Axum TLS, Argon2id + TOTP, TUI Setup | WebConfigurator + Console Menu · FortiOS GUI + 2FA |
| 17 | [UI/UX Audit, Anti-Slop Design System & Three.js/HTMX](./specs/17-ui-ux-antislop-and-design-system.md) | UI/UX · AntiSlopUI + UI/UX Pro Max, WCAG 2.2 AA, 3D VPN | Linear/NOC Ergonomics · Design System & Accessibility |
| 18 | [Hardening & Lacunas Funcionais (`v0.6.x`)](./specs/18-hardening-and-functional-gaps.md) | Melhoria · Login real, Safe Apply na UI, TLS, CSRF, daemon (implementada; pendências na §11) | — |
