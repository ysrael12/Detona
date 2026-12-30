# Arquitetura v1 — Detona Edge Firewall (C4 + ADRs)

Modelagem arquitetural do **Detona** no padrão **C4 Model (PlantUML)** acompanhada de **ADRs (Architecture Decision Records)**.

> **Nota sobre Estado Atual (Legado) vs. Estado Alvo (v1):**
> Os diagramas modelam o **estado alvo v1** (Cargo Workspace modular de firewall de borda), mapeando explicitamente os módulos já existentes no repositório atual (`src/main.rs`, `src/interface_selector.rs`, `src/programs.rs`, `src/tcp_sniffer.rs` e `src/filters/src/{package,rules,engine,capture,utils_types}.rs`).

---

## Mapa dos Diagramas C4

### Nível 1 & Nível 2 (Visão Macro)
- **Nível 1 (Contexto):** [c4-context.puml](./c4-context.puml) · [c4-context.png](./images/c4-context.png) — Detona na borda da rede entre WANs, LAN, DMZ, MGMT, SIEM e Threat Feeds externos.
- **Nível 2 (Containers):** [c4-container.puml](./c4-container.puml) · [c4-container.png](./images/c4-container.png) — Separação em Management Plane (`detona-cli` / TUI), Control Plane (`detona-daemon`), Kernel Data Plane (`nftables`/`conntrack`/`tc`/Routing), Storage local e sistemas externos.

### Nível 3 (Componentes & Fluxos Dinâmicos por Módulo)

| Módulo (`crates/*`) | Origem no Código Atual | Diagrama de Componente | Diagrama Dinâmico (Fluxo) | Specs Relacionadas |
| :--- | :--- | :--- | :--- | :--- |
| `detona-core` | `src/filters/src/{package,rules,engine,utils_types}.rs` | [puml](./modules/detona-core/component.puml) · [png](./images/modules/detona-core/component.png) | [puml](./modules/detona-core/dynamic-packet-evaluation.puml) · [png](./images/modules/detona-core/dynamic-packet-evaluation.png) | [02](../../specs/02-objects-aliases-schedules.md), [03](../../specs/03-packet-dissector.md), [04](../../specs/04-conntrack-stateful.md), [05](../../specs/05-policy-engine.md) |
| `detona-backend` | `src/filters/src/capture.rs` (legado dry-run) | [puml](./modules/detona-backend/component.puml) · [png](./images/modules/detona-backend/component.png) | [puml](./modules/detona-backend/dynamic-safe-apply-rollback.puml) · [png](./images/modules/detona-backend/dynamic-safe-apply-rollback.png) | [06](../../specs/06-enforcement-backends.md) |
| `detona-net` | `src/programs.rs` (legado `ip link`) | [puml](./modules/detona-net/component.puml) · [png](./images/modules/detona-net/component.png) | [puml](./modules/detona-net/dynamic-multiwan-failover.puml) · [png](./images/modules/detona-net/dynamic-multiwan-failover.png) | [01](../../specs/01-interfaces-and-zones.md), [07](../../specs/07-nat-and-port-forwarding.md), [11](../../specs/11-traffic-shaping-qos.md), [12](../../specs/12-routing-multiwan-sdwan.md) |
| `detona-dpi` | Novo (inspeção L7 inline) | [puml](./modules/detona-dpi/component.puml) · [png](./images/modules/detona-dpi/component.png) | [puml](./modules/detona-dpi/dynamic-l7-inspection-offload.puml) · [png](./images/modules/detona-dpi/dynamic-l7-inspection-offload.png) | [10](../../specs/10-dpi-app-control-dns-sni.md) |
| `detona-intel` | Novo (feeds, GeoIP, DoS) | [puml](./modules/detona-intel/component.puml) · [png](./images/modules/detona-intel/component.png) | [puml](./modules/detona-intel/dynamic-portscan-autoban.puml) · [png](./images/modules/detona-intel/dynamic-portscan-autoban.png) | [08](../../specs/08-threat-feeds-geoip.md), [09](../../specs/09-dos-and-rate-limiting.md) |
| `detona-obs` & `detona-cli` | `src/main.rs`, `src/interface_selector.rs`, `src/tcp_sniffer.rs` | [puml](./modules/detona-obs/component.puml) · [png](./images/modules/detona-obs/component.png) | — | [00](../../specs/00-config-schema-and-cli.md), [13](../../specs/13-observability-config-tui.md), [14](../../specs/14-deployment-and-testing-netns.md) |
| `detona-vpn` | Novo (WireGuard padrão + futuro OpenVPN) | [puml](./modules/detona-vpn/component.puml) · [png](./images/modules/detona-vpn/component.png) | — | [15](../../specs/15-vpn-wireguard-and-remote-access.md) |
| `detona-web` | Novo (Web UI Axum/TLS + Auth/MFA + TUI Setup) | [puml](./modules/detona-web/component.puml) · [png](./images/modules/detona-web/component.png) | [puml](./modules/detona-web/dynamic-tui-bootstrap-and-vpn-login.puml) · [png](./images/modules/detona-web/dynamic-tui-bootstrap-and-vpn-login.png) | [16](../../specs/16-web-ui-auth-mfa-and-tui-wizard.md) |

---

## ADRs (Architecture Decision Records)

| ADR | Título | Status | Escopo |
| :--- | :--- | :---: | :--- |
| [ADR-0001](./adr/ADR-0001-dataplane-hibrido-nftables-nfqueue-sem-ebpf-inicial.md) | Data Plane híbrido (`nftables` + `NFQUEUE` + `libpcap`) sem eBPF na v1 | Aceita | `detona-backend`, `detona-dpi` |
| [ADR-0002](./adr/ADR-0002-tabela-isolada-inet-detona-e-commits-atomicos.md) | Tabela isolada `inet detona` e commits atômicos no `nftables` | Aceita | `detona-backend` |
| [ADR-0003](./adr/ADR-0003-separacao-action-e-logging-ortogonal.md) | Separação de `log: bool` da enum `Action` e retorno estruturado `Decision` | Aceita | `detona-core` |
| [ADR-0004](./adr/ADR-0004-inspecao-l7-sem-mitm-com-offload-ct-mark.md) | Inspeção L7 por metadados (DNS/SNI/HTTP) sem MITM com offload via `ct mark` | Aceita | `detona-dpi`, `detona-backend` |
| [ADR-0005](./adr/ADR-0005-safe-apply-com-dead-mans-switch-e-anti-lockout.md) | Safe Apply com *dead-man's switch* e regra Anti-Lockout na zona MGMT | Aceita | `detona-obs`, `detona-backend` |
| [ADR-0006](./adr/ADR-0006-security-zones-exclusivas-e-urpf-loose-multiwan.md) | Security Zones exclusivas por interface e uRPF `loose` para Multi-WAN | Aceita | `detona-net`, `detona-core` |
| [ADR-0007](./adr/ADR-0007-web-ui-acesso-padrao-via-wireguard-mfa-e-setup-tui.md) | Web UI acessível por padrão via VPN WireGuard, MFA obrigatório e bootstrap via TUI | Aceita | `detona-web`, `detona-vpn`, `detona-cli` |

---

## Convenções

- Todos os diagramas usam o stdlib [C4-PlantUML](https://github.com/plantuml-stdlib/C4-PlantUML) com `LAYOUT_WITH_LEGEND()`.
- Para renderizar localmente (quando `plantuml` estiver instalado):
  ```bash
  plantuml -tpng docs/v1/architecture/c4-context.puml docs/v1/architecture/c4-container.puml
  plantuml -tpng docs/v1/architecture/modules/*/*.puml
  ```
