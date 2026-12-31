# Plano de Melhorias (Roadmap — Firewall de Borda)

Este roadmap organiza a evolução do **Detona** em 5 fases incrementais. Cada fase entrega valor operacional testável sem quebrar os testes existentes.

---

## Fase 0 — Fundação, Workspace e Unificação (Concluída)
*Objetivo: limpar a base atual e unificar `detona` + `filters` sob um único workspace com configuração declarativa.*

- [x] **Cargo Workspace único:** workspace unificado em `crates/detona-{core,net,capture,cli}`, sem path absoluto hardcoded nem `Cargo.lock`/`target` duplicados.
- [x] **Desacoplar `tcpdump` e `ip`:** `detona-cli` usa `detona-capture` + `detona-core` diretamente; `detona-net` lê interfaces nativamente via `/sys/class/net` + `getifaddrs(3)`.
- [x] **CLI estruturada (`clap`):** subcomandos `detona validate`, `detona interfaces`, `detona observe`, `detona replay --pcap`, `detona tui` com `--config` e `--json`.
- [x] **Configuração declarativa (`detona.toml`):** parser com validação semântica (schema v1, IDs únicos, `PortRange` validado, CIDRs via `ipnet`, `deny_unknown_fields`, exit code `3`) + `configs/detona.example.toml`.
- [x] **Refatorar `Action` e `Decision`:** `log: bool` separado de `Action::{Accept, Drop, Reject { mode }}`; `Engine::decide()` retorna `Decision { action, matched_rule_id, should_log, reason }`.

**Entregável da Fase 0:** binário único `detona` rodando em modo dry-run/replay com regras carregadas de arquivo TOML e zero dependências de subprocessos (`tcpdump`/`ip`).

---

## Fase 1 — Motor de Borda L2–L4 & Stateful Inspection (Concluída)
*Objetivo: preparar o core para segmentação por zonas, sub-redes e inspeção com estado.*

- [x] **Módulo 01 ([Interfaces & Zones](./specs/01-interfaces-and-zones.md)):** descoberta de interfaces com classificação (`physical`/`vlan`/`bridge`/`wireguard`/`loopback`), `ZoneRegistry` exclusivo (ADR-0006), leitura de `ip_forward` e `rp_filter` + alerta uRPF Multi-WAN.
- [x] **Módulo 02 ([Objects, Aliases & Schedules](./specs/02-objects-aliases-schedules.md)):** `AddressObject` (CIDR, Range, Group com detecção de ciclos via DFS, FQDN/GeoIP/InterfaceNet), `ServiceObject` e `ScheduleObject` (recorrente com virada de meia-noite e pontual).
- [x] **Módulo 03 ([Packet Dissector](./specs/03-packet-dissector.md)):** `TcpFlags` (`bitflags`), ICMPv4/v6 `(type, code)`, VLAN 802.1Q, TTL, DSCP, fragmentação, MACs, `PacketMeta<'a>` zero-copy e scrubbing de anomalias (`XMAS`, `NULL`, `SYN+FIN`, `SYN+RST`, `LAND`, `ZeroTtl`, `TinyFragment`).
- [x] **Módulo 04 ([Conntrack](./specs/04-conntrack-stateful.md)):** `SessionTable` concorrente (`DashMap`) com máquina de estados TCP/UDP/ICMP, `strict_tcp`, timeouts configuráveis com `Clock` injetável, sweeper e limites global + por IP de origem.
- [x] **Módulo 05 ([Policy Engine](./specs/05-policy-engine.md)):** `CompiledPolicySet` com políticas `src_zone -> dst_zone`, Floating Rules, Anti-Lockout, negação (`MatchList`), detecção de regras sombreadas, `RuleCounters` (`AtomicU64`) e hot-reload lock-free via `ArcSwap`.

**Entregável da Fase 1:** motor stateful zone-to-zone validado por bateria de testes unitários e `.pcap` de tráfego real.

---

## Fase 2 — Enforcement Real de Borda (`nftables` + NAT + WireGuard Management + TUI Setup) (Concluída)
*Objetivo: transformar o Detona em um gateway funcional com bloqueio real, NAT, acesso administrativo via VPN WireGuard e setup guiado na TUI.*

- [x] **Módulo 06 ([Enforcement Backends](./specs/06-enforcement-backends.md)):** trait `EnforcementBackend`, `DryRunBackend` e `NftablesCompiler`/`NftablesBackend` (tabela isolada `table inet detona`, commits atômicos, named sets $O(1)$, contadores JSON e `NFLOG` group 10).
- [x] **Módulo 07 ([NAT & Port Forwarding](./specs/07-nat-and-port-forwarding.md)):** `NatRule` (Masquerade, SNAT/IP Pool, PortForward/DNAT com `auto_filter_rule` + Hairpin NAT e 1:1 NAT) validado e compilado para `prerouting_nat`/`postrouting_nat`.
- [x] **Módulo 15 ([VPN WireGuard Management](./specs/15-vpn-wireguard-and-remote-access.md)):** trait `VpnProvider`, `WireGuardProvider`, geração nativa X25519 (`x25519-dalek`), segredo `0600` e provisionamento de peers split-tunnel com `.conf` + QR Code Unicode.
- [x] **Módulo 16 ([TUI Setup Wizard & Auth/MFA Base](./specs/16-web-ui-auth-mfa-and-tui-wizard.md)):** `detona setup` em `ratatui` (5 etapas: interfaces, porta UI `vpn_only`, Admin Argon2id, MFA TOTP RFC 6238 anti-replay + 8 recovery codes, e WireGuard `wg-mgmt`) + API base Axum com lockout e headers de segurança.
- [x] **Anti-Lockout & Safe Rollback ([Módulo 13](./specs/13-observability-config-tui.md)):** `RevisionManager` (SHA-256 + `diff` + `revisions` + `rollback`) e `SafeApplyController` (*dead-man's switch* com rollback automático).
- [x] **Testes de integração em Linux Network Namespaces (`netns`):** laboratório automatizado em `tests/netns/run_edge_lab.sh` (`lan <-> detona_gw <-> dmz / wan`) validando isolamento `table inet detona`, Masquerade + retorno stateful e Default Drop.

**Entregável da Fase 2:** firewall de borda operacional com NAT, zonas, rollback seguro, túnel WireGuard administrativo e login Web com MFA configurado pelo TUI.

---

## Fase 3 — Segurança Avançada NGFW, QoS e Multi-WAN (Concluída)
*Objetivo: entregar as features de borda características de pfSense e FortiGate.*

- [x] **Módulo 08 ([Threat Feeds & GeoIP](./specs/08-threat-feeds-geoip.md)):** crate `detona-intel` com catálogo de 21 feeds gratuitos (`configs/feeds.presets.toml`), parsers Spamhaus/FireHOL/DNSBL/Hosts/JA3 CSV, rejeição de `/0`, subtração de `always_exclude` anti-lockout, agregação de CIDRs (`Ipv4Net`/`Ipv6Net::aggregate`) e hash SHA-256.
- [x] **Módulo 09 ([DoS & Rate Limiting](./specs/09-dos-and-rate-limiting.md)):** proteção SYN/UDP/ICMP flood e `synproxy` via `DosNftCompiler` (`nftables` meters + `@autobanned_v4`) + `PortScanDetector` concorrente (`DashMap`) para vertical port scan e horizontal host sweep com allowlist protegida.
- [x] **Módulo 10 ([DPI, App Control & DNS/SNI](./specs/10-dpi-app-control-dns-sni.md)):** crate `detona-dpi` zero-`unsafe` com `DomainSuffixTrie` (`*.wildcard` $O(\text{labels})$), parsers DNS RFC 1035 (guarda de loop de ponteiros), TLS ClientHello (SNI, ALPN, JA3 MD5 com filtro GREASE), HTTP/1.x (`Host`/`User-Agent`), SSH e BitTorrent + `DpiInspector` com reload atômico (`ArcSwap`) e `AllowAndOffload` (`ct mark`).
- [x] **Módulo 11 ([Traffic Shaping & QoS](./specs/11-traffic-shaping-qos.md)):** `detona-net::qos` com validação semântica (`sum(guaranteed) <= bw`, `max >= guaranteed`, prioridade `1..=7`, DSCP `0..=63`) e `TcCompiler` gerando Linux `tc` (HTB + FQ_CoDel / CAKE DiffServ4) + marcação `nftables` `fwmark`/`ct mark`.
- [x] **Módulo 12 ([Multi-WAN & SD-WAN](./specs/12-routing-multiwan-sdwan.md)):** `detona-net::routing` com `GatewayHealthTracker` (histerese `down_threshold`/`recovery_threshold` anti-flapping) e `MultiWanPlanner` (`FailoverByTier`, `WeightedLoadBalance`, `LowestLatency`, `ip route`/`ip rule fwmark` + stickiness `nft ct mark`).
- [x] **Módulo 13 ([TUI Dashboard & Observability](./specs/13-observability-config-tui.md)):** TUI `ratatui` `detona dashboard` em 6 abas (`Overview`, `Live Traffic`, `Policies`, `Sessions`, `Security`, `Capture`), `EventPipeline` limitado non-blocking com `dropped_events`, `format_syslog_rfc5424`, `JsonlRotatingSink` e `MetricsRegistry` Prometheus (`/metrics`).
- [x] **Módulo 16 ([Web UI Completa](./specs/16-web-ui-auth-mfa-and-tui-wizard.md)):** SPA embarcada no binário via `rust-embed` (`index.html`, `style.css`, `app.js` sob `CSP: default-src 'self'`), endpoints `/`, `/assets/*`, `/api/v1/overview`, `/api/v1/feeds`, `/metrics` e subcomando `detona web serve`.

**Entregável da Fase 3:** pilha NGFW completa (Threat Intel + DoS + DPI L7 + QoS `tc` + Multi-WAN SD-WAN + Observability + Web UI SPA embarcada + TUI Dashboard em 6 abas) com 10 crates e 67 testes automatizados.

---

## Fase 4 — Daemon 24/7, Front-end HTMX + Three.js 3D VPN, OpenVPN, RBAC e Alta Escala (Em Andamento)
*Objetivo: consolidar o daemon de produção, visualização interativa de túneis/rede e recursos enterprise.*

- [x] **Daemon Supervisor (`detona-daemon` / `detonad`) & `systemd`:** servidor IPC Unix Domain Socket (`/run/detona/detonad.sock`), worker de Event Sink (JSONL rotativo + Syslog RFC 5424), worker de SLA probes Multi-WAN e unit `deploy/detonad.service` endurecida (`CAP_NET_ADMIN`/`CAP_NET_RAW`).
- [x] **Web UI Componentizada em HTMX + Visualização 3D de Túneis VPN (Three.js) & Ilustrações SVG:** componentes SSR em `detona-web/src/components/`, HTMX 2.0 e Three.js embarcados offline via `rust-embed`, mapa 3D interativo de WireGuard/IPsec S2S/OpenVPN/Zonas com animação de pacotes + inspetor lateral HTMX + ilustrações vetoriais SVG de borda e túneis + CRUD de políticas.
- [x] **OpenVPN (`VpnBackendKind::OpenVpn`):** suporte a túneis OpenVPN endurecidos (TCP/443 e UDP/1194, TLS 1.3, `AES-256-GCM`, `tls-crypt`, perfis `.ovpn` e revogação CRL) para redes restritivas.
- [x] **Multi-usuário / RBAC na Web UI:** perfis *Admin*, *SecOps Read-Only* e *Auditor* com controle de permissão nos endpoints HTMX/API e tela de matriz RBAC.
- [ ] **Hardening & Lacunas Funcionais ([Spec 18](./specs/18-hardening-and-functional-gaps.md)):** ligar a Web UI ao Safe Apply e à conta do `setup`, corrigir OpenVPN, Multi-WAN e topologia, e cumprir o gate de exposição (TLS, CSRF, bloqueio no MFA) antes de escutar fora de `127.0.0.1`.
- [ ] **Backend eBPF/XDP (`aya`):** drop de Threat Feeds e SYN/UDP floods no driver da NIC em line-rate.
- [ ] **Alta Disponibilidade (HA):** integração VRRP (Active/Passive) + replicação de sessões Conntrack (`conntrackd` ou protocolo próprio).
