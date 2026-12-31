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

## Fase 3 — Segurança Avançada NGFW, QoS e Multi-WAN
*Objetivo: entregar as features de borda características de pfSense e FortiGate.*

- [ ] **Módulo 08 ([Threat Feeds & GeoIP](./specs/08-threat-feeds-geoip.md)):** sincronização periódica de blocklists (Spamhaus, FireHOL) e GeoIP com agregação de CIDRs em `nft sets`.
- [ ] **Módulo 09 ([DoS & Rate Limiting](./specs/09-dos-and-rate-limiting.md)):** proteção SYN/UDP/ICMP flood via `nftables` meters + detector de Port Scan com auto-ban temporário e allowlist protegida.
- [ ] **Módulo 10 ([DPI, App Control & DNS/SNI](./specs/10-dpi-app-control-dns-sni.md)):** integração `NFQUEUE` + parsers seguros para DNSBL/Sinkhole, TLS ClientHello (SNI/ALPN/JA3) e HTTP `Host`, com `ct mark` offload.
- [ ] **Módulo 11 ([Traffic Shaping & QoS](./specs/11-traffic-shaping-qos.md)):** controle de banda na borda via Linux `tc` (HTB + FQ_CoDel/CAKE) com prioridade para VoIP/SSH e limiters por cliente.
- [ ] **Módulo 12 ([Multi-WAN & SD-WAN](./specs/12-routing-multiwan-sdwan.md)):** health probes (latência/perda/jitter), failover automático de gateway e Policy-Based Routing (PBR).
- [ ] **Módulo 13 ([TUI Dashboard & Observability](./specs/13-observability-config-tui.md)):** evolução da TUI `ratatui` para painel completo (Overview, Live Traffic, Policies, Sessions, Multi-WAN, Packet Capture) + Syslog RFC 5424 e métricas Prometheus.
- [ ] **Módulo 16 ([Web UI Completa](./specs/16-web-ui-auth-mfa-and-tui-wizard.md)):** SPA embarcada no binário (`rust-embed`) com Dashboard em tempo real (WebSocket), editor visual de Políticas/Objetos/NAT, gestão de Peers WireGuard (QR/revogação) e Safe Apply com countdown.

---

## Fase 4 — Alta Escala e Recursos Enterprise (Futuro)
*Objetivo: escalar para cenários de altíssimo throughput e alta disponibilidade.*

- [ ] **Backend eBPF/XDP (`aya`):** drop de Threat Feeds e SYN/UDP floods no driver da NIC em line-rate.
- [ ] **OpenVPN (`VpnProvider::OpenVpn`):** suporte a túneis OpenVPN (TCP/443 e UDP/1194) com PKI gerenciada para redes restritivas, reutilizando a zona `VPN_MGMT`/`VPN_REMOTE`.
- [ ] **Alta Disponibilidade (HA):** integração VRRP (Active/Passive) + replicação de sessões Conntrack (`conntrackd` ou protocolo próprio).
- [ ] **Multi-usuário / RBAC na Web UI:** perfis *Admin*, *SecOps Read-Only* e *Auditor* com auditoria completa.
