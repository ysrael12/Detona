# Plano de Melhorias (Roadmap — Firewall de Borda)

Este roadmap organiza a evolução do **Detona** em 5 fases incrementais. Cada fase entrega valor operacional testável sem quebrar os testes existentes.

---

## Fase 0 — Fundação, Workspace e Unificação (Prioridade Imediata)
*Objetivo: limpar a base atual e unificar `detona` + `filters` sob um único workspace com configuração declarativa.*

- [ ] **Cargo Workspace único:** mover `src/filters` para `crates/detona-core` (ou estruturar `crates/*`), remover path absoluto hardcoded no `Cargo.toml` raiz e eliminar `Cargo.lock`/`target` duplicados.
- [ ] **Desacoplar `tcpdump` e `ip`:** conectar `detona-cli` ao motor `filters` diretamente; substituir `Command::new("ip")` por leitura nativa via Netlink/sysfs.
- [ ] **CLI estruturada (`clap`):** subcomandos `detona validate`, `detona observe`, `detona replay --pcap`, `detona apply`, `detona rollback`, `detona tui`.
- [ ] **Configuração declarativa (`detona.toml`):** parser com validação semântica (rejeitar `PortRange` com `start > end`, CIDRs inválidos, referências quebradas).
- [ ] **Refatorar `Action` e `Decision`:** separar `log: bool` de `Action::{Accept, Drop, Reject(_)}`; fazer `Engine::decide()` retornar `Decision { action, matched_rule_id, should_log, reason }`.

**Entregável da Fase 0:** binário único `detona` rodando em modo dry-run/replay com regras carregadas de arquivo TOML e zero dependências de subprocessos (`tcpdump`/`ip`).

---

## Fase 1 — Motor de Borda L2–L4 & Stateful Inspection
*Objetivo: preparar o core para segmentação por zonas, sub-redes e inspeção com estado.*

- [ ] **Módulo 01 ([Interfaces & Zones](./specs/01-interfaces-and-zones.md)):** descoberta de interfaces/VLANs, atribuição a zonas (`WAN`, `LAN`, `DMZ`, `MGMT`), verificação de `ip_forward` e uRPF.
- [ ] **Módulo 02 ([Objects, Aliases & Schedules](./specs/02-objects-aliases-schedules.md)):** suporte a CIDR (`ipnet`), ranges de IP, grupos sem ciclos, serviços e schedules por horário.
- [ ] **Módulo 03 ([Packet Dissector](./specs/03-packet-dissector.md)):** extrair TCP flags, ICMP type/code, VLAN 802.1Q, TTL, fragmentação, direção e slice L7 zero-copy + detecção de pacotes anômalos (`XMAS`, `NULL`, `SYN+FIN`).
- [ ] **Módulo 04 ([Conntrack](./specs/04-conntrack-stateful.md)):** tabela de estados concorrente (`DashMap`) com máquina de estados TCP/UDP/ICMP, timeouts e limites por IP de origem.
- [ ] **Módulo 05 ([Policy Engine](./specs/05-policy-engine.md)):** políticas `src_zone -> dst_zone`, floating rules, contadores atômicos de hits/bytes e hot-reload lock-free via `arc-swap`.

**Entregável da Fase 1:** motor stateful zone-to-zone validado por bateria de testes unitários e `.pcap` de tráfego real.

---

## Fase 2 — Enforcement Real de Borda (`nftables` + NAT + Safe Apply)
*Objetivo: transformar o Detona em um gateway funcional bloqueando e traduzindo tráfego real no kernel Linux.*

- [ ] **Módulo 06 ([Enforcement Backends](./specs/06-enforcement-backends.md)):** trait `EnforcementBackend`, implementação de `DryRunBackend` e `NftablesBackend` (tabela isolada `inet detona`, commits atômicos, named sets $O(1)$ e `NFLOG`).
- [ ] **Módulo 07 ([NAT & Port Forwarding](./specs/07-nat-and-port-forwarding.md)):** Masquerade/SNAT (`LAN -> WAN`), DNAT/VIP (`WAN -> DMZ`), 1:1 NAT, Hairpin NAT e regra de filtro associada.
- [ ] **Anti-Lockout & Safe Rollback ([Módulo 13](./specs/13-observability-config-tui.md)):** versionamento de configuração + *dead-man's switch* (`detona apply --confirm-timeout 60` com revert automático).
- [ ] **Testes de integração em Linux Network Namespaces (`netns`):** topologia automatizada `client_lan <-> detona_gw <-> server_wan` validando bloqueio real, stateful return e NAT!

**Entregável da Fase 2:** firewall de borda operacional em produção/lab com NAT, zonas e rollback seguro.

---

## Fase 3 — Segurança Avançada NGFW, QoS e Multi-WAN
*Objetivo: entregar as features de borda características de pfSense e FortiGate.*

- [ ] **Módulo 08 ([Threat Feeds & GeoIP](./specs/08-threat-feeds-geoip.md)):** sincronização periódica de blocklists (Spamhaus, FireHOL) e GeoIP com agregação de CIDRs em `nft sets`.
- [ ] **Módulo 09 ([DoS & Rate Limiting](./specs/09-dos-and-rate-limiting.md)):** proteção SYN/UDP/ICMP flood via `nftables` meters + detector de Port Scan com auto-ban temporário e allowlist protegida.
- [ ] **Módulo 10 ([DPI, App Control & DNS/SNI](./specs/10-dpi-app-control-dns-sni.md)):** integração `NFQUEUE` + parsers seguros para DNSBL/Sinkhole, TLS ClientHello (SNI/ALPN/JA3) e HTTP `Host`, com `ct mark` offload.
- [ ] **Módulo 11 ([Traffic Shaping & QoS](./specs/11-traffic-shaping-qos.md)):** controle de banda na borda via Linux `tc` (HTB + FQ_CoDel/CAKE) com prioridade para VoIP/SSH e limiters por cliente.
- [ ] **Módulo 12 ([Multi-WAN & SD-WAN](./specs/12-routing-multiwan-sdwan.md)):** health probes (latência/perda/jitter), failover automático de gateway e Policy-Based Routing (PBR).
- [ ] **Módulo 13 ([TUI Dashboard & Observability](./specs/13-observability-config-tui.md)):** evolução da TUI `ratatui` para painel completo (Overview, Live Traffic, Policies, Sessions, Multi-WAN, Packet Capture) + Syslog RFC 5424 e métricas Prometheus.

---

## Fase 4 — Alta Escala e Recursos Enterprise (Futuro)
*Objetivo: escalar para cenários de altíssimo throughput e alta disponibilidade.*

- [ ] **Backend eBPF/XDP (`aya`):** drop de Threat Feeds e SYN/UDP floods no driver da NIC em line-rate.
- [ ] **VPN Site-to-Site / Remote Access:** orquestração nativa de túneis WireGuard tratados como interfaces/zonas de primeira classe.
- [ ] **Alta Disponibilidade (HA):** integração VRRP (Active/Passive) + replicação de sessões Conntrack (`conntrackd` ou protocolo próprio).
- [ ] **API REST / Web UI:** daemon gerenciável remotamente com RBAC e auditoria.
