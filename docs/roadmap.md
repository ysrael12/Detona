# Plano de Melhorias (Roadmap — Firewall de Borda)

Este roadmap registra de forma **100% fiel ao código** o que já funciona de ponta a ponta pelo binário `detona` (`[x]`) e o que ainda falta implementar ou integrar (`[ ]`).

> **Critério de `[x]`:** um item só é marcado como concluído quando funciona de ponta a ponta pelo binário `detona` / `detonad`, e não apenas como tipo ou biblioteca isolada.

---

## Fase 0 — Fundação, Workspace e Unificação (Concluída)
*Objetivo: limpar a base inicial e unificar `detona` + `filters` sob um único workspace com configuração declarativa.*

- [x] **Cargo Workspace único:** workspace unificado em `crates/`, sem paths absolutos nem `Cargo.lock`/`target` duplicados.
- [x] **Desacoplar `tcpdump` e `ip` na leitura:** `detona-cli` usa `detona-capture` + `detona-core` diretamente; `detona-net` descobre interfaces nativamente via `/sys/class/net` + `getifaddrs(3)`.
- [x] **CLI estruturada (`clap`):** subcomandos `validate`, `interfaces`, `observe`, `replay --pcap` e `tui` com `--config` e `--json`.
- [x] **Configuração declarativa (`detona.toml`):** parser com validação semântica (schema v1, IDs únicos, `PortRange` validado, CIDRs via `ipnet`, `deny_unknown_fields`, exit code `3`).
- [x] **Refatorar `Action` e `Decision`:** `log: bool` separado de `Action::{Accept, Drop, Reject { mode }}`; `Engine::decide()` retorna `Decision { action, matched_rule_id, should_log, reason }`.

---

## Fase 1 — Motor de Borda L2–L4 & Stateful Inspection (Parcial — faltam objetos dinâmicos)
*Objetivo: segmentação por zonas, objetos reutilizáveis e inspeção com estado.*

- [x] **Módulo 01 ([Interfaces & Zones](./specs/01-interfaces-and-zones.md)):** descoberta de interfaces com classificação (`physical`/`vlan`/`bridge`/`wireguard`/`loopback`), `ZoneRegistry` exclusivo (ADR-0006), nomes de interface validados (`InterfaceName`), leitura de `ip_forward`/`rp_filter` e alerta uRPF Multi-WAN.
- [x] **Módulo 02 — Objetos Estáticos & Schedules ([Objects, Aliases & Schedules](./specs/02-objects-aliases-schedules.md)):** `AddressObject::{Cidr, Range, Group}` (com detecção de ciclos via DFS), `ServiceObject` (incluindo portas de origem, `icmp_types` e negação) e `ScheduleObject` (recorrente com virada de meia-noite e pontual), traduzidos fielmente tanto no `Engine` quanto no `nftables`.
- [ ] **Módulo 02 — Objetos Dinâmicos no Daemon (`Fqdn`, `GeoCountry`, `InterfaceNet`):** os tipos existem no schema TOML, mas hoje compilam vazios (*unresolved*). Falta worker no `detonad` para resolver DNS respeitando `min_ttl_secs`, carregar CIDRs GeoIP por país e acompanhar a sub-rede viva de `InterfaceNet` em `nft sets` dinâmicos.
- [x] **Módulo 03 ([Packet Dissector](./specs/03-packet-dissector.md)):** `TcpFlags` (`bitflags`), ICMPv4/v6 `(type, code)`, VLAN 802.1Q, TTL, DSCP, fragmentação, MACs, `PacketMeta<'a>` zero-copy e scrubbing de anomalias (`XMAS`, `NULL`, `SYN+FIN`, `SYN+RST`, `LAND`, `ZeroTtl`, `TinyFragment`).
- [x] **Módulo 04 ([Conntrack](./specs/04-conntrack-stateful.md)):** `SessionTable` concorrente (`DashMap`) em userspace para `observe`/`replay` (máquina de estados TCP/UDP/ICMP, `strict_tcp`, `Clock` injetável, sweeper e limites global/por IP) + `nf_conntrack` no kernel.
- [x] **Módulo 05 ([Policy Engine](./specs/05-policy-engine.md)):** políticas `src_zone -> dst_zone`, Floating Rules antes do conntrack, Anti-Lockout, negação (`MatchList`), detecção de regras sombreadas, `ArcSwap` hot-reload e equivalência semântica comprovada entre `Engine` e kernel (`kernel_and_engine_reach_the_same_verdict`).

---

## Fase 2 — Enforcement Real de Borda (`nftables` + NAT + WireGuard + Bootstrap TUI) (Parcial — falta subida de túnel)
*Objetivo: gateway funcional com bloqueio real no kernel, NAT, acesso via VPN e rollback seguro.*

- [x] **Módulo 06 ([Enforcement Backends](./specs/06-enforcement-backends.md)):** `EnforcementBackend`, `DryRunBackend` e `NftablesCompiler`/`NftablesBackend` isolados em `table inet detona` (ADR-0002), sem `flush ruleset` global, falhando em vez de ampliar regras não suportadas, preservando sets dinâmicos em reloads e lendo contadores JSON do kernel.
- [x] **IPv6 NDP essencial automático em `input`:** ICMPv6 Neighbor/Router Discovery (tipos 133–136) com hop limit 255 é sempre aceito, inclusive em zonas com `block_bogons`.
- [x] **Opções de sistema aplicadas no kernel:** encaminhamento IPv4/IPv6, `rpf_mode` por zona e os limites e tempos de `[conntrack]` passam a valer no `apply` e voltam atrás no rollback.
- [x] **Módulo 07 ([NAT & Port Forwarding](./specs/07-nat-and-port-forwarding.md)):** Masquerade, SNAT, PortForward/DNAT com `auto_filter_rule` + Hairpin NAT e 1:1 NAT compilados para `prerouting_nat`/`postrouting_nat`.
- [x] **Módulo 15 — Provisionamento WireGuard ([VPN Gateway](./specs/15-vpn-wireguard-and-remote-access.md)):** geração nativa X25519 (`x25519-dalek`), segredo `0600` e perfis split-tunnel `.conf` + QR Code Unicode (`detona setup` e `detona vpn peer-add`).
- [x] **Módulo 16 — TUI Setup Wizard & Auth/MFA ([Web UI, Auth & TUI](./specs/16-web-ui-auth-mfa-and-tui-wizard.md)):** `detona setup` gerando config, certificado TLS autoassinado, `auth.db` (`0600`, Argon2id + TOTP RFC 6238 anti-replay + 8 recovery codes persistidos atomicamente + lockout no login e no MFA) e chaves WireGuard prontas para o `detonad`.
- [x] **Safe Apply & Rollback ([Módulo 13](./specs/13-observability-config-tui.md) / [Spec 18](./specs/18-hardening-and-functional-gaps.md)):** `RevisionManager` e `SafeApplyController` integrados ao CLI (`detona apply`/`confirm`/`rollback`), ao `detonad` e à Web UI, revertendo sempre para a última revisão confirmada (inclusive no encerramento do daemon).
- [x] **Laboratórios de integração em Linux `netns`:** `tests/netns/run_edge_lab.sh` e `tests/netns/run_gateway_lab.sh` validando `nftables`, NAT, DoS, QoS, Multi-WAN e OpenVPN contra o kernel real.

---

## Fase 3 — Segurança Avançada NGFW, QoS, Multi-WAN e Observabilidade (Parcial)
*Objetivo: entregar as capacidades NGFW inspiradas em pfSense e FortiGate.*

- [x] **Módulo 08 — Threat Feeds de IP/CIDR ([Threat Feeds & GeoIP](./specs/08-threat-feeds-geoip.md)):** catálogo de 21 feeds gratuitos (`configs/feeds.presets.toml`), download HTTPS no `detonad` com cache em disco para boot offline, rejeição de `/0`, subtração de `always_exclude` + gateways WAN/IPsec essenciais, agregação CIDR e sincronização nos sets `@threat_v4`/`@threat_v6`/`@threat_out_*`.
- [ ] **Módulo 08 — Feeds de Domínio/JA3, GeoIP Enforcement & Ações != Drop:** parsers `parse_domain_feed` e `parse_ja3_csv_feed` existem na biblioteca, mas o daemon ainda ignora feeds que não sejam `PlainIpCidr` com `action = Drop`, e o bloqueio GeoIP por país (`ipdeny`/`.mmdb`) ainda não é baixado/aplicado.
- [x] **Módulo 09 — DoS & Port-Scan no Kernel ([DoS & Rate Limiting](./specs/09-dos-and-rate-limiting.md)):** `[[dos]]` em IPv4 e IPv6 com limites de SYN/UDP/ICMP flood, conexões simultâneas, port scan vertical e host sweep horizontal via sets do kernel + `@autobanned_v4`/`@autobanned_v6`, allowlist automática de peers críticos e `detona bans [--unban]`.
- [ ] **Módulo 09 — `synproxy`:** mitigação TCP `synproxy` prevista na Spec 09 ainda não implementada.
- [ ] **Módulo 10 — DPI L7 Inline (`NFQUEUE`) & App/DNS/SNI Filtering ([Spec 10](./specs/10-dpi-app-control-dns-sni.md)):** `crates/detona-dpi` (zero `unsafe`, `DomainSuffixTrie`, parsers DNS RFC 1035, TLS SNI/ALPN/JA3, HTTP/1.x, SSH, BitTorrent e `DpiInspector`) existe apenas como biblioteca usada por `detona dpi test`. **Falta:** worker `NFQUEUE` (`queue bypass` + offload `ct mark`) no `detonad`, seção `[dpi]`/`inspect_profile` nas políticas `nftables`, integração com feeds de domínio/JA3 e DNS Sinkhole.
- [x] **Módulo 11 — Traffic Shaping & QoS ([Spec 11](./specs/11-traffic-shaping-qos.md)):** `[qos]` reconciliado continuamente pelo `detonad` com Linux `tc` (HTB + FQ_CoDel ou CAKE) e classificação por `meta priority`/DSCP no `nftables`.
- [ ] **Módulo 11 — Limiters de Teto Individual por IP & Medição DSCP:** a fila já divide a banda de forma justa (`fq_codel` por fluxo, `cake dual-srchost` por cliente), mas falta teto máximo individual de kbps por IP de cliente e validação em kernel real da remarcação DSCP.
- [x] **Módulo 12 — Multi-WAN & SD-WAN ([Spec 12](./specs/12-routing-multiwan-sdwan.md)):** sondas paralelas por gateway saindo pelo próprio uplink (`SO_BINDTODEVICE` + `SO_MARK`), histerese anti-flapping, tabelas PBR, failover por tier, balanceamento por peso, menor latência e stickiness via `ct mark`.
- [x] **Módulo 13 — Telemetria Base, Logs & TUI ([Spec 13](./specs/13-observability-config-tui.md)):** `EventPipeline` non-blocking com drenagem graciosa no shutdown, `JsonlRotatingSink`, Syslog RFC 5424 UDP, `/metrics` Prometheus alimentado por contadores reais do kernel/`nf_conntrack_count` e TUI `detona dashboard` em 6 abas.
- [x] **Módulo 13 — Logs por pacote (`NFLOG`):** o `detonad` lê o grupo 10 por netlink, agrupa pacotes iguais a cada segundo, limita a 200 fluxos por segundo e grava em `traffic.jsonl`, separado da auditoria. Consulta com `detona events`.
- [ ] **Módulo 13 — TUI e Web UI ao vivo:** `detona dashboard` ainda abre um snapshot local em vez de consultar o daemon, e a Web UI não mostra eventos.

---

## Fase 4 — Daemon 24/7, Web UI HTMX + Three.js 3D, VPN Multi-Protocolo, RBAC e Alta Escala (Em Andamento)
*Objetivo: operação contínua em produção, console Web seguro e escalabilidade enterprise.*

- [x] **Daemon Supervisor (`detona-daemon` / `detonad`) & `systemd` ([Spec 14](./specs/14-deployment-and-testing-netns.md), [Spec 18](./specs/18-hardening-and-functional-gaps.md)):** supervisor único dono do backend, Safe Apply, IPC Unix Socket (`/run/detona/detonad.sock` com proteção contra substituição/duplicidade), `SIGTERM`/`SIGINT`, sondas Multi-WAN, `tc`, feeds IP e unit `deploy/detonad.service` + `detona.sysusers.conf` validada em `systemd-analyze verify`.
- [x] **Web UI HTMX Componentizada, Anti-Slop Design System & 3D VPN Topology ([Spec 16](./specs/16-web-ui-auth-mfa-and-tui-wizard.md), [Spec 17](./specs/17-ui-ux-antislop-and-design-system.md)):** HTTPS (`rustls`), `CSP: default-src 'self'` estrito, bind restrito à VPN (`ADR-0007`), CSRF em tempo constante, rate-limit por IP, temas Dark NOC / Daylight sem slop, modelos 3D procedurais Three.js + esquemáticos SVG honestos, busca `Ctrl+K` e CRUD de **Policies** com rascunho, diff e Safe Apply de 60 s.
- [ ] **Web UI — CRUDs Restantes & Ajustes Operacionais:**
  - [ ] Editores visuais HTMX (integrados ao rascunho + Safe Apply) para **NAT & Port Forwarding**, **Objects/Aliases/Schedules**, **Zonas/Interfaces**, **Multi-WAN** e **QoS**;
  - [ ] Provisionamento/revogação de **Peers WireGuard** (com QR Code em `<dialog>`), **Clientes OpenVPN** e visualização/edição de **IPsec** pela Web UI;
  - [ ] Painel Web de **Live Security Events** e gestão visual de **Auto-Bans** (listar/desbanir `@autobanned_*`);
  - [ ] Gestão completa de **contas RBAC** (criar, remover, desbloquear e rotacionar senha/MFA de usuários *Admin*, *SecOps Read-Only* e *Auditor* via Web UI e CLI `detona user ...`);
  - [ ] Não renovar `idle_timeout` da sessão em requests automáticos de polling HTMX (`every 5s`) e adicionar opção de autenticação/restrição em `/metrics`.
- [x] **VPN Multi-Protocolo — Geração & PKI ([Spec 15](./specs/15-vpn-wireguard-and-remote-access.md)):** IPsec Site-to-Site IKEv2/XFRM VTI (`detona vpn ipsec-render --output` com PSK `0s<base64>` em `0600`, regras `nft` IKE/ESP, NAT Exemption, MSS Clamping e saída validada contra strongSwan `6.0.6`) e OpenVPN (`detona vpn openvpn` com CA própria, `AES-256-GCM`, TLS 1.3, `tls-crypt`, `.ovpn` e CRL testada contra `openvpn` real).
- [ ] **VPN Multi-Protocolo — Subida de Túneis & Telemetria Viva pelo Daemon:**
  - [ ] Subir/reconciliar interfaces `wg-*` e `xfrm*`, recarregar `swanctl` e supervisionar processos `openvpn` diretamente pelo `detonad`;
  - [ ] Coletar estado real dos túneis (último handshake WireGuard, SAs IPsec ativas, clientes OpenVPN conectados, bytes TX/RX e RTT) para exibir `UP`/`DOWN` medido na topologia 3D/SVG.
- [ ] **Backend eBPF/XDP (`aya`):** drop em *line-rate* no driver da NIC para `@threat_*` e floods SYN/UDP antes de alocar `sk_buff`.
- [ ] **Alta Disponibilidade (HA Active/Passive):** VRRP (VIP flutuante) + sincronização de configuração/revisões e replicação de sessões `nf_conntrack` entre dois nós.

---

## Fase 5 — Serviços Opcionais de Appliance de Borda (Backlog Futuro)
*Objetivo: cobrir funções auxiliares comuns em appliances como pfSense/FortiGate sem depender de daemons externos.*

- [ ] **Provisionamento L2/WAN Declarativo:** criação de sub-interfaces VLAN 802.1Q, Bridges e discagem PPPoE de operadora pelo `detonad`.
- [ ] **DHCPv4/v6 & DNS Local por Zona:** concessão de leases DHCP e resolvedor/forwarder DNS local (com integração direta ao DNSBL/Sinkhole da Spec 10).
- [ ] **Roteamento Dinâmico (BGP / OSPF):** integração com FRRouting sobre interfaces XFRM VTI para malhas Site-to-Site dinâmicas.
