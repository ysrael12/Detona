# Matriz de Features — pfSense vs. FortiGate vs. Detona (Firewall de Borda)

Comparativo das funcionalidades essenciais de firewalls de borda corporativos e como cada uma é mapeada na arquitetura modular do **Detona**.

| Domínio | pfSense | FortiGate | Detona (Implementação & Spec) | Fase |
| :--- | :--- | :--- | :--- | :-: |
| **Segmentação & VLANs** | Interfaces (WAN/LAN/OPT), VLAN 802.1Q, Interface Groups | Interfaces, VLANs, **Security Zones** (intra-zone block) | Netlink (`rtnetlink`), Security Zones exclusivas por interface, uRPF ([Spec 01](./specs/01-interfaces-and-zones.md)) | 1 |
| **Objetos Reutilizáveis** | **Aliases** (Host, Net, Port, URL) & **Schedules** | **Address**, **Service** & **Schedule Objects** | Objetos tipados (CIDR, Range, FQDN dinâmico, Grupos, Horários) compilados para IR ([Spec 02](./specs/02-objects-aliases-schedules.md)) | 1 |
| **Normalização de Pacotes** | PF **Scrubbing** (reassembly, flag sanitize) | **Packet Normalization** & Anomaly checks | `PacketMeta` zero-copy com detecção de `XMAS`/`NULL`/`SYN+FIN` e fragmentos ([Spec 03](./specs/03-packet-dissector.md)) | 1 |
| **Inspeção com Estado** | PF **State Table** (keep state, timeouts, limits) | **Session Table** (Stateful Inspection) | `nf_conntrack` no kernel + tabela `DashMap` no userspace para dry-run/NFQUEUE ([Spec 04](./specs/04-conntrack-stateful.md)) | 1–2 |
| **Políticas de Firewall** | Rules por interface + **Floating Rules** | **Firewall Policies** (Zone-to-Zone, Hit Count) | Motor zone-to-zone + floating rules, `Accept/Drop/Reject`, `log: bool`, `ArcSwap` ([Spec 05](./specs/05-policy-engine.md)) | 1 |
| **Motor de Enforcement** | BSD **PF** (Kernel) | **FortiOS Kernel / NP Offload** + IPS Engine | `NftablesBackend` atômico + `NfqueueBackend` inline + `DryRunBackend` + futuro XDP ([Spec 06](./specs/06-enforcement-backends.md)) | 2 |
| **NAT de Borda** | Outbound NAT, Port Forward, 1:1 NAT, NAT Reflection | **IP Pools**, **Virtual IPs (VIP)**, Central SNAT | Masquerade, SNAT, DNAT/VIP, 1:1 NAT, Hairpin NAT + regra associada ([Spec 07](./specs/07-nat-and-port-forwarding.md)) | 2 |
| **Blocklists & GeoIP** | **pfBlockerNG** (IP feeds, DNSBL, GeoIP) | **External Threat Feeds**, Geography Objects, ISDB | Downloader periódico com cache, agregação CIDR e `nft sets` $O(1)$ ([Spec 08](./specs/08-threat-feeds-geoip.md)) | 3 |
| **Proteção DoS** | Max-Src-Conn, Max-Src-States, Synproxy | **DoS Policy** (SYN/UDP/ICMP Flood, Port Scan) | `nftables` meters + detector heurístico de Port Scan + auto-ban com allowlist ([Spec 09](./specs/09-dos-and-rate-limiting.md)) | 3 |
| **Inspeção L7 / IPS** | **Suricata/Snort** + Unbound DNSBL | **App Control**, **Web/DNS Filter**, **IPS** | `NFQUEUE` + parsers DNS/TLS SNI/JA3/HTTP Host + `ct mark` offload ([Spec 10](./specs/10-dpi-app-control-dns-sni.md)) | 3 |
| **Traffic Shaping / QoS** | **Traffic Shaper** (HFSC/CBQ/PRIQ) & **Limiters** | **Traffic Shaping Profiles** & Policies | Marcação `nft` + Linux `tc` (HTB + FQ_CoDel/CAKE) e limiters por IP ([Spec 11](./specs/11-traffic-shaping-qos.md)) | 3 |
| **Multi-WAN & Roteamento** | **Gateways**, Gateway Groups, Policy Routing | **SD-WAN** (SLA Probes, Rules, Failover) | Health probes (ICMP/TCP/HTTP), tabelas de roteamento + `ip rule` PBR ([Spec 12](./specs/12-routing-multiwan-sdwan.md)) | 3 |
| **Operação & Resiliência** | Packet Capture, pfTop, **Config History**, Anti-Lockout | **FortiView**, Live Sessions, **Config Revision** | TUI `ratatui` multi-aba, JSON/Syslog/Prometheus, revisions & dead-man's switch ([Spec 13](./specs/13-observability-config-tui.md)) | 2–3 |
