# Arquitetura — Detona Edge Firewall

Este documento descreve o estado atual da base de código do **Detona**, a arquitetura alvo para operação como **firewall de borda (gateway)** em Linux e a estratégia de modularização em Rust.

---

## 1. Diagnóstico do Código Atual

A base atual já separa TUI/captura (`detona`) do núcleo de parsing e regras (`filters`), com testes unitários sólidos em `filters`:

| Componente Atual | Estado Atual | Débito Técnico / Lacuna para Borda |
| :--- | :--- | :--- |
| `Cargo.toml` / `src/filters/Cargo.toml` | Crates separadas com path absoluto hardcoded e `Cargo.lock` duplicado | Converter em Cargo Workspace único; remover `tokio` não usado ou ativar features necessárias; conectar `detona` à crate `filters`. |
| `src/programs.rs` | Executa `ip -o link show` + Regex | Substituir por Netlink (`rtnetlink`/sysfs) para obter IPs, VLANs, MTU, MAC, gateways e eventos link-up/down. |
| `src/tcp_sniffer.rs` & `src/main.rs` | Spawna `tcpdump -l -i <iface>` | Trocar pelo motor nativo `filters` + backend de captura/observação integrado à TUI. |
| `src/interface_selector.rs` | TUI `ratatui` para escolher 1 interface | Evoluir para dashboard multi-aba com múltiplas interfaces/zonas (`WAN`, `LAN`, `DMZ`, `MGMT`). |
| `src/filters/src/package.rs` | Extrai IPv4/IPv6 + TCP/UDP/ICMP via `etherparse` | Faltam TCP flags (`SYN/ACK/FIN/RST`), ICMP type/code, VLAN 802.1Q, TTL, fragmentação, interface de entrada/saída e slice de payload L7. |
| `src/filters/src/rules.rs` & `utils_types.rs` | IP exato, `PortRange` sem validação, `Action::{Accept, Discard, Log}` | Faltam CIDRs (`IpNet`), zonas/direção (`Forward`/`Input`/`Output`), `Reject`, separação de `log: bool` da `Action`, `id`/`name`/`enabled`, negação (`!`) e aliases. |
| `src/filters/src/engine.rs` | Stateless linear $O(N)$ | Falta stateful tracking (Conntrack), retorno estruturado `Decision`, contadores por regra e hot-reload atômico (`ArcSwap`). |
| `src/filters/src/capture.rs` | Captura `libpcap` em dry-run (`WOULD ACCEPT/BLOCK`) | `AF_PACKET` apenas observa; um firewall de borda precisa de enforcement real no kernel (`nftables` + `NFQUEUE`). |

---

## 2. Arquitetura Alvo (Firewall de Borda)

Seguindo a decisão registrada em `Planning.md` de evitar eBPF/XDP nas primeiras fases para manter produtividade com Rust `std`, o Detona utiliza uma arquitetura **híbrida Linux-nativa** dividida em três planos:

```mermaid
flowchart TD
    subgraph Mgmt["Management Plane"]
        TUI["TUI Dashboard (ratatui)"]
        CLI["CLI (clap)"]
        API["REST / Unix Socket API (Futuro)"]
    end

    subgraph Ctrl["Control Plane (Rust Userspace)"]
        CFG["Config Manager + Revisions + Anti-Lockout"]
        NET["Interface, VLAN & Zone Manager (Netlink)"]
        OBJ["Objects, Aliases & Schedules"]
        INTEL["Threat Feeds, GeoIP & PortScan Detector"]
        RT["Multi-WAN Health Probes & PBR"]
        COMP["Policy & NAT Compiler"]
        ENG["Userspace Engine (Stateful + DPI/L7)"]
        OBS["Logger (JSON/Syslog/NFLOG) & Metrics"]
    end

    subgraph Data["Data Plane (Linux Kernel + Backends)"]
        NFT["nftables (table inet detona: input/forward/output/nat)"]
        CT["nf_conntrack (Fast-Path Stateful)"]
        NFQ["NFQUEUE (Inline L7 / DPI Verdict)"]
        TC["Linux tc (HTB / FQ_CoDel / CAKE)"]
        KRT["Kernel Routing Tables + ip rules (Multi-WAN)"]
        PCAP["AF_PACKET / libpcap (Dry-Run & Packet Capture)"]
        XDP["eBPF / XDP Backend (Fase Futura)"]
    end

    CLI --> CFG
    TUI --> CFG
    API --> CFG
    CFG --> COMP
    NET --> COMP
    OBJ --> COMP
    INTEL --> COMP
    RT --> KRT
    COMP -->|"Transação Atômica"| NFT
    COMP -->|"QoS Classes"| TC
    COMP -->|"Hot-Reload (ArcSwap)"| ENG
    NFT <--> CT
    NFT -->|"Fluxos com InspectProfile"| NFQ
    NFQ <-->|"NF_ACCEPT / NF_DROP + ct mark"| ENG
    PCAP -->|"Dry-Run / Replay .pcap"| ENG
    ENG --> OBS
    NFT -->|"NFLOG & Contadores"| OBS
    OBS --> TUI
    COMP -.->|"Plugável (Fase 4)"| XDP
```

---

## 3. Fluxo de Pacotes no Firewall de Borda (Packet Path)

Em um firewall de borda, a maioria do tráfego **atravessa** o equipamento (`forward`: `LAN → WAN`, `WAN → DMZ`, `LAN → DMZ`), além do tráfego destinado ao próprio firewall (`input`: SSH/TUI/DNS/ICMP) e originado por ele (`output`: atualização de threat feeds, probes Multi-WAN, Syslog).

```mermaid
flowchart LR
    NIC_IN["NIC Ingress (WAN/LAN/DMZ)"] --> URPF["Anti-Spoofing / uRPF & Scrubbing"]
    URPF --> PREROUTE["nft prerouting: Raw Threat Blocklist + DNAT (VIP/Port Forward)"]
    PREROUTE --> ROUTE{"Decisão de Roteamento (Kernel + PBR Multi-WAN)"}

    ROUTE -->|"Destino = Firewall"| INPUT["nft input: Anti-Lockout -> Conntrack -> Input Policies"]
    ROUTE -->|"Destino = Outra Rede"| FWD["nft forward: DoS/RateLimit -> Conntrack -> Zone-to-Zone Policies"]

    FWD -->|"Sem InspectProfile"| POSTROUTE
    FWD -->|"Com InspectProfile (ct mark != classified)"| NFQ_L7["NFQUEUE -> Rust DPI (DNS/TLS SNI/HTTP)"]
    NFQ_L7 -->|"NF_DROP"| DROP["Descarte + Log"]
    NFQ_L7 -->|"NF_ACCEPT + ct mark=classified"| POSTROUTE

    POSTROUTE["nft postrouting: SNAT / Masquerade + DSCP/Mark"] --> QOS["Linux tc (Traffic Shaping / QoS)"]
    QOS --> NIC_OUT["NIC Egress"]
```

### Princípios Fundamentais de Borda
1. **Isolamento de Tabela:** o Detona opera exclusivamente na tabela `inet detona` no `nftables`, nunca sobrescrevendo regras externas do sistema com `flush ruleset` global.
2. **Fail-Safe & Anti-Lockout:** regra automática de acesso de gerência na zona `MGMT` (opcionalmente configurável) + flag `bypass` nas regras `NFQUEUE` + confirmação com rollback automático (*dead-man's switch*).
3. **Offload de Fluxos Classificados:** no caminho L7 (`NFQUEUE`), apenas os primeiros pacotes de um fluxo (ex.: DNS query ou TLS ClientHello) vão para o userspace; após a decisão, o fluxo recebe `ct mark` e segue 100% no kernel.
4. **Testabilidade Determinística:** qualquer alteração no motor de políticas ou DPI pode ser validada offline contra arquivos `.pcap` reais sem precisar de privilégios de root.

---

## 4. Estrutura Alvo de Cargo Workspace

```text
Detona/
├── Cargo.toml                      # Workspace unificado
├── configs/
│   └── detona.edge.example.toml    # Exemplo completo de gateway WAN/LAN/DMZ
├── docs/
│   ├── README.md
│   ├── architecture.md
│   ├── roadmap.md
│   ├── feature-matrix.md
│   └── specs/                      # Especificações 01..13
├── crates/
│   ├── detona-core/                # PacketMeta, Objects, PolicyEngine, Conntrack (puro, sem I/O)
│   ├── detona-net/                 # Interfaces/VLANs/Zones (Netlink), NAT IR, QoS (tc), Multi-WAN PBR
│   ├── detona-backend/             # Trait EnforcementBackend + DryRun (pcap), Nftables, NFQUEUE
│   ├── detona-intel/               # Threat Feeds, GeoIP, DoS/PortScan detector
│   ├── detona-dpi/                 # Parsers L7 seguros (DNS, TLS SNI/JA3, HTTP Host, SSH)
│   ├── detona-obs/                 # Logging (JSON/Syslog/NFLOG), Prometheus, Config Revisions
│   └── detona-cli/                 # Binário principal (clap CLI + daemon + ratatui Dashboard)
└── tests/
    └── pcaps/                      # Capturas .pcap de regressão (SYN flood, SNI, DNS, NAT, etc.)
```
