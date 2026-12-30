# Spec 01 — Interfaces, VLANs & Security Zones

- **Inspiração:** pfSense *Interfaces / VLANs / Interface Groups* · FortiGate *Security Zones*
- **Crate Alvo:** `detona-net::interfaces` (substitui `src/programs.rs`)
- **Fase:** Fase 1

---

## 1. Objetivo

Descobrir, monitorar e classificar todas as interfaces físicas, sub-interfaces VLAN (802.1Q), bridges e túneis (ex.: WireGuard) do firewall de borda, organizando-as em **Security Zones** (`WAN`, `LAN`, `DMZ`, `MGMT`) para que políticas e NAT sejam escritos em termos lógicos e não acoplados a nomes de hardware (`enp3s0`, `ens192`).

---

## 2. Responsabilidades

1. **Descoberta nativa via Netlink:** listar interfaces, índices (`ifindex`), MAC, endereços IPv4/IPv6 + prefixos, MTU, velocidade e estado operacional (`UP`/`DOWN`/`LOWER_UP`) sem invocar `ip -o link show`.
2. **Monitoramento reativo:** assinar eventos Netlink (`RTM_NEWLINK`, `RTM_DELLINK`, `RTM_NEWADDR`, `RTM_DELADDR`) para reagir a quedas de link WAN ou renovação de IP via DHCP/PPPoE.
3. **Security Zones:** agrupar interfaces em zonas exclusivas (cada interface pertence a no máximo **uma** zona, evitando ambiguidade).
4. **Higiene de Borda (Sysctl & Anti-Spoofing):**
   - Validar/configurar `net.ipv4.ip_forward = 1` (e IPv6 quando roteado).
   - Configurar **uRPF (Unicast Reverse Path Filtering)** por zona/interface (`rp_filter = 1` strict para single-WAN ou `2` loose para Multi-WAN assimétrico) e bloqueio opcional de redes bogon/privadas (RFC 1918) na `WAN`.

---

## 3. Modelo de Dados (Rust)

```rust
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ZoneName(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InterfaceKind {
    Physical,
    Vlan { parent_index: u32, vlan_id: u16 },
    Bridge,
    WireGuard,
    Loopback,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RpfMode {
    Disabled,
    Strict, // rp_filter = 1
    Loose,  // rp_filter = 2 (recomendado com Multi-WAN)
}

#[derive(Debug, Clone)]
pub struct NetworkInterface {
    pub index: u32,
    pub name: String,
    pub kind: InterfaceKind,
    pub mac: Option<[u8; 6]>,
    pub ipv4: Vec<Ipv4Net>,
    pub ipv6: Vec<Ipv6Net>,
    pub mtu: u32,
    pub is_up: bool,
    pub zone: Option<ZoneName>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityZoneConfig {
    pub name: ZoneName,
    pub members: Vec<String>,
    pub intra_zone_action: Action, // Drop por padrão (estilo FortiGate)
    pub block_bogons: bool,        // bloquear RFC1918/bogon vindo da WAN
    pub rpf_mode: RpfMode,
    pub allow_mgmt_input: bool,    // habilita regra anti-lockout (ex.: zona MGMT/LAN)
}

#[derive(Debug, Clone)]
pub enum NetEvent {
    LinkStateChanged { iface: String, is_up: bool },
    AddressAdded { iface: String, addr: ipnet::IpNet },
    AddressRemoved { iface: String, addr: ipnet::IpNet },
}
```

---

## 4. Exemplo de Configuração (TOML)

```toml
[system]
enable_ipv4_forwarding = true
enable_ipv6_forwarding = false

[[zones]]
name = "WAN"
members = ["eth0", "eth1"]
intra_zone_action = "drop"
block_bogons = true
rpf_mode = "loose"
allow_mgmt_input = false

[[zones]]
name = "LAN"
members = ["eth2", "eth2.10"]
intra_zone_action = "accept"
block_bogons = false
rpf_mode = "strict"
allow_mgmt_input = true

[[zones]]
name = "DMZ"
members = ["eth2.20"]
intra_zone_action = "drop"
block_bogons = false
rpf_mode = "strict"
allow_mgmt_input = false
```

---

## 5. Regras de Negócio & Validações

- Uma mesma interface **não pode** constar em duas zonas distintas (erro fatal na validação da config).
- Em modo `Strict` uRPF com Multi-WAN ativo, o validador deve emitir **warning** recomendando `Loose` para evitar descarte de rotas assimétricas.
- Interfaces não associadas a nenhuma zona caem em política implícita `Drop` no tráfego `forward` e `input` (exceto `lo`).

---

## 6. Critérios de Aceite & Testes

1. Listar interfaces reais do host Linux com MAC, IPs e MTU sem chamar binários externos.
2. Rejeitar configuração com interface duplicada entre zonas ou zona vazia referenciada por política.
3. Simular evento `AddressAdded` (DHCP WAN) e verificar notificação para recompilação de regras dependentes de IP da interface.
