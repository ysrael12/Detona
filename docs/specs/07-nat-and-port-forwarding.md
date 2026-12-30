# Spec 07 — NAT & Port Forwarding (SNAT, DNAT/VIP, 1:1, Hairpin)

- **Inspiração:** pfSense *NAT (Outbound, Port Forward, 1:1, NAT Reflection)* · FortiGate *Virtual IPs (VIP) & IP Pools*
- **Crate Alvo:** `detona-net::nat`
- **Fase:** Fase 2

---

## 1. Objetivo

Fornecer tradução completa de endereços e portas de borda para permitir que redes privadas (`LAN`/`DMZ`) acessem a internet compartilhando IPs públicos (`Masquerade`/`SNAT`) e que serviços internos sejam publicados de forma controlada (`DNAT`/`VIP` e `1:1 NAT`).

---

## 2. Tipos de NAT Suportados

1. **Masquerade (Outbound dinâmico):** ideal para links WAN com IP dinâmico (DHCP/PPPoE).
2. **SNAT / IP Pool (Outbound estático):** traduz `src_cidr` para um IP público fixo ou pool de IPs públicos (com modo *overload* ou *round-robin*).
3. **DNAT / Port Forwarding (Virtual IP):** redireciona tráfego da `WAN` (ex.: `:443`) para um host interno na `DMZ` (`10.20.0.10:8443`), com opção de gerar automaticamente a regra `forward` associada (estilo pfSense *"Associated filter rule"*).
4. **1:1 NAT:** mapeamento bidirecional completo entre um IP público dedicado e um IP privado na `DMZ`.
5. **Hairpin NAT (NAT Reflection):** permite que clientes da `LAN` acessem um serviço publicado pelo seu IP público externo sem precisar de Split-DNS.

---

## 3. Modelo de Dados (Rust)

```rust
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NatRule {
    Masquerade {
        id: u32,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        out_zone: ZoneName,
        src_cidr: IpNet,
    },
    Snat {
        id: u32,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        out_zone: ZoneName,
        src_cidr: IpNet,
        pool_start: IpAddr,
        pool_end: Option<IpAddr>,
    },
    PortForward {
        id: u32,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        in_zone: ZoneName,
        protocol: Protocol, // Tcp ou Udp
        external_ip: Option<IpAddr>, // None = qualquer IP da interface de entrada
        external_ports: PortRange,
        internal_ip: IpAddr,
        internal_port: Option<u16>,  // None = preserva porta original
        auto_filter_rule: bool,      // cria regra forward automaticamente
        hairpin_nat: bool,
    },
    OneToOne {
        id: u32,
        name: String,
        #[serde(default = "default_true")]
        enabled: bool,
        wan_zone: ZoneName,
        external_ip: IpAddr,
        internal_ip: IpAddr,
    },
}
```

---

## 4. Exemplo de Configuração (TOML)

```toml
[[nat]]
id = 1
type = "masquerade"
name = "Saída Internet LAN"
out_zone = "WAN"
src_cidr = "192.168.10.0/24"

[[nat]]
id = 2
type = "port_forward"
name = "Publicar Reverse Proxy DMZ"
in_zone = "WAN"
protocol = "tcp"
external_ports = { start = 443, end = 443 }
internal_ip = "10.20.0.10"
internal_port = 8443
auto_filter_rule = true
hairpin_nat = true
```

---

## 5. Compilação para `nftables` & Cuidados de Borda

- **DNAT** é avaliado em `prerouting` **antes** da decisão de roteamento e da chain `forward`. Portanto, na chain `forward`, o `dst_ip` já é o `internal_ip` (`10.20.0.10`) e `dst_port` já é `8443`! O compilador de políticas deve levar isso em conta ao gerar a `auto_filter_rule` ou validar conflitos.
- **Hairpin NAT** requer um par de regras: `dnat` em `prerouting` para tráfego vindo da `LAN` com destino ao `external_ip` + `masquerade` em `postrouting` quando `iifname == oifname` (evitando roteamento triangular).
- **Segurança:** se `enable_ipv4_forwarding` estiver `false` no sysctl e houver regras de NAT ativas, `detona validate` deve reportar erro explícito.

---

## 6. Critérios de Aceite & Testes

1. Em topologia `netns` (`lan <-> gw <-> wan`): cliente na `lan` alcança servidor na `wan`, e servidor enxerga o IP da interface `wan` do gateway (`Masquerade`).
2. Cliente na `wan` conecta na porta `443` do `gw` e alcança serviço escutando na `8443` da `dmz` (`PortForward`).
3. Validar que `PortForward` sem `auto_filter_rule` e sem política `forward` correspondente continua bloqueado pela política `default drop`.
