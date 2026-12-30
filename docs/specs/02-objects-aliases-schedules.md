# Spec 02 — Objects, Aliases & Schedules

- **Inspiração:** pfSense *Aliases & Schedules* · FortiGate *Address, Service & Schedule Objects*
- **Crate Alvo:** `detona-core::objects` (evolução de `src/filters/src/utils_types.rs`)
- **Fase:** Fase 1

---

## 1. Objetivo

Permitir que administradores definam endereços IP, sub-redes CIDR, faixas de IP, FQDNs, serviços (protocolo + portas) e janelas de horário como **objetos nomeados reutilizáveis**, eliminando duplicação de literais nas políticas de borda e facilitando manutenção.

---

## 2. Responsabilidades

1. **Address Objects:** representar hosts individuais, sub-redes IPv4/IPv6 (`ipnet::IpNet`), faixas (`start..=end`), FQDNs com resolução periódica em background, códigos de país GeoIP e grupos compostos.
2. **Service Objects:** encapsular protocolo (`TCP`, `UDP`, `ICMP`, `ICMPv6`, `Any`, número IP bruto) e listas de portas/ranges de origem e destino.
3. **Schedule Objects:** janelas recorrentes (dias da semana + horário) ou pontuais (data/hora início e fim) com suporte a fuso horário e virada de meia-noite (ex.: `22:00` → `06:00`).
4. **Compilação e Validação:** expandir grupos recursivos em conjuntos normalizados (detectando ciclos) e rejeitar valores inválidos (`PortRange { start > end }`, CIDR malformado, nome não encontrado).

---

## 3. Modelo de Dados (Rust)

```rust
use chrono::{NaiveDateTime, NaiveTime, Weekday};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self, ObjectError> {
        if start > end {
            return Err(ObjectError::InvalidPortRange { start, end });
        }
        Ok(Self { start, end })
    }
    pub fn single(port: u16) -> Self { Self { start: port, end: port } }
    pub fn contains(&self, port: u16) -> bool { port >= self.start && port <= self.end }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProtocolSpec {
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Number(u8),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AddressObject {
    Cidr { value: IpNet },
    Range { start: IpAddr, end: IpAddr },
    Fqdn { hostname: String, min_ttl_secs: u64 },
    GeoCountry { iso_code: String },
    InterfaceNet { iface: String }, // resolve dinamicamente para a sub-rede da interface!
    Group { members: Vec<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceObject {
    pub protocol: ProtocolSpec,
    #[serde(default)]
    pub src_ports: Vec<PortRange>, // vazio = any
    #[serde(default)]
    pub dst_ports: Vec<PortRange>, // vazio = any
    #[serde(default)]
    pub icmp_types: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScheduleObject {
    Recurring {
        days: Vec<Weekday>,
        start: NaiveTime,
        end: NaiveTime,
    },
    OneTime {
        start: NaiveDateTime,
        end: NaiveDateTime,
    },
}
```

---

## 4. Exemplo de Configuração (TOML)

```toml
[objects.addresses.lan_corp]
type = "cidr"
value = "192.168.10.0/24"

[objects.addresses.dmz_web]
type = "cidr"
value = "10.20.0.10/32"

[objects.addresses.github_api]
type = "fqdn"
hostname = "api.github.com"
min_ttl_secs = 300

[objects.addresses.admins]
type = "group"
members = ["lan_corp"]

[objects.services.https_alt]
protocol = "tcp"
dst_ports = [{ start = 443, end = 443 }, { start = 8443, end = 8443 }]

[objects.schedules.expediente]
kind = "recurring"
days = ["Mon", "Tue", "Wed", "Thu", "Fri"]
start = "08:00:00"
end = "18:30:00"
```

---

## 5. Regras de Negócio

1. **Detecção de Ciclos:** durante a compilação de `AddressObject::Group`, executar DFS com conjunto `visiting`; qualquer ciclo (`A -> B -> A`) retorna `ObjectError::CyclicGroup`.
2. **Resolução de FQDN:** um worker periódico consulta DNS para cada objeto `Fqdn`, mantém o último conjunto válido em caso de falha temporária e publica atualizações incrementais para o `NftablesBackend` (named sets) e para o motor em memória.
3. **Objeto `InterfaceNet`:** permite regras como *"toda a sub-rede da LAN"* sem hardcodar CIDRs, reagindo a `NetEvent::AddressAdded` do Módulo 01.

---

## 6. Critérios de Aceite & Testes

1. Testes unitários cobrindo: `PortRange` inválido, CIDR IPv4/IPv6, detecção de ciclo em grupos de 2 e 3 níveis, e `ScheduleObject` cruzando meia-noite (`22:00`–`06:00`).
2. Expansão de grupos aninhados gerando lista deduplicada de `IpNet`.
3. Lookup em `IpNetworkTable` (Radix Tree) para validação de performance em conjuntos com >10.000 prefixos.
