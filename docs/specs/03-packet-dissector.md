# Spec 03 — Packet Dissector & Scrubbing (L2–L4 + Metadados L7)

- **Inspiração:** pfSense *PF Scrubbing* · FortiGate *Packet Normalization & Anomaly Detection*
- **Crate Alvo:** `detona-core::packet` (evolução de `src/filters/src/package.rs`)
- **Fase:** Fase 1

---

## 1. Objetivo

Extrair com **zero cópia do payload** todos os campos de camada 2, 3 e 4 necessários para avaliação stateful, classificação de zonas, detecção de ataques de varredura/malformação e encaminhamento para o módulo de DPI (L7).

---

## 2. Responsabilidades

1. **Suporte multi-encapsulamento:** Ethernet II, VLAN 802.1Q / QinQ, Raw IP (IPv4/IPv6), Linux Cooked SLL e SLL2.
2. **Extração L3/L4 completa:** endereços IP, TTL/Hop Limit, DSCP/ECN, flags de fragmentação IP, portas TCP/UDP, **TCP flags** (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`, `ECE`, `CWR`), número de sequência/ack TCP e `ICMP`/`ICMPv6` `(type, code)`.
3. **Zero-copy payload:** expor `payload: &'a [u8]` apontando diretamente para o buffer original da captura (`pcap` ou `NFQUEUE`).
4. **Packet Scrubbing / Detecção de Anomalias:** classificar pacotes malformados ou suspeitos de evasão antes do motor de políticas.

---

## 3. Modelo de Dados (Rust)

```rust
use bitflags::bitflags;
use std::net::IpAddr;

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct TcpFlags: u8 {
        const FIN = 0x01;
        const SYN = 0x02;
        const RST = 0x04;
        const PSH = 0x08;
        const ACK = 0x10;
        const URG = 0x20;
        const ECE = 0x40;
        const CWR = 0x80;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Input,   // destino = próprio firewall
    Output,  // origem = próprio firewall
    Forward, // atravessando o firewall (LAN <-> WAN <-> DMZ)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketAnomaly {
    TcpNullScan,       // flags == 0
    TcpXmasScan,       // FIN | PSH | URG
    TcpSynFin,         // SYN | FIN
    TcpSynRst,         // SYN | RST
    TinyFragment,      // fragmento IP suspeito para evasão de porta
    LandAttack,        // src_ip == dst_ip && src_port == dst_port
    ZeroTtl,
}

#[derive(Debug, Clone)]
pub struct PacketMeta<'a> {
    pub timestamp_ns: u64,
    pub direction: Option<Direction>,
    pub in_iface: Option<&'a str>,
    pub out_iface: Option<&'a str>,
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    pub vlan_id: Option<u16>,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub ttl: u8,
    pub dscp: u8,
    pub is_fragment: bool,
    pub protocol: Protocol,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp_flags: Option<TcpFlags>,
    pub icmp_type_code: Option<(u8, u8)>,
    pub total_len: usize,
    pub anomaly: Option<PacketAnomaly>,
    pub payload: &'a [u8],
}
```

---

## 4. Regras de Negócio & Segurança

- O parser **nunca pode entrar em panic** diante de pacotes truncados, corrompidos ou maliciosos (`etherparse::SlicedPacket` + slicing defensivo via `.get()`).
- Pacotes marcados com `anomaly.is_some()` podem ser descartados imediatamente na fase de normalização (configurável via `scrubbing.drop_anomalies = true`).
- Preservar os testes já existentes em `src/filters/src/package.rs` e `src/filters/src/capture.rs` (SYN real capturado, Ethernet, SLL, SLL2, pacotes truncados e garbage bytes).

---

## 5. Critérios de Aceite & Testes

1. Extrair corretamente `TcpFlags::SYN` do `IP_PACKET` real já presente nos testes unitários.
2. Detectar todos os cenários de `PacketAnomaly` (`NULL`, `XMAS`, `SYN+FIN`, `SYN+RST`, `LAND`).
3. Parsear frames Ethernet com tag VLAN 802.1Q (`EtherType 0x8100`) extraindo `vlan_id`.
4. Confirmar que `payload` retorna exatamente os bytes L7 sem alocação no heap.
