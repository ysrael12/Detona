# Spec 04 — Stateful Connection Tracking (Conntrack / Session Table)

- **Inspiração:** pfSense *PF State Table* · FortiGate *Session Table*
- **Crate Alvo:** `detona-core::conntrack`
- **Fase:** Fase 1 (userspace) · Fase 2 (integração kernel `nf_conntrack`)

---

## 1. Objetivo

Rastrear o estado de cada sessão ativa que atravessa ou termina no firewall de borda, permitindo automaticamente o tráfego de retorno sem regras manuais de volta, descartando pacotes fora de estado e fornecendo visibilidade em tempo real das conexões ativas.

---

## 2. Responsabilidades

1. **Lookup bidirecional $O(1)$:** associar pacotes da direção `original` e `reply` à mesma sessão usando 5-tuple `(proto, src_ip, src_port, dst_ip, dst_port)`.
2. **Máquina de Estados:**
   - **TCP:** `New (SYN)` → `SynSent` → `SynReceived` → `Established` → `FinWait` / `CloseWait` → `TimeWait` → `Closed` (ou `RST`).
   - **UDP:** pseudo-estado `Unreplied` (timeout curto, ex.: 30s) → `Assured` após resposta (timeout estendido, ex.: 120s).
   - **ICMP:** pareamento de Echo Request/Reply por `id` + endereços (timeout curto, ex.: 15s).
3. **Strict TCP Validation:** rejeitar novos fluxos TCP cujo primeiro pacote não tenha apenas `SYN` (ex.: `ACK` órfão ou `FIN` avulso), mitigando scans e injeção fora de estado.
4. **Proteção contra Exaustão de Tabela:** impor `max_total_sessions` e `max_sessions_per_src_ip`, além de garbage collector periódico.
5. **Ponte com Kernel (`nf_conntrack`):** no `NftablesBackend`, delegar o fast-path L3/L4 para o `nf_conntrack` nativo do Linux e ler a tabela via Netlink (`nfnetlink_conntrack`) para exibição na TUI e ação de *kill session*.

---

## 3. Modelo de Dados (Rust)

```rust
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: Protocol,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

impl FlowKey {
    pub fn reversed(&self) -> Self {
        Self {
            proto: self.proto,
            src_ip: self.dst_ip,
            src_port: self.dst_port,
            dst_ip: self.src_ip,
            dst_port: self.src_port,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    SynSent,
    SynReceived,
    Established,
    FinWait,
    CloseWait,
    TimeWait,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Tcp(TcpState),
    Udp { assured: bool },
    Icmp,
}

#[derive(Debug, Clone)]
pub struct SessionEntry {
    pub id: u64,
    pub original: FlowKey,
    pub reply: FlowKey, // pode diferir de original.reversed() quando há NAT
    pub state: SessionState,
    pub matched_rule_id: u32,
    pub src_zone: Option<ZoneName>,
    pub dst_zone: Option<ZoneName>,
    pub packets_orig: u64,
    pub packets_reply: u64,
    pub bytes_orig: u64,
    pub bytes_reply: u64,
    pub created_at: Instant,
    pub last_seen: Instant,
    pub l7_classified: bool,
    pub l7_label: Option<String>, // ex.: "TLS:github.com"
}

pub enum LookupResult {
    Established { session_id: u64, rule_id: u32, l7_classified: bool },
    New,
    Invalid(&'static str),
    TableFull,
}
```

---

## 4. Timeouts Padrão (Configuráveis)

```toml
[conntrack]
max_sessions = 100_000
max_sessions_per_src_ip = 2_000
strict_tcp = true
tcp_syn_sent_secs = 30
tcp_established_secs = 3600
tcp_fin_wait_secs = 60
tcp_time_wait_secs = 30
udp_unreplied_secs = 30
udp_assured_secs = 120
icmp_secs = 15
```

No kernel (`NftablesBackend`):
- `strict_tcp` e `max_sessions_per_src_ip` são regras em `input` e `forward`. A contagem por origem recomeça a cada `apply`.
- `max_sessions` e os tempos são escritos em `net.netfilter.nf_conntrack_*`, portanto valem para o host inteiro. Um `teardown` no mesmo processo devolve os valores anteriores.
- Valores zero são recusados na validação: o kernel os leria como "sem limite" ou "expira na hora".

---

## 5. Critérios de Aceite & Testes

1. Handshake TCP completo (`SYN` → `SYN+ACK` → `ACK` → dados → `FIN` → `ACK`) transita corretamente por todos os estados e autoriza o retorno sem regra explícita `WAN -> LAN`.
2. Pacote TCP `ACK` sem sessão prévia retorna `LookupResult::Invalid` quando `strict_tcp = true`.
3. Sweeper expira sessões ociosas usando relógio injetável (`Clock` trait) nos testes sem `sleep`.
4. Exceder `max_sessions_per_src_ip` bloqueia novas sessões apenas do IP infrator sem afetar outros clientes da LAN.
