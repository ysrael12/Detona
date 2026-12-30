# Spec 12 — Edge Routing, Multi-WAN & SD-WAN

- **Inspiração:** pfSense *Gateways, Gateway Groups & Policy Routing* · FortiGate *SD-WAN (SLA Probes, Steering & Failover)*
- **Crate Alvo:** `detona-net::routing`
- **Fase:** Fase 3

---

## 1. Objetivo

Gerenciar rotas estáticas, múltiplos links de internet (**Multi-WAN**), monitoramento contínuo de qualidade de link (**SLA Health Probes**), **failover automático** e **Policy-Based Routing (PBR)** para direcionar tráfego específico pelo link mais adequado.

---

## 2. Responsabilidades

1. **Monitoramento de Gateways (SLA Probes):**
   - Enviar probes periódicos (ICMP Echo, TCP handshake ou HTTP HEAD) vinculados explicitamente à interface/IP de cada WAN (`SO_BINDTODEVICE`).
   - Calcular métricas em janela deslizante: **latência (RTT médio/p95)**, **jitter** e **perda de pacotes (%)**.
   - Máquina de estados por gateway: `Up` → `Degraded` (violou SLA de latência/perda) → `Down` (perda crítica) → `Up` (com histerese para evitar *flapping*).
2. **Tabelas de Roteamento & PBR no Kernel Linux:**
   - Criar uma tabela de roteamento dedicada por WAN (ex.: tabela `101` para `wan1`, tabela `102` para `wan2`) via `rtnetlink`.
   - Configurar `ip rule` baseada em `fwmark` (`fwmark 0x101 lookup 101`, `fwmark 0x102 lookup 102`).
   - Garantir **session stickiness** (persistência de conexão): o `nftables` salva o `fwmark` no `ct mark` para que todos os pacotes de uma sessão TCP/HTTPS saiam sempre pelo mesmo link WAN!
3. **Estratégias de Multi-WAN:**
   - **Active/Backup (Failover por Tier):** usa `wan1` (tier 1); se `Down`, promove `wan2` (tier 2) e opcionalmente limpa sessões presas da `wan1` caída.
   - **Weighted Load Balancing:** distribui novas sessões proporcionalmente ao peso (`weight`) dos links saudáveis.
   - **Lowest Latency / Best SLA (SD-WAN):** escolhe dinamicamente o link com menor RTT/perda para aplicações sensíveis (ex.: VoIP/ERP).

---

## 3. Modelo de Dados (Rust)

```rust
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayStatus {
    Up,
    Degraded,
    Down,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlaProbeConfig {
    pub targets: Vec<IpAddr>,        // ex.: ["1.1.1.1", "8.8.8.8"]
    pub interval_ms: u64,            // ex.: 2000
    pub timeout_ms: u64,             // ex.: 1000
    pub max_latency_ms: u32,
    pub max_loss_percent: f32,
    pub down_threshold: u8,          // falhas consecutivas para marcar Down
    pub recovery_threshold: u8,      // sucessos consecutivos para voltar Up (anti-flap)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WanGateway {
    pub name: String,
    pub iface: String,
    pub next_hop: Option<IpAddr>,    // None para PPPoE/point-to-point
    pub route_table_id: u32,         // ex.: 101
    pub fwmark: u32,                 // ex.: 0x101
    pub tier: u8,                    // 1 = primário, 2 = backup
    pub weight: u16,                 // para load-balance
    pub probe: SlaProbeConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SteeringStrategy {
    FailoverByTier,
    WeightedLoadBalance,
    LowestLatency,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SdWanRule {
    pub name: String,
    pub src_addr: MatchList<String>,
    pub dst_addr: MatchList<String>,
    pub services: MatchList<String>,
    pub gateways: Vec<String>,
    pub strategy: SteeringStrategy,
}
```

---

## 4. Exemplo de Configuração (TOML)

```toml
[[routing.gateways]]
name = "wan_fibra"
iface = "eth0"
next_hop = "203.0.113.1"
route_table_id = 101
fwmark = 257
tier = 1
weight = 3
[routing.gateways.probe]
targets = ["1.1.1.1", "9.9.9.9"]
interval_ms = 2000
timeout_ms = 1000
max_latency_ms = 80
max_loss_percent = 5.0
down_threshold = 3
recovery_threshold = 5

[[routing.gateways]]
name = "wan_backup_4g"
iface = "eth1"
next_hop = "198.51.100.1"
route_table_id = 102
fwmark = 258
tier = 2
weight = 1
[routing.gateways.probe]
targets = ["8.8.8.8"]
interval_ms = 3000
timeout_ms = 1500
max_latency_ms = 150
max_loss_percent = 10.0
down_threshold = 3
recovery_threshold = 5

[[routing.sdwan_rules]]
name = "Trafego Corporativo Failover"
src_addr = { items = ["lan_corp"] }
dst_addr = { items = [] }
services = { items = [] }
gateways = ["wan_fibra", "wan_backup_4g"]
strategy = "failover_by_tier"
```

---

## 5. Critérios de Aceite & Testes

1. Testes unitários da máquina de estados de SLA comprovando histerese (`down_threshold` e `recovery_threshold`) sem flapping em perdas intermitentes.
2. Em laboratório `netns` com 2 links WAN (`gw` conectado a `wan1` e `wan2`): derrubar link `wan1` (`ip link set down`) e comprovar failover automático para `wan2` dentro de `down_threshold * interval_ms`.
3. Verificar que o tráfego de retorno em ambos os links não é descartado por uRPF (exigindo `rpf_mode = "loose"` validado no Módulo 01).
