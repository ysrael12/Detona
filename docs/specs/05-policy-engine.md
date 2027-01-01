# Spec 05 — Policy & Rule Engine

- **Inspiração:** pfSense *Firewall Rules & Floating Rules* · FortiGate *Firewall Policies (Zone-to-Zone)*
- **Crate Alvo:** `detona-core::engine` (evolução de `src/filters/src/engine.rs` e `rules.rs`)
- **Fase:** Fase 1

---

## 1. Objetivo

Avaliar políticas de segurança orientadas a **zonas e direção** (`LAN -> WAN`, `WAN -> DMZ`, `LAN -> Firewall`), suportando `Accept`, `Drop` e `Reject`, logging independente da ação, contadores atômicos de hits/bytes, schedules, perfis L7/QoS e atualização atômica sem interrupção do dataplane.

---

## 2. Responsabilidades

1. **Separação de `Action` e `log`:** corrigir o design atual onde `Action::Log` encerrava a avaliação; agora `log: bool` é ortogonal à decisão (`Accept`/`Drop`/`Reject`).
2. **Hierarquia de Avaliação (Firewall de Borda):**
   1. **Anti-Lockout Rule** (opcional, gerada automaticamente para SSH/gerência na zona `MGMT`/`LAN` quando `allow_mgmt_input = true`).
   2. **Floating / Global Rules** (regras aplicadas antes das zonas, ex.: bloqueio de Threat Feeds, permissão global de ICMP diagnostic).
   3. **Conntrack Fast-Path** (`Established`/`Related` → `Accept`; `Invalid` → `Drop`).
   4. **Zone-to-Zone / Direction Policies** (avaliação ordenada `first-match-wins`).
   5. **Implicit Default Policy** (`Drop` por padrão, configurável para `log_default_deny = true`).
   **Semântica de direção** (vale para o `Engine` e para o compilador `nftables`):
   - Sem `direction`, a regra vale em `input`, `forward` e `output`. Uma regra `accept` nessa condição e sem `dst_zone` também libera tráfego para o próprio firewall, e a validação avisa.
   - Tráfego `input` não tem `dst_zone`; tráfego `output` não tem `src_zone` nem `interface`. Regras que exigem isso nunca casam, e a validação avisa.
   - `schedule` é avaliado em UTC.
3. **Compilação & Indexação:** pré-compilar referências de Aliases/Grupos em estruturas rápidas (`IpNetworkTable`, vetores ordenados de `PortRange`) gerando um `CompiledPolicySet` imutável.
4. **Hot-Reload Lock-Free:** trocar o `CompiledPolicySet` em runtime via `ArcSwap` sem locks bloqueantes por pacote.
5. **Contadores por Regra:** contabilizar `hits` (`AtomicU64`), `bytes` (`AtomicU64`) e `last_hit_epoch` para auditoria e identificação de regras mortas (*unused rules*).

---

## 3. Modelo de Dados (Rust)

```rust
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicU64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectMode {
    TcpReset,
    IcmpPortUnreachable,
    IcmpAdminProhibited,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    Accept,
    Drop,
    Reject { mode: RejectMode },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchList<T> {
    #[serde(default)]
    pub invert: bool, // negação: "!lan_corp"
    pub items: Vec<T>, // vazio = Any
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: u32,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub floating: bool,
    pub direction: Option<Direction>, // Forward, Input, Output
    pub src_zone: Option<ZoneName>,
    pub dst_zone: Option<ZoneName>,
    pub src_addr: MatchList<String>,  // nomes de AddressObject ou CIDRs inline
    pub dst_addr: MatchList<String>,
    pub services: MatchList<String>,  // nomes de ServiceObject
    pub schedule: Option<String>,
    pub action: Action,
    #[serde(default)]
    pub log: bool,
    pub inspect_profile: Option<String>,
    pub shaper_profile: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub action: Action,
    pub matched_rule_id: Option<u32>,
    pub should_log: bool,
    pub inspect_profile: Option<String>,
    pub shaper_profile: Option<String>,
    pub reason: DecisionReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionReason {
    AntiLockout,
    FloatingPolicy,
    ConntrackEstablished,
    ConntrackInvalid,
    ZonePolicy,
    PacketAnomaly,
    DefaultDeny,
}

pub struct RuleCounters {
    pub packets: AtomicU64,
    pub bytes: AtomicU64,
    pub last_hit_unix_secs: AtomicU64,
}
```

---

## 4. Exemplo de Configuração (TOML)

```toml
[[policies]]
id = 100
name = "LAN para Internet (Web + DNS com DPI)"
direction = "forward"
src_zone = "LAN"
dst_zone = "WAN"
src_addr = { items = ["lan_corp"] }
dst_addr = { items = [] } # Any
services = { items = ["https_alt", "dns_any"] }
schedule = "expediente"
action = { type = "accept" }
log = true
inspect_profile = "corp_web_filter"
shaper_profile = "standard_users"

[[policies]]
id = 200
name = "WAN para DMZ Web"
direction = "forward"
src_zone = "WAN"
dst_zone = "DMZ"
src_addr = { items = [] }
dst_addr = { items = ["dmz_web"] }
services = { items = ["https_alt"] }
action = { type = "accept" }
log = true
```

---

## 5. Critérios de Aceite & Testes

1. Regra com `log = true` e `action = Accept` retorna `Decision { action: Accept, should_log: true, matched_rule_id: Some(id), .. }`.
2. Regras com `enabled = false` são ignoradas na compilação e não geram custo em runtime.
3. Negação (`invert = true`) funciona corretamente para IPs, CIDRs e listas de serviços.
4. Validador detecta IDs duplicados e alerta sobre regras sombreadas (*shadowed rules*) por uma regra anterior mais ampla.
5. Teste de concorrência: múltiplas threads avaliando pacotes enquanto outra realiza `reload()` via `ArcSwap` sem data race ou bloqueio.
