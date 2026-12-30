# Spec 11 — Traffic Shaping & QoS

- **Inspiração:** pfSense *Traffic Shaper (HFSC/CBQ/PRIQ) & Limiters* · FortiGate *Traffic Shaping Profiles*
- **Crate Alvo:** `detona-net::qos`
- **Fase:** Fase 3

---

## 1. Objetivo

Controlar largura de banda, reduzir *bufferbloat* e garantir prioridade para tráfego crítico (VoIP, videoconferência, SSH/gerência, DNS) nos links de borda (`WAN` upload/download), impedindo que downloads ou backups saturem o gateway.

---

## 2. Arquitetura (Integração `nftables` + Linux `tc`)

1. **Classificação (`nftables`):** políticas que referenciam `shaper_profile` marcam pacotes/fluxos com `meta mark set <class_id>` (e opcionalmente ajustam `DSCP`).
2. **Agendamento (`tc` via Netlink):**
   - **Egress (Upload na WAN):** qdisc raiz **HTB** (Hierarchical Token Bucket) com classes por prioridade + leaf qdisc **FQ_CoDel** (ou **CAKE** em modo simplificado para combate automático a bufferbloat).
   - **Ingress (Download na WAN):** aplicação na saída da interface `LAN` (ou via interface virtual `ifb0` para agregação de múltiplos links).
   - **Per-IP Limiters (estilo pfSense Limiters):** hash filter por IP de origem/destino (`/32`) ou `cake nat dual-srchost` / `dual-dsthost`, garantindo divisão justa de banda entre usuários da `LAN`.

---

## 3. Modelo de Dados (Rust)

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShaperMode {
    Shared,    // todo tráfego da política compartilha o teto
    PerClient, // limite justo por IP interno (LAN)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceBandwidth {
    pub iface: String,
    pub download_kbps: u64,
    pub upload_kbps: u64,
    pub overhead_bytes: Option<u8>, // ex.: PPPoE/VLAN overhead para CAKE
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShaperProfile {
    pub name: String,
    pub class_id: u16,              // mapeado para meta mark / HTB classid
    pub mode: ShaperMode,
    pub guaranteed_kbps: Option<u64>,
    pub max_kbps: u64,
    pub priority: u8,               // 1 (mais alta: VoIP/SSH) .. 7 (bulk)
    pub set_dscp: Option<u8>,       // ex.: 46 (EF) para tempo real
}
```

---

## 4. Exemplo de Configuração (TOML)

```toml
[[qos.interfaces]]
iface = "eth0" # WAN principal
download_kbps = 300_000
upload_kbps = 100_000

[[qos.profiles]]
name = "realtime_voip_mgmt"
class_id = 10
mode = "shared"
guaranteed_kbps = 10_000
max_kbps = 50_000
priority = 1
set_dscp = 46

[[qos.profiles]]
name = "guest_wifi_limit"
class_id = 30
mode = "per_client"
max_kbps = 15_000
priority = 6
```

---

## 5. Validações & Regras de Negócio

- A soma de `guaranteed_kbps` de todas as classes em uma interface **não pode** exceder a banda total configurada naquela interface (erro na validação).
- `max_kbps` deve ser `>= guaranteed_kbps` e `<= interface_bandwidth`.
- No `teardown()`, restaurar a qdisc padrão do kernel na interface.

---

## 6. Critérios de Aceite & Testes

1. Validador rejeita perfis cuja soma de banda garantida ultrapassa o link WAN ou com `priority` fora de `1..=7`.
2. Teste em `netns` com `iperf3` comprovando que o perfil `guest_wifi_limit` limita o fluxo ao teto configurado (±10%) enquanto o tráfego `priority = 1` mantém latência baixa sob carga.
