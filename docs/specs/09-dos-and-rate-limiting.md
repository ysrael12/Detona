# Spec 09 — DoS Protection & Rate Limiting

- **Inspiração:** pfSense *Max-Src-Conn / Synproxy / Limiters* · FortiGate *DoS Policy & Anomaly Sensor*
- **Crate Alvo:** `detona-intel::dos`
- **Fase:** Fase 3

---

## 1. Objetivo

Proteger o firewall de borda e os serviços publicados na `DMZ` contra ataques volumétricos e de exaustão de estado (SYN flood, UDP flood, ICMP flood, connection exhaustion e port scanning), combinando rate-limiting nativo no kernel (`nftables` meters) com heurística de auto-ban temporário.

---

## 2. Mecanismos de Mitigação

1. **Camada Kernel (`nftables` meters — alta velocidade):**
   - **SYN Flood:** limitar novos `TCP SYN` por IP de origem (pps + burst) e habilitar `net.ipv4.tcp_syncookies = 1` ou `nft synproxy` para VIPs expostos na `DMZ`.
   - **UDP / ICMP Flood:** limitar taxa de pacotes por IP de origem (`limit rate over X/second`).
   - **Concurrent Connection Limit:** `ct count over N` por IP de origem para serviços sensíveis (ex.: SSH/HTTPS na DMZ).
   - **Auto-Ban Dinâmico no Kernel:** IPs que violarem o threshold são adicionados automaticamente ao set `@autobanned_v4` / `@autobanned_v6` com `timeout` nativo (`add @autobanned_v4 { ip saddr timeout 15m }`).
2. **Camada Heurística (Userspace — Port Scan Detector):**
   - Monitora eventos de pacotes descartados (`NFLOG`) ou stream de metadados.
   - Mantém janela deslizante por `src_ip` contando portas de destino distintas tocadas (`vertical scan`) e IPs internos distintos tocados na mesma porta (`horizontal sweep`).
   - Ao exceder o limiar, insere o `src_ip` no set `@autobanned_v4` via `sync_dynamic_set()` e emite alerta de segurança.

---

## 3. Modelo de Dados (Rust)

```rust
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateThreshold {
    pub packets_per_sec: u32,
    pub burst: u32,
    pub action: DosAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DosAction {
    LogOnly,      // modo aprendizado / tuning
    DropExcess,   // descarta apenas excedente
    AutoBan,      // bloqueia o IP inteiro por auto_ban_secs
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortScanConfig {
    pub window_secs: u64,
    pub distinct_ports_threshold: u16, // ex.: 20 portas em 10s
    pub distinct_hosts_threshold: u16, // ex.: 15 hosts em 10s
    pub action: DosAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DosPolicy {
    pub name: String,
    pub zone: ZoneName,
    pub syn_flood: Option<RateThreshold>,
    pub udp_flood: Option<RateThreshold>,
    pub icmp_flood: Option<RateThreshold>,
    pub max_conns_per_ip: Option<u32>,
    pub enable_synproxy: bool,
    pub port_scan: Option<PortScanConfig>,
    pub auto_ban_secs: u64,
    pub allowlist: Vec<IpNet>, // NUNCA banir gateways, DNS, monitores ou MGMT!
}
```

---

## 4. Exemplo de Configuração (TOML)

```toml
[[dos_policies]]
name = "wan_edge_protection"
zone = "WAN"
auto_ban_secs = 900
enable_synproxy = true
max_conns_per_ip = 150
allowlist = ["192.168.10.0/24", "1.1.1.1/32"]

[dos_policies.syn_flood]
packets_per_sec = 50
burst = 100
action = "auto_ban"

[dos_policies.icmp_flood]
packets_per_sec = 10
burst = 20
action = "drop_excess"

[dos_policies.port_scan]
window_secs = 10
distinct_ports_threshold = 20
distinct_hosts_threshold = 15
action = "auto_ban"
```

---

## 5. Regras de Segurança & Operação

- **Allowlist Imutável:** qualquer IP presente em `allowlist` ou na zona `MGMT` jamais entra no set `@autobanned_*`.
- **Modo `LogOnly`:** permite calibrar thresholds em produção antes de ativar `AutoBan` (evita falsos positivos com clientes atrás de CGNAT).
- **Desbanimento Manual:** CLI (`detona dos unban <ip>`) e atalho na TUI para remover um IP banido imediatamente.

---

## 6. Critérios de Aceite & Testes

1. Simular varredura de 25 portas distintas em 5s a partir de um IP externo: detector classifica como `VerticalPortScan` e aciona `AutoBan`.
2. Simular a mesma varredura a partir de um IP na `allowlist`: confirmar que não há banimento.
3. Validar em `netns` que flood SYN acima do limite aciona o meter do `nftables` e bloqueia o atacante sem afetar outro cliente legítimo simultâneo.
