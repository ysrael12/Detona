# Spec 13 — Observability, Config Management & TUI Dashboard

- **Inspiração:** pfSense *Diagnostics, Packet Capture & Config History* · FortiGate *FortiView, Log & Config Revision / Safe Revert*
- **Crate Alvo:** `detona-obs` + `detona-cli::tui` (evolução de `src/interface_selector.rs` e `src/tcp_sniffer.rs`)
- **Fase:** Fase 2 (Config Revisions + Rollback) · Fase 3 (TUI Dashboard, Syslog, Prometheus)

---

## 1. Objetivo

Garantir operação segura, auditável e transparente de um firewall de borda em produção: visibilidade em tempo real via TUI (`ratatui`), logs estruturados para SIEM, métricas operacionais e gerenciamento de configuração com proteção contra lockout.

---

## 2. Subcomponentes

### 2.1 Pipeline de Logging & Telemetria
- **Não-bloqueante:** eventos produzidos pelo `NFLOG` listener, `NFQUEUE`/DPI, DoS detector e Multi-WAN probes são enviados por um canal *bounded* com política *drop-oldest* + contador `dropped_log_events` (o dataplane nunca bloqueia esperando disco/rede).
- **Sinks Plugáveis:**
  1. **JSONL local** (`/var/log/detona/events.jsonl`) com rotação por tamanho/tempo;
  2. **Syslog remoto (RFC 5424 over UDP/TCP/TLS)** para SIEM (Wazuh, Graylog, Elastic);
  3. **Prometheus Exporter** (`/metrics` na interface `MGMT`): `detona_packets_total{zone,action,rule_id}`, `detona_bytes_total`, `detona_conntrack_sessions`, `detona_gateway_rtt_ms{gateway}`, `detona_dos_bans_active`.

**Pacotes na prática (`v0.6`):** o daemon lê o grupo NFLOG 10 e gera um evento `traffic` com origem, destino, interfaces, ação e motivo.
- Políticas registram com `log = true`. A ação padrão e os descartes embutidos (`rpf`, `bogon`, `anomaly`, `invalid_state`, `strict_tcp`, `max_per_src`, `intra_zone`) seguem `defaults.log_default_deny`. Feeds e limites de DoS sempre registram; origens já bloqueadas, nunca.
- Pacotes que só diferem na porta de origem viram um evento com `packets`. São no máximo 200 fluxos por segundo; o excedente vira um `traffic_suppressed`, cuja contagem é um mínimo.
- Esses eventos vão para `traffic.jsonl`, para que uma varredura não empurre a auditoria para fora de `events.jsonl`.
- Só um programa lê cada grupo: com `ulogd` no grupo 10, o daemon avisa e tenta de novo a cada 30 s.
- `detona events` mostra os últimos 1.000 eventos, guardados em memória.

### 2.2 Config Manager, Diff & Anti-Lockout (*Dead-Man's Switch*)
- **Validação prévia (`detona validate`):** checa sintaxe TOML, referências de zonas/aliases/schedules, conflitos de NAT, `ip_forward` e uRPF.
- **Diff legível (`detona diff`):** exibe exatamente quais políticas, sets e regras NAT serão adicionadas, removidas ou alteradas antes do commit.
- **Versionamento automático:** a cada `apply` bem-sucedido, grava snapshot imutável em `/var/lib/detona/revisions/<timestamp>-<hash>.toml` com metadados (usuário, mensagem, diff).
- **Safe Apply / Dead-Man's Switch (`detona apply --confirm-timeout 60`):**
  1. Aplica o novo ruleset atomicamente;
  2. Inicia um temporizador de `60s` no daemon;
  3. Se o operador conseguir manter acesso e executar `detona confirm`, a revisão é consolidada;
  4. Caso contrário (ex.: errou a regra SSH e perdeu acesso remoto), quem aplicou (daemon ou CLI) restaura a última revisão **confirmada em disco** ao fim dos `60s`, tentando de novo se falhar.

**Na prática (`v0.6`):** `apply` usa o daemon quando ele responde no socket; senão, o próprio comando guarda o prazo. Terminal fechado não conta como confirmação, `Ctrl+C` e `SIGTERM` revertem, e `SIGHUP` é ignorado. `rollback` volta à última revisão confirmada com conteúdo diferente da atual.

### 2.3 TUI Dashboard Unificada (`ratatui`) & Console Setup Wizard
Evolução direta do `InterfaceSelector` atual para dois modos operacionais em terminal:
- **Bootstrap & Recuperação (`detona setup`):** wizard interativo de 5 etapas que configura interfaces/zonas, **porta da Web UI**, **conta admin (Argon2id)**, **MFA TOTP (QR Code + verificação)** e **VPN WireGuard `wg-mgmt` (QR Code / `.conf`)** — detalhado na [Spec 16](./16-web-ui-auth-mfa-and-tui-wizard.md).
- **Dashboard Operacional (`detona tui`):** painel de borda com 6 abas (navegáveis por `1..6` ou `Tab`):

| Aba | Conteúdo | Atalhos |
| :--- | :--- | :--- |
| `[1] Overview` | Throughput RX/TX por zona (sparklines), status dos links Multi-WAN (RTT/perda), sessões ativas, top IPs bloqueados | `r` refresh |
| `[2] Live Traffic` | Stream em tempo real de decisões (`ACCEPT`/`DROP`/`REJECT`), zonas, regra, L7 (`SNI`/`DNS`) | `Space` pausar, `/` filtrar |
| `[3] Policies` | Lista de regras zone-to-zone com `hits`, `bytes`, `last_hit`, destaque para regras zeradas | `e` toggle, `R` reload |
| `[4] Sessions` | Tabela Conntrack ativa (origem, destino, NAT, estado TCP, app L7, bytes) | `/` buscar, `k` encerrar sessão |
| `[5] Security` | Alertas DPI/IPS, IPs em `@autobanned` (DoS/PortScan) e status dos Threat Feeds | `u` desbanir IP, `f` forçar update |
| `[6] Capture` | Captura de pacotes sob demanda (seleção de interface + filtro BPF + export `.pcap`, substituindo `tcp_sniffer.rs`) | `s` iniciar/parar, `w` salvar `.pcap` |

---

## 3. Modelo de Dados de Evento (Rust)

```rust
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "category", rename_all = "snake_case")]
pub enum SecurityEvent {
    Traffic {
        ts_unix_ms: u64,
        rule_id: Option<u32>,
        action: String,
        reason: String,
        src_zone: Option<String>,
        dst_zone: Option<String>,
        proto: String,
        src_ip: IpAddr,
        src_port: Option<u16>,
        dst_ip: IpAddr,
        dst_port: Option<u16>,
        bytes: usize,
        l7_info: Option<String>,
    },
    DosAlert {
        ts_unix_ms: u64,
        policy: String,
        src_ip: IpAddr,
        kind: String, // "syn_flood" | "port_scan" | ...
        banned_for_secs: u64,
    },
    GatewayTransition {
        ts_unix_ms: u64,
        gateway: String,
        from: String,
        to: String,
        rtt_ms: f32,
        loss_pct: f32,
    },
    ConfigAudit {
        ts_unix_ms: u64,
        revision_id: String,
        action: String, // "apply" | "confirm" | "auto_rollback" | "manual_rollback"
        actor: String,
        detail: Option<String>, // motivo, quando a reversão falha
    },
}
```

---

## 4. Exemplo de Configuração (TOML)

```toml
[observability.logging]
jsonl_path = "/var/log/detona/events.jsonl"
max_file_mb = 100
max_rotations = 10
syslog_target = "192.168.10.50:514"

[observability.metrics]
enabled = true
listen_addr = "192.168.10.1:9108" # apenas na interface LAN/MGMT!

[config_management]
revisions_dir = "/var/lib/detona/revisions"
max_revisions = 50
default_confirm_timeout_secs = 60
```

---

## 5. Critérios de Aceite & Testes

1. **Teste de Dead-Man's Switch:** aplicar configuração simulada com `confirm_timeout = 2s`, não confirmar, e verificar que a revisão confirmada é restaurada automaticamente e que isso é registrado como `auto_rollback`.
2. **Teste de Backpressure:** injetar 100.000 eventos com sink lento e confirmar que o produtor não bloqueia e contabiliza `dropped_log_events` corretamente.
3. **Teste de Renderização TUI:** usar `ratatui::backend::TestBackend` para validar a renderização de todas as 6 abas em tamanhos de terminal padrão (`80x24` e `120x40`) sem panic.
