# Spec 00 — Config Schema, CLI & IPC Contract

- **Inspiração:** pfSense *config.xml + Console Menu* · FortiGate *FortiOS CLI (`config`/`validate`/`commit`)* · Juniper *`commit confirmed`*
- **Crate Alvo:** `detona-cli` + `detona-core::config` (substitui `src/main.rs` e `src/filters/src/main.rs`)
- **Fase:** Fase 0 (CLI + Schema v1) · Fase 2 (Daemon IPC + Safe Apply)

---

## 1. Objetivo

Definir o contrato único de configuração declarativa (`detona.toml`), a árvore de subcomandos da CLI (`clap`), os códigos de saída determinísticos para automação/CI e o protocolo IPC entre `detona-cli`/`tui` e `detona-daemon`.

---

## 2. Layout de Diretórios no Host Linux

| Caminho | Permissão | Conteúdo |
| :--- | :---: | :--- |
| `/etc/detona/detona.toml` | `0640 root:detona` | Configuração ativa declarativa |
| `/etc/detona/conf.d/*.toml` | `0640 root:detona` | Fragmentos opcionais (ex.: `zones.toml`, `policies.toml`, `nat.toml`) |
| `/var/lib/detona/revisions/` | `0750 root:detona` | Snapshots imutáveis (`<ts>-<sha256>.toml`) para rollback |
| `/var/lib/detona/feeds/` | `0750 detona:detona` | Cache de Threat Feeds e bases `.mmdb` GeoIP |
| `/var/log/detona/events.jsonl` | `0640 detona:detona` | Log estruturado rotacionado |
| `/var/log/detona/traffic.jsonl` | `0640 detona:detona` | Pacotes registrados pelas regras, com rotação própria |
| `/run/detona/daemon.sock` | `0660 root:detona` | Unix Domain Socket JSON-RPC para CLI/TUI |

---

## 3. Árvore de Subcomandos CLI (`clap`)

```text
detona [OPTIONS] <COMMAND>

OPTIONS:
  -c, --config <PATH>    Caminho do detona.toml [padrão: /etc/detona/detona.toml]
  --json                 Saída estruturada em JSON (automação/scripts)
  -v, --verbose          Aumenta verbosidade de diagnóstico

COMMANDS:
  setup                  Inicia o TUI Setup Wizard (interfaces, porta UI, admin, MFA, WireGuard)
    --reset-admin             Redefine senha da conta administradora via console
    --reset-mfa               Reconfigura segredo TOTP + recovery codes via console
    --add-vpn-peer            Provisiona novo peer WireGuard exibindo QR Code / .conf
  validate               Valida sintaxe, referências, ciclos, uRPF, sysctl e nft dry-run
  diff                   Mostra diferença entre detona.toml e a revisão ativa no daemon
  apply                  Compila e aplica configuração atomicamente
    --confirm-timeout <SECS>  Habilita dead-man's switch [padrão: 60]
    --no-confirm              Aplica imediatamente sem aguardar confirmação
    --dry-run                 Apenas compila e imprime o ruleset/plano sem aplicar
  confirm                Cancela o timer de rollback e consolida a revisão ativa
  rollback [REVISION]    Reverte para a revisão anterior ou para um ID específico
  revisions              Lista histórico de revisões salvas com autor, data e hash
  status                 Exibe saúde do daemon, backend ativo, zonas, gateways e contadores
  observe <IFACE>        Modo passivo dry-run em interface live (substitui filters <iface>)
    --bpf <EXPR>              Filtro libpcap opcional (ex.: "tcp port 443")
  replay --pcap <FILE>   Avalia arquivo .pcap offline contra detona.toml e gera relatório
  sessions               Lista/filtra sessões Conntrack ativas
    kill <SESSION_ID>         Encerra uma sessão específica
  dos
    bans                      Lista IPs atualmente em @autobanned_v4/v6
    unban <IP>                Remove IP da lista de banimento
  vpn
    status                    Exibe status dos túneis WireGuard (handshakes, rx/tx)
    peer add <TUNNEL> <NAME>  Cria peer WireGuard exibindo QR Code / .conf
    peer revoke <TUNNEL> <ID> Revoga peer imediatamente no kernel
  tui                    Abre o Dashboard interativo ratatui em 6 abas
  daemon                 Inicia o processo detona-daemon (gerenciado pelo systemd)
```

---

## 4. Schema Raiz (`FirewallConfig`)

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallConfig {
    pub schema_version: u32, // obrigatório: 1
    pub system: SystemConfig,
    #[serde(default)]
    pub zones: Vec<SecurityZoneConfig>,
    #[serde(default)]
    pub objects: ObjectsConfig,
    #[serde(default)]
    pub conntrack: ConntrackConfig,
    #[serde(default)]
    pub policies: Vec<PolicyRule>,
    #[serde(default)]
    pub nat: Vec<NatRule>,
    #[serde(default)]
    pub threat_feeds: Vec<ThreatFeedConfig>,
    pub geoip: Option<GeoIpConfig>,
    #[serde(default)]
    pub dos_policies: Vec<DosPolicy>,
    #[serde(default)]
    pub inspect_profiles: Vec<InspectProfile>,
    #[serde(default)]
    pub qos: QosConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub observability: ObservabilityConfig,
    #[serde(default)]
    pub config_management: ConfigManagementConfig,
    #[serde(default)]
    pub web_ui: WebUiConfig,
    #[serde(default)]
    pub auth: AuthPolicyConfig,
    #[serde(default)]
    pub vpn: VpnConfig,
}
```

---

## 5. Validações Semânticas Obrigatórias (`detona validate`)

1. `schema_version == 1` (rejeitar versões incompatíveis com mensagem clara).
2. Nenhuma interface repetida em mais de uma `SecurityZone`.
3. Todas as referências (`src_zone`, `dst_zone`, `src_addr`, `dst_addr`, `services`, `schedule`, `inspect_profile`, `shaper_profile`, `gateways`) existem.
4. Ausência de ciclos em `AddressObject::Group` e `PortRange.start <= PortRange.end`.
5. IDs únicos em `policies` e `nat`.
6. Coerência de borda:
   - Se há `nat` ou regras `direction = "forward"`, exige `system.enable_ipv4_forwarding = true`.
   - Se há >1 gateway Multi-WAN e a zona `WAN` está com `rpf_mode = "strict"`, emite warning explícito.
   - Regras sombreadas (*shadowed*) por uma regra anterior mais ampla geram warning listando os dois IDs.

---

## 6. Códigos de Saída (Exit Codes)

| Código | Significado |
| :-: | :--- |
| `0` | Sucesso |
| `1` | Erro interno / I/O / IPC indisponível |
| `2` | Erro de uso / argumentos CLI inválidos |
| `3` | Erro de validação semântica da configuração (`detona validate` / `apply`) |
| `4` | Erro de permissão / capabilities Linux insuficientes |
| `5` | Falha ao aplicar no kernel (rollback automático acionado) |

---

## 7. Critérios de Aceite & Testes

1. Carregar um `detona.edge.example.toml` completo com todas as seções sem erro.
2. Testes unitários para cada regra de validação semântica garantindo que o código de saída é `3` e a mensagem aponta campo + ID exato.
3. `detona replay --pcap tests/pcaps/sample.pcap --json` retorna JSON válido com resumo `{ total, accepted, dropped, rejected, by_rule }` sem exigir privilégios root.
