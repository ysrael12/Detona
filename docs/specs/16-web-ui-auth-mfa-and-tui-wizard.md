# Spec 16 — Web UI, Autenticação/MFA & TUI Bootstrap Wizard

- **Inspiração:** pfSense *WebConfigurator + Console Setup Menu* · FortiGate *FortiOS Web GUI + 2FA*
- **Crates Alvo:** `detona-web` (API Axum + SPA embarcada) · `detona-cli::tui::wizard` (evolução de `src/interface_selector.rs`)
- **Fase:** Fase 2 (TUI Setup Wizard + Auth/MFA + API base) · Fase 3 (Web UI completa)

---

## 1. Objetivo

Fornecer uma **interface gráfica Web (Web UI)** moderna para administrar e monitorar o firewall de borda, cujo **bootstrap inicial e recuperação de emergência** são feitos diretamente pela **TUI (`ratatui`)** no console/SSH — configurando porta da Web UI, conta administradora, **MFA (TOTP) obrigatório** e o túnel **WireGuard de gerência (`wg-mgmt`)**.

---

## 2. Fluxo do TUI Setup Wizard (`detona setup` / primeiro boot)

Ao rodar `detona setup` (ou detectar que ainda não existe setup concluído em `/var/lib/detona/state.json`), a TUI conduz o administrador por 5 etapas sequenciais em `ratatui`:

| Etapa | O que configura | Validações & Segurança |
| :---: | :--- | :--- |
| **1. Interfaces & Zonas** | Seleciona interfaces `WAN`, `LAN`, `DMZ` e (opcional) `MGMT` | Reaproveita/evolui o `InterfaceSelector` atual exibindo IP, MAC e estado `UP/DOWN`. |
| **2. Web UI & Bind** | Porta TCP da UI (padrão `8443`), TLS (certificado autoassinado ECDSA P-256 gerado automaticamente ou caminho de cert customizado) e modo de bind (`vpn_only` padrão ou `vpn_and_mgmt`) | Proíbe bind direto em `0.0.0.0` ou zona `WAN` por padrão (exige flag explícita `--allow-insecure-wan-ui` com alerta vermelho). |
| **3. Conta Admin** | Nome de usuário (evitar `root`), senha forte com confirmação | Exige mínimo 12 caracteres; armazena apenas hash **Argon2id** com salt aleatório em `/var/lib/detona/auth.db` (`0600`). |
| **4. MFA (TOTP — RFC 6238)** | Gera segredo TOTP de 160 bits, exibe **QR Code Unicode/ASCII** + segredo Base32 + **8 Recovery Codes** descartáveis | Exige que o admin digite um código TOTP de 6 dígitos válido **antes** de avançar (garante que o app autenticador foi sincronizado corretamente!). |
| **5. VPN WireGuard (`wg-mgmt`)** | Porta UDP (padrão `51820`), sub-rede (`10.250.0.0/24`), endpoint público da WAN e nome do primeiro peer | Gera chaves X25519, exibe **QR Code WireGuard** + salva `.conf` temporário opcional (com opção de deletar após cópia), grava `detona.toml` e aplica com confirmação. |

> **Modo Recuperação no Console TUI:** caso o admin perca o celular do MFA ou esqueça a senha, o console local (ou acesso privilegiado na zona `MGMT`) permite rodar `detona setup --reset-admin` / `detona setup --reset-mfa` / `detona setup --add-vpn-peer` com registro obrigatório em `SecurityEvent::ConfigAudit`.

---

## 3. Arquitetura da Web UI (`detona-web`)

- **Servidor HTTP/HTTPS:** **Rust + Axum + Tokio + Rustls** (TLS 1.3 mínimo ou TLS 1.2+ com ciphers modernos).
- **Frontend embarcado:** HTML gerado em Rust com HTMX e Three.js, embutidos no próprio binário via `rust-embed` (zero dependência de Nginx/Node em produção!).
- **Bind estrito por interface/IP:** o listener `TcpListener` faz bind exclusivamente no IP da interface `wg-mgmt` (ex.: `10.250.0.1:8443`) — e opcionalmente no IP da `MGMT` física — **nunca** em `0.0.0.0` por padrão, garantindo defesa em profundidade (camada de socket + camada `nftables`).
- **Comunicação com `detona-daemon`:** todas as mutações passam pelo `ConfigManager` do daemon (via IPC ou in-process), preservando validação, revisões e **Safe Apply com countdown na UI** (modal de confirmação de 60s com barra de progresso: se o navegador perder conexão com a UI, o daemon reverte automaticamente!).

---

## 4. Segurança de Autenticação, MFA & Sessões

### 4.1 Modelo de Dados (Rust)
```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiBindPolicy {
    VpnOnly,      // padrão: somente IP da interface wg-mgmt (ex.: 10.250.0.1)
    VpnAndMgmt,   // wg-mgmt + zona MGMT local
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebUiConfig {
    pub enabled: bool,
    pub port: u16,                     // padrão: 8443
    pub bind_policy: UiBindPolicy,     // padrão: VpnOnly
    pub tls_cert_path: String,         // ex.: "/var/lib/detona/certs/ui.crt"
    pub tls_key_path: String,          // ex.: "/var/lib/detona/certs/ui.key" (0600)
    pub session_idle_timeout_secs: u64,// padrão: 900 (15 min)
    pub session_max_lifetime_secs: u64,// padrão: 28800 (8h)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthPolicyConfig {
    pub mfa_required: bool,            // padrão: true
    pub max_failed_logins: u8,         // padrão: 5
    pub lockout_duration_secs: u64,    // padrão: 600 (10 min)
    pub totp_issuer: String,           // padrão: "Detona Firewall"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUserRecord {
    pub username: String,
    pub password_argon2_hash: String,
    pub totp_secret_base32: String,     // Base32 em arquivo 0600; cifrar em repouso ficou para depois (Spec 18, D4)
    pub recovery_code_hashes: Vec<String>, // Argon2id, uso único
    pub mfa_enrolled: bool,
    pub updated_at_unix: u64,
}
```

### 4.2 Controles de Segurança Obrigatórios
1. **Login em 2 Fatores (2 passos):**
   - `POST /api/v1/auth/login` valida `username + password` (Argon2id em tempo constante) → emite `mfa_challenge_token` efêmero (TTL 120s, escopo exclusivo para MFA).
   - `POST /api/v1/auth/mfa/verify` valida código TOTP (RFC 6238, janela ±1 step de 30s, proteção contra replay do último step usado!) ou recovery code (invalidado imediatamente após uso) → emite cookie de sessão `HttpOnly; Secure; SameSite=Strict`.
2. **Proteção contra Brute-Force:** rate limit por IP/peer VPN + bloqueio temporário da conta após `max_failed_logins` tentativas falhas + auditoria `SecurityEvent::AuthAlert`.
3. **Proteção CSRF & Headers:** token CSRF em todas as requisições mutáveis (`POST`/`PUT`/`PATCH`/`DELETE`), `Content-Security-Policy` estrita, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.

---

## 5. Funcionalidades da Interface Gráfica (Web UI)

| Seção da Web UI | Recursos |
| :--- | :--- |
| **Dashboard (FortiView)** | Gráficos em tempo real (WebSocket) de throughput por zona, status Multi-WAN (RTT/loss), CPU/RAM, sessões Conntrack, top IPs bloqueados e alertas recentes. |
| **Interfaces & Zonas** | Visualização de interfaces físicas/VLANs, atribuição a zonas (`WAN`/`LAN`/`DMZ`/`MGMT`/`VPN_MGMT`), uRPF e bogons. |
| **Políticas & Objetos** | Editor visual de políticas zone-to-zone (reordenação, toggle, contadores de hits/bytes em tempo real), Aliases, Services e Schedules. |
| **NAT & Roteamento** | Gestão de Masquerade/SNAT, Port Forwarding (VIP), Hairpin NAT, Gateways Multi-WAN e regras SD-WAN. |
| **Segurança (NGFW)** | Threat Feeds, GeoIP, DoS Policies, lista de IPs em `@autobanned` (com botão *Unban*), perfis DPI/SNI/DNSBL e QoS. |
| **VPN (WireGuard)** | Status do túnel (`last handshake`, `rx/tx` por peer), criação de novos peers com **QR Code / download `.conf`** e revogação em 1 clique. |
| **Diagnóstico & Revisões** | Tabela de sessões Conntrack com *Kill Session*, Live Traffic Stream, Packet Capture `.pcap`, histórico de revisões com **Diff visual**, **Safe Apply (timer 60s)** e **Rollback**. |

---

## 6. Exemplo de Configuração (TOML)

```toml
[web_ui]
enabled = true
port = 8443
bind_policy = "vpn_only"
tls_cert_path = "/var/lib/detona/certs/ui.crt"
tls_key_path = "/var/lib/detona/certs/ui.key"
session_idle_timeout_secs = 900
session_max_lifetime_secs = 28800

[auth]
mfa_required = true
max_failed_logins = 5
lockout_duration_secs = 600
totp_issuer = "Detona Firewall"
```

---

## 7. Critérios de Aceite & Testes

1. **TUI Wizard:** teste automatizado com `ratatui::backend::TestBackend` percorrendo as 5 etapas (interface, porta UI, admin, verificação TOTP válida vs. inválida, geração WireGuard + QR Code).
2. **Auth & MFA:** testes de integração Axum comprovando:
   - Senha correta sem MFA não concede acesso a `/api/v1/policies` (`401`);
   - Reuso do mesmo código TOTP no mesmo intervalo de 30s é rejeitado (anti-replay);
   - Recovery code funciona uma única vez e falha na segunda tentativa;
   - 5 tentativas erradas acionam lockout temporário (`429`).
3. **Isolamento de Bind:** com `bind_policy = "vpn_only"`, confirmar via `ss -tlnp` que a porta `8443` escuta **somente** no IP da `wg-mgmt` (jamais em `0.0.0.0` ou IP da `WAN`).
4. **Safe Apply via Web UI:** aplicar regra via API com `confirm_timeout = 5s`, não chamar `/api/v1/config/confirm` e verificar rollback automático.
