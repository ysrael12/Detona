# Spec 08 — Threat Feeds, Blocklists & GeoIP

- **Inspiração:** pfSense *pfBlockerNG (IP/DNSBL/GeoIP)* · FortiGate *External Threat Feeds & Geography Objects*
- **Crate Alvo:** `detona-intel::feeds`
- **Fase:** Fase 3

---

## 1. Objetivo

Bloquear proativamente na borda tráfego originado de (ou destinado a) IPs maliciosos, botnets, C2s, scanners conhecidos e países/regiões configurados, mantendo atualização automática com custo $O(1)$ / $O(\log n)$ no dataplane.

---

## 2. Responsabilidades

1. **Ingestão de Feeds Externos:** baixar listas HTTPS periódicas nos formatos:
   - `PlainIpCidr` (um IP ou CIDR por linha, ignorando comentários `#`/`;` — ex.: Spamhaus DROP, FireHOL);
   - `Domains` / `HostsFile` (para alimentar o Módulo 10 — DNSBL/SNI);
   - `GeoIpMmdb` (bases MaxMind GeoLite2 / DB-IP `.mmdb` para extração de prefixos por código ISO-3166).
2. **Normalização & Agregação CIDR:** mesclar prefixos sobrepostos e contíguos (`ipnet::IpNet::aggregate`) para reduzir uso de memória no kernel e evitar conflitos no `nftables interval set`.
3. **Cache Resiliente:** salvar cada feed validado em `/var/lib/detona/feeds/<name>.cache` com `ETag`/`Last-Modified`. Se o download falhar ou exceder `max_entries`, manter o último snapshot bom e emitir alerta.
4. **Aplicação na Borda:**
   - **Inbound (`prerouting_raw`):** dropar tráfego da `WAN` vindo de IPs em blocklists antes mesmo de alocar entrada no `conntrack` (economiza CPU e RAM).
   - **Outbound (`forward`):** bloquear e gerar alerta de alta severidade quando um host interno da `LAN` tenta conectar a um IP de C2/botnet (sinal de máquina comprometida!).

---

## 3. Modelo de Dados (Rust)

```rust
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedFormat {
    PlainIpCidr,
    Domains,
    HostsFile,
    Ja3Csv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedDirection {
    InboundOnly,
    OutboundOnly,
    Both,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFeedConfig {
    pub name: String,
    pub url: String,
    pub format: FeedFormat,
    pub direction: FeedDirection,
    pub refresh_interval_secs: u64,
    pub action: Action,      // Drop ou Accept (modo audit com log = true)
    pub log: bool,
    pub max_entries: usize,  // guardrail contra feed corrompido
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoIpConfig {
    pub mmdb_path: String,
    pub blocked_countries_inbound: Vec<String>,  // ex.: ["KP", "IR"]
    pub allowed_countries_only: Option<Vec<String>>, // modo whitelist na WAN
}

pub struct CompiledIpFeed {
    pub name: String,
    pub ipv4_cidrs: Vec<ipnet::Ipv4Net>,
    pub ipv6_cidrs: Vec<ipnet::Ipv6Net>,
    pub updated_at_unix: u64,
    pub sha256: [u8; 32],
}
```

---

## 4. Exemplo de Configuração (TOML)

```toml
[[threat_feeds]]
name = "spamhaus_drop"
url = "https://www.spamhaus.org/drop/drop.txt"
format = "plain_ip_cidr"
direction = "both"
refresh_interval_secs = 21600
action = { type = "drop" }
log = true
max_entries = 50000

[geoip]
mmdb_path = "/var/lib/detona/GeoLite2-Country.mmdb"
blocked_countries_inbound = ["KP"]
```

---

## 5. Catálogo Embutido de Feeds Gratuitos (`configs/feeds.presets.toml`)

O Detona inclui um catálogo curado de **21 feeds 100% gratuitos (sem API key)** em [configs/feeds.presets.toml](../../configs/feeds.presets.toml), agrupados em 3 perfis para equilibrar segurança e baixos falsos positivos:

- **`security_core` (padrão recomendado):** Spamhaus DROP/DROPv6, FireHOL Level 1, Abuse.ch Feodo C2, Emerging Threats (Compromised & Block), CINSscore, Team Cymru Fullbogons IPv4/IPv6, Abuse.ch URLhaus, HaGeZi TIF, Phishing Army e Abuse.ch SSLBL JA3.
- **`privacy_and_ads` (opcional na LAN):** OISD Big, HaGeZi Multi, HaGeZi DoH-Bypass (evita bypass do DNS local) e StevenBlack Hosts.
- **`aggressive` (recomendado iniciar em modo audit):** FireHOL Level 2, Blocklist.de, GreenSnow e Tor Exit Nodes.
- **GeoIP gratuito:** suporte nativo a zonas CIDR do **IPdeny** (zero cadastro) e bases offline `.mmdb` (**DB-IP Lite** ou MaxMind GeoLite2).

---

## 6. Regras de Segurança & Guardrails

- **Proteção contra auto-bloqueio:** sempre subtrair (`exclude`) os CIDRs da zona `MGMT`, `LAN` e `allowlist` global antes de gravar o feed no set do kernel (impede que um feed corrompido contenha `0.0.0.0/0` ou `192.168.0.0/16` e derrube toda a rede!).
- **Limites de Download:** timeout HTTP explícito, tamanho máximo de payload (ex.: 50 MB) e validação TLS obrigatória.

---

## 7. Critérios de Aceite & Testes

1. Parser de `PlainIpCidr` lida com comentários `; SBL123` (formato Spamhaus), linhas vazias e linhas inválidas sem falhar o lote inteiro (registra warning com contagem de descartados).
2. Teste garantindo que um feed malicioso contendo `0.0.0.0/0` é rejeitado ou filtrado pela subtração da `allowlist`.
3. Agregação de 100.000 prefixos executa em < 100ms e atualiza o set no backend via `sync_dynamic_set()`.
