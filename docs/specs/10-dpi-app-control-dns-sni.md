# Spec 10 — DPI, App Control & DNS/SNI Filtering (NGFW L7)

- **Inspiração:** pfSense *Suricata/Snort + Unbound DNSBL* · FortiGate *Application Control, Web/DNS Filter & IPS*
- **Crate Alvo:** `detona-dpi`
- **Fase:** Fase 3

---

## 1. Objetivo

Realizar inspeção de camada 7 (L7) em fluxos selecionados pelo **Policy Engine** (via `NFQUEUE` no modo ativo ou via `libpcap` no modo dry-run), identificando domínios e aplicações através de metadados legíveis em trânsito (**DNS**, **TLS ClientHello SNI/ALPN/JA3**, **HTTP Host**, **SSH banner**) **sem necessidade de interceptação/decriptação TLS (MITM)**.

---

## 2. Arquitetura de Alta Eficiência (Inspect-Once + Kernel Offload)

```mermaid
flowchart LR
    PKT["Pacote Forward (com inspect_profile)"] --> MARK{"ct mark == CLASSIFIED?"}
    MARK -->|"Sim (Fast Path)"| KERNEL["Segue 100% no Kernel"]
    MARK -->|"Não (Primeiros N pacotes)"| NFQ["NFQUEUE -> detona-dpi (Rust)"]
    NFQ --> PARSE["Parsers L7: DNS / TLS SNI / HTTP / SSH"]
    PARSE --> MATCH{"Bloqueado por Domínio/App/Assinatura?"}
    MATCH -->|"Sim"| DROP["NF_DROP + ct mark=BLOCKED + Alerta"]
    MATCH -->|"Não e Classificado (ou > N pkts)"| ALLOW["NF_ACCEPT + ct mark=CLASSIFIED"]
```

- Somente os primeiros pacotes com payload (ex.: `max_packets_to_inspect = 5`) vão ao userspace.
- Depois que o `ClientHello` ou query `DNS` é inspecionado e liberado, o fluxo recebe `ct mark = CLASSIFIED` e os gigabytes seguintes fluem a velocidade nativa do kernel.

---

## 3. Modelo de Dados (Rust)

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L7Observation {
    DnsQuery {
        tx_id: u16,
        qname: String,
        qtype: u16,
    },
    TlsClientHello {
        sni: Option<String>,
        alpn: Vec<String>,
        tls_version: u16,
        ja3_hash: Option<String>,
    },
    HttpRequest {
        method: String,
        host: Option<String>,
        path: String,
        user_agent: Option<String>,
    },
    SshBanner {
        banner: String,
    },
    BitTorrentHandshake,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectProfile {
    pub name: String,
    pub max_packets_to_inspect: u8,          // padrão: 5
    pub block_domains: Vec<String>,          // suporta wildcard "*.tiktok.com"
    pub domain_feeds: Vec<String>,           // feeds DNSBL do Módulo 08
    pub block_apps: Vec<String>,             // ex.: ["bittorrent", "doh_public"]
    pub block_ja3: Vec<String>,              // fingerprints TLS de malware conhecidos
    pub block_plaintext_http: bool,
    pub dns_sinkhole_ip: Option<std::net::IpAddr>, // resposta sintética em vez de timeout
    pub log_all_l7: bool,                    // auditoria de domínios acessados (SNI/DNS)
}

pub enum DpiVerdict {
    AllowAndOffload { observation: L7Observation },
    NeedMorePackets,
    Block { reason: String, observation: L7Observation },
}
```

---

## 4. Parsers Obrigatórios (Rust Seguro, Zero `unsafe`)

1. **DNS (RFC 1035):** decodificação de labels com proteção contra ponteiros de compressão em loop (máximo de saltos = 8).
2. **TLS ClientHello (RFC 5246 / 8446):** parse do record layer (`0x16`), handshake (`0x01`), cipher suites, extensões (`0x0000` SNI, `0x0010` ALPN) e cálculo opcional do hash **JA3** (MD5 de versão, ciphers, extensões, curvas e formatos de ponto).
3. **HTTP/1.x:** extração de método, path e header `Host` sem alocar além dos primeiros 2 KB.
4. **Assinaturas simples de App Control:** BitTorrent (`\x13BitTorrent protocol`), SSH banner (`SSH-2.0-`), detecção de DoH para IPs públicos conhecidos (ex.: bloquear bypass de DNS na LAN).
5. **Matching de Domínios:** estrutura *reversed-label suffix trie* para match $O(\text{len(domain)})$ com suporte a wildcards (`*.doubleclick.net`) mesmo com 200.000 domínios de DNSBL.

---

## 5. Exemplo de Configuração (TOML)

```toml
[[inspect_profiles]]
name = "corp_web_filter"
max_packets_to_inspect = 5
block_domains = ["*.ads.example.com", "*.torproject.org"]
domain_feeds = ["abusech_urlhaus_domains", "hagezi_tif", "phishing_army", "oisd_big"]
ja3_feeds = ["abusech_sslbl_ja3"] # ver catálogo gratuito em configs/feeds.presets.toml
block_apps = ["bittorrent"]
block_ja3 = []
block_plaintext_http = false
log_all_l7 = true
```

---

## 6. Critérios de Aceite & Testes

1. **Fuzzing / Robustez:** rodar `cargo test` com payloads truncados, aleatórios e ponteiros DNS cíclicos garantindo zero panics.
2. **Extração Real:** validar extração de `SNI` e `ALPN` a partir de capturas `.pcap` reais de handshakes TLS 1.2 e TLS 1.3.
3. **Suffix Trie:** confirmar que `*.example.com` bloqueia `a.b.example.com` e `example.com`, mas **não** bloqueia `notexample.com`.
4. **Offload:** confirmar que após `AllowAndOffload`, pacotes subsequentes do mesmo fluxo não são reenviados ao `NFQUEUE`.
