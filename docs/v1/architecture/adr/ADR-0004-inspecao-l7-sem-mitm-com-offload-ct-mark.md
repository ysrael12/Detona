# ADR-0004: Inspeção L7 por metadados (DNS/SNI/HTTP) sem MITM com offload via `ct mark`

- **Status:** aceita
- **Data:** 2026-12-30
- **Escopo:** `detona-dpi`, `detona-backend`
- **Spec:** [10-dpi-app-control-dns-sni.md](../../../specs/10-dpi-app-control-dns-sni.md), [06-enforcement-backends.md](../../../specs/06-enforcement-backends.md)

## Contexto

Firewalls NGFW como FortiGate oferecem filtragem por domínio/aplicação (Web Filter, DNS Filter, App Control). Uma abordagem completa de TLS Inspection (SSL MITM) exige instalar uma CA corporativa confiável em todos os dispositivos da rede, lidar com *certificate pinning*, renovar certificados em tempo real e assumir risco elevado de privacidade e manutenção.

Adicionalmente, enviar 100% dos pacotes de um fluxo de alta taxa (ex.: download de gigabytes) para o userspace via `NFQUEUE` degradaria drasticamente o throughput do gateway.

## Decisão

1. Implementar inspeção L7 na v1 baseada exclusivamente em **metadados legíveis em trânsito** (sem decriptação TLS/MITM): **DNS queries** (RFC 1035), **TLS ClientHello** (`SNI`, `ALPN`, fingerprint `JA3`), **HTTP/1.x `Host`** e banners/assinaturas iniciais (`SSH`, `BitTorrent`).
2. Usar **inspect-once + kernel offload**: apenas pacotes de políticas com `inspect_profile` e `ct mark != CLASSIFIED` são enviados ao `NFQUEUE` (até `max_packets_to_inspect`, padrão 5). Assim que classificado como permitido, o worker Rust marca o fluxo com `ct mark = 0x100` e o restante do tráfego segue 100% no kernel.
3. Configurar todas as regras de `NFQUEUE` com `bypass` para impedir blackout de rede em caso de reinício do daemon.

## Consequências

- **Positivas:**
  - Zero necessidade de distribuir CA raiz nos clientes da LAN/BYOD e zero quebra de apps com certificate pinning.
  - Throughput próximo ao nativo do kernel em transferências longas após os primeiros pacotes do handshake.
  - Parsers L7 escritos em Rust seguro (zero `unsafe`) reduzem drasticamente a superfície de vulnerabilidades de corrupção de memória (vs. parsers em C).
- **Negativas:**
  - Não inspeciona URL paths ou payloads dentro de túneis HTTPS criptografados; tráfego com **ECH (Encrypted Client Hello)** oculta o SNI (mitigação parcial: controle via DNSBL e bloqueio opcional de DoH público).

## Alternativas consideradas

- **TLS MITM Proxy completo (SSL Deep Inspection)** — rejeitada para v1: complexidade operacional e de segurança desproporcional para a primeira versão; pode ser avaliado em fases futuras como módulo separado.
- **Rodar Suricata como processo externo gerenciado** — rejeitada como núcleo principal: perde a integração nativa em Rust/memória e aumenta consumo de RAM; pode ser suportado via integração externa opcional no futuro.
