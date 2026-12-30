# ADR-0001: Data Plane híbrido (`nftables` + `NFQUEUE` + `libpcap`) sem eBPF na v1

- **Status:** aceita
- **Data:** 2026-12-30
- **Escopo:** `detona-backend`, `detona-dpi`, `detona-cli`
- **Spec:** [06-enforcement-backends.md](../../../specs/06-enforcement-backends.md), [10-dpi-app-control-dns-sni.md](../../../specs/10-dpi-app-control-dns-sni.md)

## Contexto

O código atual do Detona observa tráfego via `tcpdump` (`src/tcp_sniffer.rs`) e `libpcap`/`AF_PACKET` (`src/filters/src/capture.rs`), o que permite apenas modo passivo (*dry-run*), sem capacidade real de bloquear ou traduzir (NAT) pacotes. Para atuar como firewall de borda em Linux, precisamos de enforcement real no dataplane.

Ao mesmo tempo, conforme registrado em `Planning.md`, escrever programas de kernel em eBPF/XDP (`no_std`, restrições do verifier do kernel, builds separados de bytecode) adicionaria alta complexidade prematura nas primeiras fases do projeto.

## Decisão

Adotar uma arquitetura de **Data Plane híbrido Linux-nativo** por trás da trait `EnforcementBackend`:

1. **`NftablesBackend`:** enforcement principal L3/L4 stateful, NAT (SNAT/DNAT/Masquerade), meters DoS e sets $O(1)$ nativamente no kernel.
2. **`NfqueueBackend`:** usado seletivamente apenas para fluxos que exigem inspeção L7/DPI (DNS, TLS SNI, HTTP Host) em Rust `std`, sempre com flag `queue bypass`.
3. **`DryRunBackend` (`libpcap`):** mantido para auditoria sem impacto, testes de regressão offline com `.pcap` e diagnósticos.
4. **`XdpBackend` (`aya`):** adiado para a Fase 4 como implementação opcional da mesma trait, focado em drop de blocklists/DDoS em line-rate.

## Consequências

- **Positivas:**
  - Todo o código v1 permanece em Rust `std`, facilitando testes unitários, ergonomia de crates (`etherparse`, `ipnet`, `dashmap`) e velocidade de entrega.
  - Aproveita `nf_conntrack`, NAT e sets otimizados já maduros no kernel Linux.
  - A abstração `EnforcementBackend` permite plugar XDP no futuro sem reescrever `detona-core`.
- **Negativas:**
  - Proteção contra DDoS volumétrico extremo (> milhões de pps) fica limitada ao ponto de entrada do Netfilter até a Fase 4 (XDP).
  - Pacotes enviados ao `NFQUEUE` sofrem cópia kernel↔userspace (mitigada pelo offload via `ct mark` descrito na ADR-0004).

## Alternativas consideradas

- **eBPF/XDP desde o dia 1 (`aya`)** — rejeitada para v1: exige `no_std`, reimplementação manual de conntrack/NAT em BPF maps e curva de depuração elevada no verifier.
- **Firewall 100% userspace via `AF_PACKET` / TUN/TAP** — rejeitada: `AF_PACKET` não bloqueia pacotes nativamente, e TUN/TAP introduz latência e overhead de cópia em 100% do tráfego de borda.
- **Wrapper de CLI `iptables`** — rejeitada: `iptables` é legado no Linux moderno, não possui commits atômicos limpos nem tabelas `inet` unificadas IPv4+IPv6 como o `nftables`.
