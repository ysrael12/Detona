# Spec 09 — DoS Protection & Rate Limiting

- **Inspiração:** pfSense *Max-Src-Conn / Synproxy / Limiters* · FortiGate *DoS Policy & Anomaly Sensor*
- **Código:** `detona-core::dos` (schema) e `detona-backend::nft_edge` (regras)
- **Fase:** Fase 3

---

## 1. Objetivo

Proteger o firewall de borda e os serviços publicados na `DMZ` contra ataques volumétricos e de exaustão de estado (SYN flood, UDP flood, ICMP flood, connection exhaustion e port scanning), combinando rate-limiting nativo no kernel (`nftables` meters) com heurística de auto-ban temporário.

---

## 2. Como funciona

Tudo roda no kernel, em uma chain `prerouting_dos` da tabela `inet detona`, com um contador por endereço de origem:

- **SYN, UDP e ICMP:** `limit rate over X/second burst Y`.
- **Conexões simultâneas:** `ct count over N`.
- **Varredura de portas e hosts:** um set guarda os pares origem e destino já vistos na janela. Só o primeiro pacote para cada porta ou host consome o limite, que passa a contar destinos distintos, não pacotes. Uma varredura mais lenta que `limite / janela` não é detectada.
- **Bloqueio automático:** a origem entra em `@autobanned_v4` ou `@autobanned_v6` por `auto_ban_secs`. O bloqueio sobrevive a um novo `apply` e gera um evento `DOS`.

Cada set guarda no máximo 65.535 origens, para que um flood com origem falsificada não esgote a memória.

---

## 3. Configuração

```toml
[[dos]]
name = "borda_wan"
zone = "WAN"
auto_ban_secs = 900
max_conns_per_ip = 150
allowlist = ["192.0.2.10/32"]
syn_flood = { packets_per_sec = 50, burst = 100, action = "drop_excess" }
udp_flood = { packets_per_sec = 500, burst = 1000, action = "drop_excess" }
icmp_flood = { packets_per_sec = 10, burst = 20, action = "drop_excess" }
port_scan = { window_secs = 10, distinct_ports = 20, distinct_hosts = 15, action = "auto_ban" }
```

- **Ações:** `log_only` registra e deixa passar, `drop_excess` descarta o excedente, `auto_ban` bloqueia a origem.
- **Lista de permissão:** pares IPsec, gateways de `[routing]` e alvos das sondas entram automaticamente.
- **Cuidado com `auto_ban`:** a origem de um SYN ou de um pacote UDP pode ser falsificada. Um atacante consegue bloquear um endereço que você usa. Prefira `drop_excess` nos floods e inclua DNS e serviços essenciais em `allowlist`.
- **Desbloqueio:** `detona bans` lista e `detona bans --unban <ip>` remove.

`synproxy` não foi implementado. Para proteger a fila de conexões do próprio firewall, use `net.ipv4.tcp_syncookies = 1`.

---

## 4. Testes

`tests/netns/run_gateway_lab.sh` comprova, com o daemon real: bloqueio de varredura IPv4 e IPv6, gateway da WAN nunca bloqueado, desbloqueio, limite de SYN com lista de permissão, limite de conexões, `log_only` e `auto_ban` em UDP.
