# Spec 12 — Edge Routing, Multi-WAN & SD-WAN

- **Inspiração:** pfSense *Gateways, Gateway Groups & Policy Routing* · FortiGate *SD-WAN (SLA Probes, Steering & Failover)*
- **Código:** `detona-core::routing` (schema e escolha), `detona-net::routing` (rotas), `detona-backend::nft_edge` (marcação) e `detona-daemon::probes`
- **Fase:** Fase 3

---

## 1. Objetivo

Gerenciar rotas estáticas, múltiplos links de internet (**Multi-WAN**), monitoramento contínuo de qualidade de link (**SLA Health Probes**), **failover automático** e **Policy-Based Routing (PBR)** para direcionar tráfego específico pelo link mais adequado.

---

## 2. Como funciona

1. **Sondas:** um handshake TCP/443 para cada alvo de `sla.targets`, pela interface e tabela de rotas do próprio link. Uma resposta de qualquer alvo basta, inclusive porta fechada. O estado muda após `down_threshold` falhas ou `recovery_threshold` sucessos.
2. **Rotas:** uma tabela por link (`table_id`), escolhida por `fwmark`. Redes conectadas continuam na tabela `main`. Rotas e regras levam `proto 222`, e só essas são alteradas.
3. **Último recurso:** se a tabela `main` ficar sem rota padrão, as tabelas dos links são consultadas por ordem de tier. Sem isso, a queda da interface principal derrubaria também o link reserva.
4. **Escolha:** a chain `wan_steer` marca cada conexão nova. As existentes ficam no seu link enquanto ele funciona. Quando ele cai, passam para outro, e o NAT é refeito.
5. **Entrada:** uma conexão que chega por um link é respondida por ele.

Estratégias: `failover_by_tier`, `weighted_load_balance` (entre links do menor tier disponível) e `lowest_latency`. Links `Degraded` só são usados quando não há nenhum `Up`. O tráfego sem regra SD-WAN usa `failover_by_tier`.

---

## 3. Configuração

```toml
[routing]
enabled = true

[[routing.gateways]]
name = "fibra"
interface = "eth0"
gateway_ip = "203.0.113.1"
tier = 1
weight = 3
fwmark = 257
table_id = 101
sla = { targets = ["1.1.1.1", "9.9.9.9"], interval_secs = 5, timeout_ms = 1000, down_threshold = 3, recovery_threshold = 5 }

[[routing.gateways]]
name = "lte"
interface = "eth1"
gateway_ip = "198.51.100.1"
tier = 2
weight = 1
fwmark = 258
table_id = 102

[[routing.rules]]
name = "voip"
dst_port = 5060
strategy = "lowest_latency"
candidate_gateways = ["fibra", "lte"]
```

- As interfaces precisam de `rp_filter` 0 ou 2. Com `rpf_mode = "loose"` na zona WAN, o Detona ajusta isso. Com `strict`, não altera o kernel, e o daemon avisa no log se o valor for 1.
- Só funciona com o daemon rodando: um `apply` local avisa que `[routing]` e `[qos]` não terão efeito.
- `gateway_ip` é obrigatório, portanto PPPoE e gateway obtido por DHCP variável não são suportados.
- `src_cidr` e `dst_port` são os únicos critérios das regras. `dst_port` vale para TCP e UDP.

---

## 4. Testes

`tests/netns/run_gateway_lab.sh` usa o daemon real e dois provedores: failover por perda de sinal e por queda da interface, retorno, fluxo UDP existente, regra SD-WAN, resposta pelo link de entrada, balanceamento 3:1 e limpeza ao desativar.
