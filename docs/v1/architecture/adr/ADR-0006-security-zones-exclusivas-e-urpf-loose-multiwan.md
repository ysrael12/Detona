# ADR-0006: Security Zones exclusivas por interface e uRPF `loose` para Multi-WAN

- **Status:** aceita
- **Data:** 2026-12-30
- **Escopo:** `detona-net`, `detona-core`
- **Spec:** [01-interfaces-and-zones.md](../../../specs/01-interfaces-and-zones.md), [12-routing-multiwan-sdwan.md](../../../specs/12-routing-multiwan-sdwan.md)

## Contexto

Em firewalls de borda com múltiplas interfaces físicas e VLANs, associar políticas diretamente a nomes de interface (`enp3s0.10`) dificulta portabilidade de configuração e aumenta a chance de erro humano. Por outro lado, permitir que uma mesma interface pertença a múltiplas zonas cria ambiguidade na resolução de políticas `src_zone -> dst_zone`.

Além disso, ao ativar Multi-WAN (dois links ISP com tabelas de roteamento distintas), o filtro anti-spoofing estrito do Linux (`rp_filter = 1`) descarta pacotes válidos de retorno que entram pela WAN secundária quando a rota padrão aponta para a WAN primária.

## Decisão

1. Adotar o modelo de **Security Zones exclusivas** (inspirado no FortiGate): cada interface física/VLAN/túnel pode pertencer a **no máximo uma** zona (`WAN`, `LAN`, `DMZ`, `MGMT`), com política configurável de `intra_zone_action` (padrão `drop` para isolamento entre membros da mesma zona, como múltiplas VLANs na DMZ).
2. Exigir e configurar `rpf_mode = "strict"` (`rp_filter = 1`) nas zonas internas (`LAN`/`DMZ`), mas recomendar/aplicar `rpf_mode = "loose"` (`rp_filter = 2`) na zona `WAN` sempre que houver mais de um gateway Multi-WAN configurado, emitindo aviso no `detona validate` em caso de conflito.

## Consequências

- **Positivas:**
  - Mapeamento determinístico `iface -> Option<ZoneName>` em $O(1)$ sem conflitos de precedência entre zonas.
  - Políticas portáveis entre diferentes hardwares (basta remapear `zones[].members`).
  - Evita bugs clássicos e silenciosos de descarte de tráfego em cenários Multi-WAN no Linux.
- **Negativas:**
  - Não permite sobreposição de grupos de interfaces nas políticas (casos avançados devem usar listas de zonas ou `AddressObject`s).
  - `rp_filter = 2` na WAN é ligeiramente menos restritivo contra IP spoofing que o modo strict (mitigado por `block_bogons = true` na zona `WAN`).

## Alternativas consideradas

- **Regras exclusivamente por nome de interface (estilo pfSense básico)** — rejeitada como abstração principal: acopla políticas ao hardware e multiplica regras quando há várias VLANs/WANs.
- **Grupos de interfaces sobrepostos (uma interface em N zonas)** — rejeitada: gera ambiguidade sobre qual conjunto de regras e qual `intra_zone_action` aplicar.
