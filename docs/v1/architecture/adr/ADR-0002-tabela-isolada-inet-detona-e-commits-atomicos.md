# ADR-0002: Tabela isolada `inet detona` e commits atômicos no `nftables`

- **Status:** aceita
- **Data:** 2026-12-30
- **Escopo:** `detona-backend`
- **Spec:** [06-enforcement-backends.md](../../../specs/06-enforcement-backends.md), [07-nat-and-port-forwarding.md](../../../specs/07-nat-and-port-forwarding.md)

## Contexto

Em servidores e gateways Linux, outros subsistemas (Docker, Podman, libvirt, Kubernetes, Fail2Ban, WireGuard scripts) frequentemente mantêm suas próprias tabelas no `nftables`. Além disso, recarregar regras linha a linha cria janelas de vulnerabilidade (*race conditions*) em que o firewall fica temporariamente aberto ou bloqueando tráfego válido.

## Decisão

1. O `NftablesBackend` gerencia **exclusivamente** a tabela `table inet detona` (família `inet`, cobrindo IPv4 e IPv6 no mesmo namespace).
2. É **proibido** emitir `flush ruleset` global.
3. Toda atualização de configuração ocorre em uma **única transação atômica** do kernel (recriação da tabela `inet detona` dentro do mesmo lote Netlink/`nft -j -f -`), de modo que falhas de sintaxe/validação abortam o lote inteiro preservando a versão ativa.
4. Atualizações frequentes (Threat Feeds, FQDNs resolvidos, auto-ban DoS) usam `sync_dynamic_set()` para atualizar apenas os *named sets* sem recriar as chains.

## Consequências

- **Positivas:**
  - Convive com segurança ao lado de Docker, libvirt e outros serviços do host.
  - Zero janela de exposição durante reloads de políticas.
  - `teardown()` limpo e determinístico (`delete table inet detona`).
- **Negativas:**
  - Prioridades de chains (`raw`, `dstnat`, `filter`, `srcnat`) precisam ser cuidadosamente escolhidas para interagir de forma previsível caso existam outras tabelas no host.

## Alternativas consideradas

- **Executar `flush ruleset` e assumir controle total do kernel** — rejeitada: destrói regras de containers/VMs e viola o princípio da menor surpresa.
- **Aplicar regras incrementalmente comando a comando (`nft add rule ...`)** — rejeitada: não é atômico e deixa o firewall em estado parcial em caso de erro no meio do carregamento.
