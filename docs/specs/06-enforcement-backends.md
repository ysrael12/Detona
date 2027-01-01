# Spec 06 — Enforcement Backends (`DryRun`, `nftables`, `NFQUEUE`, futuro `XDP`)

- **Inspiração:** pfSense *PF Engine* · FortiGate *Kernel/NP Offload + IPS Engine*
- **Crate Alvo:** `detona-backend` (evolução de `src/filters/src/capture.rs`)
- **Fase:** Fase 2 (`DryRun`, `Nftables`, `Nfqueue`) · Fase 4 (`Xdp`)

---

## 1. Objetivo

Desacoplar a lógica de políticas do mecanismo de aplicação no sistema operacional, permitindo que o mesmo arquivo de configuração rode em **Dry-Run/Replay (`.pcap`)**, aplique **bloqueio e NAT reais no kernel via `nftables`**, envie fluxos seletivos para **DPI inline via `NFQUEUE`** e, futuramente, descarregue mitigação DDoS para **eBPF/XDP**.

---

## 2. Trait Unificada (`EnforcementBackend`)

```rust
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct ApplyReport {
    pub rules_installed: usize,
    pub sets_updated: usize,
    pub nat_rules_installed: usize,
    pub duration_ms: u64,
    pub warnings: Vec<String>,
}

pub trait EnforcementBackend: Send + Sync {
    fn name(&self) -> &'static str;
    /// Valida sintaxe/capacidades sem alterar o estado do kernel.
    fn dry_run_check(&self, snapshot: &CompiledFirewallConfig) -> Result<Vec<String>>;
    /// Aplica todo o snapshot de forma atômica.
    fn apply(&mut self, snapshot: &CompiledFirewallConfig) -> Result<ApplyReport>;
    /// Lê contadores por regra, ou `None` se o backend não os tem. A reversão é do Safe Apply (Spec 13).
    fn read_counters(&self) -> Result<Option<CounterSnapshot>>;
    /// Atualiza apenas um set dinâmico (ex.: Threat Feed / Auto-Ban / FQDN) sem recarregar tudo.
    fn sync_dynamic_set(&mut self, set_name: &str, entries: &[IpNet]) -> Result<()>;
    /// Remove a tabela/hooks gerenciados pelo Detona.
    fn teardown(&mut self) -> Result<()>;
}
```

---

## 3. Especificação de Cada Backend

### 3.1 `DryRunBackend` (`libpcap` / `AF_PACKET`)
- Evolução direta de `src/filters/src/capture.rs`.
- Opera em modo live (`observe_live`) ou offline (`observe_pcap_file`), rodando **Packet Dissector + Conntrack + Policy Engine + DPI** em memória e emitindo decisões `WOULD ACCEPT` / `WOULD DROP` / `WOULD REJECT` sem afetar tráfego real.
- Usado para auditoria pré-produção e testes de regressão automatizados com `.pcap`.

### 3.2 `NftablesBackend` (Enforcement Principal de Borda)
- Gerencia **exclusivamente** a tabela `table inet detona` (IPv4 + IPv6 unificados). Nunca executa `flush ruleset` global.
- **Estrutura de Chains gerada atomicamente:**
  - `chain prerouting_raw` (`type filter hook prerouting priority raw;`) — drop ultrarrápido de Threat Feeds e `@autobanned_v4/v6`.
  - `chain prerouting_nat` (`type nat hook prerouting priority dstnat;`) — DNAT / Port Forwarding / VIP.
  - `chain input` (`type filter hook input priority filter; policy drop;`) — loopback → Anti-Lockout → regras *floating* → `ct state established,related accept` → `ct state invalid drop` → regras `Input`.
  - `chain forward` (`type filter hook forward priority filter; policy drop;`) — regras *floating* → `ct state established,related accept` → `ct state invalid drop` → DoS meters → regras `Zone-to-Zone` (`iifname @zone_LAN oifname @zone_WAN ...`) → dispatch seletivo para `NFQUEUE`.
  - `chain output` (`type filter hook output priority filter; policy accept;` ou configurável).
  - `chain postrouting_nat` (`type nat hook postrouting priority srcnat;`) — Masquerade / SNAT / 1:1 NAT.
- **Fidelidade:** todo critério de uma regra vira expressão `nft` ou gera `BackendError::Unsupported`; nunca é descartado, pois isso ampliaria a regra. Listas de serviços negadas usam uma chain auxiliar `policy_<id>` com `return`.
- **Commits Atômicos:** envia transação única via Netlink (`nftnl` + `mnl`) ou `nft -j -f -` (com `delete table inet detona` + criação da tabela nova no mesmo lote atômico; se falhar, o kernel mantém a versão anterior intacta).
- **Logging via `NFLOG`:** regras com `log = true` emitem `log group 10 prefix "detona:id=<id>"` para um listener Netlink em Rust, evitando spam no `dmesg`.
- **Contadores:** cada regra recebe `counter comment "detona:id=<id>"` para leitura em lote via JSON/Netlink.

### 3.3 `NfqueueBackend` (Inspeção Inline L7)
- Recebe apenas pacotes direcionados por regras que possuem `inspect_profile` e cujo fluxo ainda não tem `ct mark & 0x100 == 0x100` (*classified*).
- Usa `queue num 0 bypass` (ou balanceamento multi-core `queue num 0-3 bypass fanout`) — a flag `bypass` garante continuidade da rede caso o processo userspace pare ou reinicie.
- Workers em Rust (crate `nfq`) extraem `PacketMeta` → rodam **Módulo 10 (DPI)** → devolvem:
  - `Verdict::Accept` + `ct mark = 0x100` (libera fluxo para o fast-path do kernel!).
  - `Verdict::Drop` (bloqueia o fluxo imediatamente e registra evento de segurança).

### 3.4 `XdpBackend` (Fase 4 — Planejamento Futuro)
- Interface preparada para receber o mesmo `sync_dynamic_set()` e popular BPF LPM Trie Maps (`aya`), descartando floods/blocklists antes da alocação de `sk_buff`.

---

## 4. Critérios de Aceite & Testes

1. **Teste de Snapshot de Compilação:** dada uma `CompiledFirewallConfig`, verificar (snapshot test) que o JSON/script `nftables` gerado é sintaticamente válido (`nft -c -f` em ambiente CI/Linux).
2. **Teste End-to-End em `netns`:** criar 3 Linux network namespaces (`lan`, `gw`, `wan`), aplicar `NftablesBackend` no `gw` e comprovar com tráfego real que:
   - Porta permitida passa e o retorno funciona via `conntrack`;
   - Porta bloqueada sofre `Drop` ou `TCP RST` (`Reject`);
   - Regras externas fora da tabela `inet detona` permanecem intactas após `apply()` e `teardown()`.
3. **Teste de Fail-Safe `NFQUEUE`:** encerrar o worker `nfq` e verificar que a flag `bypass` não trava novas conexões.
