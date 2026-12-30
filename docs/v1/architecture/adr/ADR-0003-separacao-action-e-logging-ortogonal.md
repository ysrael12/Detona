# ADR-0003: Separação de `log: bool` da enum `Action` e retorno estruturado `Decision`

- **Status:** aceita
- **Data:** 2026-12-30
- **Escopo:** `detona-core`
- **Spec:** [05-policy-engine.md](../../../specs/05-policy-engine.md)

## Contexto

Na implementação atual (`src/filters/src/rules.rs` e `src/filters/src/engine.rs`), `Action` possui três variantes mutuamente exclusivas: `Accept`, `Discard` e `Log`. Como `Engine::decide()` aplica *first-match-wins* e retorna apenas `Action`, uma regra configurada com `Action::Log` encerra imediatamente a avaliação, impedindo que o pacote seja posteriormente aceito ou bloqueado — e impossibilitando logar uma regra de `Accept` ou `Drop` específica. Além disso, o chamador não recebe qual regra disparou a decisão.

## Decisão

1. Alterar `Action` para conter apenas vereditos terminais de rede: `Accept`, `Drop` e `Reject { mode: RejectMode }`.
2. Adicionar o campo ortogonal `log: bool` em `PolicyRule`.
3. Alterar a assinatura de `Engine::decide()` para retornar uma struct `Decision` contendo `{ action, matched_rule_id, should_log, inspect_profile, shaper_profile, reason }`.

## Consequências

- **Positivas:**
  - Alinha a semântica do Detona aos modelos de pfSense e FortiGate (onde qualquer política pode habilitar logging sem mudar seu veredito).
  - Permite auditoria precisa por `matched_rule_id`, contadores por regra e explicação do motivo (`ConntrackEstablished`, `ZonePolicy`, `PacketAnomaly`, `DefaultDeny`).
  - Viabiliza ação `Reject` (TCP RST / ICMP Unreachable), essencial em redes internas (`LAN`) para evitar timeouts longos de clientes.
- **Negativas:**
  - Quebra de compatibilidade com a assinatura antiga `Engine::decide(&pkt) -> Action` (impacto baixo, restrito aos testes internos atuais em `src/filters/src/engine.rs`).

## Alternativas consideradas

- **Manter `Action::Log` como ação não-terminal que continua avaliando regras abaixo** — rejeitada: exige duplicar regras (uma para logar e outra igual para aceitar/bloquear), aumentando erros operacionais e divergência com `nftables`.
