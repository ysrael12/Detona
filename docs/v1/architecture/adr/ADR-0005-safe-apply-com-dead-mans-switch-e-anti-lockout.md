# ADR-0005: Safe Apply com *dead-man's switch* e regra Anti-Lockout na zona MGMT

- **Status:** aceita
- **Data:** 2026-12-30
- **Escopo:** `detona-obs`, `detona-backend`, `detona-core`
- **Spec:** [13-observability-config-tui.md](../../../specs/13-observability-config-tui.md), [05-policy-engine.md](../../../specs/05-policy-engine.md), [00-config-schema-and-cli.md](../../../specs/00-config-schema-and-cli.md)

## Contexto

Um firewall de borda é frequentemente administrado remotamente via SSH. Uma única regra mal escrita na chain `input` ou uma alteração incorreta de zona/NAT pode bloquear o próprio administrador (*lockout*), exigindo acesso físico/console serial para recuperação.

## Decisão

Implementar duas camadas complementares de proteção operacional:

1. **Anti-Lockout Rule (estilo pfSense):** para zonas marcadas com `allow_mgmt_input = true` (ex.: `MGMT`, `VPN_MGMT` ou `LAN`), o compilador injeta automaticamente regras prioritárias na chain `input` protegendo o acesso administrativo configurado — incluindo o túnel WireGuard (`WAN -> UDP/<wg_port>`) e a Web UI sobre `VPN_MGMT` (`VPN_MGMT -> TCP/<ui_port>`, ver [ADR-0007](./ADR-0007-web-ui-acesso-padrao-via-wireguard-mfa-e-setup-tui.md)) — com opção explícita de customização em ambientes hardened.
2. **Safe Apply / Dead-Man's Switch (estilo Juniper `commit confirmed` / FortiGate Safe Revert):** `detona apply --confirm-timeout 60` (ou modal de confirmação na Web UI) salva a revisão anterior, aplica a nova atomicamente e agenda um timer no daemon. Se `detona confirm` (ou `/api/v1/config/confirm`) não for executado dentro do prazo, o daemon executa `backend.rollback()` automaticamente e registra `ConfigAudit(auto_rollback)`.

## Consequências

- **Positivas:**
  - Elimina praticamente todo risco de perder acesso remoto ao gateway durante mudanças de política, NAT ou roteamento.
  - Cria histórico auditável de revisões (`/var/lib/detona/revisions/`) com rollback manual a qualquer momento (`detona rollback <rev>`).
- **Negativas:**
  - Exige um passo extra (`detona confirm`) em alterações interativas (pode ser dispensado via `--no-confirm` apenas em automação explícita/local).

## Alternativas consideradas

- **Aplicação direta sem confirmação** — rejeitada: risco operacional inaceitável para um firewall de borda administrado via rede.
- **Somente validação sintática prévia** — rejeitada: uma regra sintaticamente válida (ex.: trocar `LAN` por `DMZ` na regra SSH) ainda causa lockout real.
