# ADR-0007: Web UI acessível por padrão via VPN WireGuard, MFA obrigatório e bootstrap via TUI

- **Status:** aceita
- **Data:** 2026-12-30
- **Escopo:** `detona-web`, `detona-vpn`, `detona-cli`, `detona-backend`
- **Spec:** [15-vpn-wireguard-and-remote-access.md](../../../specs/15-vpn-wireguard-and-remote-access.md), [16-web-ui-auth-mfa-and-tui-wizard.md](../../../specs/16-web-ui-auth-mfa-and-tui-wizard.md)

## Contexto

Embora um firewall de borda possa ser operado via CLI/TUI, administradores de rede esperam uma **interface gráfica Web (Web UI)** para gerenciar políticas, NAT, objetos, sessões e gráficos em tempo real (como pfSense WebConfigurator e FortiGate GUI).

Por outro lado, interfaces Web de gerenciamento de firewalls são alvos de altíssimo valor quando expostas na internet (`WAN`) ou mesmo acessíveis de forma irrestrita em redes internas, sendo historicamente o principal vetor de comprometimento de appliances de borda (CVEs em portais expostos + credenciais comprometidas).

## Decisão

1. **Acesso via VPN por padrão (Zero Trust Management Plane):**
   - O servidor Web UI (`detona-web`, em Rust/Axum + Rustls + SPA embarcada) faz bind **exclusivamente** no IP da interface VPN administrativa `wg-mgmt` (zona `VPN_MGMT`) por padrão (`bind_policy = "vpn_only"`), e nunca na `WAN`.
   - O acesso administrativo remoto ocorre obrigatoriamente atravessando o túnel **WireGuard** (`UDP/<wg_port>`), com defesa em profundidade tanto no bind do socket quanto nas regras `nftables`.
2. **Autenticação forte com MFA obrigatório:**
   - Credenciais do administrador usam hash **Argon2id** + **MFA TOTP (RFC 6238)** obrigatório no login (com proteção anti-replay e recovery codes de uso único).
3. **Bootstrap e recuperação pelo TUI Console Wizard (`ratatui`):**
   - O setup inicial (`detona setup`) roda na TUI local/SSH, configurando em um fluxo guiado: interfaces/zonas, **porta da Web UI**, **conta admin**, **MFA (com QR Code no terminal e verificação obrigatória)** e **túnel WireGuard + primeiro peer (com QR Code / `.conf`)**.
4. **Abstração `VpnProvider` (WireGuard v1 → OpenVPN futuro):**
   - **WireGuard** é o provedor nativo padrão na v1 por ser integrado ao kernel Linux, silencioso a scans (não responde a pacotes sem chave válida) e de superfície de ataque mínima.
   - O módulo `detona-vpn` expõe a trait `VpnProvider` para suportar **OpenVPN** posteriormente (Fase 4) reaproveitando a mesma zona `VPN_MGMT` e as mesmas políticas.

## Consequências

- **Positivas:**
  - Elimina exposição da superfície HTTP/TLS da Web UI para a internet (`WAN`) e para estações não autorizadas da `LAN`.
  - WireGuard é invisível a scanners de porta (`silent drop` sem chave pública registrada), reduzindo drasticamente ruído e risco de ataques automatizados.
  - Setup inicial self-contained na TUI com QR Codes (MFA + WireGuard) permite subir um gateway seguro em poucos minutos sem editar arquivos complexos manualmente.
  - Frontend SPA embarcado no binário (`rust-embed`) elimina dependências externas (Nginx/Apache/Node).
- **Negativas:**
  - Exige que o administrador tenha cliente WireGuard instalado no dispositivo antes de acessar a Web UI (mitigado pela geração automática de QR Code / `.conf` no TUI Wizard e opção `vpn_and_mgmt` para redes out-of-band dedicadas).
  - Requer cuidado extra no Anti-Lockout para nunca derrubar a regra `WAN -> UDP/<wg_port>` nem revogar acidentalmente o último peer admin sem confirmação.

## Alternativas consideradas

- **Expor Web UI diretamente na LAN/WAN com apenas usuário e senha** — rejeitada: superfície de ataque inaceitável para um firewall de borda moderno.
- **Usar OpenVPN como padrão na v1 em vez de WireGuard** — rejeitada para v1: OpenVPN tem pilha TLS/PKI mais pesada e maior latência/complexidade de setup inicial; será adicionado na Fase 4 atrás da trait `VpnProvider` para ambientes que exigem túnel TCP/443.
- **Configurar apenas via arquivos TOML sem Web UI** — rejeitada: limita a usabilidade operacional para gestão diária de políticas, NAT, monitoramento visual e gestão de peers VPN.
