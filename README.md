# Detona

**Firewall de borda para Linux, escrito em Rust.** Transforma uma máquina Linux no gateway da rede: filtro, NAT, Multi-WAN, QoS e VPN, tudo em um único arquivo TOML, com uma interface Web.

![Rust 2024](https://img.shields.io/badge/Rust-2024-orange?logo=rust)
![Linux](https://img.shields.io/badge/Linux-nftables-blue?logo=linux)
![Versão 0.6](https://img.shields.io/badge/vers%C3%A3o-0.6-informational)
![Em desenvolvimento](https://img.shields.io/badge/status-em%20desenvolvimento-yellow)

> [!WARNING]
> O projeto está em desenvolvimento e ainda não foi usado em produção. Teste primeiro em uma máquina com acesso ao console.

[Experimentar](#experimente-sem-root) · [Recursos](#recursos) · [Configuração](#configuração) · [Instalação](#instalação) · [Comandos](#comandos) · [Documentação](#documentação)

## Por que usar

- **Você não se tranca para fora.** Todo `apply` pede confirmação. Sem ela, as regras anteriores voltam sozinhas em 60 segundos, mesmo que o SSH caia.
- **Convive com o que já roda no host.** O Detona só mexe nas regras da própria tabela, `inet detona`, e nunca apaga as do Docker ou do libvirt.
- **Não amplia regras em silêncio.** Um critério que o kernel não consegue aplicar gera erro, nunca uma regra mais permissiva.
- **Administração fechada por padrão.** A interface Web só escuta dentro do túnel WireGuard e exige senha e MFA.
- **Dá para testar sem root.** Veja as regras geradas, avalie um `.pcap` ou abra a interface Web em simulação.

## Experimente sem root

Você precisa de Linux, Rust estável recente (testado com a 1.99) e dos arquivos de desenvolvimento da `libpcap` (`libpcap-dev` no Debian/Ubuntu, `libpcap-devel` no Fedora/RHEL).

```bash
git clone https://github.com/ysrael12/Detona.git
cd Detona
cargo build

# Valida a configuração de exemplo
./target/debug/detona validate configs/detona.edge.example.toml

# Mostra as regras nftables que seriam aplicadas
./target/debug/detona -c configs/detona.edge.example.toml apply --dry-run

# Abre a interface Web em simulação, só no próprio computador
./target/debug/detona -c configs/detona.edge.example.toml web serve --allow-local-dev
```

O último comando mostra o endereço e as contas de demonstração. Na compilação de debug, ele leva uns 20 segundos para responder.

## Recursos

| Área | O que funciona hoje |
| :--- | :--- |
| **Filtro** | Zonas, objetos, agendas, regras com estado, limites de sessão e proteção contra endereços falsificados, em IPv4 e IPv6 |
| **NAT** | Masquerade, SNAT, redirecionamento de portas, 1:1 e hairpin |
| **Multi-WAN** | Failover, balanceamento por peso, menor latência e regras por origem ou porta |
| **QoS** | Filas HTB + FQ_CoDel ou CAKE na saída de cada interface |
| **DoS e varredura de portas** | Limites por origem no kernel, com bloqueio automático |
| **Threat feeds** | Listas de IP baixadas e aplicadas pelo daemon |
| **VPN** | Chaves, certificados e configuração para WireGuard, OpenVPN e IPsec |
| **Interface Web** | Edição de políticas com diff e confirmação, MFA e perfis de acesso. Funciona sem internet |
| **Operação** | Histórico de revisões, rollback, registro dos pacotes bloqueados, log em JSONL, syslog e métricas Prometheus |

### Limitações atuais

- **Túneis:** o Detona gera a configuração, mas você os inicia com `wg-quick`, `swanctl` ou `openvpn`.
- **Interface Web:** edita apenas políticas. O restante é feito no TOML ou na linha de comando.
- **Inspeção L7:** existe só como ferramenta de teste (`dpi test`). Ainda não filtra tráfego real.
- **Threat feeds:** listas de domínios, hosts e JA3 são ignoradas.
- **Objetos `fqdn`, `geo_country` e `interface_net`:** são aceitos, mas ainda não correspondem a nenhum endereço.
- **Eventos:** aparecem em `detona events` e nos arquivos de log, mas ainda não na interface Web.
- **`/metrics`:** não exige autenticação.

O que falta em cada fase está no [roadmap](./docs/roadmap.md).

## Configuração

Um gateway simples, em que a LAN navega e todo o resto é bloqueado:

```toml
schema_version = 1

[system]
enable_ipv4_forwarding = true

[defaults]
action = { type = "drop" }

[[zones]]
name = "WAN"
members = ["eth0"]
block_bogons = true

[[zones]]
name = "LAN"
members = ["eth1"]
allow_mgmt_input = true        # o SSH desta zona nunca é bloqueado

[[nat]]
id = 1
type = "masquerade"
name = "Saída da LAN"
out_zone = "WAN"
src_cidr = "192.168.10.0/24"

[[policies]]
id = 100
name = "LAN navega na internet"
src_zone = "LAN"
dst_zone = "WAN"
action = { type = "accept" }
```

O exemplo [`detona.edge.example.toml`](./configs/detona.edge.example.toml) inclui DMZ, VPN e redirecionamento de portas.

> [!IMPORTANT]
> Três padrões podem surpreender:
> - `enable_ipv4_forwarding` e `enable_ipv6_forwarding` são `false`, e isso **desliga o encaminhamento do host inteiro**, inclusive para contêineres e VMs.
> - Cada zona usa `rpf_mode = "strict"`: só entra tráfego de redes que tenham rota de volta pela mesma interface. Com Multi-WAN, use `"loose"` na WAN.
> - Cada IP de origem pode ter até 2.000 sessões. Ajuste em `[conntrack]` se houver um proxy ou servidor DNS interno.

## Instalação

```bash
cargo build --release
sudo install -m 0755 target/release/detona /usr/local/bin/detona

# Usuário do serviço, catálogo de feeds e unit do systemd
sudo install -D -m 0644 deploy/detona.sysusers.conf /usr/lib/sysusers.d/detona.conf
sudo systemd-sysusers
sudo install -D -m 0644 configs/feeds.presets.toml /etc/detona/feeds.presets.toml
sudo install -m 0644 deploy/detonad.service /etc/systemd/system/detonad.service

# Assistente: interfaces, conta de administrador, MFA, certificado e WireGuard
sudo detona setup --output-dir /var/lib/detona
sudo chown -R detona:detona /var/lib/detona
```

Suba a interface WireGuard `wg-mgmt`, porque a interface Web escuta somente no endereço dela. Depois, inicie o serviço:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now detonad
```

## Comandos

Os comandos que leem a configuração usam `-c <arquivo>`. `detona <comando> --help` mostra todas as opções.

| Comando | Para que serve |
| :--- | :--- |
| `detona validate <arquivo>` | Confere a configuração |
| `detona diff` | Compara o arquivo com a última revisão salva |
| `sudo detona apply` | Aplica e pede confirmação |
| `sudo detona confirm` | Confirma a partir de outra sessão, com o daemon rodando |
| `sudo detona rollback` | Volta à revisão confirmada anterior |
| `sudo detona events` | Mostra os últimos eventos, com os pacotes bloqueados e o motivo |
| `sudo detona bans --unban <ip>` | Desfaz um bloqueio automático. Sem `--unban`, lista os bloqueados |
| `detona vpn peer-add <nome>` | Cria um cliente WireGuard, com QR Code |
| `detona vpn openvpn <túnel> add-client <nome>` | Emite um perfil `.ovpn` |
| `detona vpn ipsec-render` | Gera a configuração do strongSwan |
| `detona replay --pcap <arquivo>` | Avalia uma captura contra as políticas |
| `sudo detona observe <interface>` | Mostra a decisão para cada pacote ao vivo, sem bloquear |
| `detona feeds list` | Lista os threat feeds disponíveis |

## Como funciona

O kernel faz o trabalho pesado: `nftables` filtra e traduz endereços, `tc` controla a banda e o roteamento por política escolhe o link. O Detona valida a configuração, gera as regras, aplica tudo de forma atômica e acompanha o estado pelo daemon `detonad`.

![Visão dos componentes do Detona](./docs/v1/architecture/images/c4-container.png)

O diagrama mostra a arquitetura alvo, que inclui a inspeção L7 ainda não integrada.

<details>
<summary>Organização do código</summary>

| Crate | Responsabilidade |
| :--- | :--- |
| `detona-core` | Configuração, validação e motor de políticas |
| `detona-backend` | Geração e aplicação das regras `nftables` |
| `detona-net` | Interfaces, Multi-WAN e QoS |
| `detona-vpn` | WireGuard, OpenVPN e IPsec |
| `detona-intel` | Threat feeds |
| `detona-dpi` | Inspeção L7 (DNS, TLS, HTTP, SSH, BitTorrent) |
| `detona-capture` | Captura ao vivo e leitura de `.pcap` |
| `detona-obs` | Eventos, métricas, revisões e Safe Apply |
| `detona-web` | Interface Web |
| `detona-daemon` | Daemon `detonad` |
| `detona-cli` | Comando `detona`, assistente e painel no terminal |

</details>

## Desenvolvimento

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Os laboratórios testam o binário contra o kernel real, em redes virtuais descartáveis. Rode `cargo build` antes, porque `cargo test` não atualiza o binário.

```bash
./tests/netns/run_gateway_lab.sh     # Multi-WAN, QoS, DoS e OpenVPN, sem sudo
./tests/netns/run_ipsec_lab.sh       # IPsec entre dois gateways, requer strongSwan
sudo ./tests/netns/run_edge_lab.sh   # Filtro e NAT
```

## Documentação

- [Roadmap](./docs/roadmap.md): o que está pronto e o que falta
- [Arquitetura](./docs/architecture.md): fluxo dos pacotes e decisões gerais
- [Diagramas C4 e ADRs](./docs/v1/architecture/README.md): componentes, sequências e decisões registradas
- [Comparativo com pfSense e FortiGate](./docs/feature-matrix.md)

<details>
<summary>Especificações por módulo</summary>

| # | Módulo | # | Módulo |
| :-: | :--- | :-: | :--- |
| 00 | [Config Schema, CLI & IPC](./docs/specs/00-config-schema-and-cli.md) | 09 | [DoS Protection & Rate Limiting](./docs/specs/09-dos-and-rate-limiting.md) |
| 01 | [Interfaces, VLANs & Security Zones](./docs/specs/01-interfaces-and-zones.md) | 10 | [DPI, App Control & DNS/SNI Filtering](./docs/specs/10-dpi-app-control-dns-sni.md) |
| 02 | [Objects, Aliases & Schedules](./docs/specs/02-objects-aliases-schedules.md) | 11 | [Traffic Shaping & QoS (`tc`)](./docs/specs/11-traffic-shaping-qos.md) |
| 03 | [Packet Dissector & Scrubbing](./docs/specs/03-packet-dissector.md) | 12 | [Edge Routing, Multi-WAN & SD-WAN](./docs/specs/12-routing-multiwan-sdwan.md) |
| 04 | [Stateful Connection Tracking](./docs/specs/04-conntrack-stateful.md) | 13 | [Observability, Config & TUI Dashboard](./docs/specs/13-observability-config-tui.md) |
| 05 | [Policy & Rule Engine](./docs/specs/05-policy-engine.md) | 14 | [Deployment, Capabilities & Testes `netns`](./docs/specs/14-deployment-and-testing-netns.md) |
| 06 | [Enforcement Backends](./docs/specs/06-enforcement-backends.md) | 15 | [VPN Gateway (WireGuard & OpenVPN)](./docs/specs/15-vpn-wireguard-and-remote-access.md) |
| 07 | [NAT & Port Forwarding](./docs/specs/07-nat-and-port-forwarding.md) | 16 | [Web UI, Auth/MFA & TUI Setup Wizard](./docs/specs/16-web-ui-auth-mfa-and-tui-wizard.md) |
| 08 | [Threat Feeds, Blocklists & GeoIP](./docs/specs/08-threat-feeds-geoip.md) | 17 | [UI/UX & Design System](./docs/specs/17-ui-ux-antislop-and-design-system.md) |
| 18 | [Hardening & Lacunas Funcionais](./docs/specs/18-hardening-and-functional-gaps.md) | | |

</details>
