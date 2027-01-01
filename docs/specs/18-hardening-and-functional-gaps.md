# Spec 18 — Hardening & Fechamento de Lacunas Funcionais (`v0.6.x`)

> **Status:** Implementada em 2026-12-31, com as pendências da §11 (projeto em desenvolvimento local, sem implantação). As seções 1 a 10 descrevem os problemas como estavam antes.
> **Origem:** revisão de código da branch `feat/daemon-htmx-threejs-vpn-rbac` em 2026-12-31
> **Escopo:** `detona-cli`, `detona-daemon`, `detona-web`, `detona-vpn`, `deploy/`
> **Relacionadas:** Specs 05, 12, 13, 14, 15, 16 e 17

---

## 1. Objetivo

Fazer a `v0.6` cumprir o que a interface e o roadmap já afirmam: política criada na Web UI chega ao `nftables`, a conta do `detona setup` consegue logar, e o estado exibido é real.

Como nada está implantado, não há incidente a conter. A ordem abaixo segue **custo e dependência**: primeiro o que é barato e atrapalha o desenvolvimento diário, depois o que exige integração, e por fim o que só é obrigatório antes do primeiro uso fora de `127.0.0.1` (o **gate de exposição**, §6).

**Fora de escopo:** redesign visual e acessibilidade (Spec 17), eBPF/XDP, HA e novas telas.

---

## 2. Etapa 1 — Correções pequenas

| ID | Problema atual | Comportamento exigido | Onde |
| :-: | :--- | :--- | :--- |
| **1.1** | `--allow-local-dev` aceita qualquer `--bind`/`--web-bind`, expondo contas demo sem MFA | Recusar a inicialização se o modo dev estiver ativo e o IP não for loopback. Vale para `web serve` e `daemon` | `detona-cli/src/lib.rs` |
| **1.2** | Porta inválida é descartada e a regra passa a valer para todas as portas; protocolo desconhecido vira "any" e ação desconhecida vira DROP | Responder `422` com mensagem e não salvar nada. Aceitar porta única ou intervalo `443-444`. Rejeitar porta com protocolo que não seja TCP/UDP. Rodar `FirewallConfig::validate()` na config candidata antes de trocar a atual | `detona-web/src/server.rs` |
| **1.3** | O formulário não tem zonas nem direção: toda regra nasce `* -> *` | Campos de zona de origem, destino e direção, preenchidos com as zonas da config. "Qualquer" precisa ser escolhido explicitamente | `components/policies.rs`, `server.rs` |
| **1.4** | O htmx 2.0.4 não troca o conteúdo em respostas 4xx/5xx: erros ficam invisíveis | Configurar `responseHandling` via `<meta name="htmx-config">`. `401` leva ao login no `#app-root`; `403`, `409` e `422` mostram toast sem apagar a linha ou o formulário | `components/mod.rs`, `server.rs` |
| **1.5** | Código MFA errado consome o challenge, e a tela continua no formulário morto | Voltar ao login com a mensagem (o challenge continua sendo de uso único) | `server.rs` |
| **1.6** | Login sem MFA (modo dev) insere o layout inteiro dentro de `#auth-container` | Trocar `#app-root` quando o login concluir sem MFA (`HX-Retarget`) | `server.rs` |
| **1.7** | A tabela mostra regras restritas como `any:*`, omitindo serviços, endereços, agenda e direção | Exibir todos os critérios. Usar "any" somente quando não houver nenhum | `components/policies.rs` |

---

## 3. Etapa 2 — Tornar real o que hoje é aparência

### 2.1 Login com a conta do `setup`
- `daemon` e `web serve` carregam o registro salvo em `auth.db` com `Authenticator::load_record`; caminho configurável por `--auth-db`, padrão `/var/lib/detona/auth.db`.
- Web UI habilitada sem nenhum usuário é **erro de inicialização**, com instrução para rodar `detona setup`.
- Usar `cfg.auth` e `web_ui.session_*` no lugar dos valores fixos (`900`/`28800`).
- Persistir as mudanças de estado: recovery code usado, último step TOTP e bloqueio. Sem isso, reiniciar o daemon revalida um recovery code já queimado. A gravação deve ser atômica (arquivo temporário `0600` + `rename`).

### 2.2 Políticas aplicadas de verdade
O `SafeApplyController` e o `RevisionManager` já existem em `detona-obs`; falta conectá-los à Web UI.

1. Criar, alternar e excluir alteram um **rascunho** (`draft`), separado da config ativa.
2. A tela mostra "N alterações não aplicadas", com diff e as ações **Aplicar** e **Descartar**.
3. **Aplicar** valida, grava revisão e chama o `SafeApplyController`, com 60 s para confirmar e rollback automático.
4. **Confirmar** grava o TOML de forma atômica e registra o usuário na auditoria.
5. Em modo dev, usar `DryRunBackend` e exibir **"Simulação: nada é aplicado no kernel"**.

> **Passo intermediário:** até esta etapa ficar pronta, trocar o toast "Added rule" por "Rascunho em memória, não aplicado" e remover o texto "compiled atomically".

### 2.3 Topologia VPN honesta
Implementa a "telemetria honesta" da Spec 17 para estes dados:
- `rtt_ms` passa a `Option<u32>`; sem medição, exibir `—`.
- Estado `configured`, `disabled` ou `unknown`. `up`/`down` só com fonte real (ex.: último handshake WireGuard).
- Remover o nó OpenVPN fictício.
- IDs de peer com a interface (`peer-{iface}-{id}`), pois hoje dois túneis podem gerar o mesmo ID.
- O esquema SVG corta em 6 links e as zonas ocupam as vagas: filtrar as zonas e indicar "+N" quando houver corte.
- No 3D, montar a cena só quando o elemento `#vpn-3d-stage` for novo, descartando montagens atrasadas após o `fetch`.

### 2.4 OpenVPN utilizável
- Emitir máscara em `server` e em `push "route ..."`. O OpenVPN 2.7.10 rejeita a linha atual, sem máscara. Para IPv6, usar `server-ipv6` e `route-ipv6`.
- Perfil do cliente com blocos `<ca>`, `<cert>`, `<key>` e `<tls-crypt>`. Enquanto não houver PKI, `add_client` retorna erro em vez de um perfil que não conecta.
- `sync_tunnel` preserva clientes e revogações ao atualizar, e falha se algum lease ficar fora da nova sub-rede.
- `revoke_client` precisa gerar a CRL: hoje só altera a memória, embora o servidor aponte para `crl.pem`.

### 2.5 Multi-WAN
- Nova seção de gateways no TOML, reutilizando `WanGateway` e sua validação, repassada ao daemon (hoje recebe `Vec::new()`).
- A sonda sai pela interface ou `fwmark` do próprio gateway e tenta os demais `targets` antes de declarar falha.
- Gateways sondados em paralelo, para que um timeout não atrase os outros.

---

## 4. Etapa 3 — Robustez do daemon

| ID | Exigência |
| :-: | :--- |
| **3.1** | Tratar `SIGTERM` além de `SIGINT` |
| **3.2** | No encerramento, drenar todo o `EventPipeline` e aguardar o sink (com limite de tempo), em vez de `abort()` |
| **3.3** | Falha em `write_event` gera log e métrica própria. O lote é mantido para nova tentativa, com limite de memória |
| **3.4** | `--ipc-socket`: recusar caminho que não seja socket; se outro daemon responder nele, sair com erro sem apagar nada |
| **3.5** | Se o servidor web ou outro worker terminar com erro, registrar e encerrar com falha, em vez de seguir sem o serviço |
| **3.6** | Com `web_ui.enabled = true` e sem `--web-bind`, usar o IP do túnel WireGuard de papel `management`; se não houver, falhar com mensagem clara |
| **3.7** | Arquivo de presets ausente ou inválido gera aviso, em vez de virar lista vazia em silêncio |

---

## 5. Etapa 4 — Segurança antes de expor

| ID | Exigência |
| :-: | :--- |
| **4.1** | **TLS** com `tls_cert_path`/`tls_key_path`. Bind fora de loopback sem certificado é erro. Sem TLS, o navegador descarta o cookie `Secure` no IP da VPN e o login não funciona |
| **4.2** | **Bloqueio no MFA:** código errado conta para `max_failed_logins`; o contador só zera após o MFA completo |
| **4.3** | **CSRF:** enviar o token por `hx-headers` e validá-lo em tempo constante em toda rota mutável autenticada, inclusive logout |
| **4.4** | **Tempo de resposta uniforme:** usuário inexistente também executa Argon2id, contra um hash fixo |
| **4.5** | **Argon2 fora do runtime async:** usar `spawn_blocking` e não segurar o lock de usuários durante o cálculo. Limitar tentativas por IP |
| **4.6** | **Limpeza de memória:** remover challenges e sessões expirados periodicamente |
| **4.7** | **systemd:** `User=detona`/`Group=detona` e o restante da unit da Spec 14; validar com `systemd-analyze verify` |

---

## 6. Gate de exposição

O Detona só deve escutar fora de `127.0.0.1`, ou rodar como gateway de uma rede real, quando **1.1 a 1.4, 2.1, 2.2, 3.1, 3.2, toda a Etapa 4 e 5.1 a 5.4 (§10)** estiverem concluídos. Até lá, usar `--allow-local-dev` em loopback ou o laboratório `netns`.

---

## 7. Testes e critérios de aceite

Os 71 testes atuais passam com todos os problemas acima presentes. Cada item precisa de um teste que **falhe antes** da correção.

| Área | Teste mínimo |
| :--- | :--- |
| Modo dev | `--allow-local-dev` com `192.168.1.1` falha; com `127.0.0.1` e `::1` funciona |
| Políticas | `dst_port=70000`, `abc` e protocolo `xyz` retornam `422` e a config não muda |
| Login | Registro salvo como no `setup` → daemon carrega → login + TOTP concede sessão; recovery code usado continua inválido após reiniciar |
| MFA | N códigos errados, com senha correta entre eles, bloqueiam a conta |
| CSRF | Mutação sem token ou com token errado retorna `403` |
| Safe Apply | Aplicar com `DryRunBackend` sem confirmar restaura a config anterior; confirmar grava o TOML |
| Topologia | Config sem VPN não gera nó VPN nem RTT |
| OpenVPN | Teste do texto exato gerado, mais validação com o binário `openvpn` quando disponível |
| Daemon | Evento emitido logo antes do `SIGTERM` aparece no JSONL; caminho IPC apontando para arquivo comum é preservado |
| Navegador | Verificação manual: senha errada, MFA errado, ID duplicado e sessão expirada mostram mensagem |

Além disso:
1. `cargo test --workspace` e `cargo clippy --workspace --all-targets -- -D warnings` sem falhas.
2. `cargo fmt --all --check` limpo. Fazer a formatação inicial em **commit separado**, para não poluir os diffs.
3. Um item do roadmap só recebe `[x]` quando funciona de ponta a ponta pelo binário `detona`, não apenas na biblioteca.

---

## 8. Ordem de entrega

| PR | Conteúdo | Depende de |
| :-: | :--- | :--- |
| **0** | Commit isolado de `cargo fmt` | — |
| **C** | 5.1 a 5.3 Compilador `nftables` fiel ao motor (§10). **Prioridade máxima**, independe da Web UI | 0 |
| **S** | 5.4 Safe Apply confiável | 0 |
| **1** | Etapa 1 e os textos provisórios de 2.2 | 0 |
| **2** | 2.1 Login real, junto com 4.2 e 4.4 (mesmo código) | 0 |
| **3** | 4.3 CSRF | 1 |
| **4** | 2.2 Rascunho + Safe Apply | 1, 3, C, S |
| **5** | 2.3 Topologia honesta | 0 |
| **6** | Etapa 3 Daemon | 0 |
| **7** | 4.1 TLS, 4.5, 4.6 e 4.7 | 2, 6 |
| **8** | 2.4 OpenVPN | 0 |
| **9** | 2.5 Multi-WAN | 6 |

---

## 9. Decisões (adotadas conforme a recomendação)

| # | Questão | Recomendação |
| :-: | :--- | :--- |
| **D1** | Corrigir o OpenVPN agora ou retirá-lo da `v0.6`? | Substituída: o OpenVPN foi concluído, com PKI e CRL |
| **D2** | O daemon sem root consegue ler segredos e gravar o TOML? | Config gravável em `/var/lib/detona`; `/etc/detona` somente leitura |
| **D3** | `auth.db` guarda um único usuário, mas o RBAC prevê vários | Migrar para lista versionada em 2.1, lendo também o formato antigo |
| **D4** | A Spec 16 pede segredo TOTP cifrado em repouso; hoje fica em Base32 com `0600` | Manter `0600` por enquanto e registrar a divergência na Spec 16 |

---

## 10. Etapa 5 — Forma da implementação

Revisão do desenho, não só dos sintomas. A causa comum dos itens abaixo: **a mesma regra é interpretada em dois lugares** (`Engine` em `detona-core` e `NftablesCompiler` em `detona-backend`) sem nada que garanta o mesmo resultado, e várias bibliotecas prontas não têm quem as chame.

### 5.1 O compilador não pode ampliar uma regra
`render_policy_rules` descarta em silêncio o que não sabe traduzir. Saída de `detona apply --dry-run` **antes da correção**, para regras ACCEPT que `detona validate` aceita:

| Regra na config | Gerado antes |
| :--- | :--- |
| `origin_ip` IPv6 | `counter accept` (aceita tudo) |
| `src_addr` do tipo `range` | `counter accept` (aceita tudo) |
| `src_addr` FQDN ou GeoIP ainda não resolvido | `counter accept` (aceita tudo) |
| Porta de destino sem protocolo | `counter accept` (aceita tudo) |
| `services` com `invert = true` (tudo menos 443) | `tcp dport { 443 } accept` (o oposto) |
| `schedule` | Ignorado: vale o tempo todo |
| `icmp_types = [8]` | Qualquer ICMP |
| `origin_ip = 10.0.0.5` e `src_addr = 10.0.0.0/8` | União: aceita o `/8` inteiro. O `Engine` exige os dois |

Pela leitura do código, também se perdem: portas de origem de serviço, protocolo por número (`ProtocolSpec::Number`), e protocolo e portas inline quando há `services`. Os testes da correção devem cobrir esses casos.

**Exigido:**
- Invariante: todo critério vira termo `nft` ou gera **erro de compilação** citando a regra. Nunca é descartado.
- Critério que não resolve para nenhum endereço não casa com nada, como já faz o `Engine`.
- Regra com IPv4 e IPv6 gera uma linha por família.
- Desestruturar `PolicyRule` sem `..` no compilador, para que um campo novo quebre o build até ser tratado.

### 5.2 Motor e kernel com a mesma semântica
| Ponto | `Engine` | `nftables` (antes) |
| :--- | :--- | :--- |
| Regra sem `direction` | Vale em qualquer direção | Só na chain `forward` |
| Regra `floating` | Antes das demais e do conntrack | Na ordem do arquivo, depois do conntrack |
| `floating` com `direction` | Respeita a direção | Entra em `input` e `forward` |

Consequência do primeiro ponto: "Allow SSH" sem direção **não** entra em `input`. Com a política padrão DROP, novas conexões SSH ao próprio firewall são bloqueadas se nenhuma zona tiver `allow_mgmt_input`.

**Exigido:** definir a semântica na Spec 05; um único modelo intermediário (regras resolvidas, por direção e em ordem) consumido pelos dois; e testes de equivalência que comparem `Engine::decide` com o kernel em `netns`.

### 5.3 Texto do operador dentro de scripts
Nomes de interface, túnel e caminhos entram por `format!` em scripts `nft`, `swanctl` e OpenVPN. A validação só exige que não sejam vazios, então aspas ou quebra de linha alteram o script. **Exigido:** tipo `InterfaceName` validado na desserialização (até 15 bytes, conjunto restrito de caracteres), como já existe em `ZoneName`, e regra equivalente para nomes de túnel, IDs e caminhos.

### 5.4 Safe Apply confiável
- Falha do rollback automático é ignorada (`if be.rollback().is_ok()`). Deve gerar evento crítico e nova tentativa.
- O snapshot anterior só existe na memória do processo: no primeiro `apply` após iniciar não há para onde voltar, e o rollback falha calado. Usar a última revisão confirmada em disco.
- Um segundo `apply` antes da confirmação faz o rollback voltar para uma config **não confirmada**. Recusar, ou manter a última confirmada como alvo.
- Se `save_revision` falhar, a função retorna erro com as regras já ativas e sem timer. Gravar a revisão antes de aplicar.
- `detona apply` não usa o `SafeApplyController`: aplica direto. Usá-lo com `--confirm-timeout` e `--no-confirm`, como prevê a Spec 14.
- `PolicyDraft` (`detona-web`) reimplementa confirmação e rollback. Manter o rascunho lá e delegar prazo e rollback ao `SafeApplyController`.
- `apply` recria a tabela e esvazia `@threat_*` e `@autobanned_*`. Repovoar os sets na mesma transação.

### 5.5 Bibliotecas sem integração
Só são chamados por testes ou pelo próprio crate: `SafeApplyController`, `DosNftCompiler`, `PortScanDetector`, `TcCompiler`, `MultiWanPlanner`, `OpenVpnProvider`, `sync_dynamic_set` e `read_counters`. Nenhum código incrementa os contadores de pacotes, conntrack, DoS e DPI, então a UI e o `/metrics` mostram sempre `0`.

**Exigido:** o `detona-daemon` passa a ser dono do backend, do Safe Apply, dos feeds e dos contadores; CLI e Web UI viram clientes dele. Hoje cada um cria seu próprio estado. Priorizar `read_counters` e threat feeds, que dão valor visível com pouco código. Métrica sem fonte deve ser omitida, não zerada.

### 5.6 IPsec: PSK
`ipsec.rs` gera `secret = "@file:<caminho>"`. Segundo a documentação do `swanctl.conf`, o valor é texto literal, `0x` (hex) ou `0s` (Base64). Ou seja, a chave efetiva passa a ser **o próprio texto do caminho**, que é previsível. Ler o arquivo e gravar `0s<base64>` em um arquivo `0600`, e testar com `swanctl`.

### 5.7 Organização
- `VpnProvider` recebe `WireGuardTunnelConfig`, por isso OpenVPN e IPsec não o implementam. Remover a trait até haver um contrato comum real, ou usar tipo associado para a config.
- `server.rs` mistura rotas, formulários, sessão, API JSON e testes. Separar em `routes/{auth,policies,vpn,api}.rs` e usar um extractor Axum (`Session`, `PolicyWriter`) no lugar da checagem manual em cada handler, que é fácil de esquecer.
- `/api/v1/policies` e o IPC do daemon devolvem o rascunho como se fosse a config ativa. Separar os dois estados.
- Carregar config e presets está repetido em vários comandos do CLI: extrair uma função única.

### 5.8 O que manter
Core sem I/O e com relógio injetável, compiladores como funções puras, tabela `nft` isolada com commit atômico, `deny_unknown_fields`, validação que lista todos os erros de uma vez e troca de política com `ArcSwap`. As correções acima se apoiam nessa base; não é preciso reescrever.

---

## 11. Resultado

| Item | Situação |
| :--- | :--- |
| **Etapa 1**, **2.1**, **2.2**, **2.3**, **Etapa 3**, **Etapa 4** | Feito |
| **2.4 OpenVPN** | Feito: CA, perfis `.ovpn`, CRL e comandos. Testado com um `openvpn` real, inclusive a recusa do cliente revogado |
| **2.5 Multi-WAN** | Feito: sondas, rotas, failover, balanceamento e regras SD-WAN |
| **5.1 a 5.4**, **5.7** | Feito. O teste `kernel_and_engine_reach_the_same_verdict` compara o motor com o kernel |
| **5.5 Bibliotecas** | Feito: Safe Apply, contadores, feeds de IP, DoS, `tc` e Multi-WAN em uso pelo daemon. O detector de varredura em userspace foi trocado por sets do kernel |
| **5.6 IPsec** | Feito. Testado com strongSwan 6.0.6 em `tests/netns/run_ipsec_lab.sh`: chave e certificado, VTI e por política, e recusa de credencial errada |

Encontrados e corrigidos durante a verificação:
- `rollback` podia escolher uma revisão que nunca foi confirmada.
- Parar o daemon durante a confirmação deixava ativas as regras não confirmadas.
- Nenhuma configuração com IPsec carregava no kernel: a isenção de NAT usava `meta ipsec`, inválido em `postrouting`. Agora usa `rt ipsec`.
- O modo IPsec por certificado ignorava a CA e a chave privada.
- Quando a interface principal caía, a tabela `main` ficava sem rota padrão e o filtro de caminho reverso derrubava também o link reserva.
- Se a revisão não pudesse ser gravada, `apply --no-confirm` retornava erro com as regras novas ativas.

Limitações conhecidas:
- O Detona não sobe os túneis WireGuard e IPsec no kernel, nem inicia o processo `openvpn`.
- Ficaram de fora: `synproxy`, limite de banda por cliente e DPI inline (Spec 10).
- A remarcação DSCP não foi executada em um kernel real, e a precisão das bandas não foi medida.
- Com IPv6, a política padrão DROP em `input` bloqueia a descoberta de vizinhos (NDP), a menos que uma regra a libere.
- Um `apply` local encerrado com `SIGKILL` só é desfeito no próximo início. Com o daemon rodando, o prazo é dele.
- A unit passou em `systemd-analyze verify`, mas o serviço não foi instalado nem executado pelo systemd.
