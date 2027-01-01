# Spec 17 — UI/UX Audit, Anti-Slop Design System & Three.js/HTMX Refinement

> **Status:** Especificação Aprovada para Implementação (`v0.7` target)  
> **Escopo:** `crates/detona-web` (SSR HTMX Components, CSS Design System, SVG Network Illustrations, Three.js 3D VPN Topology)  
> **Fontes Normativas:**
> - **AntiSlopUI v3.0.0** (`Vanszs/AntiSlopUI` — `SKILL.md` 12 Hard Gates, `references/dashboards.md` 15 Clean-Dashboard Principles, Pre-Delivery Audit)
> - **UI/UX Pro Max** (`nextlevelbuilder/ui-ux-pro-max-skill` — `--design-system --density 8 --variance 5 --motion 3`, `--stack threejs`, `--domain ux`)
> - **WCAG 2.2 Level AA** (`Focus Not Obscured`, `Dragging Movements`, `Accessible Authentication`, `Reduced Motion`, Contraste `4.5:1` / `3:1`)

---

## 1. Objetivo

Auditar de forma determinística a interface Web HTMX + Three.js entregue na `v0.6.0` (`crates/detona-web`) e especificar o plano completo de evolução para uma interface de **firewall de borda corporativo (NOC / SecOps)** com identidade visual própria, zero padrões de "AI-slop", acessibilidade WCAG 2.2 AA rigorosa, telemetria honesta e desempenho otimizado em WebGL/HTMX.

> **Princípio AntiSlopUI:** *"Se você pudesse trocar o logo pelo de um concorrente e ninguém percebesse, é slop. Cada cor, fonte, raio, grade e animação precisa ter justificativa específica do domínio."*

---

## 2. Auditoria da UI Atual (`v0.6.0` — `crates/detona-web`)

Aplicando a regra de decisão do **AntiSlopUI** (**qualquer `P0` bloqueia entrega; 3+ `P0`/`HIGH` bloqueiam entrega**), a revisão do estado atual identificou os seguintes pontos concretos:

### 2.1 Achados Bloqueadores (`P0`)

| Gate / ID | Status | Severidade | Evidência no Código Atual | Correção Obrigatória |
| :--- | :---: | :---: | :--- | :--- |
| **`C1` — Purple/Indigo sem brand asset** | `FAIL` | **P0** | `--purple: #a855f7` e `.badge-purple` em `assets/style.css`; `stop-color="#6366f1"` e `#a855f7` em `components/network_art.rs`; `0x6366f1` e `0xa855f7` em `assets/vpn-topology-3d.js`; `badge(..., "purple")` em `mod.rs`, `overview.rs`, `feeds.rs`, `rbac.rs`, `vpn_topology.rs` | Remover 100% dos tons purple/indigo/violet. Adotar a paleta de domínio certificada (§3.1): **Signal Clay `#B45309`** + **Infrastructure Slate `#334155`** + **Tactical Teal `#0E7490`**. |
| **`C2` — Gradientes azul/ciano/índigo** | `FAIL` | **P0** | `radial-gradient(...)` no `body` (`style.css:19`) e `linearGradient` `#0ea5e9 -> #6366f1` (`network_art.rs:19-22`) | Usar superfícies sólidas em 3 camadas (elevação por tom de superfície, nunca gradiente decorativo). |
| **`MO10` — Ausência de `prefers-reduced-motion`** | `FAIL` | **P0** | `@keyframes packetFlow` em `style.css:164-174` e `autoOrbit`/`animatePackets` em `vpn-topology-3d.js:126-127, 293-309` ignoram `prefers-reduced-motion: reduce` | Adicionar `@media (prefers-reduced-motion: reduce)` no CSS parando animações SVG/transições e ler `window.matchMedia('(prefers-reduced-motion: reduce)')` no Three.js para renderizar snapshot estático. |
| **Code P0 — Injeção via `insertAdjacentHTML`** | `FAIL` | **P0** | `stage.insertAdjacentHTML("beforeend", ... String(err))` em `assets/vpn-topology-3d.js:87, 100, 111` | Substituir por `document.createElement('div')` + `el.className` + `el.textContent = ...` (zero `innerHTML`/`insertAdjacentHTML`). |
| **Code P0 — Landmarks semânticos incompletos** | `FAIL` | **P0** | `components/mod.rs:88-150` possui `<header>`, `<nav>`, `<main>`, mas omite `<footer>`, skip-link (`Skip to main content`) e `aria-current="page"` dinâmico | Incluir skip-link acessível, `<aside aria-label="Primary navigation">`, `<header>`, `<main id="workspace">`, e `<footer>` com versão/status do daemon. |

### 2.2 Achados de Alta Severidade (`HIGH`)

| Gate / Critério | Status | Severidade | Evidência no Código Atual | Correção Obrigatória |
| :--- | :---: | :---: | :--- | :--- |
| **`N1` — Navbar Glassmorphism (`backdrop-filter`)** | `FAIL` | **HIGH** | `.topbar { background: rgba(...); backdrop-filter: blur(8px); }` (`style.css:35-43`) | Header sólido (`h-14` / `56px`) com borda inferior sutil `1px solid var(--border)`, sem blur. |
| **Focus states (`:focus-visible`) & `Focus Not Obscured`** | `FAIL` | **HIGH** | Nenhuma regra `:focus-visible` em `assets/style.css`; ausência de `scroll-padding-top` | Adicionar `:focus-visible { outline: 2px solid var(--accent-focus); outline-offset: 2px; }` em todos os interativos + `scroll-padding-top: 4rem` no container de scroll. |
| **WCAG 2.2 `Dragging Movements` + Hover Raycast (Three.js)** | `FAIL` | **HIGH** | `vpn-topology-3d.js` permite orbitar apenas por drag do mouse; `raycaster` só dispara no `pointerup`, sem `cursor: pointer` no hover (`threejs.csv` Result 4) | Adicionar hover raycasting com `dom.style.cursor = 'pointer'` + botões acessíveis de clique único e teclado (**Zoom + / −**, **Girar ← / →**, **Elevar ↑ / ↓**). |
| **Métricas estimadas sem rótulo `data-sample="true"`** | `FAIL` | **HIGH** | `vpn_topology.rs:146, 187, 257, 270, 297` exibe RTTs fixos (`8ms`, `14ms`, `22ms`, `48ms`) e nó ilustrativo `OpenVPN TCP/443` sem distinção visual de telemetria real | Marcar valores estimados/ilustrativos com `data-sample="true"` e rótulo visível `Estimated / Config-derived` (ou substituir por RTT real do `GatewayHealthTracker` quando o daemon estiver ativo). |
| **Polling "Live" sem pausa, timestamp ou `document.hidden`** | `FAIL` | **HIGH** | `hx-trigger="every 5s"` em `overview.rs:21` e `metrics.rs:19` roda continuamente sem controle de pausa nem timestamp | Exibir `Updated HH:MM:SS`, botão `Pause Auto-Refresh`, estado `Stale` em erro de rede e suspender polling quando a aba estiver oculta (`document.hidden`) ou sob `reduced-motion`. |
| **Cor como único indicador de estado** | `FAIL` | **HIGH** | `.dot` verde na topbar (`mod.rs:76`) e `.swatch-*` na legenda 3D (`vpn_topology.rs:394-398`) dependem apenas de cor | Associar ícones SVG distintos / formas geométricas / rótulos textuais explícitos a todo indicador de estado. |
| **Form validation sem resumo focável e `aria-describedby`** | `FAIL` | **HIGH** | `components/policies.rs` e `components/auth.rs` mostram apenas toast ou `<p>` genérico sem vincular campo inválido | Implementar resumo de erro `role="alert" tabindex="-1"` com links para campos e `aria-invalid="true"` + `aria-describedby`. |

### 2.3 Achados Médios (`MEDIUM`) e Oportunidades de Dashboard

| Item | Status | Severidade | Evidência / Diagnóstico | Correção Planejada |
| :--- | :---: | :---: | :--- | :--- |
| **App Shell de Dashboard (`dashboards.md §1`)** | `FAIL` | **MEDIUM** | Layout atual usa topbar horizontal + scroll de página inteira | Migrar para CSS Grid 2-track (`sidebar` fixa `240px` colapsável + header `56px` + `<main>` com scroll independente + `<dialog>` mobile drawer `<768px`). |
| **`tabular-nums` em dados numéricos** | `FAIL` | **MEDIUM** | KPIs, portas, RTTs e tabelas sem `font-variant-numeric: tabular-nums` | Aplicar `font-variant-numeric: tabular-nums` globalmente em `.kpi-value`, `table`, `code` e contadores. |
| **CSP `'unsafe-inline'` em `style-src`** | `FAIL` | **MEDIUM** | `server.rs:514` libera `'unsafe-inline'` por causa de `style="width:{pct}%"` em `metrics.rs` | Substituir `div` com `style="width:..."` por `<progress value="..." max="100">` estilizado em CSS externo ou `<svg>` com `width="..."`, restaurando `Content-Security-Policy: default-src 'self'`. |
| **Estados `empty`, `loading` e `error`** | `FAIL` | **MEDIUM** | Sem `htmx-indicator` skeleton nem `empty-state` padronizado quando há 0 políticas/feeds/túneis | Criar componentes reutilizáveis `render_empty_state`, `render_skeleton_table` e `render_error_banner` com botão Retry. |
| **Economia de GPU no Three.js fora de tela** | `FAIL` | **MEDIUM** | `requestAnimationFrame` roda continuamente mesmo em aba inativa do navegador | Pausar loop RAF automaticamente em `visibilitychange` (`document.hidden`) e via `IntersectionObserver` quando o canvas sair do viewport. |
| **Escala de raios & bordas** | `PASS (Parcial)` | **LOW** | Raios misturam `6px`, `7px`, `8px`, `10px`, `11px`, `12px` sem tokens | Formalizar 4 tokens: `--radius-sm: 4px`, `--radius-md: 6px`, `--radius-lg: 10px`, `--radius-xl: 14px`, `--radius-pill: 9999px`. |

---

## 3. Design System Oficial do Detona (Anti-Slop + UI/UX Pro Max)

### 3.1 Decisão de Paleta (Regra Determinística do AntiSlopUI)

Aplicando a tabela oficial de domínio do **AntiSlopUI** (*"first match wins"*):
- Domínio primário: **Safety / Alerts / Perimeter Security** → Brand Hue: **`#B45309` (Signal Clay)** (`5.0:1` com `#FFFFFF`).
- Domínio secundário: **Enterprise / Infrastructure** → Neutros estruturais: **`#334155` (Infrastructure Slate)**.
- Pós-filtro sobre o output do `ui-ux-pro-max` (*Cyberpunk Matrix `#00FF41` rejeitado por fadiga visual em turnos NOC de 8h e baixo rigor enterprise*): mantemos a **densidade `8/10`**, **motion `3/10` (sutil)** e o padrão **Real-Time Operations Console**, com suporte a **dois temas completos e verificados** (toggle no header salvo em `localStorage`, respeitando `prefers-color-scheme`):

#### Tema 1 — Tactical Dark NOC (Operação Contínua)
| Token CSS | Hex | Uso Exclusivo | Contraste Verificado |
| :--- | :---: | :--- | :---: |
| `--bg-canvas` | `#0B0F14` | Fundo do App Shell / Sidebar recuada | — |
| `--bg-surface` | `#121821` | Cards, tabelas, painéis (borda sólida, sem sombra) | — |
| `--bg-inset` | `#19222E` | Inputs, blocos de código, linhas hover, kv-rows | — |
| `--border-subtle` | `#263244` | Divisores e bordas de cards (`1px`) | `>= 3:1` c/ controles |
| `--text-primary` | `#E6EDF3` | Títulos, dados principais, texto corrido | `14.8:1` em `--bg-surface` |
| `--text-muted` | `#94A3B8` | Labels de tabela, metadados, subtítulos | `6.4:1` em `--bg-surface` |
| `--brand-accent` | `#D97706` | **Signal Clay** — CTA principal, item ativo, foco | `6.2:1` em `--bg-surface` |
| `--brand-accent-fg` | `#0B0F14` | Texto sobre `--brand-accent` | `6.8:1` |
| `--status-allow` | `#22C55E` | `ACCEPT`, túnel `UP`, gateway saudável | `8.1:1` em `--bg-surface` |
| `--status-warn` | `#F59E0B` | `REJECT`, `Degraded`, IPsec S2S / Failover | `9.2:1` em `--bg-surface` |
| `--status-drop` | `#F87171` | `DROP`, `DOWN`, DoS / DPI Block, Lockout | `6.5:1` em `--bg-surface` |
| `--proto-wg` | `#2DD4BF` | **Tactical Teal** — Túneis WireGuard & VPN_MGMT | `9.6:1` em `--bg-surface` |

#### Tema 2 — Daylight Operations (Light Mode Verificado)
| Token CSS | Hex | Uso Exclusivo | Contraste Verificado |
| :--- | :---: | :--- | :---: |
| `--bg-canvas` | `#F8FAFC` | Sidebar recuada e fundo geral | — |
| `--bg-surface` | `#FFFFFF` | Cards, tabelas e área principal | — |
| `--bg-inset` | `#F1F5F9` | Inputs, blocos de código, hover | — |
| `--border-subtle` | `#CBD5E1` | Bordas de cards e tabelas | `>= 3:1` c/ controles |
| `--text-primary` | `#0F172A` | Texto principal | `17.1:1` em `#F8FAFC` |
| `--text-muted` | `#475569` | Labels e subtítulos | `7.2:1` em `#F8FAFC` |
| `--brand-accent` | `#B45309` | **Signal Clay** (certificado AntiSlopUI) | `5.0:1` com `#FFFFFF` |
| `--brand-accent-fg` | `#FFFFFF` | Texto sobre `--brand-accent` | `5.0:1` |
| `--proto-wg` | `#0E7490` | **Cyan-Teal** — WireGuard & VPN_MGMT | `5.4:1` com `#FFFFFF` |

> **Regra de Ouro:** **Zero roxo, zero índigo, zero violeta, zero gradiente decorativo, zero glassmorphism em barra fixa.**

### 3.2 Tipografia & Escala Numérica (Máx. 2 Famílias + Mono Técnica, 3 Pesos)

- **Display / Títulos de Seção:** `Bricolage Grotesque` (embarcada ou fallback `'Space Grotesk', system-ui, sans-serif`) — pesos `600` (semi-bold). Títulos compactos (`1.125rem` / `18px` para `<h1>` de página de dashboard; `0.875rem` / `14px` para `<h2>` de card), maximizando densidade útil (`dashboards.md #4`).
- **Corpo / UI:** `Inter` / `system-ui, -apple-system, sans-serif` — pesos `400` e `500`, tamanho base `13.5px`–`14px` com `line-height: 1.45`.
- **Dados Técnicos (IPs, CIDRs, Portas, Hashes, `nft`, Prometheus):** `Fira Code`, `ui-monospace, SFMono-Regular, monospace` — **nunca usada como display headline** (conforme AntiSlopUI §3).
- **`tabular-nums` obrigatório** em todos os KPIs, colunas de porta/ID/RTT, contadores e relógios.

### 3.3 Tokens de Espaçamento (Densidade 8/10) & Raios

```css
:root {
  --space-1: 4px;
  --space-2: 8px;
  --space-3: 12px;
  --space-4: 16px;
  --space-5: 20px;
  --space-6: 24px;
  --space-8: 32px;

  --radius-sm: 4px;     /* rectangular status badges */
  --radius-md: 6px;     /* buttons, inputs, selects, tooltips */
  --radius-lg: 10px;    /* cards, tables, SVG/3D viewports */
  --radius-xl: 14px;    /* <dialog> modals & mobile drawer */
  --radius-pill: 9999px;/* semantic status pills only */

  --dur-hover: 120ms;
  --dur-enter: 180ms;
}
```

---

## 4. Arquitetura de Layout — App Shell NOC (`HTMX` Componentizado)

Substituir a topbar empilhada atual pelo **CSS Grid 2-Track Dashboard Shell** (`AntiSlopUI/references/dashboards.md §1–§3`):

```text
┌───────────────────┬──────────────────────────────────────────────────────────┐
│  SIDEBAR (240px)  │  TOPBAR SÓLIDA (56px, border-b, sem blur)               │
│  bg: --bg-canvas  │  [☰ mobile] Breadcrumb | [⌘K Search] [Theme] [User/Role] │
│  (recede)         ├──────────────────────────────────────────────────────────┤
│                   │                                                          │
│  DETONA NGFW      │  <main id="workspace" overflow-y: auto>                  │
│  v0.7 · inet      │   ┌─────────┬─────────┬─────────┬─────────┐             │
│                   │   │ KPI 1   │ KPI 2   │ KPI 3   │ KPI 4   │ (máx 4/row) │
│  [MONITOR]        │   └─────────┴─────────┴─────────┴─────────┘             │
│   Overview        │   ┌───────────────────────────────────────────────────┐ │
│   VPN 3D Topology │   │ Componente Dominante da Tela (1 foco por seção)   │ │
│   Metrics & Live  │   │ (Ilustração SVG / Cena Three.js / Tabela Regras)  │ │
│                   │   └───────────────────────────────────────────────────┘ │
│  [SECURITY]       │                                                          │
│   Policies (CRUD) │  <footer class="app-footer">                            │
│   Threat Feeds    │   detonad · table inet detona · Safe Apply Ready         │
│                   │  </footer>                                               │
│  [ADMIN]          │                                                          │
│   RBAC Users      │                                                          │
│                   │                                                          │
│  ── Footer ──     │                                                          │
│  VPN-Only Active  │                                                          │
└───────────────────┴──────────────────────────────────────────────────────────┘
```

### Regras Estruturais do Shell
1. **Responsividade verificada em 4 larguras (`375px`, `768px`, `1024px`, `1440px`):**
   - `< 768px`: Sidebar oculta, acessível via `<dialog id="mobile-nav-drawer">` nativo (focus trap + `Esc` + backdrop gratuitos).
   - `768px–1024px`: Rail compacto de `64px` (ícones SVG + `aria-label` + tooltip).
   - `> 1024px`: Sidebar completa de `240px` com grupos colapsáveis `<details open>`.
2. **Item ativo da navegação:** preenchimento sutil `--bg-inset` + ícone em `--brand-accent` + `aria-current="page"` (proibido `border-left` colorido — gate AntiSlopUI).
3. **Ícones vetoriais únicos:** ícones SVG inline (`16px` / `18px`, `stroke-width="1.75"`, `aria-hidden="true"` quando acompanhados de texto) — zero emojis estruturais (`I1`).
4. **Command Palette (`⌘K` / `Ctrl+K`):** `<dialog id="cmd-palette">` com busca HTMX (`hx-get="/ui/search" hx-trigger="input changed delay:200ms"`) saltando direto para qualquer regra, feed, zona ou túnel VPN.

---

## 5. Refinamentos de Componentes HTMX, Telemetria & Segurança

### 5.1 Contrato de Componentes (`crates/detona-web/src/components/`)
Cada componente SSR em Rust deve suportar explicitamente os **4 estados operacionais**:
- **`empty`**: ícone SVG + título objetivo + 1 frase + 1 CTA primário (ex.: *"Nenhuma política configurada — criar primeira regra"*).
- **`loading`**: classe `.htmx-indicator` com skeleton estático (ou shimmer desligado em `reduced-motion`) no formato da tabela/card.
- **`error`**: banner `role="alert" tabindex="-1"` com foco programático após submit inválido, links para cada campo inválido (`aria-describedby`) e botão `Retry` (`hx-get`).
- **`zero-but-present`**: quando counters = `0`, renderizar gráficos/barras com escala `0` explícita e rótulo `No blocked traffic recorded yet` (nunca área vazia).

### 5.2 Telemetria Honesta & Controle de Polling
- Todo fragmento com `hx-trigger="every 5s"` (KPIs, `/ui/metrics`) passa a incluir:
  - Header de telemetria com **timestamp UTC/local** (`Updated 15:04:12`), badge `LIVE` (apenas se conectado) ou `PAUSED` / `STALE` (em erro HTTP).
  - Botão `<button aria-pressed="false">Pause Live Updates</button>` que alterna o polling.
  - Evento `htmx:configRequest` cancelando o polling automático quando `document.hidden === true` ou `prefers-reduced-motion: reduce`.
- Dados derivados apenas da configuração estática (ex.: RTT estimado de túneis sem daemon ativo ou nó ilustrativo OpenVPN) devem exibir `data-sample="true"` e badge `Config Preview` — jamais simulando telemetria em produção.

### 5.3 Eliminação Total de `'unsafe-inline'` no CSP
- Remover todos os atributos `style="..."` inline nos templates Rust (especialmente as barras de proporção em `components/metrics.rs`).
- Usar `<progress class="metric-bar metric-bar-allow" value="{pct}" max="100" aria-label="Accepted packets share"></progress>` estilizado 100% em `assets/style.css`.
- Restaurar o header HTTP em `server.rs`:
  ```http
  Content-Security-Policy: default-src 'self'
  ```

### 5.4 Safe Apply Visual com Countdown (`<dialog>` HTMX)
- Ao adicionar, alternar ou excluir regras em `/ui/policies`, exibir barra de pendência (`Uncommitted Changes`) com botão **Safe Apply (60s Dead-Man's Switch)** abrindo `<dialog>` com countdown em tempo real e botões **Confirmar Alteração** / **Reverter Agora** (Spec 13 & 16 / ADR-0005).

---

## 6. Refinamentos do Módulo 3D VPN Topology (Three.js) & Ilustrações SVG

### 6.1 Melhorias Obrigatórias no `assets/vpn-topology-3d.js`

| Área | Situação Atual (`v0.6.0`) | Especificação Alvo (`v0.7.0`) |
| :--- | :--- | :--- |
| **Segurança DOM (P0)** | Usa `insertAdjacentHTML` no fallback de erro | Criar nós DOM exclusivamente com `document.createElement` + `textContent`. |
| **Reduced Motion (`MO10`)** | `autoOrbit = true` e `animatePackets = true` sempre | Consultar `window.matchMedia('(prefers-reduced-motion: reduce)').matches`; se `true`, iniciar `autoOrbit = false`, `animatePackets = false` e renderizar sob demanda (on-interaction). |
| **Hover Raycasting (`threejs.csv`)** | Sem detecção de hover; cursor não indica clicabilidade | No `pointermove`, executar raycast sobre `interactiveMeshes`: alterar `dom.style.cursor = 'pointer'` + elevar `emissiveIntensity` no nó sob o cursor; resetar para `'grab'`/`'auto'` ao sair. |
| **WCAG 2.2 `Dragging Movements`** | Apenas arrastar mouse e scroll wheel controlam câmera | Adicionar toolbar acessível de clique único + atalhos de teclado (`+`/`-` zoom, setas `←`/`→`/`↑`/`↓` rotação quando o stage tiver foco `tabindex="0"`). |
| **Performance GPU / Bateria** | Loop `requestAnimationFrame` roda 100% do tempo | Pausar animação automaticamente em `visibilitychange` (`document.hidden`) e via `IntersectionObserver` quando o canvas estiver fora da viewport; `dispose()` completo de geometrias, materiais e renderer no cleanup HTMX. |
| **Identidade de Cor Anti-Slop** | Usa `0x6366f1` (indigo) e `0xa855f7` (purple) | Paleta NOC sem roxo/índigo: Gateway **Signal Clay `#D97706`**, WireGuard **Tactical Teal `#2DD4BF`**, IPsec S2S **Amber `#F59E0B`**, OpenVPN **Emerald `#22C55E`**, Zonas WAN/LAN/DMZ em variações distintas de **Slate/Steel** com geometrias únicas por tipo. |
| **Simbologia Redundante (Não Só Cor)** | Legenda usa apenas bolinhas coloridas | Legenda com ícone geométrico correspondente (Losango = Gateway, Hexágono = WireGuard, Cubo = IPsec S2S, Esfera = Peer, Anel = OpenVPN) + texto explícito. |
| **Sincronia de Tema Light/Dark** | Fundo 3D fixo em `#090f1d` | Ler variáveis CSS computadas (`getComputedStyle(document.documentElement)`) para sincronizar `fog`, `grid` e cor das labels 2D com o tema ativo (Dark NOC ou Daylight). |

### 6.2 Ilustrações Vetoriais SVG (`components/network_art.rs`)
1. **Substituir gradientes índigo/ciano** por blocos sólidos com bordas limpas (`1.5px`) e hierarquia tipográfica com `tabular-nums`.
2. **Animação condicionada a movimento permitido:** envolver `.flow-line { animation: packetFlow ... }` em `@media (prefers-reduced-motion: no-preference)`.
3. **Semântica acessível:** adicionar `<title>` e `<desc>` dentro de cada `<svg>` + tabela resumo textual equivalente (já presente abaixo da ilustração).
4. **Distinção visual de links primários vs. failover:** linha contínua (`stroke-width: 2.5`) para caminho primário vs. linha tracejada (`stroke-dasharray: 6 4`) + rótulo `BACKUP` para WAN secundária / OpenVPN fallback.

---

## 7. Plano de Implementação Incremental

| Etapa | Escopo | Arquivos Afetados | Prioridade |
| :---: | :--- | :--- | :---: |
| **1** | **Correção dos 5 bloqueadores `P0`:** remover purple/indigo (`C1`), remover gradientes decorativos (`C2`), implementar `prefers-reduced-motion` (`MO10`), eliminar `insertAdjacentHTML`, completar landmarks (`<footer>`, skip-link, `aria-current`) | `assets/style.css`, `assets/vpn-topology-3d.js`, `components/*.rs` | **P0** |
| **2** | **Design System 3-Tier (Dark NOC + Light Mode) & App Shell 2-Track:** sidebar fixa colapsável + header sólido `56px` (sem glassmorphism `N1`) + `<dialog>` mobile drawer + `:focus-visible` + `tabular-nums` + CSP sem `'unsafe-inline'` | `assets/style.css`, `components/mod.rs`, `components/metrics.rs`, `server.rs` | **HIGH** |
| **3** | **Refinamento Three.js + SVG:** hover raycast cursor, controles de clique único/teclado (WCAG Dragging), pausa offscreen/hidden, geometrias + legenda redundante, rótulos `data-sample="true"` | `assets/vpn-topology-3d.js`, `components/vpn_topology.rs`, `components/network_art.rs` | **HIGH** |
| **4** | **Estados Completos, Telemetria Honesta & Command Palette:** `empty`/`loading`/`error` com resumo focável + `aria-describedby`, pause/timestamp no polling HTMX, `<dialog>` `⌘K` search e Safe Apply countdown | `components/*.rs`, `server.rs` | **MEDIUM** |
| **5** | **Verificação Automatizada & Gate de Entrega:** testes de contrato HTML/CSP/landmarks/RBAC em `detona-web` + auditoria final AntiSlopUI (0 P0, < 3 HIGH) + checagem responsiva `375/768/1024/1440` | `crates/detona-web/src/server.rs` (tests) | **P0** |

---

## 8. Critérios de Aceitação (Pre-Delivery Gate)

A entrega da reforma de UI/UX só será considerada concluída quando:
1. **Zero violações `P0`** nos 12 Hard Gates do AntiSlopUI (`H2`, `C1`, `C2`, `C7`, `K6`, `MO10` + 7 code-level P0).
2. **Menos de 3 achados `HIGH`** em toda a aplicação (meta: **0 `HIGH`**).
3. Header HTTP estrito `Content-Security-Policy: default-src 'self'` (sem `'unsafe-inline'` nem `'unsafe-eval'`) validado por teste unitário em `detona-web`.
4. Contraste verificado `>= 4.5:1` (texto normal) e `>= 3:1` (bordas/ícones/foco) tanto no tema **Dark NOC** quanto no **Daylight**.
5. Testes automatizados em `crates/detona-web` validando:
   - ausência de `#a855f7` / `#6366f1` / `insertAdjacentHTML` nos assets embarcados;
   - presença de `<header>`, `<nav>`, `<main>`, `<footer>`, `prefers-reduced-motion`, `:focus-visible`, `tabular-nums`, `data-sample`;
   - funcionamento completo de autenticação 2-step MFA, RBAC (`Admin` vs `SecOpsReadOnly`), CRUD HTMX de políticas e `/api/v1/vpn/topology`.
6. `cargo +1.99.1 test --workspace --offline` e `cargo +1.99.1 clippy --workspace --all-targets --offline -- -D warnings` passando com **0 falhas e 0 warnings**.
