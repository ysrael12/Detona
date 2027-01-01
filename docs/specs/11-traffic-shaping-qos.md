# Spec 11 — Traffic Shaping & QoS

- **Inspiração:** pfSense *Traffic Shaper (HFSC/CBQ/PRIQ) & Limiters* · FortiGate *Traffic Shaping Profiles*
- **Código:** `detona-core::qos` (schema), `detona-net::qos` (`tc`) e `detona-backend::nft_edge` (classificação)
- **Fase:** Fase 3

---

## 1. Objetivo

Controlar largura de banda, reduzir *bufferbloat* e garantir prioridade para tráfego crítico (VoIP, videoconferência, SSH/gerência, DNS) nos links de borda (`WAN` upload/download), impedindo que downloads ou backups saturem o gateway.

---

## 2. Como funciona

- O `nftables` classifica na saída (`meta priority`), sem usar `meta mark`, que pertence ao Multi-WAN. A primeira regra que combina vence.
- O daemon instala as filas com `tc`, sob o handle `de70:`, e só remove filas com esse handle. Uma mudança ou rollback em `[qos]` é aplicada em até 2 s.
- **`htb_fq_codel`** (padrão): uma classe por perfil, com banda garantida e máxima. O tráfego sem regra usa o que não foi garantido.
- **`cake`:** divide a banda entre os hosts e prioriza por DSCP. As bandas dos perfis não se aplicam.
- Só a saída pode ser limitada. Para limitar download, configure a interface da LAN.
- Ao instalar, a fila raiz anterior da interface é substituída. Ao remover, volta a padrão do kernel.

---

## 3. Configuração

```toml
[qos]
enabled = true

[[qos.interfaces]]
interface = "eth0"
bandwidth_kbps = 100000

[[qos.profiles]]
name = "voz"
priority = 1
guaranteed_kbps = 10000
max_kbps = 50000
dscp = 46

[[qos.rules]]
name = "sip"
profile = "voz"
protocol = "udp"
dst_ports = [5060]
```

A validação recusa garantias acima da banda da interface, prioridade fora de 1 a 7, DSCP acima de 63 e portas sem `tcp` ou `udp`.

---

## 4. Testes e limites

- `tests/netns/run_gateway_lab.sh` comprova que o tráfego entra na classe do perfil e que as filas somem ao remover a seção. A precisão da banda não foi medida.
- A remarcação DSCP não foi executada em um kernel real: em user namespace, o kernel recusa regras que alteram cabeçalhos.
- Limite de banda por cliente não foi implementado.
