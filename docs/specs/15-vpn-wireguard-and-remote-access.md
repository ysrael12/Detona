# Spec 15 — VPN Gateway (WireGuard Padrão & Extensibilidade OpenVPN)

- **Inspiração:** pfSense *WireGuard / OpenVPN* · FortiGate *IPsec/SSL-VPN Management & Remote Access*
- **Crate Alvo:** `detona-vpn`
- **Fase:** Fase 2 (WireGuard Management VPN `wg-mgmt`) · Fase 3 (Remote Access / Site-to-Site) · Fase 4 (OpenVPN)

---

## 1. Objetivo

Fornecer gerenciamento nativo de VPN no **Detona**, tendo **WireGuard** como provedor padrão obrigatório para o **acesso administrativo seguro à Web UI** (zona `VPN_MGMT`), além de suportar túneis de acesso remoto e site-to-site — estruturado atrás de uma abstração `VpnProvider` que permite adicionar **OpenVPN** posteriormente sem refatorar zonas, políticas ou o fluxo de autenticação.

---

## 2. Princípio: Management Plane via VPN por Padrão

- A interface de túnel administrativo **`wg-mgmt`** pertence à Security Zone exclusiva **`VPN_MGMT`** (ex.: `10.250.0.1/24`).
- Ao habilitar o setup de gerência no TUI Wizard:
  1. O Detona gera o par de chaves **X25519** do servidor e do primeiro peer administrador em Rust (sem shell-out para `wg genkey`);
  2. Cria e configura a interface `wg-mgmt` no kernel via Netlink (`wireguard` genl / `rtnetlink`);
  3. Compila automaticamente duas regras prioritárias no `nftables`:
     - `WAN -> Firewall (UDP/<wg_port>)`: **Accept** (handshake WireGuard, protegido por rate-limit DoS);
     - `VPN_MGMT -> Firewall (TCP/<web_ui_port>)`: **Accept** (acesso exclusivo à interface gráfica Web);
  4. **Nenhuma regra** expõe a porta da Web UI na `WAN`.

---

## 3. Abstração `VpnProvider` (desenho original, não adotado na `v0.6`)

```rust
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnBackendKind {
    WireGuard,
    OpenVpn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelRole {
    Management,   // acesso exclusivo ao plano de gerência (Web UI / SSH)
    RemoteAccess, // usuários remotos acessando LAN/DMZ
    SiteToSite,   // interligação entre filiais
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardPeerConfig {
    pub id: String,
    pub name: String,                  // ex.: "admin-notebook"
    pub public_key: String,            // base64 X25519 (32 bytes)
    pub preshared_key_ref: Option<String>, // referência ao cofre local (nunca em plaintext no TOML)
    pub allowed_ips: Vec<IpNet>,       // ex.: ["10.250.0.2/32"]
    pub persistent_keepalive: Option<u16>,
    pub enabled: bool,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardTunnelConfig {
    pub iface: String,                 // ex.: "wg-mgmt"
    pub role: TunnelRole,
    pub zone: ZoneName,                // ex.: "VPN_MGMT"
    pub listen_port: u16,              // padrão: 51820
    pub address: IpNet,                // ex.: "10.250.0.1/24"
    pub external_endpoint: String,     // IP público ou DDNS (ex.: "fw.empresa.com:51820")
    pub mtu: Option<u16>,              // padrão: 1420
    pub dns_servers: Vec<std::net::IpAddr>,
    pub private_key_path: String,      // ex.: "/var/lib/detona/secrets/wg-mgmt.key" (0600)
    #[serde(default)]
    pub peers: Vec<WireGuardPeerConfig>,
}

/// Contrato extensível para provedores VPN (WireGuard na v1, OpenVPN na Fase 4).
pub trait VpnProvider: Send + Sync {
    fn kind(&self) -> VpnBackendKind;
    fn sync_tunnel(&mut self, cfg: &VpnTunnelSpec) -> Result<()>;
    fn add_peer(&mut self, tunnel: &str, peer: &PeerProvisionRequest) -> Result<ClientProfileBundle>;
    fn revoke_peer(&mut self, tunnel: &str, peer_id: &str) -> Result<()>;
    fn status(&self, tunnel: &str) -> Result<TunnelStatus>;
    fn teardown(&mut self, tunnel: &str) -> Result<()>;
}

/// Artefato entregue ao admin no TUI Wizard ou na Web UI (exibido uma única vez!).
pub struct ClientProfileBundle {
    pub peer_id: String,
    pub client_config_text: String, // arquivo .conf (WireGuard) ou .ovpn (futuro OpenVPN)
    pub qr_code_ascii: Option<String>,
}
```

---

## 4. Armazenamento Seguro de Chaves

- **Chaves privadas nunca ficam em `/etc/detona/detona.toml`:** o TOML armazena apenas `private_key_path` (ex.: `/var/lib/detona/secrets/wg-mgmt.key` com permissão `0600 detona:detona`).
- A chave privada do **peer cliente** gerada durante o wizard é exibida **apenas uma vez** (QR Code no TUI + opção de exportar `.conf`) e **nunca é persistida** no servidor — o Detona guarda somente a `public_key` do peer!
- **Revogação instantânea:** revogar um peer na Web UI ou CLI (`detona vpn peer revoke wg-mgmt <peer_id>`) remove imediatamente o peer do kernel via Netlink e encerra sessões ativas associadas àquele IP.

---

## 5. Exemplo de Configuração (TOML)

```toml
[[vpn.wireguard]]
iface = "wg-mgmt"
role = "management"
zone = "VPN_MGMT"
listen_port = 51820
address = "10.250.0.1/24"
external_endpoint = "203.0.113.10:51820"
mtu = 1420
private_key_path = "/var/lib/detona/secrets/wg-mgmt.key"

[[vpn.wireguard.peers]]
id = "peer-admin-01"
name = "ysrael-laptop"
public_key = "BASE64_PUBLIC_KEY_AQUI="
allowed_ips = ["10.250.0.2/32"]
persistent_keepalive = 25
enabled = true
created_at_unix = 1798640000
```

---

## 6. IPsec Site-to-Site (WAN-to-WAN — IKEv2 / ESP / Route-Based XFRM VTI)

Para interligar **diferentes WANs / filiais** (inclusive gateways heterogêneos como pfSense, FortiGate, AWS Site-to-Site VPN e Mikrotik), o Detona suporta nativamente **IPsec IKEv2** em `[[vpn.ipsec]]`:

- **Somente IKEv2 + AEAD moderno:** `ike_version = 2` obrigatório (`aes256gcm16-prfsha384-ecp384`), rejeitando IKEv1 fraco na validação.
- **Route-Based VTI (Linux XFRM) & Policy-Based:** cria interface dedicada `xfrm0` (`if_id_in`/`if_id_out`) vinculada a uma Security Zone própria (`VPN_S2S`), permitindo roteamento padrão e failover entre **`local_wan_iface`** e **`backup_wan_iface`** com **Dead Peer Detection (DPD)**.
- **Integração automática no `nftables` (`table inet detona`):**
  1. `chain input`: abre **IKE (`UDP/500`)**, **NAT-T (`UDP/4500`)** e **ESP (`meta l4proto esp`)** apenas a partir do `remote_gateway` na WAN primária e de backup;
  2. `chain postrouting_nat`: injeta **IPsec NAT Exemption** (`rt ipsec exists counter accept`) antes do `masquerade` para evitar NAT acidental no tráfego do túnel;
  3. `chain forward`: aplica **TCP MSS Clamping** (`tcp flags syn tcp option maxseg size set rt mtu`) na saída da zona `VPN_S2S` para evitar fragmentação entre WANs.
- **Segredos seguros:** PSK (256-bit gerada via `detona vpn psk`) ou certificados X.509 ficam em arquivo `0600`, nunca no `detona.toml`. `detona vpn ipsec-render` oculta a chave; com `--output` grava o `swanctl.conf` completo em `0600`, com a chave em Base64 (`0s...`).
- **Compilação offline:** `detona vpn ipsec-render` gera `swanctl.conf` + comandos `ip link add ... type xfrm` e rotas estáticas.

---

## 7. OpenVPN

```toml
[[vpn.openvpn]]
name = "acesso"
iface = "tun0"
zone = "VPN"
protocol = "tcp"
listen_port = 443
external_host = "vpn.example.com"
subnet = "10.251.0.0/24"
split_routes = ["192.168.10.0/24"]
```

- `detona vpn openvpn <túnel>` tem `init`, `server`, `add-client`, `revoke-client` e `clients`. O firewall libera a porta do túnel sozinho.
- A CA fica em `/var/lib/detona/pki/<túnel>`, ou em `pki_dir`. Certificados e CRL valem 10 anos.
- A chave privada do cliente existe apenas no `.ovpn` entregue.
- A revogação vale para novas conexões. Uma sessão aberta dura até a próxima renegociação; para encerrá-la já, reinicie o servidor.
- O processo `openvpn` é iniciado fora do Detona, com a saída de `server`.
- Usuário e senha com MFA não são exigidos: a autenticação é só por certificado.

O laboratório `run_gateway_lab.sh` conecta um cliente real, revoga o certificado e confirma a recusa.

---

## 8. Critérios de Aceite & Testes

1. Geração nativa de par de chaves X25519 + renderização de `.conf` válido (com `AllowedIPs = 10.250.0.1/32` para split-tunnel de gerência) e QR Code ASCII sem depender de `wg`/`qrencode` externos.
2. Validador garante que nenhum arquivo `.toml` contém chave privada em texto plano e que `allowed_ips` não colidem entre peers do mesmo túnel.
3. Em laboratório `netns` (`admin_wan <-> detona_gw`): estabelecer handshake WireGuard real, confirmar que `https://10.250.0.1:8443` responde via túnel `wg-mgmt` e confirmar que `https://203.0.113.10:8443` na `WAN` sofre `Drop`.
4. Revogar o peer remove a entrada do kernel imediatamente e impede novos pacotes.
