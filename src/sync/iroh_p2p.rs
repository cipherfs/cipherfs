//! Iroh connectivity. The endpoint identity is the vault device key, so a
//! peer's NodeId is its DeviceId.

use crate::sync::{NodeAddr, NodeId};
use cipherfs::core::{Error, Result};
use iroh::address_lookup::{DnsAddressLookup, PkarrPublisher};
use iroh::endpoint::{BindOpts, QuicTransportConfig, presets};
use iroh::{Endpoint, RelayMap, RelayMode, SecretKey};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

const ADDRESS_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// An Iroh endpoint for [`crate::sync::p2p::P2pSyncNode`].
pub struct IrohNode {
    /// iroh endpoint for P2P communication
    endpoint: Endpoint,

    /// Our node ID (public key)
    node_id: NodeId,

    /// Relay-enabled addresses must wait for a usable advertised relay.
    relay_enabled: bool,
}

/// Relay server configuration
#[derive(Clone, Serialize, Deserialize)]
pub struct RelayConfig {
    /// Relay mode
    pub mode: RelayModeEnum,

    /// Custom relay URLs (if mode is Custom)
    pub custom_relays: Vec<String>,
}

impl std::fmt::Debug for RelayConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RelayConfig")
            .field("mode", &self.mode)
            .field("custom_relays_count", &self.custom_relays.len())
            .finish()
    }
}

/// Relay mode (simplified version of iroh::RelayMode)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RelayModeEnum {
    /// Use the public n0.network relay service.
    Default,

    /// Use custom relay servers
    Custom,

    /// Disable relay (only direct/hole punch connections)
    Disabled,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            mode: RelayModeEnum::Default,
            custom_relays: Vec::new(),
        }
    }
}

impl RelayConfig {
    /// Create default config (n0.network relay)
    pub fn default_relay() -> Self {
        Self::default()
    }

    /// Create config with custom relay
    pub fn custom_relay(relay_url: String) -> Self {
        Self {
            mode: RelayModeEnum::Custom,
            custom_relays: vec![relay_url],
        }
    }

    /// Create config without relay
    pub fn no_relay() -> Self {
        Self {
            mode: RelayModeEnum::Disabled,
            custom_relays: Vec::new(),
        }
    }

    /// Convert to iroh RelayMode
    fn to_iroh_mode(&self) -> Result<RelayMode> {
        match &self.mode {
            RelayModeEnum::Default => Ok(RelayMode::Default),
            RelayModeEnum::Custom => {
                if self.custom_relays.len() != 1 {
                    return Err(Error::InvalidConfig(
                        "Exactly one custom relay URL is required".into(),
                    ));
                }
                let url = self.custom_relays[0]
                    .parse::<crate::sync::RelayUrl>()
                    .map_err(|_| Error::InvalidConfig("Invalid custom relay URL".into()))?;
                Ok(RelayMode::Custom(RelayMap::from(url.into_transport())))
            }
            RelayModeEnum::Disabled => Ok(RelayMode::Disabled),
        }
    }
}

impl IrohNode {
    /// Bind an endpoint whose identity is the vault device key; zero selects
    /// an available UDP port. The key stays in memory only.
    pub async fn new_with_secret(
        secret_key_bytes: &[u8; 32],
        relay_config: RelayConfig,
        port: u16,
    ) -> Result<Self> {
        Self::new_with_protocol(
            secret_key_bytes,
            relay_config,
            port,
            crate::sync::p2p::P2P_PROTOCOL,
        )
        .await
    }

    pub(in crate::sync) async fn new_with_protocol(
        secret_key_bytes: &[u8; 32],
        relay_config: RelayConfig,
        port: u16,
        protocol: &[u8],
    ) -> Result<Self> {
        let relay_mode = relay_config.to_iroh_mode()?;
        let secret_key = SecretKey::from_bytes(secret_key_bytes);
        info!(
            "Creating iroh endpoint with relay mode: {:?}",
            relay_config.mode
        );
        // Disabled relay mode also avoids public n0 discovery during local use.
        // Bound QUIC buffering as well as application object frames.
        let transport = QuicTransportConfig::builder()
            .max_concurrent_bidi_streams(8u32.into())
            .max_concurrent_uni_streams(0u32.into())
            .stream_receive_window((1024 * 1024u32).into())
            .receive_window((4 * 1024 * 1024u32).into())
            .send_window(4 * 1024 * 1024)
            .build();
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(secret_key)
            .alpns(vec![protocol.to_vec()])
            .transport_config(transport)
            .clear_ip_transports()
            .bind_addr(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::UNSPECIFIED,
                port,
            ))
            .map_err(|_| Error::InvalidConfig("Invalid P2P IPv4 bind address".into()))?
            .bind_addr_with_opts(
                std::net::SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, port, 0, 0),
                BindOpts::default().set_is_required(false),
            )
            .map_err(|_| Error::InvalidConfig("Invalid P2P IPv6 bind address".into()))?
            .relay_mode(relay_mode);
        if !matches!(relay_config.mode, RelayModeEnum::Disabled) {
            // Match the old explicit publisher + DNS pair; N0 also adds an HTTP resolver.
            builder = builder
                .address_lookup(PkarrPublisher::n0_dns())
                .address_lookup(DnsAddressLookup::n0_dns());
        }
        let endpoint = builder
            .bind()
            .await
            .map_err(|_| Error::Other("Failed to create iroh endpoint".into()))?;
        // Every successfully bound socket must respect an explicit requested port.
        let bound = endpoint.bound_sockets();
        if port != 0
            && (bound.iter().all(|address| !address.is_ipv4())
                || bound.iter().any(|address| address.port() != port))
        {
            endpoint.close().await;
            return Err(Error::Other("Requested P2P UDP port is unavailable".into()));
        }
        let node_id = endpoint.id();
        debug!(node_id = %crate::sync::node_id_to_text(&node_id), "Iroh node created");
        Ok(Self {
            endpoint,
            node_id,
            relay_enabled: !matches!(relay_config.mode, RelayModeEnum::Disabled),
        })
    }

    /// Get our node address (for sharing with peers)
    pub async fn node_addr(&self) -> Result<NodeAddr> {
        if self.endpoint.is_closed() {
            return Err(Error::NetworkError("Iroh endpoint is closed".into()));
        }
        if self.relay_enabled {
            tokio::select! {
                biased;
                _ = self.endpoint.closed() => {
                    return Err(Error::NetworkError("Iroh endpoint is closed".into()));
                }
                result = tokio::time::timeout(ADDRESS_READY_TIMEOUT, self.endpoint.online()) => {
                    result.map_err(|_| Error::NetworkError("P2P relay address is not ready".into()))?;
                }
            }
        }
        // Disabled relay never becomes online; a bound endpoint already has local routes.
        let address = NodeAddr::from_transport(self.endpoint.addr())?;
        if self.endpoint.is_closed() {
            return Err(Error::NetworkError("Iroh endpoint is closed".into()));
        }
        if self.relay_enabled && address.relay_url().is_none() {
            return Err(Error::NetworkError("P2P relay address is not ready".into()));
        }
        Ok(address)
    }

    /// Get our node ID
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub(in crate::sync) fn endpoint(&self) -> Endpoint {
        self.endpoint.clone()
    }

    /// Close the endpoint.
    pub async fn shutdown(&self) -> Result<()> {
        self.endpoint.close().await;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn relay_configuration_rejects_invalid_custom_values_without_fallback() {
        assert!(matches!(
            RelayConfig::default().to_iroh_mode().unwrap(),
            RelayMode::Default
        ));
        assert!(matches!(
            RelayConfig::no_relay().to_iroh_mode().unwrap(),
            RelayMode::Disabled
        ));
        assert!(
            RelayConfig::custom_relay("not a URL".into())
                .to_iroh_mode()
                .is_err()
        );
        assert!(
            RelayConfig {
                mode: RelayModeEnum::Custom,
                custom_relays: vec![]
            }
            .to_iroh_mode()
            .is_err()
        );
        assert!(
            RelayConfig::custom_relay("https://relay.example.test".into())
                .to_iroh_mode()
                .is_ok()
        );
    }

    #[tokio::test]
    async fn the_node_id_is_the_device_id() {
        let device = cipherfs::core::crypto::DeviceKey::generate().unwrap();
        let node = IrohNode::new_with_secret(device.seed_bytes(), RelayConfig::no_relay(), 0)
            .await
            .unwrap();
        assert_eq!(*node.node_id().as_bytes(), device.device_id().0);
        node.shutdown().await.unwrap();
    }
}
