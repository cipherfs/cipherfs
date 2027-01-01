//! The project's peer address type and its public JSON layout.
//! Iroh's EndpointAddr stays at the transport boundary.

use cipherfs::core::{Error, Result};
use iroh::{EndpointAddr, TransportAddr};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, net::SocketAddr, ops::Deref, str::FromStr};

/// The same raw Ed25519 endpoint identity used by the vault device.
pub type NodeId = iroh::EndpointId;

/// A relay URL whose DNS host is made fully qualified (trailing dot) on construction.
/// Deserialization intentionally preserves the supplied URL without adding a dot.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RelayUrl(url::Url);

impl From<url::Url> for RelayUrl {
    fn from(mut value: url::Url) -> Self {
        if let Some(domain) = value.domain() {
            if !domain.ends_with('.') {
                let domain = format!("{domain}.");
                // URL schemes that cannot take the host change keep it unchanged.
                let _ = value.set_host(Some(&domain));
            }
        }
        Self(value)
    }
}

impl FromStr for RelayUrl {
    type Err = url::ParseError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        value.parse::<url::Url>().map(Self::from)
    }
}

impl From<RelayUrl> for url::Url {
    fn from(value: RelayUrl) -> Self {
        value.0
    }
}

impl Deref for RelayUrl {
    type Target = url::Url;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for RelayUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl fmt::Debug for RelayUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A caller may have supplied URL userinfo or query parameters.
        formatter.write_str("RelayUrl(..)")
    }
}

impl RelayUrl {
    pub(in crate::sync) fn into_transport(self) -> iroh::RelayUrl {
        self.0.into()
    }
}

/// Public and persisted peer routes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct NodeAddr {
    pub node_id: NodeId,
    pub info: AddrInfo,
}

/// Optional relay and sorted, deduplicated direct routes.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct AddrInfo {
    pub relay_url: Option<RelayUrl>,
    pub direct_addresses: BTreeSet<SocketAddr>,
}

impl AddrInfo {
    pub fn is_empty(&self) -> bool {
        self.relay_url.is_none() && self.direct_addresses.is_empty()
    }
}

impl NodeAddr {
    pub fn new(node_id: NodeId) -> Self {
        Self {
            node_id,
            info: AddrInfo::default(),
        }
    }

    pub fn from_parts(
        node_id: NodeId,
        relay_url: Option<RelayUrl>,
        direct_addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Self {
        Self {
            node_id,
            info: AddrInfo {
                relay_url,
                direct_addresses: direct_addresses.into_iter().collect(),
            },
        }
    }

    pub fn with_relay_url(mut self, relay_url: RelayUrl) -> Self {
        self.info.relay_url = Some(relay_url);
        self
    }

    pub fn with_direct_addresses(
        mut self,
        direct_addresses: impl IntoIterator<Item = SocketAddr>,
    ) -> Self {
        self.info.direct_addresses = direct_addresses.into_iter().collect();
        self
    }

    pub fn direct_addresses(&self) -> impl Iterator<Item = &SocketAddr> {
        self.info.direct_addresses.iter()
    }

    pub fn relay_url(&self) -> Option<&RelayUrl> {
        self.info.relay_url.as_ref()
    }

    pub(in crate::sync) fn from_transport(address: EndpointAddr) -> Result<Self> {
        let mut relay_url = None;
        let mut direct_addresses = BTreeSet::new();
        for route in address.addrs {
            match route {
                TransportAddr::Ip(ip) => {
                    direct_addresses.insert(ip);
                }
                TransportAddr::Relay(relay) if relay_url.is_none() => {
                    relay_url = Some(RelayUrl::from(url::Url::from(relay)));
                }
                _ => {
                    return Err(Error::Unsupported(
                        "Endpoint routes cannot be represented by the public peer address".into(),
                    ));
                }
            }
        }
        Ok(Self {
            node_id: address.id,
            info: AddrInfo {
                relay_url,
                direct_addresses,
            },
        })
    }
}

impl From<NodeId> for NodeAddr {
    fn from(node_id: NodeId) -> Self {
        Self::new(node_id)
    }
}

impl From<(NodeId, Option<RelayUrl>, &[SocketAddr])> for NodeAddr {
    fn from((node_id, relay_url, addresses): (NodeId, Option<RelayUrl>, &[SocketAddr])) -> Self {
        Self::from_parts(node_id, relay_url, addresses.iter().copied())
    }
}

impl From<NodeAddr> for EndpointAddr {
    fn from(value: NodeAddr) -> Self {
        let mut address = EndpointAddr::new(value.node_id);
        if let Some(relay) = value.info.relay_url {
            address = address.with_relay_url(relay.into_transport());
        }
        address.with_addrs(
            value
                .info
                .direct_addresses
                .into_iter()
                .map(TransportAddr::Ip),
        )
    }
}
