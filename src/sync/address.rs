//! Canonical public peer addresses; Iroh's transport representation stays internal.

use crate::sync::{NodeAddr, NodeId};
use cipherfs::core::{DeviceId, Error, Result};
use serde_json::Value;

/// A peer's Ed25519 public identity in canonical text.
pub fn node_id_to_text(node_id: &NodeId) -> String {
    DeviceId(*node_id.as_bytes()).to_string()
}

/// Parse a canonical Ed25519 peer identity, including the algorithm prefix.
pub fn node_id_from_text(text: &str) -> Result<NodeId> {
    let device: DeviceId = text.parse()?;
    NodeId::from_bytes(&device.0)
        .map_err(|_| Error::InvalidConfig("Invalid peer public key".into()))
}

/// Encode a public NodeAddr JSON document with a canonical `node_id`.
pub fn node_addr_to_json(address: &NodeAddr) -> Result<String> {
    let mut value = serde_json::to_value(address)
        .map_err(|_| Error::InvalidConfig("Peer address could not be encoded".into()))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| Error::InvalidConfig("Invalid peer address shape".into()))?;
    object.insert(
        "node_id".into(),
        Value::String(node_id_to_text(&address.node_id)),
    );
    serde_json::to_string(&value)
        .map_err(|_| Error::InvalidConfig("Peer address could not be encoded".into()))
}

/// Parse a public NodeAddr JSON document accepting only the canonical identity text.
pub fn node_addr_from_json(text: &str) -> Result<NodeAddr> {
    let mut value: Value = serde_json::from_str(text)
        .map_err(|_| Error::InvalidConfig("Invalid peer address JSON".into()))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| Error::InvalidConfig("Invalid peer address shape".into()))?;
    let node_id = object
        .get("node_id")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidConfig("Missing peer public identity".into()))?;
    let node_id = node_id_from_text(node_id)?;
    object.insert(
        "node_id".into(),
        serde_json::to_value(node_id)
            .map_err(|_| Error::InvalidConfig("Peer identity could not be encoded".into()))?,
    );
    serde_json::from_value(value)
        .map_err(|_| Error::InvalidConfig("Invalid peer address route information".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipherfs::core::crypto::DeviceKey;

    fn address() -> Result<NodeAddr> {
        let device = DeviceKey::from_seed(&[31; 32])?.device_id();
        let node_id = node_id_from_text(&device.to_string())?;
        let relay = "https://relay.example.test"
            .parse()
            .map_err(|_| Error::InvalidConfig("Invalid test relay".into()))?;
        Ok(NodeAddr::from_parts(
            node_id,
            Some(relay),
            [std::net::SocketAddr::from(([127, 0, 0, 1], 12345))],
        ))
    }

    #[test]
    fn public_address_roundtrip_preserves_vendor_routes_and_raw_identity() -> Result<()> {
        let address = address()?;
        let text = node_addr_to_json(&address)?;
        let mut public: Value = serde_json::from_str(&text)
            .map_err(|_| Error::InvalidConfig("Invalid test JSON".into()))?;
        let mut internal = serde_json::to_value(&address)
            .map_err(|_| Error::InvalidConfig("Invalid test JSON".into()))?;
        assert_eq!(public["node_id"], node_id_to_text(&address.node_id));
        assert_eq!(public["node_id"].as_str().map(str::len), Some(52));
        assert_eq!(
            node_id_from_text(&node_id_to_text(&address.node_id))?,
            address.node_id
        );
        assert_eq!(node_addr_from_json(&text)?, address);
        assert_eq!(node_addr_to_json(&node_addr_from_json(&text)?)?, text);
        public["node_id"] = Value::Null;
        internal["node_id"] = Value::Null;
        assert_eq!(public, internal);
        Ok(())
    }

    #[test]
    fn public_address_rejects_aliases_wrong_family_and_malformed_identity() -> Result<()> {
        let address = address()?;
        let text = node_addr_to_json(&address)?;
        let public: Value = serde_json::from_str(&text)
            .map_err(|_| Error::InvalidConfig("Invalid test JSON".into()))?;
        let canonical = node_id_to_text(&address.node_id);
        for id in [
            hex::encode(address.node_id.as_bytes()),
            format!("ed25519-{canonical}"),
            format!("x-wing-{canonical}"),
            format!("b3-{canonical}"),
            "0OIl".into(),
            "1".into(),
            format!(" {canonical}"),
            format!("{canonical} "),
            format!("1{canonical}"),
        ] {
            assert!(node_id_from_text(&id).is_err());
            let mut malformed = public.clone();
            malformed["node_id"] = Value::String(id);
            assert!(node_addr_from_json(&malformed.to_string()).is_err());
        }
        let mut malformed = public.clone();
        malformed["node_id"] = Value::Array(vec![serde_json::json!(0); 32]);
        assert!(node_addr_from_json(&malformed.to_string()).is_err());
        let mut malformed = public;
        malformed["info"]["direct_addresses"] = serde_json::json!(["invalid socket"]);
        assert!(node_addr_from_json(&malformed.to_string()).is_err());
        assert!(node_addr_from_json("{}").is_err());
        assert!(node_addr_from_json("[]").is_err());
        Ok(())
    }
}
