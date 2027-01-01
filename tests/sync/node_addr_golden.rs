//! Literal public peer address JSON, independent of Core's wire vectors.
//! Tests observe public serialization; they never rewrite expected fixture files.

// Test output may go to the terminal for whoever reads the test log.
#![allow(clippy::print_stdout, clippy::print_stderr)]
#![cfg(feature = "iroh-p2p")]

use cipherfs::sync::{NodeAddr, node_addr_from_json, node_addr_to_json, node_id_from_text};
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PUBLIC_ID: &str = "nw3a7rs92wae9wtpr6e9p5ed358yrvk6can7ffg7ahzjh4w36geg";
/// The same key in base58 text, which is not accepted.
const BASE58_ID: &str = "ed25519.CnEDk9HrMnmiHXEV1WFgbVCRteYnPqsJwrTdcZaNhFVW";
const PUBLIC_KEY: [u8; 32] = [
    0xaf, 0x06, 0xa3, 0xe3, 0x29, 0x17, 0x14, 0xe4, 0xf3, 0x56, 0xc1, 0x9c, 0x9b, 0x15, 0xcd, 0x19,
    0x51, 0xec, 0x6e, 0x66, 0x62, 0xaa, 0x77, 0xbe, 0x07, 0x54, 0x7f, 0x28, 0x93, 0x83, 0x34, 0x1d,
];

fn address(relay: Option<&str>, routes: &[&str]) -> Result<NodeAddr, Box<dyn std::error::Error>> {
    let node_id = node_id_from_text(PUBLIC_ID)?;
    assert_eq!(node_id.as_bytes(), &PUBLIC_KEY);
    let relay = relay.map(str::parse).transpose()?;
    let direct = routes
        .iter()
        .map(|route| route.parse::<SocketAddr>())
        .collect::<Result<Vec<_>, _>>()?;
    Ok(NodeAddr::from_parts(node_id, relay, direct))
}

fn exact_public_bytes(name: &str, address: &NodeAddr, expected: &[u8]) -> TestResult {
    let actual = node_addr_to_json(address)?;
    // With --nocapture the observed public JSON is printed for the run receipt.
    println!(
        "{}",
        serde_json::json!({
            "event": "node_addr_golden_observation",
            "fixture_name": name,
            "actual_json": &actual,
            "actual_utf8_bytes": actual.len(),
        })
    );
    assert_eq!(actual.as_bytes(), expected, "literal fixture {name}");
    Ok(())
}

#[test]
fn literal_public_address_bytes_and_routes() -> TestResult {
    let cases = [
        (
            "empty",
            address(None, &[])?,
            include_bytes!("fixtures/node_addr/empty.json").as_slice(),
        ),
        (
            "ipv4",
            address(None, &["127.0.0.1:12345"])?,
            include_bytes!("fixtures/node_addr/ipv4.json").as_slice(),
        ),
        (
            "relay_only",
            address(Some("https://relay.example.test"), &[])?,
            include_bytes!("fixtures/node_addr/relay_only.json").as_slice(),
        ),
        (
            "ipv6",
            address(None, &["[::1]:54321"])?,
            include_bytes!("fixtures/node_addr/ipv6.json").as_slice(),
        ),
        (
            "mixed_sorted",
            address(
                Some("https://relay.example.test"),
                &[
                    "[2001:db8::2]:54321",
                    "127.0.0.1:12346",
                    "[::1]:54321",
                    "127.0.0.1:12345",
                    "127.0.0.1:12345",
                ],
            )?,
            include_bytes!("fixtures/node_addr/mixed_sorted.json").as_slice(),
        ),
    ];
    for (name, original, expected) in cases {
        exact_public_bytes(name, &original, expected)?;
        let decoded = node_addr_from_json(std::str::from_utf8(expected)?)?;
        assert_eq!(decoded, original, "literal route decode {name}");
        assert_eq!(decoded.node_id.as_bytes(), &PUBLIC_KEY);
        assert_eq!(node_addr_to_json(&decoded)?.as_bytes(), expected);
    }
    Ok(())
}

#[test]
fn literal_ipv6_scope_preserved_and_flowinfo_not_represented_in_json() -> TestResult {
    let original = NodeAddr::from_parts(
        node_id_from_text(PUBLIC_ID)?,
        None,
        [SocketAddr::V6(SocketAddrV6::new(
            "fe80::1".parse::<Ipv6Addr>()?,
            54321,
            321,
            7,
        ))],
    );
    let expected = include_bytes!("fixtures/node_addr/ipv6_scope_flow.json");
    exact_public_bytes("ipv6_scope_flow", &original, expected)?;
    let decoded = node_addr_from_json(std::str::from_utf8(expected)?)?;
    assert_eq!(decoded.info.direct_addresses.len(), 1);
    let route = decoded
        .info
        .direct_addresses
        .iter()
        .next()
        .ok_or("Missing scoped route")?;
    let SocketAddr::V6(route) = route else {
        return Err("Expected IPv6 route".into());
    };
    assert_eq!(route.ip(), &"fe80::1".parse::<Ipv6Addr>()?);
    assert_eq!(route.port(), 54321);
    assert_eq!(route.scope_id(), 7);
    assert_eq!(route.flowinfo(), 0);
    assert_ne!(decoded, original);
    assert_eq!(node_addr_to_json(&decoded)?.as_bytes(), expected);
    Ok(())
}

#[test]
fn literal_json_relay_deserialization_bypasses_constructor_domain_dot() -> TestResult {
    let literal = include_str!("fixtures/node_addr/json_relay_without_dot.json");
    let decoded = node_addr_from_json(literal)?;
    assert_eq!(
        decoded
            .info
            .relay_url
            .as_ref()
            .ok_or("Missing relay")?
            .as_str(),
        "https://relay.example.test/"
    );
    exact_public_bytes("json_relay_without_dot", &decoded, literal.as_bytes())?;
    assert_ne!(decoded, address(Some("https://relay.example.test"), &[])?);
    // Url's own JSON deserialization adds a slash, but does not add the DNS dot.
    let input = literal.replace("https://relay.example.test/", "https://relay.example.test");
    let normalized = node_addr_from_json(&input)?;
    exact_public_bytes("json_relay_missing_slash", &normalized, literal.as_bytes())?;
    Ok(())
}

#[test]
fn literal_input_defaults_and_unknown_field_handling() -> TestResult {
    let canonical = include_str!("fixtures/node_addr/empty.json");
    let mut input: serde_json::Value = serde_json::from_str(canonical)?;
    input["info"]
        .as_object_mut()
        .ok_or("Missing info object")?
        .remove("relay_url");
    input["extra_public_field"] = serde_json::json!(true);
    input["info"]["extra_route_field"] = serde_json::json!(true);
    let decoded = node_addr_from_json(&input.to_string())?;
    exact_public_bytes(
        "json_missing_relay_and_unknown_fields",
        &decoded,
        canonical.as_bytes(),
    )?;
    let mut missing_direct = input;
    missing_direct["info"]
        .as_object_mut()
        .ok_or("Missing info object")?
        .remove("direct_addresses");
    assert!(node_addr_from_json(&missing_direct.to_string()).is_err());
    Ok(())
}

#[test]
fn literal_public_identity_rejects_aliases_and_bad_route_shapes() -> TestResult {
    const ALIASES: &[&str] = &[
        "af06a3e3291714e4f356c19c9b15cd1951ec6e6662aa77be07547f289383341d",
        "v4dkhyzjc4koj42wygojwfondfi6y3tgmkvhppqhkr7sre4dgqoq",
        "ed25519-nw3a7rs92wae9wtpr6e9p5ed358yrvk6can7ffg7ahzjh4w36geg",
        "x25519-nw3a7rs92wae9wtpr6e9p5ed358yrvk6can7ffg7ahzjh4w36geg",
        "ed25519.nw3a7rs92wae9wtpr6e9p5ed358yrvk6can7ffg7ahzjh4w36geg",
        "0OIl",
        "1",
        " nw3a7rs92wae9wtpr6e9p5ed358yrvk6can7ffg7ahzjh4w36geg",
        "nw3a7rs92wae9wtpr6e9p5ed358yrvk6can7ffg7ahzjh4w36geg ",
    ];
    let canonical = include_str!("fixtures/node_addr/empty.json");
    for alias in ALIASES {
        assert!(node_id_from_text(alias).is_err());
        let mut input: serde_json::Value = serde_json::from_str(canonical)?;
        input["node_id"] = serde_json::Value::String((*alias).into());
        assert!(node_addr_from_json(&input.to_string()).is_err());
    }
    for invalid in ["{}", "[]", "not-json"] {
        assert!(node_addr_from_json(invalid).is_err());
    }
    let mut bad_route: serde_json::Value = serde_json::from_str(canonical)?;
    bad_route["info"]["direct_addresses"] = serde_json::json!(["invalid socket"]);
    assert!(node_addr_from_json(&bad_route.to_string()).is_err());
    Ok(())
}

#[test]
fn base58_node_ids_are_rejected() {
    assert!(node_id_from_text(BASE58_ID).is_err());
    assert!(node_id_from_text(&PUBLIC_ID.to_ascii_uppercase()).is_err());
    let base58 = String::from_utf8_lossy(include_bytes!("fixtures/node_addr/empty.json"))
        .replace(PUBLIC_ID, BASE58_ID);
    assert!(base58.contains(BASE58_ID));
    assert!(node_addr_from_json(&base58).is_err());
}
