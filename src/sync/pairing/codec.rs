//! Private pairing codecs. Authenticated original bodies are never re-encoded.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

use crate::sync::{NodeAddr, NodeId};
use cipherfs::core::vault::{EnrollmentBundle, EnrollmentRequest};
use cipherfs::core::wire::pairing_generated as pb;
use cipherfs::core::{DeviceId, Error, Result};
use prost::Message;
use zeroize::{Zeroize, Zeroizing};

use super::{MAX_FRAME_BYTES, proof, same};

const CHALLENGE_PROOF_DOMAIN: &[u8] = b"cipherfs pair challenge v1\0";
const RESPONSE_PROOF_DOMAIN: &[u8] = b"cipherfs pair response v1\0";
const APPROVAL_PROOF_DOMAIN: &[u8] = b"cipherfs pair approval v1\0";

pub(super) fn encode_ticket(node_addr: &NodeAddr, pairing_secret: &[u8; 16]) -> Zeroizing<Vec<u8>> {
    let mut ticket = pb::PairTicket {
        node_address: Some(pb::NodeAddress {
            node_public_key: Some(public_key(DeviceId(*node_addr.node_id.as_bytes()))),
            relay_url: node_addr.info.relay_url.as_ref().map(ToString::to_string),
            direct_addresses: node_addr
                .info
                .direct_addresses
                .iter()
                .map(socket_to_proto)
                .collect(),
        }),
        pairing_secret: pairing_secret.to_vec(),
    };
    let encoded = Zeroizing::new(ticket.encode_to_vec());
    ticket.pairing_secret.zeroize();
    encoded
}

pub(super) fn decode_ticket(encoded: &[u8]) -> Result<(NodeAddr, Zeroizing<[u8; 16]>)> {
    let ticket = pb::PairTicket::decode(encoded)
        .map_err(|_| Error::InvalidConfig("Invalid pairing ticket".into()))?;
    let secret_bytes = Zeroizing::new(ticket.pairing_secret);
    let secret = secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidConfig("Invalid pairing ticket".into()))?;
    let address = ticket
        .node_address
        .ok_or_else(|| Error::InvalidConfig("Invalid pairing ticket".into()))?;
    let device = device_id(address.node_public_key)?;
    let node_id = NodeId::from_bytes(&device.0)
        .map_err(|_| Error::InvalidConfig("Invalid pairing ticket identity".into()))?;
    let relay_url = address
        .relay_url
        .map(|value| value.parse())
        .transpose()
        .map_err(|_| Error::InvalidConfig("Invalid pairing relay URL".into()))?;
    let direct_addresses = address
        .direct_addresses
        .into_iter()
        .map(socket_from_proto)
        .collect::<Result<Vec<_>>>()?;
    if direct_addresses.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(Error::InvalidConfig("Invalid pairing address order".into()));
    }
    Ok((
        NodeAddr::from_parts(node_id, relay_url, direct_addresses),
        Zeroizing::new(secret),
    ))
}

fn socket_to_proto(address: &SocketAddr) -> pb::SocketAddress {
    match address {
        SocketAddr::V4(address) => pb::SocketAddress {
            ip_address: address.ip().octets().to_vec(),
            port: u32::from(address.port()),
            flow_info: None,
            scope_id: None,
        },
        SocketAddr::V6(address) => pb::SocketAddress {
            ip_address: address.ip().octets().to_vec(),
            port: u32::from(address.port()),
            flow_info: Some(address.flowinfo()),
            scope_id: Some(address.scope_id()),
        },
    }
}

fn socket_from_proto(address: pb::SocketAddress) -> Result<SocketAddr> {
    let invalid = || Error::InvalidConfig("Invalid pairing socket address".into());
    let port = u16::try_from(address.port).map_err(|_| invalid())?;
    match address.ip_address.len() {
        4 if address.flow_info.is_none() && address.scope_id.is_none() => {
            let octets: [u8; 4] = address
                .ip_address
                .as_slice()
                .try_into()
                .map_err(|_| invalid())?;
            Ok(SocketAddr::new(Ipv4Addr::from(octets).into(), port))
        }
        16 => {
            let octets: [u8; 16] = address
                .ip_address
                .as_slice()
                .try_into()
                .map_err(|_| invalid())?;
            Ok(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                address.flow_info.ok_or_else(invalid)?,
                address.scope_id.ok_or_else(invalid)?,
            )
            .into())
        }
        _ => Err(invalid()),
    }
}

fn public_key(device: DeviceId) -> pb::PublicKey {
    pb::PublicKey {
        algorithm: pb::PublicKeyAlgorithm::Ed25519 as i32,
        value: device.0.to_vec(),
    }
}

fn device_id(value: Option<pb::PublicKey>) -> Result<DeviceId> {
    let value = value.ok_or_else(|| Error::Corrupted("Pairing public key missing".into()))?;
    if value.algorithm != pb::PublicKeyAlgorithm::Ed25519 as i32 {
        return Err(Error::Unsupported(
            "Unsupported pairing public key algorithm".into(),
        ));
    }
    let value = value
        .value
        .as_slice()
        .try_into()
        .map_err(|_| Error::Corrupted("Invalid pairing public key length".into()))?;
    Ok(DeviceId(value))
}

fn mac_value(value: [u8; 32]) -> pb::Digest {
    pb::Digest {
        algorithm: pb::HashAlgorithm::Blake3 as i32,
        value: value.to_vec(),
    }
}

fn verify_mac(
    received: Option<pb::Digest>,
    secret: &[u8; 16],
    tag: &[u8],
    body: &[u8],
) -> Result<()> {
    let received = received.ok_or_else(|| Error::Corrupted("Pairing proof missing".into()))?;
    if received.algorithm != pb::HashAlgorithm::Blake3 as i32 {
        return Err(Error::Unsupported(
            "Unsupported pairing proof algorithm".into(),
        ));
    }
    let received = received
        .value
        .as_slice()
        .try_into()
        .map_err(|_| Error::Corrupted("Invalid pairing proof length".into()))?;
    if !same(&received, &proof(secret, tag, body)) {
        return Err(Error::InvalidPassword);
    }
    Ok(())
}

fn original_body(value: Vec<u8>) -> Result<Box<[u8]>> {
    if value.is_empty() {
        return Err(Error::Corrupted("Pairing body missing".into()));
    }
    check_frame_length(value.len())?;
    Ok(value.into_boxed_slice())
}

fn nonce(value: &[u8]) -> Result<[u8; 32]> {
    value
        .try_into()
        .map_err(|_| Error::Corrupted("Invalid pairing nonce length".into()))
}

fn frame(kind: pb::pair_frame::Kind) -> pb::PairFrame {
    pb::PairFrame { kind: Some(kind) }
}

/// The parent module can borrow original bytes and the verified nonce only.
pub(super) struct Challenge {
    body: Box<[u8]>,
    nonce: [u8; 32],
}

impl Challenge {
    pub(super) fn new(existing: DeviceId, joining: DeviceId, nonce: [u8; 32]) -> Self {
        let body = pb::PairChallengeBody {
            existing_public_key: Some(public_key(existing)),
            joining_public_key: Some(public_key(joining)),
            nonce: nonce.to_vec(),
        }
        .encode_to_vec()
        .into_boxed_slice();
        Self { body, nonce }
    }

    pub(super) fn to_frame(&self, secret: &[u8; 16]) -> pb::PairFrame {
        frame(pb::pair_frame::Kind::Challenge(pb::PairChallenge {
            body: self.body.to_vec(),
            proof: Some(mac_value(proof(secret, CHALLENGE_PROOF_DOMAIN, &self.body))),
        }))
    }

    pub(super) fn verify(
        received: pb::PairFrame,
        secret: &[u8; 16],
        existing: DeviceId,
        joining: DeviceId,
    ) -> Result<Self> {
        let Some(pb::pair_frame::Kind::Challenge(received)) = received.kind else {
            return Err(Error::Corrupted("Unexpected pairing frame phase".into()));
        };
        let body = original_body(received.body)?;
        verify_mac(received.proof, secret, CHALLENGE_PROOF_DOMAIN, &body)?;
        let decoded = pb::PairChallengeBody::decode(body.as_ref())
            .map_err(|_| Error::Corrupted("Invalid pairing challenge body".into()))?;
        if device_id(decoded.existing_public_key)? != existing
            || device_id(decoded.joining_public_key)? != joining
        {
            return Err(Error::InvalidPassword);
        }
        let nonce = nonce(&decoded.nonce)?;
        Ok(Self { body, nonce })
    }

    pub(super) fn nonce(&self) -> [u8; 32] {
        self.nonce
    }
}

/// An immutable original transcript and its authenticated enrollment projection.
pub(super) struct Transcript {
    body: Box<[u8]>,
    request: EnrollmentRequest,
}

impl Transcript {
    pub(super) fn new(
        existing: DeviceId,
        joining: DeviceId,
        first: [u8; 32],
        second: [u8; 32],
        request: &EnrollmentRequest,
    ) -> Result<Self> {
        let request_bytes = request.encode_protobuf()?;
        let request = pb::EnrollmentRequest::decode(request_bytes.as_slice())
            .map_err(|_| Error::Corrupted("Invalid enrollment carrier".into()))?;
        let body = pb::PairTranscriptBody {
            existing_public_key: Some(public_key(existing)),
            joining_public_key: Some(public_key(joining)),
            first_nonce: first.to_vec(),
            second_nonce: second.to_vec(),
            enrollment_request: Some(request),
        }
        .encode_to_vec()
        .into_boxed_slice();
        Self::decode_authenticated(body, existing, joining, first)
    }

    pub(super) fn to_frame(&self, secret: &[u8; 16]) -> pb::PairFrame {
        frame(pb::pair_frame::Kind::Response(pb::PairResponse {
            transcript: self.body.to_vec(),
            proof: Some(mac_value(proof(secret, RESPONSE_PROOF_DOMAIN, &self.body))),
        }))
    }

    pub(super) fn verify(
        received: pb::PairFrame,
        secret: &[u8; 16],
        existing: DeviceId,
        joining: DeviceId,
        first: [u8; 32],
    ) -> Result<Self> {
        let Some(pb::pair_frame::Kind::Response(received)) = received.kind else {
            return Err(Error::Corrupted("Unexpected pairing frame phase".into()));
        };
        let body = original_body(received.transcript)?;
        verify_mac(received.proof, secret, RESPONSE_PROOF_DOMAIN, &body)?;
        Self::decode_authenticated(body, existing, joining, first)
    }

    fn decode_authenticated(
        body: Box<[u8]>,
        existing: DeviceId,
        joining: DeviceId,
        first: [u8; 32],
    ) -> Result<Self> {
        check_frame_length(body.len())?;
        let decoded = pb::PairTranscriptBody::decode(body.as_ref())
            .map_err(|_| Error::Corrupted("Invalid pairing transcript body".into()))?;
        if device_id(decoded.existing_public_key)? != existing
            || device_id(decoded.joining_public_key)? != joining
            || nonce(&decoded.first_nonce)? != first
        {
            return Err(Error::InvalidPassword);
        }
        nonce(&decoded.second_nonce)?;
        let request = decoded
            .enrollment_request
            .ok_or_else(|| Error::Corrupted("Pairing enrollment request missing".into()))?;
        // Re-encoding this outer wrapper preserves the original SignedBytes.body;
        // the core decoder authenticates those original bytes before projecting.
        let request = EnrollmentRequest::decode_protobuf(&request.encode_to_vec())?;
        if request.device != joining {
            return Err(Error::InvalidPassword);
        }
        Ok(Self { body, request })
    }

    pub(super) fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    pub(super) fn request(&self) -> &EnrollmentRequest {
        &self.request
    }

    /// Only transport carriers are encoded here; original signed record bodies
    /// and the approval MAC over the original transcript stay unchanged.
    pub(super) fn approval_bytes(
        &self,
        secret: &[u8; 16],
        bundle: &EnrollmentBundle,
        limits: cipherfs::core::LogicalArtifactLimits,
    ) -> Result<Vec<u8>> {
        use prost::encoding::{WireType, encode_key, encode_varint};
        let bundle_bytes = bundle.encode_protobuf(limits)?;
        let approval_prefix = pb::PairApproval {
            proof: Some(mac_value(proof(secret, APPROVAL_PROOF_DOMAIN, &self.body))),
            bundle: None,
        }
        .encode_to_vec();
        let bundle_varint_bytes = prost::encoding::encoded_len_varint(bundle_bytes.len() as u64);
        let approval_size_bytes = approval_prefix
            .len()
            .checked_add(1)
            .and_then(|size| size.checked_add(bundle_varint_bytes))
            .and_then(|size| size.checked_add(bundle_bytes.len()))
            .ok_or_else(approval_encoding_error)?;
        let frame_size_bytes = 1usize
            .checked_add(prost::encoding::encoded_len_varint(
                approval_size_bytes as u64,
            ))
            .and_then(|size| size.checked_add(approval_size_bytes))
            .ok_or_else(approval_encoding_error)?;
        if frame_size_bytes > limits.max_wire_size_bytes() {
            return Err(approval_encoding_error());
        }
        let mut output = Vec::new();
        output
            .try_reserve_exact(frame_size_bytes)
            .map_err(|_| Error::Unsupported("Cannot reserve pairing artifact memory".into()))?;
        encode_key(3, WireType::LengthDelimited, &mut output);
        encode_varint(approval_size_bytes as u64, &mut output);
        output.extend_from_slice(&approval_prefix);
        encode_key(2, WireType::LengthDelimited, &mut output);
        encode_varint(bundle_bytes.len() as u64, &mut output);
        output.extend_from_slice(&bundle_bytes);
        Ok(output)
    }

    /// Borrowed carrier preflight runs before any large protobuf projection.
    /// MAC first, then the Core enrollment decoder and authority validator.
    pub(super) fn verify_approval_bytes(
        &self,
        bytes: &[u8],
        secret: &[u8; 16],
        existing: DeviceId,
        limits: cipherfs::core::LogicalArtifactLimits,
    ) -> Result<EnrollmentBundle> {
        if bytes.len() > limits.max_wire_size_bytes() {
            return Err(approval_encoding_error());
        }
        let mut outer = bytes;
        let (tag, approval) = borrowed_field(&mut outer)?;
        if tag != 3 || !outer.is_empty() {
            return Err(approval_encoding_error());
        }
        let mut approval = approval;
        let mut mac = None;
        let mut bundle = None;
        while !approval.is_empty() {
            let (tag, bytes) = borrowed_field(&mut approval)?;
            match tag {
                1 if mac.is_none() && bytes.len() <= 128 => {
                    mac = Some(pb::Digest::decode(bytes).map_err(|_| approval_encoding_error())?);
                }
                2 if bundle.is_none() => bundle = Some(bytes),
                _ => return Err(approval_encoding_error()),
            }
        }
        verify_mac(mac, secret, APPROVAL_PROOF_DOMAIN, &self.body)?;
        let bundle =
            EnrollmentBundle::decode_protobuf(bundle.ok_or_else(approval_encoding_error)?, limits)?;
        if bundle.member.added_by != existing {
            return Err(Error::InvalidPassword);
        }
        Ok(bundle)
    }
}

fn approval_encoding_error() -> Error {
    Error::Corrupted("Invalid pairing approval".into())
}

fn borrowed_field<'a>(cursor: &mut &'a [u8]) -> Result<(u32, &'a [u8])> {
    use prost::encoding::{WireType, decode_key, decode_varint};
    let (tag, wire_type) = decode_key(cursor).map_err(|_| approval_encoding_error())?;
    if wire_type != WireType::LengthDelimited {
        return Err(approval_encoding_error());
    }
    let length_bytes =
        usize::try_from(decode_varint(cursor).map_err(|_| approval_encoding_error())?)
            .map_err(|_| approval_encoding_error())?;
    let input = *cursor;
    let bytes = input
        .get(..length_bytes)
        .ok_or_else(approval_encoding_error)?;
    *cursor = &input[length_bytes..];
    Ok((tag, bytes))
}

pub(super) fn acknowledgement(accepted: bool) -> pb::PairFrame {
    frame(pb::pair_frame::Kind::Acknowledgement(pb::PairAck {
        accepted,
    }))
}

pub(super) fn accepted(received: pb::PairFrame) -> Result<bool> {
    match received.kind {
        Some(pb::pair_frame::Kind::Acknowledgement(ack)) => Ok(ack.accepted),
        _ => Err(Error::Corrupted("Unexpected pairing frame phase".into())),
    }
}

pub(super) fn check_frame_length(length_bytes: usize) -> Result<()> {
    if length_bytes > MAX_FRAME_BYTES {
        return Err(Error::Corrupted("Pairing frame exceeds size limit".into()));
    }
    Ok(())
}

pub(super) fn encode_frame(value: &pb::PairFrame) -> Result<Vec<u8>> {
    if value.kind.is_none() {
        return Err(Error::Corrupted("Pairing frame phase missing".into()));
    }
    if value.encoded_len() > MAX_FRAME_BYTES {
        return Err(Error::Unsupported(
            "Pairing frame exceeds size limit".into(),
        ));
    }
    Ok(value.encode_to_vec())
}

pub(super) fn decode_frame(bytes: &[u8]) -> Result<pb::PairFrame> {
    check_frame_length(bytes.len())?;
    let frame = pb::PairFrame::decode(bytes)
        .map_err(|_| Error::Corrupted("Invalid pairing frame".into()))?;
    if frame.kind.is_none() {
        return Err(Error::Corrupted("Pairing frame phase missing".into()));
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipherfs::core::crypto::DeviceKey;
    use cipherfs::core::vault::PendingDevice;

    // A valid unknown length-delimited field numbered 100.
    const UNKNOWN_FIELD: &[u8] = &[0xa2, 0x06, 0x01, 0x7f];

    fn endpoints() -> (DeviceId, DeviceId) {
        (
            DeviceKey::from_seed(&[41; 32]).unwrap().device_id(),
            DeviceKey::from_seed(&[42; 32]).unwrap().device_id(),
        )
    }

    fn enrollment() -> Result<(DeviceId, EnrollmentRequest)> {
        let request = PendingDevice::new("codec-device")?.request()?;
        Ok((endpoints().0, request))
    }

    fn challenge_frame(body: Vec<u8>, secret: &[u8; 16]) -> pb::PairFrame {
        frame(pb::pair_frame::Kind::Challenge(pb::PairChallenge {
            proof: Some(mac_value(proof(secret, CHALLENGE_PROOF_DOMAIN, &body))),
            body,
        }))
    }

    fn response_frame(body: Vec<u8>, secret: &[u8; 16]) -> pb::PairFrame {
        frame(pb::pair_frame::Kind::Response(pb::PairResponse {
            proof: Some(mac_value(proof(secret, RESPONSE_PROOF_DOMAIN, &body))),
            transcript: body,
        }))
    }

    #[test]
    fn ticket_codec_preserves_relay_ipv4_and_ipv6_scope_and_hides_secret() -> Result<()> {
        let (_, joining) = endpoints();
        let node_id = NodeId::from_bytes(&joining.0)
            .map_err(|_| Error::Corrupted("Invalid test node identity".into()))?;
        let relay = "https://relay.example.invalid"
            .parse()
            .map_err(|_| Error::InvalidConfig("Invalid test relay".into()))?;
        let ipv4 = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 1).into(), 47321);
        let ipv6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 65535, 23, 9).into();
        let original = NodeAddr::from_parts(node_id, Some(relay), [ipv6, ipv4]);
        let encoded = encode_ticket(&original, &[7; 16]);
        let (decoded, secret) = decode_ticket(&encoded)?;
        assert_eq!(decoded, original);
        assert_eq!(*secret, [7; 16]);
        let ticket = super::super::PairTicket {
            node_addr: decoded,
            pairing_secret: secret,
        };
        let text = ticket.to_text()?;
        let parsed = super::super::PairTicket::parse(text.expose_secret())?;
        assert_eq!(parsed.node_addr, original);
        assert_eq!(*parsed.pairing_secret, [7; 16]);
        assert!(format!("{parsed:?}").contains("***"));
        assert!(!format!("{parsed:?}").contains("0707070707070707"));
        assert!(super::super::PairTicket::parse(&"x".repeat(16 * 1024 + 1)).is_err());
        assert!(super::super::PairTicket::parse("cfs-pair1:0000").is_err());
        Ok(())
    }

    #[test]
    fn ticket_rejects_invalid_identity_secret_address_lengths_and_order() -> Result<()> {
        let (_, joining) = endpoints();
        let node_id = NodeId::from_bytes(&joining.0)
            .map_err(|_| Error::Corrupted("Invalid test node identity".into()))?;
        let original = NodeAddr::new(node_id).with_direct_addresses([
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 1000),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 2000),
        ]);
        let encoded = encode_ticket(&original, &[7; 16]);
        let base = pb::PairTicket::decode(encoded.as_slice())
            .map_err(|_| Error::Corrupted("Invalid test ticket".into()))?;
        for secret_length_bytes in [0, 15, 17] {
            let mut invalid = base.clone();
            invalid.pairing_secret = vec![0; secret_length_bytes];
            assert!(decode_ticket(&invalid.encode_to_vec()).is_err());
        }
        let mut invalid = base.clone();
        invalid.node_address = None;
        assert!(decode_ticket(&invalid.encode_to_vec()).is_err());
        for mutate in 0..6 {
            let mut invalid = base.clone();
            let address = invalid
                .node_address
                .as_mut()
                .ok_or_else(|| Error::Corrupted("Missing test address".into()))?;
            match mutate {
                0 => {
                    address.node_public_key = Some(pb::PublicKey {
                        algorithm: pb::PublicKeyAlgorithm::XWing as i32,
                        value: DeviceKey::from_seed(&[42; 32])?.kx_public().to_vec(),
                    })
                }
                1 => address.direct_addresses[0].port = 65536,
                2 => address.direct_addresses[0].ip_address = vec![0; 5],
                3 => address.direct_addresses[0].scope_id = Some(0),
                4 => address.direct_addresses.reverse(),
                _ => address
                    .direct_addresses
                    .push(address.direct_addresses[0].clone()),
            }
            assert!(decode_ticket(&invalid.encode_to_vec()).is_err());
        }
        let ipv6 = pb::SocketAddress {
            ip_address: Ipv6Addr::LOCALHOST.octets().to_vec(),
            port: 42,
            flow_info: None,
            scope_id: Some(0),
        };
        assert!(socket_from_proto(ipv6).is_err());
        Ok(())
    }

    #[test]
    fn challenge_keeps_unknown_original_body_through_forwarding() -> Result<()> {
        let secret = [7; 16];
        let (existing, joining) = endpoints();
        let mut body = Challenge::new(existing, joining, [11; 32]).body.to_vec();
        body.extend_from_slice(UNKNOWN_FIELD);
        let challenge = Challenge::verify(
            challenge_frame(body.clone(), &secret),
            &secret,
            existing,
            joining,
        )?;
        assert_eq!(challenge.body.as_ref(), body);
        assert_eq!(challenge.nonce(), [11; 32]);
        let forwarded = decode_frame(&encode_frame(&challenge.to_frame(&secret))?)?;
        let forwarded = Challenge::verify(forwarded, &secret, existing, joining)?;
        assert_eq!(forwarded.body.as_ref(), body);
        Ok(())
    }

    #[test]
    fn transcript_keeps_unknown_original_body_for_mac_sas_and_forwarding() -> Result<()> {
        let secret = [7; 16];
        let (existing, request) = enrollment()?;
        let joining = request.device;
        let transcript = Transcript::new(existing, joining, [11; 32], [12; 32], &request)?;
        let mut body = transcript.body_bytes().to_vec();
        body.extend_from_slice(UNKNOWN_FIELD);
        let received = Transcript::verify(
            response_frame(body.clone(), &secret),
            &secret,
            existing,
            joining,
            [11; 32],
        )?;
        assert_eq!(received.body_bytes(), body);
        assert_eq!(received.request().device, joining);
        assert_eq!(
            super::super::sas(&secret, received.body_bytes()),
            super::super::sas(&secret, &body)
        );
        let forwarded = decode_frame(&encode_frame(&received.to_frame(&secret))?)?;
        let forwarded = Transcript::verify(forwarded, &secret, existing, joining, [11; 32])?;
        assert_eq!(forwarded.body_bytes(), body);
        Ok(())
    }

    #[test]
    fn transcript_preserves_unknown_fields_inside_signed_enrollment_body() -> Result<()> {
        let secret = [7; 16];
        let pending = PendingDevice::new("unknown-enrollment-field")?;
        let requester = DeviceKey::from_seed(&pending.device_secret_seed())?;
        let request = pending.request()?;
        let mut encoded = pb::EnrollmentRequest::decode(request.encode_protobuf()?.as_slice())
            .map_err(|_| Error::Corrupted("Invalid test request".into()))?;
        let signed = encoded
            .request
            .as_mut()
            .ok_or_else(|| Error::Corrupted("Missing test signed request".into()))?;
        signed.body.extend_from_slice(UNKNOWN_FIELD);
        let mut message = cipherfs::core::format::labels::DEVICE_ENROLLMENT
            .as_bytes()
            .to_vec();
        message.push(0);
        message.extend_from_slice(&signed.body);
        signed.signature = Some(pb::Signature {
            algorithm: pb::SignatureAlgorithm::Ed25519 as i32,
            value: requester.sign(&message).to_vec(),
        });
        let original = signed.body.clone();
        let request = EnrollmentRequest::decode_protobuf(&encoded.encode_to_vec())?;
        let existing = endpoints().0;
        let transcript = Transcript::new(existing, request.device, [11; 32], [12; 32], &request)?;
        let received = Transcript::verify(
            transcript.to_frame(&secret),
            &secret,
            existing,
            request.device,
            [11; 32],
        )?;
        let request =
            pb::EnrollmentRequest::decode(received.request().encode_protobuf()?.as_slice())
                .map_err(|_| Error::Corrupted("Invalid forwarded request".into()))?;
        assert_eq!(
            request
                .request
                .ok_or_else(|| Error::Corrupted("Missing forwarded signed request".into()))?
                .body,
            original
        );
        Ok(())
    }

    #[test]
    fn altered_raw_bodies_fail_mac_before_body_decoding() -> Result<()> {
        let secret = [7; 16];
        let (existing, joining) = endpoints();
        let challenge = Challenge::new(existing, joining, [11; 32]);
        let mut received = challenge.to_frame(&secret);
        let Some(pb::pair_frame::Kind::Challenge(value)) = received.kind.as_mut() else {
            return Err(Error::Corrupted("Missing test challenge".into()));
        };
        value.body = vec![0xff];
        assert!(matches!(
            Challenge::verify(received, &secret, existing, joining),
            Err(Error::InvalidPassword)
        ));
        assert!(matches!(
            Challenge::verify(
                challenge_frame(vec![0xff], &secret),
                &secret,
                existing,
                joining
            ),
            Err(Error::Corrupted(_))
        ));

        let (existing, request) = enrollment()?;
        let joining = request.device;
        let transcript = Transcript::new(existing, joining, [11; 32], [12; 32], &request)?;
        let mut received = transcript.to_frame(&secret);
        let Some(pb::pair_frame::Kind::Response(value)) = received.kind.as_mut() else {
            return Err(Error::Corrupted("Missing test response".into()));
        };
        value.transcript = vec![0xff];
        assert!(matches!(
            Transcript::verify(received, &secret, existing, joining, [11; 32]),
            Err(Error::InvalidPassword)
        ));
        assert!(matches!(
            Transcript::verify(
                response_frame(vec![0xff], &secret),
                &secret,
                existing,
                joining,
                [11; 32]
            ),
            Err(Error::Corrupted(_))
        ));
        Ok(())
    }

    #[test]
    fn valid_macs_do_not_authorize_another_endpoint_or_challenge_nonce() -> Result<()> {
        let secret = [7; 16];
        let (existing, joining) = endpoints();
        let challenge = Challenge::new(existing, joining, [11; 32]);
        assert!(matches!(
            Challenge::verify(challenge.to_frame(&secret), &secret, joining, joining),
            Err(Error::InvalidPassword)
        ));
        assert!(matches!(
            Challenge::verify(challenge.to_frame(&secret), &secret, existing, existing),
            Err(Error::InvalidPassword)
        ));
        let (existing, request) = enrollment()?;
        let joining = request.device;
        let transcript = Transcript::new(existing, joining, [11; 32], [12; 32], &request)?;
        for (expected_existing, expected_joining, first) in [
            (joining, joining, [11; 32]),
            (existing, existing, [11; 32]),
            (existing, joining, [13; 32]),
        ] {
            assert!(matches!(
                Transcript::verify(
                    transcript.to_frame(&secret),
                    &secret,
                    expected_existing,
                    expected_joining,
                    first
                ),
                Err(Error::InvalidPassword)
            ));
        }
        assert!(Transcript::new(existing, existing, [11; 32], [12; 32], &request).is_err());
        Ok(())
    }

    #[test]
    fn authenticated_body_still_requires_exact_nonces_domain_and_algorithm() -> Result<()> {
        let secret = [7; 16];
        let (existing, joining) = endpoints();
        for length_bytes in [0, 31, 33] {
            let body = pb::PairChallengeBody {
                existing_public_key: Some(public_key(existing)),
                joining_public_key: Some(public_key(joining)),
                nonce: vec![0; length_bytes],
            }
            .encode_to_vec();
            assert!(matches!(
                Challenge::verify(challenge_frame(body, &secret), &secret, existing, joining),
                Err(Error::Corrupted(_))
            ));
        }
        let (existing, request) = enrollment()?;
        let joining = request.device;
        let transcript = Transcript::new(existing, joining, [11; 32], [12; 32], &request)?;
        let original = pb::PairTranscriptBody::decode(transcript.body_bytes())
            .map_err(|_| Error::Corrupted("Invalid test transcript".into()))?;
        for mutate in 0..3 {
            let mut body = original.clone();
            match mutate {
                0 => body
                    .first_nonce
                    .pop()
                    .map(|_| ())
                    .ok_or_else(|| Error::Corrupted("Missing test nonce".into()))?,
                1 => body.second_nonce.push(0),
                _ => body.enrollment_request = None,
            }
            assert!(matches!(
                Transcript::verify(
                    response_frame(body.encode_to_vec(), &secret),
                    &secret,
                    existing,
                    joining,
                    [11; 32]
                ),
                Err(Error::Corrupted(_))
            ));
        }
        let mut body = original;
        body.existing_public_key = Some(pb::PublicKey {
            algorithm: pb::PublicKeyAlgorithm::XWing as i32,
            value: request.kx_pk.to_vec(),
        });
        assert!(matches!(
            Transcript::verify(
                response_frame(body.encode_to_vec(), &secret),
                &secret,
                existing,
                joining,
                [11; 32]
            ),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }

    #[test]
    fn phases_proof_algorithms_and_acknowledgements_are_explicit() -> Result<()> {
        let secret = [7; 16];
        let (existing, joining) = endpoints();
        let challenge = Challenge::new(existing, joining, [11; 32]);
        for algorithm in [0, -1, 2, 3, 99] {
            let mut received = challenge.to_frame(&secret);
            let Some(pb::pair_frame::Kind::Challenge(value)) = received.kind.as_mut() else {
                return Err(Error::Corrupted("Missing test challenge".into()));
            };
            value
                .proof
                .as_mut()
                .ok_or_else(|| Error::Corrupted("Missing test proof".into()))?
                .algorithm = algorithm;
            assert!(matches!(
                Challenge::verify(received, &secret, existing, joining),
                Err(Error::Unsupported(_))
            ));
        }
        for length_bytes in [0, 31, 33] {
            let mut received = challenge.to_frame(&secret);
            let Some(pb::pair_frame::Kind::Challenge(value)) = received.kind.as_mut() else {
                return Err(Error::Corrupted("Missing test challenge".into()));
            };
            value
                .proof
                .as_mut()
                .ok_or_else(|| Error::Corrupted("Missing test proof".into()))?
                .value = vec![0; length_bytes];
            assert!(matches!(
                Challenge::verify(received, &secret, existing, joining),
                Err(Error::Corrupted(_))
            ));
        }
        assert!(matches!(
            Challenge::verify(acknowledgement(true), &secret, existing, joining),
            Err(Error::Corrupted(_))
        ));
        assert!(accepted(challenge.to_frame(&secret)).is_err());
        let (existing, request) = enrollment()?;
        let joining = request.device;
        let transcript = Transcript::new(existing, joining, [11; 32], [12; 32], &request)?;
        assert!(matches!(
            Transcript::verify(
                challenge.to_frame(&secret),
                &secret,
                existing,
                joining,
                [11; 32]
            ),
            Err(Error::Corrupted(_))
        ));
        assert!(matches!(
            Challenge::verify(transcript.to_frame(&secret), &secret, existing, joining),
            Err(Error::Corrupted(_))
        ));
        assert!(matches!(
            transcript.verify_approval_bytes(
                &encode_frame(&acknowledgement(true))?,
                &secret,
                existing,
                cipherfs::core::LogicalArtifactLimits::default(),
            ),
            Err(Error::Corrupted(_))
        ));
        for (accepted_value, bytes) in [
            (true, &[0x22, 0x02, 0x08, 0x01][..]),
            (false, &[0x22, 0x00][..]),
        ] {
            let encoded = encode_frame(&acknowledgement(accepted_value))?;
            assert_eq!(encoded, bytes);
            assert_eq!(accepted(decode_frame(&encoded)?)?, accepted_value);
        }
        assert!(decode_frame(&[]).is_err());
        assert!(decode_frame(&[0xff]).is_err());
        assert!(decode_frame(UNKNOWN_FIELD).is_err());
        assert!(encode_frame(&pb::PairFrame { kind: None }).is_err());
        Ok(())
    }

    #[test]
    fn approval_proof_uses_original_transcript_before_decoding_bundle() -> Result<()> {
        let secret = [7; 16];
        let (existing, request) = enrollment()?;
        let joining = request.device;
        let original = Transcript::new(existing, joining, [11; 32], [12; 32], &request)?;
        let mut body = original.body_bytes().to_vec();
        body.extend_from_slice(UNKNOWN_FIELD);
        let transcript = Transcript::verify(
            response_frame(body.clone(), &secret),
            &secret,
            existing,
            joining,
            [11; 32],
        )?;
        let valid_proof = proof(&secret, APPROVAL_PROOF_DOMAIN, &body);
        let mut invalid_proof = valid_proof;
        invalid_proof[0] ^= 1;
        let invalid = frame(pb::pair_frame::Kind::Approval(pb::PairApproval {
            proof: Some(mac_value(invalid_proof)),
            bundle: None,
        }));
        assert!(matches!(
            transcript.verify_approval_bytes(
                &encode_frame(&invalid)?,
                &secret,
                existing,
                cipherfs::core::LogicalArtifactLimits::default(),
            ),
            Err(Error::InvalidPassword)
        ));
        let authenticated = frame(pb::pair_frame::Kind::Approval(pb::PairApproval {
            proof: Some(mac_value(valid_proof)),
            bundle: None,
        }));
        assert!(matches!(
            transcript.verify_approval_bytes(
                &encode_frame(&authenticated)?,
                &secret,
                existing,
                cipherfs::core::LogicalArtifactLimits::default(),
            ),
            Err(Error::Corrupted(_))
        ));
        assert_eq!(transcript.body_bytes(), body);
        Ok(())
    }

    #[test]
    fn frame_limit_is_checked_before_encoding_or_allocating_inbound_frames() -> Result<()> {
        check_frame_length(MAX_FRAME_BYTES)?;
        assert!(check_frame_length(MAX_FRAME_BYTES + 1).is_err());
        let oversized = frame(pb::pair_frame::Kind::Challenge(pb::PairChallenge {
            body: vec![0; MAX_FRAME_BYTES],
            proof: Some(mac_value([0; 32])),
        }));
        assert!(matches!(
            encode_frame(&oversized),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }
}
