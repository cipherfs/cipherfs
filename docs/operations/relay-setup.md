# Peer connectivity and relays

| Mode | When to use it | CipherFS entry point |
| --- | --- | --- |
| Default relay | Devices may need help reaching one another across networks | Default for CLI P2P and pairing |
| Direct only | Both devices can reach a published UDP address | Pass `--direct` to both CLI peers |
| Custom relay | An application manages a compatible relay deployment | Pass `RelayConfig::custom_relay(url)` to the Rust peer runtime |

## Direct synchronization

On one enrolled device, start the server and copy the NodeAddr JSON it prints. On the other enrolled device, pass that JSON as one argument.

```sh
cipherfs sync p2p --vault /data/vault-a --mode server --direct
cipherfs sync p2p --vault /data/vault-b --mode client --direct --peer "$PEER_JSON"
```

Set `PEER_JSON` to the output from the first command. Use a storage backend when devices need to exchange updates at different times.

## Relay compatibility

This checkout pins Iroh 1.3.0. The default configuration uses the public n0.network relay service. For a custom relay, use deployment instructions for the relay release you choose and validate it with the exact CipherFS peer runtime on both ends. See [Rust peer synchronization](../integration/rust-api.md#open-stores-and-start-synchronization) for the address readiness and retry contract.

Check that the advertised address contains the intended relay, that two enrolled devices exchange an update over the intended network, and that a retrieved file matches the original. Test pairing as well if the deployment will enroll devices. The [roadmap](../roadmap.md) records which connectivity scenarios have been accepted.
